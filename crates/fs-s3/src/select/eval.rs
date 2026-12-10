//! Expression evaluation over one record.

use std::cmp::Ordering;
use std::sync::Arc;

use super::SelectError;
use super::sql::{AggKind, BinOp, Expr, Query, Step, TrimSpec, Type};
use super::value::{Num, Ts, Value, compare, days_in_month, offset_text, parse_num};

/// A CSV field as a value: an empty field is NULL, as S3 Select reads it
/// (`select _1` prints `null`; `_1 IS NULL` holds).
fn csv_field(f: &str) -> Value {
    if f.is_empty() {
        Value::Null
    } else {
        Value::Str(f.to_string())
    }
}

/// One input record.
#[derive(Debug, Clone)]
pub enum Row {
    /// CSV fields, with the header names if `FileHeaderInfo` is `USE`.
    Csv {
        fields: Vec<String>,
        names: Option<Arc<Vec<String>>>,
    },
    /// A JSON value.
    Json(Value),
}

/// Evaluation context for one record.
#[derive(Debug)]
pub struct Ctx<'a> {
    pub row: &'a Row,
    pub query: &'a Query,
    /// Final aggregate values (when producing an aggregate query's row).
    pub aggs: Option<&'a [Value]>,
    pub now: Ts,
}

const MAX_DEPTH: usize = 64;

fn err(code: &'static str, msg: impl Into<String>) -> SelectError {
    SelectError::new(code, msg)
}

impl Ctx<'_> {
    pub fn eval(&self, e: &Expr) -> Result<Value, SelectError> {
        self.eval_at(e, 0)
    }

    fn eval_at(&self, e: &Expr, depth: usize) -> Result<Value, SelectError> {
        if depth > MAX_DEPTH {
            return Err(err(
                "EvaluatorInvalidArguments",
                "Expression nesting is too deep (probably a cyclic reference to an alias).",
            ));
        }
        let ev = |x: &Expr| self.eval_at(x, depth + 1);
        Ok(match e {
            Expr::Lit(v) => v.clone(),
            Expr::Path(steps) => self.path(steps, depth)?,
            Expr::Agg(i) => match self.aggs {
                Some(a) => a.get(*i).cloned().unwrap_or(Value::Null),
                None => {
                    return Err(err(
                        "InvalidAggregate",
                        "Aggregates are only allowed in the SELECT list.",
                    ));
                }
            },
            Expr::Neg(x) => match ev(x)? {
                v if v.is_null() => Value::Null,
                v => match v.num() {
                    Some(Num::Int(i)) => Value::Int(i.checked_neg().ok_or_else(overflow)?),
                    Some(Num::Float(f)) => Value::Float(-f),
                    None => return Err(type_error("-", &v)),
                },
            },
            Expr::Not(x) => match ev(x)?.truth() {
                Some(b) => Value::Bool(!b),
                None => Value::Null,
            },
            Expr::Bin(BinOp::And, a, b) => {
                let l = ev(a)?.truth();
                if l == Some(false) {
                    return Ok(Value::Bool(false));
                }
                match (l, ev(b)?.truth()) {
                    (_, Some(false)) => Value::Bool(false),
                    (Some(true), Some(true)) => Value::Bool(true),
                    _ => Value::Null,
                }
            }
            Expr::Bin(BinOp::Or, a, b) => {
                let l = ev(a)?.truth();
                if l == Some(true) {
                    return Ok(Value::Bool(true));
                }
                match (l, ev(b)?.truth()) {
                    (_, Some(true)) => Value::Bool(true),
                    (Some(false), Some(false)) => Value::Bool(false),
                    _ => Value::Null,
                }
            }
            Expr::Bin(op, a, b) => binary(*op, &ev(a)?, &ev(b)?)?,
            Expr::IsNull { e, not, missing } => {
                let v = ev(e)?;
                let is = if *missing {
                    matches!(v, Value::Missing)
                } else {
                    v.is_null()
                };
                Value::Bool(is != *not)
            }
            Expr::Like { e, pat, esc, not } => {
                let v = ev(e)?;
                let p = ev(pat)?;
                if v.is_null() || p.is_null() {
                    return Ok(Value::Null);
                }
                let esc = match esc {
                    Some(x) => {
                        let s = ev(x)?.text();
                        let mut c = s.chars();
                        match (c.next(), c.next()) {
                            (Some(ch), None) => Some(ch),
                            _ => {
                                return Err(err(
                                    "InvalidArgument",
                                    "The LIKE ESCAPE argument must be one character.",
                                ));
                            }
                        }
                    }
                    None => None,
                };
                Value::Bool(like(&v.text(), &p.text(), esc) != *not)
            }
            Expr::In { e, list, not } => {
                let v = ev(e)?;
                if v.is_null() {
                    return Ok(Value::Null);
                }
                let mut unknown = false;
                for x in list {
                    match compare(&v, &ev(x)?) {
                        Some(Ordering::Equal) => return Ok(Value::Bool(!*not)),
                        Some(_) => {}
                        None => unknown = true,
                    }
                }
                if unknown {
                    Value::Null
                } else {
                    Value::Bool(*not)
                }
            }
            Expr::Between { e, lo, hi, not } => {
                let v = ev(e)?;
                match (compare(&v, &ev(lo)?), compare(&v, &ev(hi)?)) {
                    (Some(a), Some(b)) => {
                        Value::Bool((a != Ordering::Less && b != Ordering::Greater) != *not)
                    }
                    _ => Value::Null,
                }
            }
            Expr::Case {
                operand,
                whens,
                els,
            } => {
                let op = match operand {
                    Some(o) => Some(ev(o)?),
                    None => None,
                };
                for (w, t) in whens {
                    let hit = match &op {
                        Some(o) => compare(o, &ev(w)?) == Some(Ordering::Equal),
                        None => ev(w)?.truth() == Some(true),
                    };
                    if hit {
                        return ev(t);
                    }
                }
                match els {
                    Some(x) => ev(x)?,
                    None => Value::Null,
                }
            }
            Expr::Cast(x, ty) => cast(ev(x)?, *ty)?,
            Expr::Trim { spec, chars, e } => {
                let v = ev(e)?;
                if v.is_null() {
                    return Ok(Value::Null);
                }
                let set: Vec<char> = match chars {
                    Some(c) => ev(c)?.text().chars().collect(),
                    None => vec![' '],
                };
                let s = v.text();
                let t = match spec {
                    TrimSpec::Both => s.trim_matches(set.as_slice()),
                    TrimSpec::Leading => s.trim_start_matches(set.as_slice()),
                    TrimSpec::Trailing => s.trim_end_matches(set.as_slice()),
                };
                Value::Str(t.to_string())
            }
            Expr::Call(name, args) => {
                let mut vals = Vec::with_capacity(args.len());
                for a in args {
                    vals.push(ev(a)?);
                }
                self.call(name, vals)?
            }
        })
    }

    /// Resolves a column reference.
    fn path(&self, steps: &[Step], depth: usize) -> Result<Value, SelectError> {
        let mut steps = steps;
        // A leading table alias (or `S3Object`) is optional.
        if steps.len() > 1
            && let Step::Name(n, _) = &steps[0]
            && (self
                .query
                .from
                .alias
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(n))
                || n.eq_ignore_ascii_case("s3object"))
        {
            steps = &steps[1..];
        }
        let Some(Step::Name(first, quoted)) = steps.first() else {
            return Err(err("InvalidColumnIndex", "Bad column reference."));
        };
        match self.row {
            Row::Csv { fields, names } => {
                let positional = !*quoted
                    && first.len() > 1
                    && first.starts_with('_')
                    && first[1..].bytes().all(|b| b.is_ascii_digit());
                let field = if positional {
                    let n: usize = first[1..].parse().unwrap_or(0);
                    if n == 0 {
                        return Err(err("InvalidColumnIndex", "Column numbers start at _1."));
                    }
                    Some(fields.get(n - 1).map(|f| csv_field(f)))
                } else {
                    names.as_ref().and_then(|names| {
                        names
                            .iter()
                            .position(|h| {
                                if *quoted {
                                    h == first
                                } else {
                                    h.eq_ignore_ascii_case(first)
                                }
                            })
                            .map(|i| fields.get(i).map(|f| csv_field(f)))
                    })
                };
                let v = match field {
                    Some(v) => v.unwrap_or(Value::Missing),
                    None => match self.alias(first, depth)? {
                        Some(v) => v,
                        // A double-quoted name that is no column reads as text.
                        None if *quoted && steps.len() == 1 => Value::Str(first.clone()),
                        None => {
                            return Err(err(
                                "InvalidColumnName",
                                format!("Column {first} does not exist."),
                            ));
                        }
                    },
                };
                if steps.len() > 1 {
                    return Ok(Value::Missing);
                }
                Ok(v)
            }
            Row::Json(root) => {
                // `_1` stands for the whole record.
                let rest = if first == "_1" && !*quoted {
                    &steps[1..]
                } else {
                    steps
                };
                let v = navigate(root, rest);
                if matches!(v, Value::Missing)
                    && rest.len() == 1
                    && let Some(a) = self.alias(first, depth)?
                {
                    return Ok(a);
                }
                if matches!(v, Value::Missing) && *quoted && steps.len() == 1 {
                    return Ok(Value::Str(first.clone()));
                }
                Ok(v)
            }
        }
    }

    /// A SELECT-list alias used as a column (evaluated for this record).
    fn alias(&self, name: &str, depth: usize) -> Result<Option<Value>, SelectError> {
        let Some(items) = &self.query.items else {
            return Ok(None);
        };
        for (e, alias) in items {
            if alias
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(name))
            {
                return self.eval_at(e, depth + 1).map(Some);
            }
        }
        Ok(None)
    }

    fn call(&self, name: &str, a: Vec<Value>) -> Result<Value, SelectError> {
        let arity = |n: usize| -> Result<(), SelectError> {
            if a.len() == n {
                Ok(())
            } else {
                Err(err(
                    "IncorrectSqlFunctionArgumentType",
                    format!("{} takes {n} argument(s).", name.to_ascii_uppercase()),
                ))
            }
        };
        Ok(match name {
            "lower" => {
                arity(1)?;
                str_fn(&a[0], |s| s.to_lowercase())
            }
            "upper" => {
                arity(1)?;
                str_fn(&a[0], |s| s.to_uppercase())
            }
            "char_length" | "character_length" => {
                arity(1)?;
                if a[0].is_null() {
                    Value::Null
                } else {
                    Value::Int(i64::try_from(a[0].text().chars().count()).unwrap_or(i64::MAX))
                }
            }
            "substring" => {
                if a.len() != 2 && a.len() != 3 {
                    return Err(err(
                        "IncorrectSqlFunctionArgumentType",
                        "SUBSTRING takes 2 or 3 arguments.",
                    ));
                }
                if a.iter().any(Value::is_null) {
                    return Ok(Value::Null);
                }
                let s: Vec<char> = a[0].text().chars().collect();
                let start = int_arg(&a[1], "SUBSTRING")?;
                // SQL semantics: positions are 1-based; a start before 1
                // shortens the length accordingly.
                let len = s.len() as i64;
                let end = if a.len() == 3 {
                    let n = int_arg(&a[2], "SUBSTRING")?;
                    if n < 0 {
                        return Err(err("InvalidArgument", "SUBSTRING length is negative."));
                    }
                    start.saturating_add(n)
                } else {
                    len + 1
                };
                let from = start.max(1);
                let to = end.min(len + 1);
                if from >= to {
                    Value::Str(String::new())
                } else {
                    let (f, t) = (
                        usize::try_from(from - 1).unwrap_or(0),
                        usize::try_from(to - 1).unwrap_or(0),
                    );
                    Value::Str(s[f..t].iter().collect())
                }
            }
            "coalesce" => a.into_iter().find(|v| !v.is_null()).unwrap_or(Value::Null),
            "nullif" => {
                arity(2)?;
                if compare(&a[0], &a[1]) == Some(Ordering::Equal) {
                    Value::Null
                } else {
                    a[0].clone()
                }
            }
            "int" | "integer" => {
                arity(1)?;
                cast(a[0].clone(), Type::Int)?
            }
            "float" | "decimal" => {
                arity(1)?;
                cast(a[0].clone(), Type::Float)?
            }
            "string" => {
                arity(1)?;
                cast(a[0].clone(), Type::Str)?
            }
            "abs" => {
                arity(1)?;
                match a[0].num() {
                    _ if a[0].is_null() => Value::Null,
                    Some(Num::Int(i)) => Value::Int(i.checked_abs().ok_or_else(overflow)?),
                    Some(Num::Float(f)) => Value::Float(f.abs()),
                    None => return Err(type_error("ABS", &a[0])),
                }
            }
            "utcnow" => {
                arity(0)?;
                Value::Ts(self.now)
            }
            "to_timestamp" => {
                arity(1)?;
                match &a[0] {
                    v if v.is_null() => Value::Null,
                    Value::Ts(t) => Value::Ts(*t),
                    v => Value::Ts(Ts::parse(&v.text()).ok_or_else(|| {
                        err(
                            "CastFailed",
                            format!("'{}' is not a valid timestamp.", v.text()),
                        )
                    })?),
                }
            }
            "to_string" => {
                arity(2)?;
                if a[0].is_null() {
                    return Ok(Value::Null);
                }
                let t = ts_arg(&a[0])?;
                Value::Str(format_ts(&t, &a[1].text())?)
            }
            "extract" => {
                arity(2)?;
                if a[1].is_null() {
                    return Ok(Value::Null);
                }
                let t = ts_arg(&a[1])?;
                Value::Int(match a[0].text().as_str() {
                    "year" => t.year,
                    "month" => i64::from(t.month),
                    "day" => i64::from(t.day),
                    "hour" => i64::from(t.hour),
                    "minute" => i64::from(t.minute),
                    "second" => i64::from(t.second),
                    "timezone_hour" => i64::from(t.offset / 60),
                    "timezone_minute" => i64::from(t.offset % 60),
                    p => return Err(bad_part(p)),
                })
            }
            "date_add" => {
                arity(3)?;
                if a[1].is_null() || a[2].is_null() {
                    return Ok(Value::Null);
                }
                let n = int_arg(&a[1], "DATE_ADD")?;
                Value::Ts(date_add(&ts_arg(&a[2])?, &a[0].text(), n)?)
            }
            "date_diff" => {
                arity(3)?;
                if a[1].is_null() || a[2].is_null() {
                    return Ok(Value::Null);
                }
                Value::Int(date_diff(&a[0].text(), &ts_arg(&a[1])?, &ts_arg(&a[2])?)?)
            }
            _ => {
                return Err(err(
                    "UnsupportedFunction",
                    format!(
                        "The function {} is not supported.",
                        name.to_ascii_uppercase()
                    ),
                ));
            }
        })
    }
}

/// Walks a JSON value along `steps` (`[*]` collects a list).
pub fn navigate(v: &Value, steps: &[Step]) -> Value {
    let Some((step, rest)) = steps.split_first() else {
        return v.clone();
    };
    match (step, v) {
        (Step::Name(n, quoted), Value::Obj(fields)) => fields
            .iter()
            .find(|(k, _)| {
                if *quoted {
                    k == n
                } else {
                    k.eq_ignore_ascii_case(n)
                }
            })
            .map_or(Value::Missing, |(_, x)| navigate(x, rest)),
        (Step::Index(i), Value::List(items)) => usize::try_from(*i)
            .ok()
            .and_then(|i| items.get(i))
            .map_or(Value::Missing, |x| navigate(x, rest)),
        (Step::Wild, Value::List(items)) => {
            Value::List(items.iter().map(|x| navigate(x, rest)).collect())
        }
        (Step::Wild, Value::Obj(fields)) => {
            Value::List(fields.iter().map(|(_, x)| navigate(x, rest)).collect())
        }
        _ => Value::Missing,
    }
}

fn overflow() -> SelectError {
    err("IntegerOverflow", "Integer overflow.")
}

fn type_error(op: &str, v: &Value) -> SelectError {
    err(
        "EvaluatorInvalidArguments",
        format!(
            "{op} cannot be applied to {} '{}'.",
            v.type_name(),
            v.text()
        ),
    )
}

fn bad_part(p: &str) -> SelectError {
    err(
        "EvaluatorInvalidTimestampFormatPattern",
        format!("Unsupported date part {p}."),
    )
}

fn str_fn(v: &Value, f: impl Fn(&str) -> String) -> Value {
    if v.is_null() {
        Value::Null
    } else {
        Value::Str(f(&v.text()))
    }
}

fn int_arg(v: &Value, f: &str) -> Result<i64, SelectError> {
    match v.num() {
        Some(Num::Int(i)) => Ok(i),
        #[allow(clippy::cast_possible_truncation)]
        Some(Num::Float(x)) if x.fract() == 0.0 => Ok(x as i64),
        _ => Err(type_error(f, v)),
    }
}

fn ts_arg(v: &Value) -> Result<Ts, SelectError> {
    match v {
        Value::Ts(t) => Ok(*t),
        Value::Str(s) => Ts::parse(s)
            .ok_or_else(|| err("CastFailed", format!("'{s}' is not a valid timestamp."))),
        v => Err(type_error("timestamp function", v)),
    }
}

fn binary(op: BinOp, a: &Value, b: &Value) -> Result<Value, SelectError> {
    let cmp = |want: fn(Ordering) -> bool| match compare(a, b) {
        Some(o) => Value::Bool(want(o)),
        None => Value::Null,
    };
    Ok(match op {
        BinOp::Eq => cmp(|o| o == Ordering::Equal),
        BinOp::Ne => cmp(|o| o != Ordering::Equal),
        BinOp::Lt => cmp(|o| o == Ordering::Less),
        BinOp::Le => cmp(|o| o != Ordering::Greater),
        BinOp::Gt => cmp(|o| o == Ordering::Greater),
        BinOp::Ge => cmp(|o| o != Ordering::Less),
        BinOp::Concat => {
            if a.is_null() || b.is_null() {
                Value::Null
            } else {
                Value::Str(a.text() + &b.text())
            }
        }
        BinOp::And | BinOp::Or => unreachable_logic(),
        _ => {
            if a.is_null() || b.is_null() {
                return Ok(Value::Null);
            }
            let x = a.num().ok_or_else(|| type_error(op_name(op), a))?;
            let y = b.num().ok_or_else(|| type_error(op_name(op), b))?;
            match (x, y) {
                (Num::Int(i), Num::Int(j)) => Value::Int(match op {
                    BinOp::Add => i.checked_add(j).ok_or_else(overflow)?,
                    BinOp::Sub => i.checked_sub(j).ok_or_else(overflow)?,
                    BinOp::Mul => i.checked_mul(j).ok_or_else(overflow)?,
                    BinOp::Div => {
                        if j == 0 {
                            return Err(err("DivisionByZero", "Division by zero."));
                        }
                        i.checked_div(j).ok_or_else(overflow)?
                    }
                    _ => {
                        if j == 0 {
                            return Err(err("DivisionByZero", "Division by zero."));
                        }
                        i.checked_rem(j).ok_or_else(overflow)?
                    }
                }),
                _ => {
                    let (x, y) = (x.f(), y.f());
                    Value::Float(match op {
                        BinOp::Add => x + y,
                        BinOp::Sub => x - y,
                        BinOp::Mul => x * y,
                        BinOp::Div => {
                            if y == 0.0 {
                                return Err(err("DivisionByZero", "Division by zero."));
                            }
                            x / y
                        }
                        _ => {
                            if y == 0.0 {
                                return Err(err("DivisionByZero", "Division by zero."));
                            }
                            x % y
                        }
                    })
                }
            }
        }
    })
}

/// AND/OR are evaluated lazily in `eval_at`.
fn unreachable_logic() -> Value {
    Value::Null
}

fn op_name(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::Mod => "%",
        _ => "operator",
    }
}

/// `CAST(v AS ty)`.
pub fn cast(v: Value, ty: Type) -> Result<Value, SelectError> {
    if v.is_null() {
        return Ok(Value::Null);
    }
    let fail = |v: &Value| {
        err(
            "CastFailed",
            format!("Cannot cast {} '{}' to {ty:?}.", v.type_name(), v.text()),
        )
    };
    Ok(match ty {
        Type::Str => Value::Str(v.text()),
        Type::Int => match &v {
            Value::Bool(b) => Value::Int(i64::from(*b)),
            _ => match v.num() {
                Some(Num::Int(i)) => Value::Int(i),
                #[allow(clippy::cast_possible_truncation)]
                Some(Num::Float(f)) if f.is_finite() && f.abs() < 9.2e18 => Value::Int(f as i64),
                _ => return Err(fail(&v)),
            },
        },
        Type::Float => match &v {
            Value::Bool(b) => Value::Float(if *b { 1.0 } else { 0.0 }),
            _ => match v.num() {
                Some(n) => Value::Float(n.f()),
                None => return Err(fail(&v)),
            },
        },
        Type::Bool => match &v {
            Value::Bool(b) => Value::Bool(*b),
            Value::Int(i) => Value::Bool(*i != 0),
            Value::Float(f) => Value::Bool(*f != 0.0),
            Value::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                t => match parse_num(t) {
                    Some(n) => Value::Bool(n.f() != 0.0),
                    None => return Err(fail(&v)),
                },
            },
            _ => return Err(fail(&v)),
        },
        Type::Timestamp => match &v {
            Value::Ts(t) => Value::Ts(*t),
            Value::Str(s) => Value::Ts(Ts::parse(s).ok_or_else(|| fail(&v))?),
            _ => return Err(fail(&v)),
        },
    })
}

/// `LIKE` with `%`, `_` and an optional escape character.
pub fn like(s: &str, pat: &str, esc: Option<char>) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum P {
        Lit(char),
        One,
        Any,
    }
    let mut p = Vec::new();
    let mut it = pat.chars();
    while let Some(c) = it.next() {
        if Some(c) == esc {
            if let Some(n) = it.next() {
                p.push(P::Lit(n));
            }
        } else if c == '%' {
            if p.last() != Some(&P::Any) {
                p.push(P::Any);
            }
        } else if c == '_' {
            p.push(P::One);
        } else {
            p.push(P::Lit(c));
        }
    }
    let s: Vec<char> = s.chars().collect();
    // Greedy matching with backtracking to the last `%`.
    let (mut si, mut pi) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        match p.get(pi) {
            Some(P::Lit(c)) if *c == s[si] => {
                si += 1;
                pi += 1;
            }
            Some(P::One) => {
                si += 1;
                pi += 1;
            }
            Some(P::Any) => {
                star = Some((pi, si));
                pi += 1;
            }
            _ => match star {
                Some((sp, ss)) => {
                    pi = sp + 1;
                    si = ss + 1;
                    star = Some((sp, ss + 1));
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|x| *x == P::Any)
}

fn add_months(t: &Ts, months: i64) -> Result<Ts, SelectError> {
    let total = t.year * 12 + i64::from(t.month) - 1 + months;
    let year = total.div_euclid(12);
    let month = u32::try_from(total.rem_euclid(12) + 1).unwrap_or(1);
    if !(-9999..=99_999).contains(&year) {
        return Err(err("TimestampOverflow", "Timestamp out of range."));
    }
    Ok(Ts {
        year,
        month,
        day: t.day.min(days_in_month(year, month)),
        ..*t
    })
}

fn date_add(t: &Ts, part: &str, n: i64) -> Result<Ts, SelectError> {
    let secs = |unit: i64| -> Result<Ts, SelectError> {
        let (s, ns) = t.instant();
        let d = n.checked_mul(unit).ok_or_else(overflow)?;
        Ok(Ts::from_instant(
            s.checked_add(d).ok_or_else(overflow)?,
            ns,
            t.offset,
            t.precision.max(match unit {
                86_400 => 2,
                1 => 4,
                _ => 3,
            }),
        ))
    };
    match part {
        "year" => add_months(t, n.checked_mul(12).ok_or_else(overflow)?),
        "month" => add_months(t, n),
        "day" => secs(86_400),
        "hour" => secs(3600),
        "minute" => secs(60),
        "second" => secs(1),
        p => Err(bad_part(p)),
    }
}

fn date_diff(part: &str, a: &Ts, b: &Ts) -> Result<i64, SelectError> {
    let (sa, na) = a.instant();
    let (sb, nb) = b.instant();
    let nanos = |s: i64, n: u32| i128::from(s) * 1_000_000_000 + i128::from(n);
    let d = nanos(sb, nb) - nanos(sa, na);
    let per = |unit: i128| i64::try_from(d / (unit * 1_000_000_000)).unwrap_or(0);
    Ok(match part {
        "year" | "month" => {
            // In UTC, counting whole months between the two instants.
            let ua = Ts::from_instant(sa, na, 0, 5);
            let ub = Ts::from_instant(sb, nb, 0, 5);
            let mut months = (ub.year - ua.year) * 12 + i64::from(ub.month) - i64::from(ua.month);
            let rest = |t: &Ts| (t.day, t.hour, t.minute, t.second, t.nanos);
            if months > 0 && rest(&ub) < rest(&ua) {
                months -= 1;
            } else if months < 0 && rest(&ub) > rest(&ua) {
                months += 1;
            }
            if part == "year" { months / 12 } else { months }
        }
        "day" => per(86_400),
        "hour" => per(3600),
        "minute" => per(60),
        "second" => per(1),
        p => return Err(bad_part(p)),
    })
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// `TO_STRING(ts, pattern)` with the S3 Select pattern letters.
fn format_ts(t: &Ts, pat: &str) -> Result<String, SelectError> {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            i += 1;
            while i < chars.len() && chars[i] != '\'' {
                out.push(chars[i]);
                i += 1;
            }
            i += 1;
            continue;
        }
        if !c.is_ascii_alphabetic() {
            out.push(c);
            i += 1;
            continue;
        }
        let mut n = 1;
        while i + n < chars.len() && chars[i + n] == c {
            n += 1;
        }
        i += n;
        let h12 = if t.hour.is_multiple_of(12) {
            12
        } else {
            t.hour % 12
        };
        let pad = |v: i64, w: usize| format!("{v:0w$}");
        let s = match (c, n) {
            ('y', 2) => pad(t.year.rem_euclid(100), 2),
            ('y', n) => pad(t.year, n),
            ('M', 1) => t.month.to_string(),
            ('M', 2) => pad(i64::from(t.month), 2),
            ('M', 3) => MONTHS[(t.month - 1) as usize][..3].to_string(),
            ('M', 4) => MONTHS[(t.month - 1) as usize].to_string(),
            ('M', 5) => MONTHS[(t.month - 1) as usize][..1].to_string(),
            ('d', n) => pad(i64::from(t.day), n.min(2)),
            ('a', _) => (if t.hour < 12 { "AM" } else { "PM" }).to_string(),
            ('h', n) => pad(i64::from(h12), n.min(2)),
            ('H', n) => pad(i64::from(t.hour), n.min(2)),
            ('m', n) => pad(i64::from(t.minute), n.min(2)),
            ('s', n) => pad(i64::from(t.second), n.min(2)),
            ('S', n) => {
                let f = format!("{:09}", t.nanos);
                if n <= 9 {
                    f[..n].to_string()
                } else {
                    format!("{f:0<n$}")
                }
            }
            ('n', _) => t.nanos.to_string(),
            ('X' | 'x', n) => {
                let z = c == 'X';
                let off = t.offset;
                if off == 0 && z {
                    "Z".to_string()
                } else {
                    let sign = if off < 0 { '-' } else { '+' };
                    let a = off.unsigned_abs();
                    let (hh, mm) = (a / 60, a % 60);
                    match n {
                        1 if mm == 0 => format!("{sign}{hh:02}"),
                        1 | 2 | 4 => format!("{sign}{hh:02}{mm:02}"),
                        _ => offset_text(off, false, true),
                    }
                }
            }
            _ => {
                return Err(err(
                    "InvalidTimestampFormatPattern",
                    format!("Unsupported timestamp pattern letter '{c}'."),
                ));
            }
        };
        out.push_str(&s);
    }
    Ok(out)
}

/// Accumulates one aggregate.
#[derive(Debug, Clone)]
pub struct AggState {
    kind: AggKind,
    count: i64,
    sum: Option<Num>,
    best: Option<Value>,
}

impl AggState {
    pub fn new(kind: AggKind) -> Self {
        Self {
            kind,
            count: 0,
            sum: None,
            best: None,
        }
    }

    /// Adds one record's argument value (`None` for `COUNT(*)`).
    pub fn add(&mut self, v: Option<Value>) -> Result<(), SelectError> {
        let Some(v) = v else {
            self.count += 1;
            return Ok(());
        };
        if v.is_null() {
            return Ok(());
        }
        self.count += 1;
        match self.kind {
            AggKind::Count => {}
            AggKind::Sum | AggKind::Avg => {
                let n = v.num().ok_or_else(|| type_error("SUM/AVG", &v))?;
                self.sum = Some(match (self.sum, n) {
                    (None, n) => n,
                    (Some(Num::Int(a)), Num::Int(b)) => match a.checked_add(b) {
                        Some(s) => Num::Int(s),
                        None => Num::Float(Num::Int(a).f() + Num::Int(b).f()),
                    },
                    (Some(a), b) => Num::Float(a.f() + b.f()),
                });
            }
            AggKind::Min | AggKind::Max => {
                // Numeric text compares as numbers.
                let v = match &v {
                    Value::Str(s) => parse_num(s).map_or(v.clone(), Num::value),
                    _ => v,
                };
                let replace = match &self.best {
                    None => true,
                    Some(b) => match compare(&v, b) {
                        Some(Ordering::Less) => self.kind == AggKind::Min,
                        Some(Ordering::Greater) => self.kind == AggKind::Max,
                        _ => false,
                    },
                };
                if replace {
                    self.best = Some(v);
                }
            }
        }
        Ok(())
    }

    pub fn result(&self) -> Value {
        match self.kind {
            AggKind::Count => Value::Int(self.count),
            AggKind::Sum => self.sum.map_or(Value::Null, Num::value),
            #[allow(clippy::cast_precision_loss)]
            AggKind::Avg => match self.sum {
                Some(s) if self.count > 0 => Value::Float(s.f() / self.count as f64),
                _ => Value::Null,
            },
            AggKind::Min | AggKind::Max => self.best.clone().unwrap_or(Value::Null),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::sql::parse;
    use super::*;

    fn eval_csv(sql: &str, fields: &[&str]) -> Result<Value, SelectError> {
        let q = parse(&format!("select {sql} from s3object s")).expect("parse");
        let row = Row::Csv {
            fields: fields.iter().map(|s| (*s).to_string()).collect(),
            names: Some(Arc::new(vec!["name".into(), "age".into()])),
        };
        let ctx = Ctx {
            row: &row,
            query: &q,
            aggs: None,
            now: Ts::now(1_700_000_000_000_000_000),
        };
        let items = q.items.as_ref().expect("items");
        ctx.eval(&items[0].0)
    }

    #[test]
    fn expressions() {
        let f = |s: &str| eval_csv(s, &["Ann", "41"]).expect(s);
        assert_eq!(f("s.age + 1"), Value::Int(42));
        assert_eq!(f("age > 40 AND name = 'Ann'"), Value::Bool(true));
        assert_eq!(f("cast(age as float) / 2"), Value::Float(20.5));
        assert_eq!(f("upper(name) || '!'"), Value::Str("ANN!".into()));
        assert_eq!(f("_3 IS MISSING"), Value::Bool(true));
        assert_eq!(f("name LIKE 'A_n%'"), Value::Bool(true));
        assert_eq!(f("age IN (1, 41)"), Value::Bool(true));
        assert_eq!(f("age BETWEEN 50 AND 60"), Value::Bool(false));
        assert_eq!(
            f("CASE WHEN age > 40 THEN 'old' ELSE 'young' END"),
            Value::Str("old".into())
        );
        assert_eq!(f("CASE age WHEN 41 THEN 1 END"), Value::Int(1));
        assert_eq!(f("substring(name, 2)"), Value::Str("nn".into()));
        assert_eq!(f("substring(name from 0 for 2)"), Value::Str("A".into()));
        assert_eq!(f("trim(both 'x' from 'xxaxx')"), Value::Str("a".into()));
        assert_eq!(f("coalesce(null, missing, 3)"), Value::Int(3));
        assert_eq!(f("nullif(age, 41)"), Value::Null);
        assert_eq!(f("char_length(name)"), Value::Int(3));
        assert_eq!(f("NOT (null = 1)"), Value::Null);
        assert_eq!(f("null = 1 OR true"), Value::Bool(true));
        assert!(eval_csv("_1 + 1", &["abc"]).is_err());
        assert!(eval_csv("cast('x' as int)", &[]).is_err());
        assert!(eval_csv("nope", &[]).is_err());
    }

    #[test]
    fn like_patterns() {
        assert!(like("abc", "a%", None));
        assert!(like("abc", "%c", None));
        assert!(like("abc", "_b_", None));
        assert!(!like("abc", "_b", None));
        assert!(like("a%c", "a!%c", Some('!')));
        assert!(!like("abc", "a!%c", Some('!')));
        assert!(like("", "%", None));
        assert!(like("mississippi", "%iss%ppi", None));
    }

    #[test]
    fn dates() {
        let f = |s: &str| eval_csv(s, &[]).expect(s);
        assert_eq!(
            f("extract(year from to_timestamp('2010-06-30T12:00:00-05:00'))"),
            Value::Int(2010)
        );
        assert_eq!(
            f("extract(timezone_hour from to_timestamp('2010-06-30T12:00:00-05:00'))"),
            Value::Int(-5)
        );
        assert_eq!(
            f(
                "to_string(to_timestamp('2010-06-30T09:05:03.25+05:30'), 'yyyy-MM-dd h:mm:ss.SS a x XXX MMM')"
            ),
            Value::Str("2010-06-30 9:05:03.25 AM +0530 +05:30 Jun".into())
        );
        assert_eq!(
            f(
                "date_diff(month, to_timestamp('2010-01-31T'), date_add(month, 1, to_timestamp('2010-01-31T')))"
            ),
            Value::Int(0)
        );
        assert_eq!(
            f("date_diff(year, to_timestamp('2010-12T'), to_timestamp('2011-01T'))"),
            Value::Int(0)
        );
        assert_eq!(
            f("date_diff(hour, utcnow(), date_add(day, 1, utcnow()))"),
            Value::Int(24)
        );
        assert_eq!(
            f("date_add(day, 2, to_timestamp('2010-02-28T'))"),
            Value::Ts(Ts::parse("2010-03-02T").expect("ts"))
        );
    }

    #[test]
    fn aggregates() {
        let mut s = AggState::new(AggKind::Sum);
        let mut m = AggState::new(AggKind::Max);
        for v in ["3", "10", "", "2.5"] {
            let v = if v.is_empty() {
                Value::Null
            } else {
                Value::Str(v.into())
            };
            s.add(Some(v.clone())).expect("sum");
            m.add(Some(v)).expect("max");
        }
        assert_eq!(s.result(), Value::Float(15.5));
        assert_eq!(m.result(), Value::Int(10));
    }
}
