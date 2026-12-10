//! The S3 Select SQL dialect: lexer, AST and parser.

use super::SelectError;
use super::value::{Ts, Value};

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    /// Unquoted identifier or keyword.
    Ident(String),
    /// Double-quoted identifier.
    QIdent(String),
    /// Single-quoted string.
    Str(String),
    Num(String),
    Sym(&'static str),
}

fn lex(src: &str) -> Result<Vec<Tok>, SelectError> {
    let b: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '-' && b.get(i + 1) == Some(&'-') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let start = i;
            while i < b.len() && (b[i].is_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(b[start..i].iter().collect()));
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && b.get(i + 1).is_some_and(char::is_ascii_digit)) {
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == '.') {
                i += 1;
            }
            if i < b.len() && matches!(b[i], 'e' | 'E') {
                let save = i;
                i += 1;
                if i < b.len() && matches!(b[i], '+' | '-') {
                    i += 1;
                }
                if i < b.len() && b[i].is_ascii_digit() {
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                } else {
                    i = save;
                }
            }
            out.push(Tok::Num(b[start..i].iter().collect()));
            continue;
        }
        if c == '\'' || c == '"' || c == '`' {
            let q = c;
            i += 1;
            let mut s = String::new();
            loop {
                let Some(&ch) = b.get(i) else {
                    return Err(SelectError::parse("Unterminated quoted text in the query."));
                };
                i += 1;
                if ch == q {
                    if b.get(i) == Some(&q) {
                        s.push(q);
                        i += 1;
                        continue;
                    }
                    break;
                }
                s.push(ch);
            }
            out.push(match q {
                '\'' => Tok::Str(s),
                '`' => Tok::Str(s),
                _ => Tok::QIdent(s),
            });
            continue;
        }
        let two: String = b[i..(i + 2).min(b.len())].iter().collect();
        let sym2 = ["<=", ">=", "<>", "!=", "||", "=="]
            .into_iter()
            .find(|s| *s == two);
        if let Some(s) = sym2 {
            out.push(Tok::Sym(if s == "==" { "=" } else { s }));
            i += 2;
            continue;
        }
        let sym = match c {
            '(' => "(",
            ')' => ")",
            ',' => ",",
            '.' => ".",
            '*' => "*",
            '+' => "+",
            '-' => "-",
            '/' => "/",
            '%' => "%",
            '=' => "=",
            '<' => "<",
            '>' => ">",
            '[' => "[",
            ']' => "]",
            ';' => ";",
            _ => {
                return Err(SelectError::parse(format!(
                    "Unexpected character '{c}' in the query."
                )));
            }
        };
        out.push(Tok::Sym(sym));
        i += 1;
    }
    Ok(out)
}

/// A step of a path.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// `.name` (or the first name); `true` when quoted (case-sensitive).
    Name(String, bool),
    /// `[n]`.
    Index(i64),
    /// `[*]`.
    Wild,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    Int,
    Float,
    Str,
    Bool,
    Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrimSpec {
    Both,
    Leading,
    Trailing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggKind {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

/// An aggregate call; `arg: None` is `COUNT(*)`.
#[derive(Debug, Clone, PartialEq)]
pub struct Agg {
    pub kind: AggKind,
    pub arg: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Lit(Value),
    Path(Vec<Step>),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    IsNull {
        e: Box<Expr>,
        not: bool,
        missing: bool,
    },
    Like {
        e: Box<Expr>,
        pat: Box<Expr>,
        esc: Option<Box<Expr>>,
        not: bool,
    },
    In {
        e: Box<Expr>,
        list: Vec<Expr>,
        not: bool,
    },
    Between {
        e: Box<Expr>,
        lo: Box<Expr>,
        hi: Box<Expr>,
        not: bool,
    },
    Case {
        operand: Option<Box<Expr>>,
        whens: Vec<(Expr, Expr)>,
        els: Option<Box<Expr>>,
    },
    Cast(Box<Expr>, Type),
    /// Function call (lowercase name).
    Call(String, Vec<Expr>),
    Trim {
        spec: TrimSpec,
        chars: Option<Box<Expr>>,
        e: Box<Expr>,
    },
    /// Aggregate number `n` of the query.
    Agg(usize),
}

/// `FROM S3Object[...] [AS] alias`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct From {
    pub steps: Vec<Step>,
    pub alias: Option<String>,
}

/// A parsed query.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    /// `None` for `SELECT *`.
    pub items: Option<Vec<(Expr, Option<String>)>>,
    pub from: From,
    pub filter: Option<Expr>,
    pub limit: Option<u64>,
    pub aggs: Vec<Agg>,
}

impl Query {
    pub fn is_aggregate(&self) -> bool {
        !self.aggs.is_empty()
    }
}

/// Parses a query.
pub fn parse(src: &str) -> Result<Query, SelectError> {
    let toks = lex(src)?;
    let mut p = Parser {
        t: toks,
        i: 0,
        aggs: Vec::new(),
        in_agg: false,
        allow_agg: false,
    };
    let q = p.query()?;
    Ok(q)
}

struct Parser {
    t: Vec<Tok>,
    i: usize,
    aggs: Vec<Agg>,
    in_agg: bool,
    allow_agg: bool,
}

const RESERVED: &[&str] = &[
    "select", "from", "where", "limit", "and", "or", "not", "as", "is", "null", "missing", "like",
    "escape", "in", "between", "case", "when", "then", "else", "end", "true", "false",
];

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn peek_at(&self, n: usize) -> Option<&Tok> {
        self.t.get(self.i + n)
    }
    fn kw(&self, k: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(s)) if s.eq_ignore_ascii_case(k))
    }
    fn kw_at(&self, n: usize, k: &str) -> bool {
        matches!(self.peek_at(n), Some(Tok::Ident(s)) if s.eq_ignore_ascii_case(k))
    }
    fn eat_kw(&mut self, k: &str) -> bool {
        if self.kw(k) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn sym(&self, s: &str) -> bool {
        matches!(self.peek(), Some(Tok::Sym(x)) if *x == s)
    }
    fn eat_sym(&mut self, s: &str) -> bool {
        if self.sym(s) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    /// A syntax error. MinIO reports every one as `ParseSelectFailure`;
    /// the message says where.
    fn unexpected(&self) -> SelectError {
        match self.peek() {
            None => SelectError::new("ParseSelectFailure", "Unexpected end of query."),
            Some(t) => SelectError::new(
                "ParseSelectFailure",
                format!("Unexpected token {} in the query.", tok_text(t)),
            ),
        }
    }
    fn expect_sym(&mut self, s: &str) -> Result<(), SelectError> {
        if self.eat_sym(s) {
            Ok(())
        } else {
            Err(self.unexpected())
        }
    }
    fn expect_kw(&mut self, k: &str) -> Result<(), SelectError> {
        if self.eat_kw(k) {
            Ok(())
        } else {
            Err(self.unexpected())
        }
    }
    fn ident(&mut self) -> Result<String, SelectError> {
        match self.peek().cloned() {
            Some(Tok::Ident(s)) | Some(Tok::QIdent(s)) => {
                self.i += 1;
                Ok(s)
            }
            _ => Err(self.unexpected()),
        }
    }

    fn query(&mut self) -> Result<Query, SelectError> {
        self.expect_kw("select")?;
        let items = if self.eat_sym("*") {
            None
        } else {
            let mut items = Vec::new();
            loop {
                self.allow_agg = true;
                let e = self.expr()?;
                self.allow_agg = false;
                let alias = if self.eat_kw("as") {
                    Some(self.ident()?)
                } else {
                    match self.peek() {
                        Some(Tok::Ident(s)) if !is_reserved(s) => Some(self.ident()?),
                        Some(Tok::QIdent(_)) => Some(self.ident()?),
                        _ => None,
                    }
                };
                items.push((e, alias));
                if !self.eat_sym(",") {
                    break;
                }
            }
            Some(items)
        };
        self.expect_kw("from")?;
        let from = self.from()?;
        let filter = if self.eat_kw("where") {
            Some(self.expr()?)
        } else {
            None
        };
        let limit = if self.eat_kw("limit") {
            match self.peek().cloned() {
                Some(Tok::Num(n)) => {
                    self.i += 1;
                    Some(n.parse().map_err(|_| {
                        SelectError::new("InvalidQuery", "LIMIT takes a non-negative integer.")
                    })?)
                }
                _ => return Err(self.unexpected()),
            }
        } else {
            None
        };
        self.eat_sym(";");
        if self.peek().is_some() {
            return Err(self.unexpected());
        }
        let q = Query {
            items,
            from,
            filter,
            limit,
            aggs: std::mem::take(&mut self.aggs),
        };
        if q.is_aggregate()
            && q.items
                .as_ref()
                .is_some_and(|items| items.iter().any(|(e, _)| bare_column(e)))
        {
            return Err(SelectError::new(
                "UnsupportedSqlStructure",
                "Aggregate queries cannot also select plain columns (GROUP BY is not supported).",
            ));
        }
        Ok(q)
    }

    fn from(&mut self) -> Result<From, SelectError> {
        let name = self.ident()?;
        if !name.eq_ignore_ascii_case("s3object") {
            return Err(SelectError::new(
                "InvalidDataSource",
                "Only S3Object is a valid FROM source.",
            ));
        }
        let steps = self.steps()?;
        let alias = if self.eat_kw("as") {
            Some(self.ident()?)
        } else {
            match self.peek() {
                Some(Tok::Ident(s)) if !is_reserved(s) => Some(self.ident()?),
                Some(Tok::QIdent(_)) => Some(self.ident()?),
                _ => None,
            }
        };
        Ok(From { steps, alias })
    }

    /// `.name`, `[n]`, `[*]`, `[ 'name' ]` steps.
    fn steps(&mut self) -> Result<Vec<Step>, SelectError> {
        let mut steps = Vec::new();
        loop {
            if self.sym(".") {
                match self.peek_at(1).cloned() {
                    Some(Tok::Ident(s)) => {
                        self.i += 2;
                        steps.push(Step::Name(s, false));
                    }
                    Some(Tok::QIdent(s)) => {
                        self.i += 2;
                        steps.push(Step::Name(s, true));
                    }
                    Some(Tok::Sym("*")) => {
                        self.i += 2;
                        steps.push(Step::Wild);
                    }
                    _ => {
                        self.i += 1;
                        return Err(self.unexpected());
                    }
                }
            } else if self.eat_sym("[") {
                match self.peek().cloned() {
                    Some(Tok::Sym("*")) => {
                        self.i += 1;
                        steps.push(Step::Wild);
                    }
                    Some(Tok::Num(n)) => {
                        self.i += 1;
                        steps.push(Step::Index(n.parse().map_err(|_| self.unexpected())?));
                    }
                    Some(Tok::Str(s)) => {
                        self.i += 1;
                        steps.push(Step::Name(s, true));
                    }
                    _ => return Err(self.unexpected()),
                }
                self.expect_sym("]")?;
            } else {
                break;
            }
        }
        Ok(steps)
    }

    fn expr(&mut self) -> Result<Expr, SelectError> {
        self.or()
    }
    fn or(&mut self) -> Result<Expr, SelectError> {
        let mut l = self.and()?;
        while self.eat_kw("or") {
            let r = self.and()?;
            l = Expr::Bin(BinOp::Or, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn and(&mut self) -> Result<Expr, SelectError> {
        let mut l = self.not()?;
        while self.eat_kw("and") {
            let r = self.not()?;
            l = Expr::Bin(BinOp::And, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn not(&mut self) -> Result<Expr, SelectError> {
        if self.eat_kw("not") {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.cmp()
    }
    fn cmp(&mut self) -> Result<Expr, SelectError> {
        let mut l = self.add()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Sym("=")) => Some(BinOp::Eq),
                Some(Tok::Sym("!=" | "<>")) => Some(BinOp::Ne),
                Some(Tok::Sym("<")) => Some(BinOp::Lt),
                Some(Tok::Sym("<=")) => Some(BinOp::Le),
                Some(Tok::Sym(">")) => Some(BinOp::Gt),
                Some(Tok::Sym(">=")) => Some(BinOp::Ge),
                _ => None,
            };
            if let Some(op) = op {
                self.i += 1;
                let r = self.add()?;
                l = Expr::Bin(op, Box::new(l), Box::new(r));
                continue;
            }
            if self.kw("is") {
                self.i += 1;
                let not = self.eat_kw("not");
                let missing = if self.eat_kw("null") {
                    false
                } else if self.eat_kw("missing") {
                    true
                } else {
                    return Err(self.unexpected());
                };
                l = Expr::IsNull {
                    e: Box::new(l),
                    not,
                    missing,
                };
                continue;
            }
            let not = self.kw("not")
                && (self.kw_at(1, "like") || self.kw_at(1, "in") || self.kw_at(1, "between"));
            if not {
                self.i += 1;
            }
            if self.eat_kw("like") {
                let pat = self.add()?;
                let esc = if self.eat_kw("escape") {
                    Some(Box::new(self.add()?))
                } else {
                    None
                };
                l = Expr::Like {
                    e: Box::new(l),
                    pat: Box::new(pat),
                    esc,
                    not,
                };
                continue;
            }
            if self.eat_kw("in") {
                self.expect_sym("(")?;
                let mut list = Vec::new();
                if !self.sym(")") {
                    loop {
                        list.push(self.expr()?);
                        if !self.eat_sym(",") {
                            break;
                        }
                    }
                }
                self.expect_sym(")")?;
                l = Expr::In {
                    e: Box::new(l),
                    list,
                    not,
                };
                continue;
            }
            if self.eat_kw("between") {
                let lo = self.add()?;
                self.expect_kw("and")?;
                let hi = self.add()?;
                l = Expr::Between {
                    e: Box::new(l),
                    lo: Box::new(lo),
                    hi: Box::new(hi),
                    not,
                };
                continue;
            }
            if not {
                return Err(self.unexpected());
            }
            break;
        }
        Ok(l)
    }
    fn add(&mut self) -> Result<Expr, SelectError> {
        let mut l = self.mul()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Sym("+")) => BinOp::Add,
                Some(Tok::Sym("-")) => BinOp::Sub,
                Some(Tok::Sym("||")) => BinOp::Concat,
                _ => break,
            };
            self.i += 1;
            let r = self.mul()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn mul(&mut self) -> Result<Expr, SelectError> {
        let mut l = self.unary()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Sym("*")) => BinOp::Mul,
                Some(Tok::Sym("/")) => BinOp::Div,
                Some(Tok::Sym("%")) => BinOp::Mod,
                _ => break,
            };
            self.i += 1;
            let r = self.unary()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn unary(&mut self) -> Result<Expr, SelectError> {
        if self.eat_sym("-") {
            return Ok(match self.unary()? {
                Expr::Lit(Value::Int(i)) => Expr::Lit(Value::Int(-i)),
                Expr::Lit(Value::Float(f)) => Expr::Lit(Value::Float(-f)),
                e => Expr::Neg(Box::new(e)),
            });
        }
        if self.eat_sym("+") {
            return self.unary();
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, SelectError> {
        let Some(t) = self.peek().cloned() else {
            return Err(self.unexpected());
        };
        match t {
            Tok::Num(n) => {
                self.i += 1;
                if n.contains(['.', 'e', 'E']) {
                    n.parse()
                        .map(|f| Expr::Lit(Value::Float(f)))
                        .map_err(|_| SelectError::parse(format!("Bad number {n}.")))
                } else {
                    match n.parse::<i64>() {
                        Ok(i) => Ok(Expr::Lit(Value::Int(i))),
                        Err(_) => n
                            .parse()
                            .map(|f| Expr::Lit(Value::Float(f)))
                            .map_err(|_| SelectError::parse(format!("Bad number {n}."))),
                    }
                }
            }
            Tok::Str(s) => {
                self.i += 1;
                Ok(Expr::Lit(Value::Str(s)))
            }
            Tok::Sym("(") => {
                self.i += 1;
                let e = self.expr()?;
                self.expect_sym(")")?;
                Ok(e)
            }
            Tok::QIdent(s) => {
                self.i += 1;
                let mut steps = vec![Step::Name(s, true)];
                steps.extend(self.steps()?);
                Ok(Expr::Path(steps))
            }
            Tok::Ident(name) => {
                let lower = name.to_ascii_lowercase();
                match lower.as_str() {
                    "true" => {
                        self.i += 1;
                        return Ok(Expr::Lit(Value::Bool(true)));
                    }
                    "false" => {
                        self.i += 1;
                        return Ok(Expr::Lit(Value::Bool(false)));
                    }
                    "null" => {
                        self.i += 1;
                        return Ok(Expr::Lit(Value::Null));
                    }
                    "missing" => {
                        self.i += 1;
                        return Ok(Expr::Lit(Value::Missing));
                    }
                    "case" => {
                        self.i += 1;
                        return self.case();
                    }
                    "timestamp" if matches!(self.peek_at(1), Some(Tok::Str(_))) => {
                        self.i += 1;
                        let Some(Tok::Str(s)) = self.peek().cloned() else {
                            return Err(self.unexpected());
                        };
                        self.i += 1;
                        let ts = Ts::parse(&s).ok_or_else(|| {
                            SelectError::new("InvalidTimestamp", format!("Bad timestamp '{s}'."))
                        })?;
                        return Ok(Expr::Lit(Value::Ts(ts)));
                    }
                    _ if is_reserved(&lower) => return Err(self.unexpected()),
                    _ => {}
                }
                if self.peek_at(1) == Some(&Tok::Sym("(")) {
                    self.i += 2;
                    return self.call(&lower);
                }
                self.i += 1;
                let mut steps = vec![Step::Name(name, false)];
                steps.extend(self.steps()?);
                Ok(Expr::Path(steps))
            }
            Tok::Sym(_) => Err(self.unexpected()),
        }
    }

    fn case(&mut self) -> Result<Expr, SelectError> {
        let operand = if self.kw("when") {
            None
        } else {
            Some(Box::new(self.expr()?))
        };
        let mut whens = Vec::new();
        while self.eat_kw("when") {
            let w = self.expr()?;
            self.expect_kw("then")?;
            let t = self.expr()?;
            whens.push((w, t));
        }
        if whens.is_empty() {
            return Err(self.unexpected());
        }
        let els = if self.eat_kw("else") {
            Some(Box::new(self.expr()?))
        } else {
            None
        };
        self.expect_kw("end")?;
        Ok(Expr::Case {
            operand,
            whens,
            els,
        })
    }

    fn type_name(&mut self) -> Result<Type, SelectError> {
        let t = self.ident()?.to_ascii_lowercase();
        let ty = match t.as_str() {
            "int" | "integer" | "bigint" | "smallint" => Type::Int,
            "float" | "decimal" | "numeric" | "real" | "double" => Type::Float,
            "string" | "varchar" | "char" | "text" => Type::Str,
            "bool" | "boolean" => Type::Bool,
            "timestamp" => Type::Timestamp,
            _ => {
                return Err(SelectError::new(
                    "UnsupportedTypeForCast",
                    format!("Cannot CAST to {t}."),
                ));
            }
        };
        // DECIMAL(p, s), VARCHAR(n): precision is accepted and ignored.
        if self.eat_sym("(") {
            while !self.eat_sym(")") {
                if self.peek().is_none() {
                    return Err(self.unexpected());
                }
                self.i += 1;
            }
        }
        Ok(ty)
    }

    /// After `name(`.
    fn call(&mut self, name: &str) -> Result<Expr, SelectError> {
        match name {
            "count" | "sum" | "avg" | "min" | "max" => {
                if !self.allow_agg || self.in_agg {
                    return Err(SelectError::new(
                        "InvalidAggregate",
                        format!("{} is not allowed here.", name.to_ascii_uppercase()),
                    ));
                }
                let kind = match name {
                    "count" => AggKind::Count,
                    "sum" => AggKind::Sum,
                    "avg" => AggKind::Avg,
                    "min" => AggKind::Min,
                    _ => AggKind::Max,
                };
                let arg = if kind == AggKind::Count && self.eat_sym("*") {
                    None
                } else {
                    self.in_agg = true;
                    let e = self.expr();
                    self.in_agg = false;
                    Some(e?)
                };
                self.expect_sym(")")?;
                self.aggs.push(Agg { kind, arg });
                Ok(Expr::Agg(self.aggs.len() - 1))
            }
            "cast" => {
                let e = self.expr()?;
                self.expect_kw("as")?;
                let ty = self.type_name()?;
                self.expect_sym(")")?;
                Ok(Expr::Cast(Box::new(e), ty))
            }
            "extract" => {
                let part = self.ident()?.to_ascii_lowercase();
                self.expect_kw("from")?;
                let e = self.expr()?;
                self.expect_sym(")")?;
                Ok(Expr::Call(
                    "extract".into(),
                    vec![Expr::Lit(Value::Str(part)), e],
                ))
            }
            "date_add" | "date_diff" => {
                let part = self.ident()?.to_ascii_lowercase();
                self.expect_sym(",")?;
                let a = self.expr()?;
                self.expect_sym(",")?;
                let b = self.expr()?;
                self.expect_sym(")")?;
                Ok(Expr::Call(
                    name.into(),
                    vec![Expr::Lit(Value::Str(part)), a, b],
                ))
            }
            "substring" => {
                let e = self.expr()?;
                let mut args = vec![e];
                if self.eat_kw("from") {
                    args.push(self.expr()?);
                    if self.eat_kw("for") {
                        args.push(self.expr()?);
                    }
                } else {
                    while self.eat_sym(",") {
                        args.push(self.expr()?);
                    }
                }
                self.expect_sym(")")?;
                Ok(Expr::Call("substring".into(), args))
            }
            "trim" => {
                let spec = if self.eat_kw("leading") {
                    Some(TrimSpec::Leading)
                } else if self.eat_kw("trailing") {
                    Some(TrimSpec::Trailing)
                } else if self.eat_kw("both") {
                    Some(TrimSpec::Both)
                } else {
                    None
                };
                let (chars, e) = if self.eat_kw("from") {
                    (None, self.expr()?)
                } else {
                    let first = self.expr()?;
                    if self.eat_kw("from") {
                        (Some(Box::new(first)), self.expr()?)
                    } else {
                        (None, first)
                    }
                };
                self.expect_sym(")")?;
                Ok(Expr::Trim {
                    spec: spec.unwrap_or(TrimSpec::Both),
                    chars,
                    e: Box::new(e),
                })
            }
            _ => {
                let mut args = Vec::new();
                if !self.sym(")") {
                    loop {
                        args.push(self.expr()?);
                        if !self.eat_sym(",") {
                            break;
                        }
                    }
                }
                self.expect_sym(")")?;
                Ok(Expr::Call(name.into(), args))
            }
        }
    }
}

fn is_reserved(s: &str) -> bool {
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(s))
}

fn tok_text(t: &Tok) -> String {
    match t {
        Tok::Ident(s) => s.clone(),
        Tok::QIdent(s) => format!("\"{s}\""),
        Tok::Str(s) => format!("'{s}'"),
        Tok::Num(n) => n.clone(),
        Tok::Sym(s) => (*s).to_string(),
    }
}

/// A plain column reference outside any aggregate.
fn bare_column(e: &Expr) -> bool {
    match e {
        Expr::Path(_) => true,
        Expr::Agg(_) | Expr::Lit(_) => false,
        Expr::Neg(x) | Expr::Not(x) | Expr::Cast(x, _) => bare_column(x),
        Expr::Bin(_, a, b) => bare_column(a) || bare_column(b),
        Expr::Call(_, args) => args.iter().any(bare_column),
        Expr::Trim { e, chars, .. } => bare_column(e) || chars.as_deref().is_some_and(bare_column),
        Expr::IsNull { e, .. } => bare_column(e),
        Expr::Like { e, pat, .. } => bare_column(e) || bare_column(pat),
        Expr::In { e, list, .. } => bare_column(e) || list.iter().any(bare_column),
        Expr::Between { e, lo, hi, .. } => bare_column(e) || bare_column(lo) || bare_column(hi),
        Expr::Case {
            operand,
            whens,
            els,
        } => {
            operand.as_deref().is_some_and(bare_column)
                || whens.iter().any(|(a, b)| bare_column(a) || bare_column(b))
                || els.as_deref().is_some_and(bare_column)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_dialect() {
        let q = parse(
            "SELECT s._1, CAST(s.\"Age\" AS INT) AS age, s.name || 'x' FROM S3Object s \
             WHERE s._2 NOT LIKE '%a\\_%' ESCAPE '\\' AND s._3 BETWEEN 1 AND 5 \
             OR s._4 IN ('a', 'b') AND s._5 IS NOT NULL LIMIT 10;",
        )
        .expect("parse");
        assert_eq!(q.limit, Some(10));
        assert_eq!(q.from.alias.as_deref(), Some("s"));
        let items = q.items.expect("items");
        assert_eq!(items.len(), 3);
        assert_eq!(items[1].1.as_deref(), Some("age"));
        assert!(matches!(q.filter, Some(Expr::Bin(BinOp::Or, _, _))));
    }

    #[test]
    fn aggregates_and_json_paths() {
        let q = parse("select count(*), sum(x.a.b[0]) from s3object[*].root[*] x").expect("q");
        assert_eq!(q.aggs.len(), 2);
        assert_eq!(
            q.from.steps,
            vec![Step::Wild, Step::Name("root".into(), false), Step::Wild]
        );
        assert!(parse("select count(count(1)) from s3object").is_err());
        assert!(parse("select _1, count(*) from s3object").is_err());
        assert!(parse("select * from s3object where count(*) > 1").is_err());
    }

    #[test]
    fn reports_errors() {
        for bad in [
            "select",
            "select * from",
            "select * from table1",
            "select * from s3object where",
            "select 'abc from s3object",
            "select * from s3object limit x",
            "select cast(_1 as blob) from s3object",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let q = parse("select trim(leading 'x' from _1), substring(_1 from 2 for 3), extract(year from utcnow()), date_add(day, 1, utcnow()) from s3object").expect("fns");
        assert_eq!(q.items.expect("items").len(), 4);
    }
}
