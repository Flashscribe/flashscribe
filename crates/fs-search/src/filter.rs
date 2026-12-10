//! Metadata filters of the S3 Vectors API.
//!
//! A filter is a JSON object. Each key is a metadata field with a value
//! (implicit `$eq`) or an object of operators (`$eq`, `$ne`, `$gt`,
//! `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$exists`), or a logical
//! operator, `$and` or `$or`, over a list of filters; several keys must
//! all hold. A field holding a list matches `$eq`/`$in` when any element
//! does, and `$ne`/`$nin` when none does. Comparisons need a number or a
//! string on both sides; a missing field fails every operator but
//! `$ne`, `$nin` and `$exists: false`.

use serde_json::{Map, Value};

/// A filter that failed to parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterError(pub String);

impl std::fmt::Display for FilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FilterError {}

/// A parsed filter.
#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    /// All must hold.
    And(Vec<Filter>),
    /// One must hold.
    Or(Vec<Filter>),
    /// A condition on a field.
    Field(String, Op),
}

/// A condition on one field.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// Equal (any element of a list).
    Eq(Value),
    /// Not equal (no element of a list).
    Ne(Value),
    /// Greater than.
    Gt(Value),
    /// Greater than or equal.
    Gte(Value),
    /// Less than.
    Lt(Value),
    /// Less than or equal.
    Lte(Value),
    /// Equal to one of.
    In(Vec<Value>),
    /// Equal to none of.
    Nin(Vec<Value>),
    /// Present (or absent).
    Exists(bool),
}

fn err<T>(m: impl Into<String>) -> Result<T, FilterError> {
    Err(FilterError(m.into()))
}

fn scalar(v: &Value, op: &str) -> Result<Value, FilterError> {
    match v {
        Value::String(_) | Value::Number(_) | Value::Bool(_) => Ok(v.clone()),
        _ => err(format!("{op} takes a string, number or boolean")),
    }
}

fn list(v: &Value, op: &str) -> Result<Vec<Value>, FilterError> {
    match v {
        Value::Array(a) if !a.is_empty() => a.iter().map(|x| scalar(x, op)).collect(),
        _ => err(format!("{op} takes a non-empty list")),
    }
}

impl Filter {
    /// Parses a filter document.
    pub fn parse(v: &Value) -> Result<Filter, FilterError> {
        Self::parse_depth(v, 0)
    }

    fn parse_depth(v: &Value, depth: usize) -> Result<Filter, FilterError> {
        if depth > 16 {
            return err("the filter is nested too deeply");
        }
        let Value::Object(m) = v else {
            return err("a filter is a JSON object");
        };
        if m.is_empty() {
            return err("a filter has at least one condition");
        }
        let mut all = Vec::new();
        for (k, v) in m {
            match k.as_str() {
                "$and" | "$or" => {
                    let Value::Array(items) = v else {
                        return err(format!("{k} takes a list of filters"));
                    };
                    if items.is_empty() {
                        return err(format!("{k} takes a non-empty list"));
                    }
                    let fs = items
                        .iter()
                        .map(|x| Self::parse_depth(x, depth + 1))
                        .collect::<Result<Vec<_>, _>>()?;
                    all.push(if k == "$and" {
                        Filter::And(fs)
                    } else {
                        Filter::Or(fs)
                    });
                }
                f if f.starts_with('$') => return err(format!("unknown operator {f}")),
                field => match v {
                    Value::Object(ops) => all.extend(field_ops(field, ops)?),
                    _ => all.push(Filter::Field(field.to_owned(), Op::Eq(scalar(v, "$eq")?))),
                },
            }
        }
        Ok(if all.len() == 1 {
            all.remove(0)
        } else {
            Filter::And(all)
        })
    }

    /// Whether `metadata` (a JSON object) passes.
    pub fn matches(&self, metadata: &Map<String, Value>) -> bool {
        match self {
            Filter::And(fs) => fs.iter().all(|f| f.matches(metadata)),
            Filter::Or(fs) => fs.iter().any(|f| f.matches(metadata)),
            Filter::Field(name, op) => op.matches(metadata.get(name)),
        }
    }
}

fn field_ops(field: &str, ops: &Map<String, Value>) -> Result<Vec<Filter>, FilterError> {
    if ops.is_empty() {
        return err(format!("no operator for {field}"));
    }
    let mut out = Vec::new();
    for (op, v) in ops {
        let op = match op.as_str() {
            "$eq" => Op::Eq(scalar(v, op)?),
            "$ne" => Op::Ne(scalar(v, op)?),
            "$gt" => Op::Gt(scalar(v, op)?),
            "$gte" => Op::Gte(scalar(v, op)?),
            "$lt" => Op::Lt(scalar(v, op)?),
            "$lte" => Op::Lte(scalar(v, op)?),
            "$in" => Op::In(list(v, op)?),
            "$nin" => Op::Nin(list(v, op)?),
            "$exists" => match v {
                Value::Bool(b) => Op::Exists(*b),
                _ => return err("$exists takes true or false"),
            },
            other => return err(format!("unknown operator {other}")),
        };
        out.push(Filter::Field(field.to_owned(), op));
    }
    Ok(out)
}

fn eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

fn cmp(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64()?.partial_cmp(&y.as_f64()?),
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

/// The values of a field: its elements if it is a list.
fn values(v: &Value) -> &[Value] {
    match v {
        Value::Array(a) => a,
        v => std::slice::from_ref(v),
    }
}

impl Op {
    fn matches(&self, v: Option<&Value>) -> bool {
        use std::cmp::Ordering::*;
        let Some(v) = v else {
            return matches!(self, Op::Ne(_) | Op::Nin(_) | Op::Exists(false));
        };
        let any = |p: &dyn Fn(&Value) -> bool| values(v).iter().any(p);
        match self {
            Op::Exists(b) => *b,
            Op::Eq(x) => any(&|e| eq(e, x)),
            Op::Ne(x) => !any(&|e| eq(e, x)),
            Op::In(xs) => any(&|e| xs.iter().any(|x| eq(e, x))),
            Op::Nin(xs) => !any(&|e| xs.iter().any(|x| eq(e, x))),
            Op::Gt(x) => any(&|e| cmp(e, x) == Some(Greater)),
            Op::Gte(x) => any(&|e| matches!(cmp(e, x), Some(Greater | Equal))),
            Op::Lt(x) => any(&|e| cmp(e, x) == Some(Less)),
            Op::Lte(x) => any(&|e| matches!(cmp(e, x), Some(Less | Equal))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    fn check(filter: Value, md: Value) -> bool {
        Filter::parse(&filter).expect("parse").matches(&m(md))
    }

    #[test]
    fn operators() {
        let md = json!({"genre": "drama", "year": 2019, "tags": ["a", "b"], "ok": true});
        assert!(check(json!({"genre": "drama"}), md.clone()));
        assert!(check(
            json!({"genre": "drama", "year": {"$gte": 2019, "$lt": 2020}}),
            md.clone()
        ));
        assert!(!check(json!({"year": {"$gt": 2019}}), md.clone()));
        assert!(check(json!({"tags": "b"}), md.clone()));
        assert!(check(json!({"tags": {"$nin": ["c"]}}), md.clone()));
        assert!(!check(json!({"tags": {"$ne": "a"}}), md.clone()));
        assert!(check(json!({"missing": {"$ne": 1}}), md.clone()));
        assert!(!check(json!({"missing": {"$gt": 1}}), md.clone()));
        assert!(check(json!({"missing": {"$exists": false}}), md.clone()));
        assert!(check(json!({"ok": true, "year": 2019.0}), md.clone()));
        assert!(check(
            json!({"$or": [{"genre": "comedy"}, {"$and": [{"year": {"$in": [2018, 2019]}}, {"genre": {"$ne": "x"}}]}]}),
            md.clone()
        ));
        assert!(!check(json!({"genre": {"$gt": 5}}), md));
    }

    #[test]
    fn invalid_filters() {
        for f in [
            json!([]),
            json!({}),
            json!({"$and": []}),
            json!({"$not": {"a": 1}}),
            json!({"a": {"$regex": "x"}}),
            json!({"a": {"$in": []}}),
            json!({"a": {"$exists": 1}}),
            json!({"a": {}}),
        ] {
            assert!(Filter::parse(&f).is_err(), "{f}");
        }
    }
}
