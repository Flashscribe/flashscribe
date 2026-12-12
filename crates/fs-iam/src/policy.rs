//! AWS-style JSON policy documents and their evaluation.
//!
//! Supported: `Effect`, `Action`/`NotAction`, `Resource`/`NotResource`,
//! `Principal`/`NotPrincipal` (bucket policies), and `Condition` with the
//! string, numeric, date, boolean, IP address, ARN and `Null` operators,
//! including the `ForAnyValue:`/`ForAllValues:` set qualifiers and the
//! `...IfExists` suffix. Policy variables (`${aws:username}` and any other
//! context key) are substituted in resources and condition values.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::Value;

/// A policy that failed to parse or validate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

fn err(m: impl Into<String>) -> PolicyError {
    PolicyError(m.into())
}

/// Allow or deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// `Allow`.
    Allow,
    /// `Deny`.
    Deny,
}

/// The principals a bucket-policy statement names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principals {
    /// `"*"` or `{"AWS": "*"}`: everyone, including anonymous callers.
    Any,
    /// Specific principals (ARNs or canonical ids, as written).
    Some(Vec<String>),
}

/// One condition: `operator` applied to the context key `key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// Operator, e.g. `StringLike`, without qualifier or `IfExists`.
    pub op: String,
    /// `ForAnyValue` / `ForAllValues` qualifier, if any.
    pub qualifier: Option<String>,
    /// `...IfExists`.
    pub if_exists: bool,
    /// Context key, e.g. `s3:prefix` (compared case-insensitively).
    pub key: String,
    /// Values.
    pub values: Vec<String>,
}

/// A policy statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// `Sid`.
    pub sid: Option<String>,
    /// `Effect`.
    pub effect: Effect,
    /// `Principal` (`None`: identity policy statement).
    pub principal: Option<Principals>,
    /// `NotPrincipal`.
    pub not_principal: Option<Principals>,
    /// `Action` patterns.
    pub actions: Vec<String>,
    /// Whether `actions` came from `NotAction`.
    pub not_action: bool,
    /// `Resource` patterns.
    pub resources: Vec<String>,
    /// Whether `resources` came from `NotResource`.
    pub not_resource: bool,
    /// Conditions (all must hold).
    pub conditions: Vec<Condition>,
}

/// A parsed policy document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// `Version`.
    pub version: String,
    /// Statements.
    pub statements: Vec<Statement>,
}

/// What a policy says about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// No statement applies.
    NotApplicable,
    /// An `Allow` statement applies (and no `Deny`).
    Allow,
    /// A `Deny` statement applies.
    Deny,
}

/// A statement that applies to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// Its position in the policy (from 0).
    pub statement: usize,
    /// Its `Sid`.
    pub sid: Option<String>,
    /// Its effect.
    pub effect: Effect,
}

/// The principal making a request, as bucket policies see it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalInfo {
    /// Unauthenticated.
    pub anonymous: bool,
    /// Names the principal matches in `Principal.AWS`: its ARN(s), access
    /// key, canonical id, account id...
    pub names: Vec<String>,
}

/// A request to evaluate.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// Action, e.g. `s3:GetObject`.
    pub action: &'a str,
    /// Resource ARN, e.g. `arn:aws:s3:::bucket/key`.
    pub resource: &'a str,
    /// Who is asking (only consulted by statements with a principal).
    pub principal: Option<&'a PrincipalInfo>,
    /// Condition context: lowercased key -> values.
    pub context: &'a BTreeMap<String, Vec<String>>,
}

fn strings(v: &Value, what: &str) -> Result<Vec<String>, PolicyError> {
    match v {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(a) => a
            .iter()
            .map(|x| match x {
                Value::String(s) => Ok(s.clone()),
                Value::Number(n) => Ok(n.to_string()),
                Value::Bool(b) => Ok(b.to_string()),
                _ => Err(err(format!("{what} entries must be strings"))),
            })
            .collect(),
        Value::Number(n) => Ok(vec![n.to_string()]),
        Value::Bool(b) => Ok(vec![b.to_string()]),
        _ => Err(err(format!("{what} must be a string or a list of strings"))),
    }
}

fn principals(v: &Value) -> Result<Principals, PolicyError> {
    match v {
        Value::String(s) if s == "*" => Ok(Principals::Any),
        Value::Object(m) => {
            let mut names = Vec::new();
            for (kind, val) in m {
                if !matches!(
                    kind.as_str(),
                    "AWS" | "CanonicalUser" | "Service" | "Federated"
                ) {
                    return Err(err(format!("Invalid principal type {kind}")));
                }
                let vals = strings(val, "Principal")?;
                if kind == "AWS" && vals.iter().any(|v| v == "*") {
                    return Ok(Principals::Any);
                }
                names.extend(vals);
            }
            if names.is_empty() {
                return Err(err("Principal must not be empty"));
            }
            Ok(Principals::Some(names))
        }
        _ => Err(err("Invalid principal in policy")),
    }
}

const KNOWN_OPS: &[&str] = &[
    "StringEquals",
    "StringNotEquals",
    "StringEqualsIgnoreCase",
    "StringNotEqualsIgnoreCase",
    "StringLike",
    "StringNotLike",
    "NumericEquals",
    "NumericNotEquals",
    "NumericLessThan",
    "NumericLessThanEquals",
    "NumericGreaterThan",
    "NumericGreaterThanEquals",
    "DateEquals",
    "DateNotEquals",
    "DateLessThan",
    "DateLessThanEquals",
    "DateGreaterThan",
    "DateGreaterThanEquals",
    "Bool",
    "BinaryEquals",
    "IpAddress",
    "NotIpAddress",
    "ArnEquals",
    "ArnLike",
    "ArnNotEquals",
    "ArnNotLike",
    "Null",
];

impl Policy {
    /// Parses and validates a policy. `bucket_policy` requires a principal in
    /// every statement (and allows one).
    pub fn parse(doc: &str, bucket_policy: bool) -> Result<Self, PolicyError> {
        let v: Value =
            serde_json::from_str(doc).map_err(|e| err(format!("Policy is not valid JSON: {e}")))?;
        let obj = v
            .as_object()
            .ok_or_else(|| err("Policy must be a JSON object"))?;
        let version = match obj.get("Version") {
            None => "2008-10-17".to_string(),
            Some(Value::String(s)) if s == "2012-10-17" || s == "2008-10-17" => s.clone(),
            Some(_) => return Err(err("The policy version is not supported")),
        };
        let stmts = match obj.get("Statement") {
            Some(Value::Array(a)) => a.clone(),
            Some(o @ Value::Object(_)) => vec![o.clone()],
            _ => return Err(err("Policy is missing required element - Statement")),
        };
        if stmts.is_empty() {
            return Err(err("Policy has no statements"));
        }
        let mut statements = Vec::new();
        for s in stmts {
            let s = s
                .as_object()
                .ok_or_else(|| err("Statement must be a JSON object"))?;
            let effect = match s.get("Effect").and_then(Value::as_str) {
                Some("Allow") => Effect::Allow,
                Some("Deny") => Effect::Deny,
                _ => return Err(err("Invalid effect")),
            };
            let (actions, not_action) = match (s.get("Action"), s.get("NotAction")) {
                (Some(a), None) => (strings(a, "Action")?, false),
                (None, Some(a)) => (strings(a, "NotAction")?, true),
                _ => return Err(err("Policy statement must contain actions")),
            };
            for a in &actions {
                if !(a == "*" || a.contains(':')) {
                    return Err(err(format!("Policy has invalid action {a}")));
                }
            }
            let (resources, not_resource) = match (s.get("Resource"), s.get("NotResource")) {
                (Some(r), None) => (strings(r, "Resource")?, false),
                (None, Some(r)) => (strings(r, "NotResource")?, true),
                (None, None) => return Err(err("Policy statement must contain resources")),
                _ => return Err(err("Policy statement has both Resource and NotResource")),
            };
            for r in &resources {
                if !(r == "*" || r.starts_with("arn:")) {
                    return Err(err(format!("Policy has invalid resource {r}")));
                }
            }
            let principal = s.get("Principal").map(principals).transpose()?;
            let not_principal = s.get("NotPrincipal").map(principals).transpose()?;
            if bucket_policy && principal.is_none() && not_principal.is_none() {
                return Err(err("Policy statement must contain a principal"));
            }
            if not_principal.is_some() && effect == Effect::Allow {
                return Err(err("NotPrincipal cannot be used with an Allow effect"));
            }
            if !bucket_policy && (principal.is_some() || not_principal.is_some()) {
                return Err(err("Identity policies must not contain a principal"));
            }
            let mut conditions = Vec::new();
            if let Some(c) = s.get("Condition") {
                let c = c
                    .as_object()
                    .ok_or_else(|| err("Condition must be a JSON object"))?;
                for (op_full, block) in c {
                    let (qualifier, op) = match op_full.split_once(':') {
                        Some((q @ ("ForAnyValue" | "ForAllValues"), o)) => (Some(q.to_string()), o),
                        Some(_) => {
                            return Err(err(format!("Invalid condition operator {op_full}")));
                        }
                        None => (None, op_full.as_str()),
                    };
                    let (op, if_exists) = match op.strip_suffix("IfExists") {
                        Some(o) => (o, true),
                        None => (op, false),
                    };
                    if !KNOWN_OPS.contains(&op) {
                        return Err(err(format!("Invalid condition operator {op_full}")));
                    }
                    let block = block
                        .as_object()
                        .ok_or_else(|| err("Condition block must be a JSON object"))?;
                    for (key, vals) in block {
                        conditions.push(Condition {
                            op: op.to_string(),
                            qualifier: qualifier.clone(),
                            if_exists,
                            key: key.to_ascii_lowercase(),
                            values: strings(vals, "Condition value")?,
                        });
                    }
                }
            }
            statements.push(Statement {
                sid: s.get("Sid").and_then(Value::as_str).map(str::to_string),
                effect,
                principal,
                not_principal,
                actions,
                not_action,
                resources,
                not_resource,
                conditions,
            });
        }
        Ok(Self {
            version,
            statements,
        })
    }

    /// The statements that apply to `req` (the ones [`Policy::evaluate`]
    /// weighs).
    pub fn explain(&self, req: &Request<'_>) -> Vec<Match> {
        self.statements
            .iter()
            .enumerate()
            .filter(|(_, s)| s.applies(req))
            .map(|(i, s)| Match {
                statement: i,
                sid: s.sid.clone(),
                effect: s.effect,
            })
            .collect()
    }

    /// Evaluates the policy: any applicable `Deny` wins.
    pub fn evaluate(&self, req: &Request<'_>) -> Decision {
        let mut out = Decision::NotApplicable;
        for s in &self.statements {
            if s.applies(req) {
                match s.effect {
                    Effect::Deny => return Decision::Deny,
                    Effect::Allow => out = Decision::Allow,
                }
            }
        }
        out
    }

    /// Whether some `Allow` statement grants access to everyone without
    /// restricting conditions (S3's "public" policy).
    pub fn is_public(&self) -> bool {
        self.statements.iter().any(|s| {
            s.effect == Effect::Allow
                && s.principal == Some(Principals::Any)
                && s.conditions.iter().all(|c| {
                    !matches!(
                        c.key.as_str(),
                        "aws:sourceip"
                            | "aws:sourcevpc"
                            | "aws:sourcevpce"
                            | "aws:sourcearn"
                            | "aws:sourceaccount"
                            | "aws:principalaccount"
                            | "aws:principalarn"
                            | "aws:userid"
                            | "aws:username"
                            | "aws:principalorgid"
                    )
                })
        })
    }
}

/// Glob match with `*` and `?` (`fold`: ASCII case-insensitive).
pub fn glob(pattern: &str, value: &str, fold: bool) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    let eq = |a: char, b: char| {
        if fold {
            a.eq_ignore_ascii_case(&b)
        } else {
            a == b
        }
    };
    // Iterative matching with backtracking over the last `*`.
    let (mut pi, mut vi) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while vi < v.len() {
        if pi < p.len() && (p[pi] == '?' || (p[pi] != '*' && eq(p[pi], v[vi]))) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, vi));
            pi += 1;
        } else if let Some((sp, sv)) = star {
            pi = sp + 1;
            vi = sv + 1;
            star = Some((sp, sv + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Replaces `${key}` with the first context value of `key` (unknown keys stay).
fn substitute(s: &str, ctx: &BTreeMap<String, Vec<String>>) -> String {
    if !s.contains("${") {
        return s.to_string();
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        match after.find('}') {
            Some(j) => {
                let key = after[..j].to_ascii_lowercase();
                match key.as_str() {
                    "*" => out.push('*'),
                    "?" => out.push('?'),
                    "$" => out.push('$'),
                    _ => match ctx.get(&key).and_then(|v| v.first()) {
                        Some(v) => out.push_str(v),
                        None => out.push_str(&rest[i..i + 3 + j]),
                    },
                }
                rest = &after[j + 1..];
            }
            None => {
                out.push_str(&rest[i..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn principal_matches(p: &Principals, who: Option<&PrincipalInfo>) -> bool {
    match p {
        Principals::Any => true,
        Principals::Some(names) => who.is_some_and(|w| {
            !w.anonymous
                && names
                    .iter()
                    .any(|n| w.names.iter().any(|m| m == n || glob(n, m, false)))
        }),
    }
}

impl Statement {
    fn applies(&self, req: &Request<'_>) -> bool {
        if let Some(p) = &self.principal
            && !principal_matches(p, req.principal)
        {
            return false;
        }
        if let Some(p) = &self.not_principal
            && principal_matches(p, req.principal)
        {
            return false;
        }
        let action_hit = self.actions.iter().any(|a| glob(a, req.action, true));
        if action_hit == self.not_action {
            return false;
        }
        let resource_hit = self
            .resources
            .iter()
            .any(|r| glob(&substitute(r, req.context), req.resource, false));
        if resource_hit == self.not_resource {
            return false;
        }
        self.conditions.iter().all(|c| c.holds(req.context))
    }
}

fn parse_num(s: &str) -> Option<f64> {
    s.trim().parse().ok()
}

fn parse_date(s: &str) -> Option<i128> {
    // Epoch seconds, or an ISO 8601 timestamp.
    if let Ok(n) = s.trim().parse::<i64>() {
        return Some(i128::from(n) * 1000);
    }
    let s = s.trim();
    let (date, time) = s.split_once('T').unwrap_or((s, "00:00:00Z"));
    let d: Vec<i64> = date
        .split('-')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    let [y, m, day] = d[..] else { return None };
    let time = time.trim_end_matches('Z');
    let time = time.split(['+']).next().unwrap_or(time);
    let (hms, frac) = time.split_once('.').unwrap_or((time, "0"));
    let t: Vec<i64> = hms
        .split(':')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    let [h, mi, sec] = t[..] else { return None };
    // Days from civil (proleptic Gregorian).
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let ms: i64 = format!("{frac:0<3}")[..3].parse().unwrap_or(0);
    Some(i128::from(
        ((days * 86_400 + h * 3600 + mi * 60 + sec) * 1000) + ms,
    ))
}

fn ip_in(cidr: &str, ip: &str) -> bool {
    let Ok(ip) = ip.trim().parse::<IpAddr>() else {
        return false;
    };
    let (net, bits) = cidr.trim().split_once('/').unwrap_or((cidr.trim(), ""));
    let Ok(net) = net.parse::<IpAddr>() else {
        return false;
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let bits: u32 = bits.parse().unwrap_or(32).min(32);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let bits: u32 = bits.parse().unwrap_or(128).min(128);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

impl Condition {
    /// Whether one context value satisfies one policy value (positive form).
    fn matches(&self, policy_value: &str, value: &str) -> bool {
        let op = self.op.as_str();
        let base = op.replace("Not", "").replace("IgnoreCase", "");
        match base.as_str() {
            "StringEquals" => {
                if op.contains("IgnoreCase") {
                    policy_value.eq_ignore_ascii_case(value)
                } else {
                    policy_value == value
                }
            }
            "StringLike" | "ArnLike" => glob(policy_value, value, false),
            "ArnEquals" => policy_value == value,
            "NumericEquals"
            | "NumericLessThan"
            | "NumericLessThanEquals"
            | "NumericGreaterThan"
            | "NumericGreaterThanEquals" => match (parse_num(value), parse_num(policy_value)) {
                (Some(v), Some(p)) => match base.as_str() {
                    "NumericEquals" => v == p,
                    "NumericLessThan" => v < p,
                    "NumericLessThanEquals" => v <= p,
                    "NumericGreaterThan" => v > p,
                    _ => v >= p,
                },
                _ => false,
            },
            "DateEquals"
            | "DateLessThan"
            | "DateLessThanEquals"
            | "DateGreaterThan"
            | "DateGreaterThanEquals" => match (parse_date(value), parse_date(policy_value)) {
                (Some(v), Some(p)) => match base.as_str() {
                    "DateEquals" => v == p,
                    "DateLessThan" => v < p,
                    "DateLessThanEquals" => v <= p,
                    "DateGreaterThan" => v > p,
                    _ => v >= p,
                },
                _ => false,
            },
            "Bool" => policy_value.eq_ignore_ascii_case(value),
            "BinaryEquals" => policy_value == value,
            "IpAddress" => ip_in(policy_value, value),
            _ => false,
        }
    }

    fn negated(&self) -> bool {
        matches!(
            self.op.as_str(),
            "StringNotEquals"
                | "StringNotEqualsIgnoreCase"
                | "StringNotLike"
                | "NumericNotEquals"
                | "DateNotEquals"
                | "NotIpAddress"
                | "ArnNotEquals"
                | "ArnNotLike"
        )
    }

    fn holds(&self, ctx: &BTreeMap<String, Vec<String>>) -> bool {
        let present = ctx.get(&self.key).filter(|v| !v.is_empty());
        if self.op == "Null" {
            let want_null = self.values.iter().any(|v| v.eq_ignore_ascii_case("true"));
            return want_null == present.is_none();
        }
        let Some(values) = present else {
            // A missing key fails positive operators and satisfies negated
            // ones; `IfExists` makes it pass either way.
            return self.if_exists
                || self.negated()
                || self.qualifier.as_deref() == Some("ForAllValues");
        };
        let policy_values: Vec<String> = self.values.iter().map(|v| substitute(v, ctx)).collect();
        let one = |v: &str| {
            let any = policy_values.iter().any(|p| self.matches(p, v));
            if self.negated() { !any } else { any }
        };
        match self.qualifier.as_deref() {
            Some("ForAllValues") => values.iter().all(|v| one(v)),
            _ => {
                if self.negated() {
                    values.iter().all(|v| one(v))
                } else {
                    values.iter().any(|v| one(v))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(pairs: &[(&str, &str)]) -> BTreeMap<String, Vec<String>> {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in pairs {
            m.entry(k.to_ascii_lowercase())
                .or_default()
                .push((*v).to_string());
        }
        m
    }

    fn eval(
        p: &Policy,
        action: &str,
        resource: &str,
        c: &BTreeMap<String, Vec<String>>,
    ) -> Decision {
        p.evaluate(&Request {
            action,
            resource,
            principal: None,
            context: c,
        })
    }

    #[test]
    fn globbing() {
        assert!(glob("arn:aws:s3:::b/*", "arn:aws:s3:::b/x/y", false));
        assert!(!glob("arn:aws:s3:::b/*", "arn:aws:s3:::bb/x", false));
        assert!(glob("s3:Get*", "s3:getobject", true));
        assert!(glob("a?c", "abc", false));
        assert!(glob("*", "", false));
        assert!(!glob("a*b*c", "a-b-d", false));
    }

    #[test]
    fn allow_deny_and_not_action() {
        let p = Policy::parse(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::b/*"},
                {"Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::b/locked/*"},
                {"Effect":"Allow","NotAction":"s3:*","Resource":"*"}]}"#,
            false,
        )
        .expect("parse");
        let c = ctx(&[]);
        assert_eq!(
            eval(&p, "s3:GetObject", "arn:aws:s3:::b/x", &c),
            Decision::Allow
        );
        assert_eq!(
            eval(&p, "s3:DeleteObject", "arn:aws:s3:::b/locked/x", &c),
            Decision::Deny
        );
        assert_eq!(
            eval(&p, "s3:GetObject", "arn:aws:s3:::other/x", &c),
            Decision::NotApplicable
        );
    }

    #[test]
    fn conditions() {
        let p = Policy::parse(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket",
                "Resource":"arn:aws:s3:::b","Condition":{"StringLike":{"s3:prefix":"home/${aws:username}/*"},
                "NumericLessThanEquals":{"s3:max-keys":"10"},"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}"#,
            false,
        )
        .expect("parse");
        let ok = ctx(&[
            ("s3:prefix", "home/al/x"),
            ("aws:username", "al"),
            ("s3:max-keys", "5"),
            ("aws:SourceIp", "10.1.2.3"),
        ]);
        assert_eq!(
            eval(&p, "s3:ListBucket", "arn:aws:s3:::b", &ok),
            Decision::Allow
        );
        let bad = ctx(&[
            ("s3:prefix", "home/bo/x"),
            ("aws:username", "al"),
            ("s3:max-keys", "5"),
            ("aws:SourceIp", "10.1.2.3"),
        ]);
        assert_eq!(
            eval(&p, "s3:ListBucket", "arn:aws:s3:::b", &bad),
            Decision::NotApplicable
        );
        let missing = ctx(&[("aws:username", "al")]);
        assert_eq!(
            eval(&p, "s3:ListBucket", "arn:aws:s3:::b", &missing),
            Decision::NotApplicable
        );
        let neg = Policy::parse(
            r#"{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"s3:x-amz-acl":"private"}}}]}"#,
            false,
        )
        .expect("parse");
        assert_eq!(
            eval(&neg, "s3:PutObject", "arn:aws:s3:::b/k", &ctx(&[])),
            Decision::Deny
        );
        assert_eq!(
            eval(
                &neg,
                "s3:PutObject",
                "arn:aws:s3:::b/k",
                &ctx(&[("s3:x-amz-acl", "private")])
            ),
            Decision::NotApplicable
        );
    }

    #[test]
    fn principals_and_public() {
        let p = Policy::parse(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::123:user/al"]},
                "Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}"#,
            true,
        )
        .expect("parse");
        assert!(!p.is_public());
        let al = PrincipalInfo {
            anonymous: false,
            names: vec!["arn:aws:iam::123:user/al".into()],
        };
        let c = ctx(&[]);
        let req = |who| Request {
            action: "s3:GetObject",
            resource: "arn:aws:s3:::b/k",
            principal: Some(who),
            context: &c,
        };
        assert_eq!(p.evaluate(&req(&al)), Decision::Allow);
        assert_eq!(
            p.evaluate(&req(&PrincipalInfo {
                anonymous: true,
                names: vec![]
            })),
            Decision::NotApplicable
        );
        let public = Policy::parse(
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}"#,
            true,
        )
        .expect("parse");
        assert!(public.is_public());
        assert!(
            Policy::parse(
                r#"{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"x"}]}"#,
                true
            )
            .is_err()
        );
    }
}
