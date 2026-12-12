//! Parsing, validation and evaluation of S3 configuration documents:
//! object and bucket tags, CORS rules, lifecycle rules.

use roxmltree::{Document, Node};

use crate::error::S3Error;
use crate::xml::Xml;

/// Parses an XML document (a client-supplied configuration).
pub fn parse(doc: &str) -> Result<Document<'_>, S3Error> {
    Document::parse(doc).map_err(|_| S3Error::malformed_xml())
}

/// Child elements of `n` named `name` (namespace ignored).
pub fn children<'a, 'i>(n: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> {
    n.children()
        .filter(move |c| c.is_element() && c.tag_name().name() == name)
}

/// Text of the first child element named `name`.
pub fn child_text(n: Node<'_, '_>, name: &str) -> Option<String> {
    children(n, name)
        .next()
        .map(|c| c.text().unwrap_or("").to_string())
}

// --- tags ------------------------------------------------------------------

/// `InvalidTag` with a message.
pub fn invalid_tag(msg: impl Into<String>) -> S3Error {
    S3Error {
        status: 400,
        code: "InvalidTag",
        message: msg.into(),
        headers: Vec::new(),
    }
}

/// Validates a tag set (`max` tags: 10 for objects, 50 for buckets).
pub fn check_tags(tags: &[(String, String)], max: usize) -> Result<(), S3Error> {
    if tags.len() > max {
        return Err(invalid_tag(format!(
            "Object tags cannot be greater than {max}"
        )));
    }
    for (i, (k, v)) in tags.iter().enumerate() {
        if k.is_empty() || k.chars().count() > 128 {
            return Err(invalid_tag("The TagKey you have provided is invalid"));
        }
        if v.chars().count() > 256 {
            return Err(invalid_tag("The TagValue you have provided is invalid"));
        }
        if tags[..i].iter().any(|(k2, _)| k2 == k) {
            return Err(invalid_tag(
                "Cannot provide multiple Tags with the same key",
            ));
        }
    }
    Ok(())
}

/// Parses a `<Tagging><TagSet><Tag><Key/><Value/></Tag>...` document.
pub fn parse_tagging(doc: &str, max: usize) -> Result<Vec<(String, String)>, S3Error> {
    let d = parse(doc)?;
    let root = d.root_element();
    if root.tag_name().name() != "Tagging" {
        return Err(S3Error::malformed_xml());
    }
    let set = children(root, "TagSet")
        .next()
        .ok_or_else(S3Error::malformed_xml)?;
    let mut tags = Vec::new();
    for t in children(set, "Tag") {
        let k = child_text(t, "Key").ok_or_else(S3Error::malformed_xml)?;
        let v = child_text(t, "Value").ok_or_else(S3Error::malformed_xml)?;
        // A repeated key is a malformed document, not an invalid tag.
        if tags.iter().any(|(k2, _)| *k2 == k) {
            return Err(S3Error::malformed_xml());
        }
        tags.push((k, v));
    }
    check_tags(&tags, max)?;
    // Tags keep the order the client sent them in.
    Ok(tags)
}

/// Renders a tag set as a `Tagging` document.
pub fn tagging_xml(tags: &[(String, String)]) -> String {
    let mut x = Xml::root("Tagging");
    x.open("TagSet");
    for (k, v) in tags {
        x.open("Tag").elem("Key", k).elem("Value", v).close("Tag");
    }
    x.close("TagSet");
    x.finish("Tagging")
}

/// Parses the `x-amz-tagging` header (URL query encoding).
pub fn parse_tag_header(v: &str) -> Result<Vec<(String, String)>, S3Error> {
    let mut tags = Vec::new();
    for pair in v.split('&').filter(|p| !p.is_empty()) {
        let (k, val) = pair.split_once('=').unwrap_or((pair, ""));
        let dec = |s: &str| {
            crate::encode::percent_decode(&s.replace('+', " "))
                .ok_or_else(|| invalid_tag("The tag header is not valid URL encoding"))
        };
        tags.push((dec(k)?, dec(val)?));
    }
    check_tags(&tags, 10)?;
    // A query string has no order of its own: kept sorted by key, as AWS
    // returns header-set tags (a Tagging document keeps the client's order).
    tags.sort();
    Ok(tags)
}

// --- CORS ------------------------------------------------------------------

/// One CORS rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorsRule {
    /// `AllowedOrigin` patterns (at most one `*` each).
    pub origins: Vec<String>,
    /// `AllowedMethod`s.
    pub methods: Vec<String>,
    /// `AllowedHeader` patterns.
    pub headers: Vec<String>,
    /// `ExposeHeader`s.
    pub expose: Vec<String>,
    /// `MaxAgeSeconds`.
    pub max_age: Option<u64>,
    /// `ID`.
    pub id: Option<String>,
}

/// Parses and validates a `CORSConfiguration`.
pub fn parse_cors(doc: &str) -> Result<Vec<CorsRule>, S3Error> {
    let d = parse(doc)?;
    let root = d.root_element();
    if root.tag_name().name() != "CORSConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    let mut rules = Vec::new();
    for r in children(root, "CORSRule") {
        let texts = |name| children(r, name).map(|c| c.text().unwrap_or("").trim().to_string());
        let rule = CorsRule {
            origins: texts("AllowedOrigin").collect(),
            methods: texts("AllowedMethod").collect(),
            headers: texts("AllowedHeader").collect(),
            expose: texts("ExposeHeader").collect(),
            max_age: match child_text(r, "MaxAgeSeconds") {
                None => None,
                Some(v) => Some(v.trim().parse().map_err(|_| S3Error::malformed_xml())?),
            },
            id: child_text(r, "ID"),
        };
        if rule.origins.is_empty() || rule.methods.is_empty() {
            return Err(S3Error::malformed_xml());
        }
        for m in &rule.methods {
            if !["GET", "PUT", "HEAD", "POST", "DELETE"].contains(&m.as_str()) {
                return Err(S3Error::invalid_request(format!(
                    "Found unsupported HTTP method in CORS config. Unsupported method is {m}"
                )));
            }
        }
        for o in &rule.origins {
            if o.matches('*').count() > 1 {
                return Err(S3Error::invalid_request(format!(
                    "AllowedOrigin \"{o}\" can not have more than one wildcard."
                )));
            }
        }
        rules.push(rule);
    }
    if rules.is_empty() || rules.len() > 100 {
        return Err(S3Error::malformed_xml());
    }
    Ok(rules)
}

/// Renders CORS rules.
pub fn cors_xml(rules: &[CorsRule]) -> String {
    let mut x = Xml::root("CORSConfiguration");
    for r in rules {
        x.open("CORSRule");
        x.opt("ID", r.id.as_deref());
        for h in &r.headers {
            x.elem("AllowedHeader", h);
        }
        for m in &r.methods {
            x.elem("AllowedMethod", m);
        }
        for o in &r.origins {
            x.elem("AllowedOrigin", o);
        }
        for e in &r.expose {
            x.elem("ExposeHeader", e);
        }
        x.opt("MaxAgeSeconds", r.max_age.map(|a| a.to_string()));
        x.close("CORSRule");
    }
    x.finish("CORSConfiguration")
}

/// Matches `value` against a pattern with at most one `*` (case-sensitive
/// unless `fold`).
pub fn wildcard(pattern: &str, value: &str, fold: bool) -> bool {
    let (p, v) = if fold {
        (pattern.to_ascii_lowercase(), value.to_ascii_lowercase())
    } else {
        (pattern.to_string(), value.to_string())
    };
    match p.split_once('*') {
        None => p == v,
        Some((pre, post)) => {
            v.len() >= pre.len() + post.len() && v.starts_with(pre) && v.ends_with(post)
        }
    }
}

/// The first rule allowing `origin`, `method` and every requested header.
pub fn cors_match<'a>(
    rules: &'a [CorsRule],
    origin: &str,
    method: &str,
    request_headers: &[String],
) -> Option<&'a CorsRule> {
    rules.iter().find(|r| {
        r.origins.iter().any(|o| wildcard(o, origin, false))
            && r.methods.iter().any(|m| m == method)
            && request_headers
                .iter()
                .all(|h| r.headers.iter().any(|p| wildcard(p, h, true)))
    })
}

// --- lifecycle --------------------------------------------------------------

const DAY_MS: u64 = 86_400_000;

/// Gives every rule without an `ID` a generated one (S3 always returns IDs).
pub fn lifecycle_with_ids(
    doc: &str,
    mut new_id: impl FnMut() -> String,
) -> Result<String, S3Error> {
    let d = parse(doc)?;
    let mut inserts: Vec<(usize, String)> = Vec::new();
    for r in children(d.root_element(), "Rule") {
        if children(r, "ID").next().is_none() {
            // Just after the opening tag `<Rule ...>`.
            let start = r.range().start;
            let open_end = doc[start..].find('>').ok_or_else(S3Error::malformed_xml)? + start + 1;
            let prefix = r.tag_name().namespace().and_then(|_| {
                doc[start + 1..open_end]
                    .split_once(':')
                    .map(|(p, _)| format!("{p}:"))
            });
            let p = prefix.unwrap_or_default();
            inserts.push((open_end, format!("<{p}ID>{}</{p}ID>", new_id())));
        }
    }
    let mut out = doc.to_string();
    for (at, text) in inserts.into_iter().rev() {
        out.insert_str(at, &text);
    }
    Ok(out)
}

/// The `x-amz-expiration` value for an object, if a rule expires it.
pub fn expiration_header(
    rules: &[LifecycleRule],
    key: &str,
    tags: &[(String, String)],
    last_modified_ms: u64,
) -> Option<String> {
    rules
        .iter()
        .filter(|r| {
            r.enabled && key.starts_with(&r.prefix) && r.tags.iter().all(|t| tags.contains(t))
        })
        .filter_map(|r| {
            let at = match (r.expiration_days, r.expiration_date_ms) {
                (Some(d), _) => crate::lifecycle::due(last_modified_ms, d, DAY_MS),
                (None, Some(t)) => t,
                (None, None) => return None,
            };
            Some((at, r.id.clone()))
        })
        .min()
        .map(|(at, id)| {
            format!(
                "expiry-date=\"{}\", rule-id=\"{}\"",
                crate::time::http_date(at),
                id
            )
        })
}

/// One lifecycle rule (the parts the server acts on or validates).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LifecycleRule {
    /// `ID`.
    pub id: String,
    /// `Status` is `Enabled`.
    pub enabled: bool,
    /// Key prefix filter.
    pub prefix: String,
    /// Tag filters (all must match).
    pub tags: Vec<(String, String)>,
    /// `Expiration/Days`.
    pub expiration_days: Option<u64>,
    /// `Expiration/Date`, ms since the epoch.
    pub expiration_date_ms: Option<u64>,
    /// `Expiration/ExpiredObjectDeleteMarker`.
    pub expired_delete_marker: bool,
    /// `NoncurrentVersionExpiration/NoncurrentDays`.
    pub noncurrent_days: Option<u64>,
    /// `AbortIncompleteMultipartUpload/DaysAfterInitiation`.
    pub abort_mpu_days: Option<u64>,
    /// `Transition`: `(Days or Date in ms, as a day count or a time, StorageClass)`.
    pub transition: Option<(When, String)>,
    /// `NoncurrentVersionTransition`: `(NoncurrentDays, StorageClass)`.
    pub noncurrent_transition: Option<(u64, String)>,
}

/// When a transition is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    /// Days after the object was written (or became noncurrent).
    Days(u64),
    /// At a time (ms since the epoch).
    Date(u64),
}

/// Parses and validates a `LifecycleConfiguration`.
pub fn parse_lifecycle(doc: &str) -> Result<Vec<LifecycleRule>, S3Error> {
    let d = parse(doc)?;
    let root = d.root_element();
    if root.tag_name().name() != "LifecycleConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    let days = |n: Node<'_, '_>, name: &str| -> Result<Option<u64>, S3Error> {
        match child_text(n, name) {
            None => Ok(None),
            Some(v) => match v.trim().parse::<i64>() {
                Ok(d) if d > 0 => Ok(Some(d as u64)),
                _ => Err(S3Error::invalid_argument(format!(
                    "'{name}' for Expiration action must be a positive integer"
                ))),
            },
        }
    };
    let mut rules: Vec<LifecycleRule> = Vec::new();
    for r in children(root, "Rule") {
        let mut rule = LifecycleRule {
            id: child_text(r, "ID").unwrap_or_default(),
            ..LifecycleRule::default()
        };
        if rule.id.chars().count() > 255 {
            return Err(S3Error::invalid_argument(
                "ID length should not exceed allowed limit of 255",
            ));
        }
        rule.enabled = match child_text(r, "Status").as_deref() {
            Some("Enabled") => true,
            Some("Disabled") => false,
            _ => return Err(S3Error::malformed_xml()),
        };
        let filter = children(r, "Filter").next();
        let prefix_top = child_text(r, "Prefix");
        if filter.is_some() && prefix_top.is_some() {
            return Err(S3Error::malformed_xml());
        }
        rule.prefix = prefix_top.unwrap_or_default();
        if let Some(f) = filter {
            let and = children(f, "And").next();
            let scope = and.unwrap_or(f);
            if let Some(p) = child_text(scope, "Prefix") {
                rule.prefix = p;
            }
            for t in children(scope, "Tag") {
                rule.tags.push((
                    child_text(t, "Key").ok_or_else(S3Error::malformed_xml)?,
                    child_text(t, "Value").unwrap_or_default(),
                ));
            }
        }
        let mut has_action = false;
        if let Some(e) = children(r, "Expiration").next() {
            has_action = true;
            rule.expiration_days = days(e, "Days")?;
            if let Some(date) = child_text(e, "Date") {
                let ms = crate::time::parse_iso8601(date.trim())
                    .ok_or_else(|| S3Error::invalid_argument("'Date' must be at midnight GMT"))?;
                if ms % DAY_MS != 0 {
                    return Err(S3Error::invalid_argument("'Date' must be at midnight GMT"));
                }
                rule.expiration_date_ms = Some(ms);
            }
            rule.expired_delete_marker =
                child_text(e, "ExpiredObjectDeleteMarker").is_some_and(|v| v.trim() == "true");
            let set = [
                rule.expiration_days.is_some(),
                rule.expiration_date_ms.is_some(),
                rule.expired_delete_marker,
            ];
            if set.iter().filter(|b| **b).count() != 1 {
                return Err(S3Error::malformed_xml());
            }
        }
        if let Some(n) = children(r, "NoncurrentVersionExpiration").next() {
            has_action = true;
            rule.noncurrent_days = days(n, "NoncurrentDays")?;
        }
        if let Some(a) = children(r, "AbortIncompleteMultipartUpload").next() {
            has_action = true;
            rule.abort_mpu_days = days(a, "DaysAfterInitiation")?;
        }
        for t in children(r, "Transition").chain(children(r, "NoncurrentVersionTransition")) {
            has_action = true;
            let noncurrent = t.tag_name().name() == "NoncurrentVersionTransition";
            let mut date = None;
            if let Some(d) = child_text(t, "Date") {
                match crate::time::parse_iso8601(d.trim()) {
                    Some(ms) if ms % DAY_MS == 0 => date = Some(ms),
                    _ => return Err(S3Error::invalid_argument("'Date' must be at midnight GMT")),
                }
            }
            let mut n_days = None;
            for name in ["Days", "NoncurrentDays"] {
                if let Some(d) = child_text(t, name) {
                    n_days = Some(d.trim().parse::<u64>().map_err(|_| {
                        S3Error::invalid_argument(format!(
                            "'{name}' must be a non-negative integer"
                        ))
                    })?);
                }
            }
            let class = child_text(t, "StorageClass")
                .unwrap_or_default()
                .trim()
                .to_string();
            if class.is_empty() {
                return Err(S3Error::malformed_xml());
            }
            if noncurrent {
                if rule.noncurrent_transition.is_some() {
                    return Err(S3Error::invalid_argument(
                        "Only one NoncurrentVersionTransition per rule is supported",
                    ));
                }
                rule.noncurrent_transition = Some((n_days.unwrap_or(0), class));
            } else {
                if rule.transition.is_some() {
                    return Err(S3Error::invalid_argument(
                        "Only one Transition per rule is supported",
                    ));
                }
                let when = match (n_days, date) {
                    (Some(d), None) => When::Days(d),
                    (None, Some(t)) => When::Date(t),
                    _ => return Err(S3Error::malformed_xml()),
                };
                rule.transition = Some((when, class));
            }
        }
        if !has_action {
            // As MinIO answers (a well-formed rule that does nothing).
            return Err(S3Error::invalid_argument(
                "At least one action needs to be specified in a rule",
            ));
        }
        if !rule.id.is_empty() && rules.iter().any(|o| o.id == rule.id) {
            return Err(S3Error::invalid_argument(
                "Rule ID must be unique. Found same ID for more than one rule",
            ));
        }
        rules.push(rule);
    }
    if rules.is_empty() || rules.len() > 1000 {
        return Err(S3Error::malformed_xml());
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    #[test]
    fn expiration_header_with_a_huge_day_count() {
        // Found by fuzzing: days * DAY_MS overflowed.
        let rule = LifecycleRule {
            enabled: true,
            expiration_days: Some(i64::MAX as u64),
            ..LifecycleRule::default()
        };
        let h = super::expiration_header(&[rule], "k", &[], 1_700_000_000_000).expect("header");
        assert!(h.starts_with("expiry-date="), "{h}");
        let rule = LifecycleRule {
            enabled: true,
            expiration_days: Some(1),
            ..LifecycleRule::default()
        };
        let h = super::expiration_header(&[rule], "k", &[], u64::MAX - 5).expect("header");
        assert!(h.starts_with("expiry-date="), "{h}");
    }

    use super::*;

    #[test]
    fn wildcards() {
        assert!(wildcard("*suffix", "foo.suffix", false));
        assert!(!wildcard("*suffix", "foo.suffix.get", false));
        assert!(wildcard("start*end", "startend", false));
        assert!(!wildcard("start*end", "0start12end", false));
        assert!(wildcard("prefix*", "prefix", false));
        assert!(!wildcard("prefix*", "bla.prefix", false));
        assert!(wildcard("*", "anything", false));
        assert!(wildcard("X-Amz-*", "x-amz-date", true));
    }

    #[test]
    fn tags_roundtrip() {
        let tags = vec![
            ("a".to_string(), "1".to_string()),
            ("b c".into(), "".into()),
        ];
        assert_eq!(parse_tagging(&tagging_xml(&tags), 10).expect("parse"), tags);
        assert_eq!(parse_tag_header("a=1&b%20c=").expect("header"), tags);
        assert!(parse_tag_header("a=1&a=2").is_err());
        // Order is kept; a repeated key is a malformed document.
        let rev: Vec<_> = tags.iter().rev().cloned().collect();
        assert_eq!(parse_tagging(&tagging_xml(&rev), 10).expect("parse"), rev);
        let dup = vec![("a".to_string(), "1".to_string()), ("a".into(), "2".into())];
        assert_eq!(
            parse_tagging(&tagging_xml(&dup), 10)
                .expect_err("duplicate")
                .code,
            "MalformedXML"
        );
    }

    #[test]
    fn lifecycle_rule_needs_an_action() {
        let doc = "<LifecycleConfiguration><Rule><ID>r</ID><Filter><Prefix>a/</Prefix></Filter><Status>Enabled</Status></Rule></LifecycleConfiguration>";
        assert_eq!(
            parse_lifecycle(doc).expect_err("no action").code,
            "InvalidArgument"
        );
    }

    #[test]
    fn cors_roundtrip_and_match() {
        let doc = r#"<CORSConfiguration><CORSRule><AllowedMethod>GET</AllowedMethod><AllowedOrigin>*.ex</AllowedOrigin><AllowedHeader>x-*</AllowedHeader><MaxAgeSeconds>5</MaxAgeSeconds></CORSRule></CORSConfiguration>"#;
        let rules = parse_cors(doc).expect("parse");
        assert_eq!(parse_cors(&cors_xml(&rules)).expect("reparse"), rules);
        assert!(cors_match(&rules, "a.ex", "GET", &["X-Y".into()]).is_some());
        assert!(cors_match(&rules, "a.ex", "PUT", &[]).is_none());
        assert!(cors_match(&rules, "a.ex", "GET", &["y".into()]).is_none());
    }
}
