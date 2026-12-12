//! Live request tracing (`fsc admin trace`): every finished request is
//! offered to the subscribers of the admin `trace` stream, as one JSON line
//! each. Nothing is built or sent while nobody listens.

use serde::Serialize;

use crate::handler::Query;

/// One finished request.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceEntry {
    /// When it finished (ISO 8601, milliseconds).
    pub time: String,
    /// The node that served it.
    pub node: String,
    /// The `x-amz-request-id` it was answered with.
    pub request_id: String,
    /// The S3 or admin API name (`getobject`, `admin`, `health`, ...).
    pub api: String,
    /// HTTP method.
    pub method: String,
    /// Path as requested (still percent-encoded).
    pub path: String,
    /// Query string as requested.
    pub query: String,
    /// Bucket, if any.
    pub bucket: String,
    /// Object key, if any.
    pub object: String,
    /// HTTP status.
    pub status: u16,
    /// The S3 error code of a failed request.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Request bytes (from Content-Length).
    pub rx: u64,
    /// Response bytes (from Content-Length; 0 for streamed bodies).
    pub tx: u64,
    /// Time to the response head, in milliseconds.
    pub duration_ms: f64,
    /// The signing access key.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub access_key: String,
    /// Client address.
    pub remote: String,
    /// User-Agent.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user_agent: String,
    /// A health or metrics probe.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub internal: bool,
}

/// What a subscriber wants to see (query parameters of the `trace` op).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Filter {
    /// Only responses with status 400 and above.
    pub errors: bool,
    /// Only these APIs (lowercase names); empty: all.
    pub apis: Vec<String>,
    /// Only this bucket.
    pub bucket: Option<String>,
    /// Only keys starting with this (with `bucket`), or paths starting with
    /// it (without).
    pub prefix: Option<String>,
    /// Only requests taking at least this long.
    pub min_ms: f64,
    /// Also health and metrics probes (left out by default).
    pub internal: bool,
    /// Only this HTTP method.
    pub method: Option<String>,
}

fn flag(q: &Query, k: &str) -> bool {
    q.get(k)
        .is_some_and(|v| v.is_empty() || matches!(v, "true" | "1" | "on" | "yes"))
}

impl Filter {
    /// Reads the filter from the request's query parameters.
    pub(crate) fn from_query(q: &Query) -> Result<Self, String> {
        let min_ms = match q.get("min-ms") {
            None | Some("") => 0.0,
            Some(v) => v
                .parse::<f64>()
                .ok()
                .filter(|m| m.is_finite() && *m >= 0.0)
                .ok_or_else(|| format!("min-ms must be a number of milliseconds, not {v:?}"))?,
        };
        let nonempty = |k: &str| q.get(k).filter(|v| !v.is_empty()).map(str::to_string);
        Ok(Self {
            errors: flag(q, "errors"),
            apis: q
                .get("api")
                .unwrap_or("")
                .split(',')
                .map(|a| a.trim().to_ascii_lowercase())
                .filter(|a| !a.is_empty())
                .collect(),
            bucket: nonempty("bucket"),
            prefix: nonempty("prefix"),
            min_ms,
            internal: flag(q, "internal"),
            method: nonempty("method").map(|m| m.to_ascii_uppercase()),
        })
    }

    /// Whether `e` passes.
    pub fn wants(&self, e: &TraceEntry) -> bool {
        (self.internal || !e.internal)
            && (!self.errors || e.status >= 400)
            && (self.apis.is_empty() || self.apis.contains(&e.api))
            && self.bucket.as_ref().is_none_or(|b| *b == e.bucket)
            && self.prefix.as_ref().is_none_or(|p| {
                if self.bucket.is_some() {
                    e.object.starts_with(p.as_str())
                } else {
                    e.path
                        .trim_start_matches('/')
                        .starts_with(p.trim_start_matches('/'))
                }
            })
            && e.duration_ms >= self.min_ms
            && self.method.as_ref().is_none_or(|m| *m == e.method)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> TraceEntry {
        TraceEntry {
            time: "2026-01-01T00:00:00.000Z".into(),
            node: "n1".into(),
            request_id: "1".into(),
            api: "getobject".into(),
            method: "GET".into(),
            path: "/b/dir/k".into(),
            query: String::new(),
            bucket: "b".into(),
            object: "dir/k".into(),
            status: 200,
            error: String::new(),
            rx: 0,
            tx: 10,
            duration_ms: 12.0,
            access_key: "ak".into(),
            remote: "127.0.0.1".into(),
            user_agent: String::new(),
            internal: false,
        }
    }

    fn q(pairs: &[(&str, &str)]) -> Query {
        Query(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        )
    }

    #[test]
    fn filters() {
        let e = entry();
        let f = |p: &[(&str, &str)]| Filter::from_query(&q(p)).expect("ok");
        assert!(f(&[]).wants(&e));
        assert!(!f(&[("errors", "true")]).wants(&e));
        assert!(f(&[("errors", "true")]).wants(&TraceEntry {
            status: 404,
            ..entry()
        }));
        assert!(f(&[("api", "putobject,GetObject")]).wants(&e));
        assert!(!f(&[("api", "putobject")]).wants(&e));
        assert!(f(&[("bucket", "b"), ("prefix", "dir/")]).wants(&e));
        assert!(!f(&[("bucket", "c")]).wants(&e));
        assert!(!f(&[("bucket", "b"), ("prefix", "other")]).wants(&e));
        assert!(f(&[("prefix", "/b/dir")]).wants(&e), "a path prefix");
        assert!(f(&[("min-ms", "10")]).wants(&e));
        assert!(!f(&[("min-ms", "20")]).wants(&e));
        assert!(f(&[("method", "get")]).wants(&e));
        assert!(!f(&[("method", "PUT")]).wants(&e));
        let probe = TraceEntry {
            internal: true,
            api: "health".into(),
            ..entry()
        };
        assert!(!f(&[]).wants(&probe), "probes are left out by default");
        assert!(f(&[("internal", "")]).wants(&probe));
        assert!(Filter::from_query(&q(&[("min-ms", "soon")])).is_err());
        assert!(Filter::from_query(&q(&[("min-ms", "-1")])).is_err());
    }

    #[test]
    fn serializes_without_empty_optional_fields() {
        let v = serde_json::to_value(entry()).expect("ok");
        assert_eq!(v["requestId"], "1");
        assert_eq!(v["durationMs"], 12.0);
        assert!(v.get("error").is_none() && v.get("internal").is_none());
        assert!(v.get("userAgent").is_none());
    }
}
