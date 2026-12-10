//! OpenTelemetry traces: one server span per request, joined to the
//! caller's trace when the request carries a W3C `traceparent` header, and
//! encoded for OTLP over HTTP (JSON). The server ships them to a collector
//! (`OTEL_EXPORTER_OTLP_ENDPOINT`); this module has no I/O.

use serde_json::{Value, json};

/// A W3C trace context (`traceparent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceParent {
    /// The trace.
    pub trace_id: [u8; 16],
    /// The caller's span.
    pub parent_id: [u8; 8],
    /// The caller sampled it.
    pub sampled: bool,
}

fn hex_bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parses a `traceparent` header (version 00, or a later one read as 00).
/// `None` for anything malformed, all-zero ids included.
pub fn parse_traceparent(h: &str) -> Option<TraceParent> {
    let mut parts = h.trim().split('-');
    let version = parts.next()?;
    let trace = parts.next()?;
    let parent = parts.next()?;
    let flags = parts.next()?;
    let v = hex_bytes::<1>(version)?[0];
    // Version ff is invalid; version 00 has exactly four fields.
    if v == 0xff || (v == 0 && parts.next().is_some()) {
        return None;
    }
    let trace_id = hex_bytes::<16>(trace)?;
    let parent_id = hex_bytes::<8>(parent)?;
    let flags = hex_bytes::<1>(flags)?[0];
    if trace_id == [0; 16] || parent_id == [0; 8] {
        return None;
    }
    Some(TraceParent {
        trace_id,
        parent_id,
        sampled: flags & 1 == 1,
    })
}

/// Which requests get a span (`OTEL_TRACES_SAMPLER`).
#[derive(Debug, Clone, PartialEq)]
pub enum Sampler {
    /// Every request.
    AlwaysOn,
    /// None.
    AlwaysOff,
    /// This fraction of traces, decided by the trace id (so every service
    /// using the same rule keeps the same traces).
    Ratio(f64),
    /// As the caller decided when there is a `traceparent`, else the inner
    /// sampler.
    ParentBased(Box<Sampler>),
}

impl Sampler {
    /// From `OTEL_TRACES_SAMPLER` and `OTEL_TRACES_SAMPLER_ARG` (the
    /// default is `parentbased_always_on`, as the specification says).
    pub fn from_env(name: Option<&str>, arg: Option<&str>) -> Result<Self, String> {
        let ratio = || -> Result<f64, String> {
            match arg {
                None => Ok(1.0),
                Some(a) => a
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|r| (0.0..=1.0).contains(r))
                    .ok_or_else(|| {
                        format!("OTEL_TRACES_SAMPLER_ARG must be a ratio from 0 to 1, not {a:?}")
                    }),
            }
        };
        Ok(
            match name.map(str::trim).unwrap_or("parentbased_always_on") {
                "always_on" => Self::AlwaysOn,
                "always_off" => Self::AlwaysOff,
                "traceidratio" => Self::Ratio(ratio()?),
                "parentbased_always_on" => Self::ParentBased(Box::new(Self::AlwaysOn)),
                "parentbased_always_off" => Self::ParentBased(Box::new(Self::AlwaysOff)),
                "parentbased_traceidratio" => Self::ParentBased(Box::new(Self::Ratio(ratio()?))),
                other => {
                    return Err(format!(
                        "OTEL_TRACES_SAMPLER {other:?} is not supported (always_on, always_off, traceidratio, parentbased_always_on, parentbased_always_off, parentbased_traceidratio)"
                    ));
                }
            },
        )
    }

    /// Whether to record a span for a request in trace `trace_id`.
    pub fn sample(&self, parent: Option<&TraceParent>, trace_id: &[u8; 16]) -> bool {
        match self {
            Self::AlwaysOn => true,
            Self::AlwaysOff => false,
            Self::Ratio(r) => {
                // The trace id's last 8 bytes, as a fraction of 2^64.
                let mut b = [0u8; 8];
                b.copy_from_slice(&trace_id[8..]);
                let x = u64::from_be_bytes(b);
                *r >= 1.0 || (x as f64) < r * (u64::MAX as f64)
            }
            Self::ParentBased(root) => match parent {
                Some(p) => p.sampled,
                None => root.sample(None, trace_id),
            },
        }
    }
}

/// An attribute value.
#[derive(Debug, Clone, PartialEq)]
pub enum Attr {
    /// A string.
    Str(String),
    /// An integer.
    Int(i64),
}

/// One finished server span.
#[derive(Debug, Clone, PartialEq)]
pub struct SpanData {
    /// Its trace.
    pub trace_id: [u8; 16],
    /// Itself.
    pub span_id: [u8; 8],
    /// The caller's span, if the request carried one.
    pub parent_span_id: Option<[u8; 8]>,
    /// Name (`s3.getobject`, `admin`, ...).
    pub name: String,
    /// Start, nanoseconds since the UNIX epoch.
    pub start_unix_nanos: u64,
    /// End, nanoseconds since the UNIX epoch.
    pub end_unix_nanos: u64,
    /// Attributes.
    pub attributes: Vec<(String, Attr)>,
    /// A server error (5xx), with its message.
    pub error: Option<String>,
}

/// Where finished spans go (the server's OTLP exporter).
pub trait SpanSink: Send + Sync {
    /// Accepts one span; must not block the request path.
    fn record(&self, span: SpanData);
}

fn attr_json((k, v): &(String, Attr)) -> Value {
    let value = match v {
        Attr::Str(s) => json!({ "stringValue": s }),
        // OTLP JSON writes 64-bit integers as strings.
        Attr::Int(i) => json!({ "intValue": i.to_string() }),
    };
    json!({ "key": k, "value": value })
}

/// The OTLP/JSON body (`ExportTraceServiceRequest`) for `spans` from one
/// service, with `resource` attributes (`service.name`, ...).
pub fn otlp_json(resource: &[(String, Attr)], spans: &[SpanData]) -> Value {
    let spans: Vec<Value> = spans
        .iter()
        .map(|s| {
            let mut v = json!({
                "traceId": hex(&s.trace_id),
                "spanId": hex(&s.span_id),
                "name": s.name,
                // SPAN_KIND_SERVER
                "kind": 2,
                "startTimeUnixNano": s.start_unix_nanos.to_string(),
                "endTimeUnixNano": s.end_unix_nanos.to_string(),
                "attributes": s.attributes.iter().map(attr_json).collect::<Vec<_>>(),
                "status": match &s.error {
                    // STATUS_CODE_ERROR
                    Some(m) => json!({ "code": 2, "message": m }),
                    None => json!({}),
                },
            });
            if let Some(p) = &s.parent_span_id {
                v["parentSpanId"] = json!(hex(p));
            }
            v
        })
        .collect();
    json!({
        "resourceSpans": [{
            "resource": { "attributes": resource.iter().map(attr_json).collect::<Vec<_>>() },
            "scopeSpans": [{
                "scope": { "name": "flashscribe", "version": env!("CARGO_PKG_VERSION") },
                "spans": spans,
            }],
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent() {
        let tp = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .expect("valid");
        assert_eq!(hex(&tp.trace_id), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(hex(&tp.parent_id), "00f067aa0ba902b7");
        assert!(tp.sampled);
        let unsampled =
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
                .expect("valid");
        assert!(!unsampled.sampled);
        // A later version may add fields.
        assert!(
            parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra")
                .is_some()
        );
        for bad in [
            "",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e47zz-00f067aa0ba902b7-01",
        ] {
            assert!(parse_traceparent(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn samplers() {
        let s = |n: &str, a: Option<&str>| Sampler::from_env(Some(n), a).expect("sampler");
        let tid = [0x11u8; 16];
        let parent = |sampled| TraceParent {
            trace_id: tid,
            parent_id: [1; 8],
            sampled,
        };
        assert_eq!(
            Sampler::from_env(None, None).expect("default"),
            Sampler::ParentBased(Box::new(Sampler::AlwaysOn))
        );
        assert!(s("always_on", None).sample(Some(&parent(false)), &tid));
        assert!(!s("always_off", None).sample(Some(&parent(true)), &tid));
        let pb = s("parentbased_always_on", None);
        assert!(pb.sample(None, &tid));
        assert!(!pb.sample(Some(&parent(false)), &tid));
        assert!(s("parentbased_always_off", None).sample(Some(&parent(true)), &tid));
        assert!(Sampler::from_env(Some("jaeger_remote"), None).is_err());
        assert!(Sampler::from_env(Some("traceidratio"), Some("2")).is_err());
        // A ratio keeps about that share of traces, the same ones each time.
        let r = s("traceidratio", Some("0.25"));
        let mut kept = 0;
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..10_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut id = [0u8; 16];
            id[8..].copy_from_slice(&x.to_be_bytes());
            if r.sample(None, &id) {
                kept += 1;
                assert!(r.sample(None, &id));
            }
        }
        assert!((2000..3000).contains(&kept), "{kept}");
        assert!(!s("traceidratio", Some("0")).sample(None, &[0xff; 16]));
        assert!(s("traceidratio", Some("1")).sample(None, &[0xff; 16]));
    }

    #[test]
    fn otlp_json_shape() {
        let span = SpanData {
            trace_id: [0xab; 16],
            span_id: [0xcd; 8],
            parent_span_id: Some([0xef; 8]),
            name: "s3.getobject".into(),
            start_unix_nanos: 1_700_000_000_000_000_000,
            end_unix_nanos: 1_700_000_000_005_000_000,
            attributes: vec![
                ("http.request.method".into(), Attr::Str("GET".into())),
                ("http.response.status_code".into(), Attr::Int(503)),
            ],
            error: Some("SlowDown".into()),
        };
        let v = otlp_json(
            &[("service.name".into(), Attr::Str("flashscribe".into()))],
            &[span],
        );
        let rs = &v["resourceSpans"][0];
        assert_eq!(
            rs["resource"]["attributes"][0],
            json!({"key": "service.name", "value": {"stringValue": "flashscribe"}})
        );
        let s = &rs["scopeSpans"][0]["spans"][0];
        assert_eq!(s["traceId"], "ab".repeat(16));
        assert_eq!(s["spanId"], "cd".repeat(8));
        assert_eq!(s["parentSpanId"], "ef".repeat(8));
        assert_eq!(s["kind"], 2);
        assert_eq!(s["startTimeUnixNano"], "1700000000000000000");
        assert_eq!(
            s["attributes"][1],
            json!({"key": "http.response.status_code", "value": {"intValue": "503"}})
        );
        assert_eq!(s["status"], json!({"code": 2, "message": "SlowDown"}));
    }
}
