//! OpenTelemetry trace export: spans go to an OTLP collector over HTTP,
//! JSON-encoded (`POST .../v1/traces`), configured with the standard
//! `OTEL_*` environment variables:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | the full URL to post spans to |
//! | `OTEL_EXPORTER_OTLP_ENDPOINT` | the collector's base URL (`/v1/traces` is added) |
//! | `OTEL_EXPORTER_OTLP_[TRACES_]HEADERS` | `key=value,...` sent with each export (an API key) |
//! | `OTEL_EXPORTER_OTLP_[TRACES_]CERTIFICATE` | a CA certificate for the collector |
//! | `OTEL_EXPORTER_OTLP_[TRACES_]TIMEOUT` | milliseconds per export (10000) |
//! | `OTEL_EXPORTER_OTLP_[TRACES_]PROTOCOL` | `http/json` (gRPC is not supported) |
//! | `OTEL_TRACES_EXPORTER` | `otlp` (default) or `none` |
//! | `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | which requests get a span (`parentbased_always_on`) |
//! | `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` | how the service is named |
//!
//! Spans are queued in memory (bounded) and sent in batches by a
//! background thread, so requests never wait on the collector; when the
//! queue is full, spans are dropped and counted in the log.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use fs_s3::otel::{Attr, Sampler, SpanData, SpanSink};

/// Spans waiting to be sent, at most.
const QUEUE: usize = 8192;
/// Spans per export, at most.
const BATCH: usize = 512;
/// How long a span may wait for its batch to fill.
const LINGER: Duration = Duration::from_secs(1);

/// Exporter settings.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// Where spans are posted.
    pub endpoint: String,
    /// Extra request headers.
    pub headers: Vec<(String, String)>,
    /// CA certificate file for the collector.
    pub ca_file: Option<String>,
    /// Per-export timeout.
    pub timeout: Duration,
    /// Resource attributes (`service.name`, ...).
    pub resource: Vec<(String, Attr)>,
    /// Which requests get a span.
    pub sampler: Sampler,
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `key=value,key2=value2` (values percent-decoded), as the OTel
/// specification writes header and resource lists.
pub fn pairs(s: &str) -> Result<Vec<(String, String)>, String> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p
                .split_once('=')
                .ok_or_else(|| format!("{p:?} is not key=value"))?;
            let k = k.trim();
            if k.is_empty() {
                return Err(format!("{p:?} has no key"));
            }
            Ok((percent_decode(k), percent_decode(v.trim())))
        })
        .collect()
}

/// Reads the configuration; `None` when no endpoint is set or the trace
/// exporter is `none`.
pub fn from_env(
    get: impl Fn(&str) -> Option<String>,
    node: &str,
    version: &str,
) -> Result<Option<Config>, String> {
    let get = |k: &str| get(k).filter(|v| !v.trim().is_empty());
    // The traces-specific variable wins over the general one.
    let pick = |k: &str| {
        get(&format!("OTEL_EXPORTER_OTLP_TRACES_{k}"))
            .or_else(|| get(&format!("OTEL_EXPORTER_OTLP_{k}")))
    };
    match get("OTEL_TRACES_EXPORTER").as_deref().map(str::trim) {
        None | Some("otlp") => {}
        Some("none") => return Ok(None),
        Some(other) => {
            return Err(format!(
                "OTEL_TRACES_EXPORTER {other:?} is not supported (otlp or none)"
            ));
        }
    }
    let endpoint = match (
        get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"),
        get("OTEL_EXPORTER_OTLP_ENDPOINT"),
    ) {
        (Some(e), _) => e.trim().to_string(),
        (None, Some(base)) => format!("{}/v1/traces", base.trim().trim_end_matches('/')),
        (None, None) => return Ok(None),
    };
    if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
        return Err(format!(
            "the OTLP endpoint {endpoint:?} must be an http:// or https:// URL"
        ));
    }
    match pick("PROTOCOL").as_deref().map(str::trim) {
        None | Some("http/json") => {}
        Some("http/protobuf") => eprintln!(
            "OpenTelemetry: http/protobuf is not supported; sending http/json to {endpoint} (OTLP/HTTP collectors accept both)"
        ),
        Some(p) => {
            return Err(format!(
                "OTEL_EXPORTER_OTLP_PROTOCOL {p:?} is not supported: use http/json (an OTLP/HTTP endpoint, usually port 4318)"
            ));
        }
    }
    let headers = match pick("HEADERS") {
        Some(h) => pairs(&h).map_err(|e| format!("OTEL_EXPORTER_OTLP_HEADERS: {e}"))?,
        None => Vec::new(),
    };
    let timeout = match pick("TIMEOUT") {
        None => Duration::from_secs(10),
        Some(t) => {
            Duration::from_millis(t.trim().parse::<u64>().ok().filter(|m| *m > 0).ok_or_else(
                || format!("OTEL_EXPORTER_OTLP_TIMEOUT must be milliseconds, not {t:?}"),
            )?)
        }
    };
    let sampler = Sampler::from_env(
        get("OTEL_TRACES_SAMPLER").as_deref(),
        get("OTEL_TRACES_SAMPLER_ARG").as_deref(),
    )?;
    let mut resource: Vec<(String, Attr)> = match get("OTEL_RESOURCE_ATTRIBUTES") {
        Some(r) => pairs(&r)
            .map_err(|e| format!("OTEL_RESOURCE_ATTRIBUTES: {e}"))?
            .into_iter()
            .map(|(k, v)| (k, Attr::Str(v)))
            .collect(),
        None => Vec::new(),
    };
    let mut set =
        |k: &str, v: String, overwrite: bool| match resource.iter_mut().find(|(n, _)| n == k) {
            Some(e) if overwrite => e.1 = Attr::Str(v),
            Some(_) => {}
            None => resource.push((k.to_string(), Attr::Str(v))),
        };
    // OTEL_SERVICE_NAME wins over a service.name in the attributes.
    match get("OTEL_SERVICE_NAME") {
        Some(n) => set("service.name", n.trim().to_string(), true),
        None => set("service.name", "flashscribe".into(), false),
    }
    set("service.version", version.to_string(), false);
    set("service.instance.id", node.to_string(), false);
    Ok(Some(Config {
        endpoint,
        headers,
        ca_file: pick("CERTIFICATE"),
        timeout,
        resource,
        sampler,
    }))
}

/// Sends spans to an OTLP/HTTP collector.
pub struct Exporter {
    tx: SyncSender<SpanData>,
    dropped: Arc<AtomicU64>,
}

impl Exporter {
    /// Starts the export thread.
    pub fn start(cfg: &Config) -> Result<Self, String> {
        let agent =
            fs_client::agent(cfg.ca_file.as_deref()).map_err(|e| format!("OpenTelemetry: {e}"))?;
        let (tx, rx) = sync_channel::<SpanData>(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_log = dropped.clone();
        let cfg = cfg.clone();
        std::thread::Builder::new()
            .name("otel-export".into())
            .spawn(move || {
                let mut failures = 0u64;
                let mut batch = Vec::with_capacity(BATCH);
                loop {
                    // Wait for a first span, then gather more for a moment.
                    match rx.recv() {
                        Ok(s) => batch.push(s),
                        Err(_) => return,
                    }
                    let until = Instant::now() + LINGER;
                    let mut closed = false;
                    while batch.len() < BATCH {
                        let left = until.saturating_duration_since(Instant::now());
                        match rx.recv_timeout(left) {
                            Ok(s) => batch.push(s),
                            Err(RecvTimeoutError::Timeout) => break,
                            Err(RecvTimeoutError::Disconnected) => {
                                closed = true;
                                break;
                            }
                        }
                    }
                    let body = fs_s3::otel::otlp_json(&cfg.resource, &batch).to_string();
                    let mut req = agent
                        .post(&cfg.endpoint)
                        .timeout(cfg.timeout)
                        .set("content-type", "application/json");
                    for (k, v) in &cfg.headers {
                        req = req.set(k, v);
                    }
                    match req.send_string(&body) {
                        Ok(_) => failures = 0,
                        Err(e) => {
                            failures += 1;
                            // The first failure of a streak, then every 100th.
                            if failures == 1 || failures.is_multiple_of(100) {
                                eprintln!(
                                    "OpenTelemetry: cannot export {} span(s) to {}: {e} ({failures} failed exports in a row)",
                                    batch.len(),
                                    cfg.endpoint
                                );
                            }
                        }
                    }
                    batch.clear();
                    let d = dropped_log.swap(0, Ordering::Relaxed);
                    if d > 0 {
                        eprintln!("OpenTelemetry: export queue full, dropped {d} span(s)");
                    }
                    if closed {
                        return;
                    }
                }
            })
            .map_err(|e| format!("OpenTelemetry: cannot start the export thread: {e}"))?;
        Ok(Self { tx, dropped })
    }
}

impl SpanSink for Exporter {
    fn record(&self, span: SpanData) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(span) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn configuration() {
        assert_eq!(from_env(env(&[]), "n1", "1.0").expect("ok"), None);
        assert_eq!(
            from_env(
                env(&[
                    ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318"),
                    ("OTEL_TRACES_EXPORTER", "none")
                ]),
                "n1",
                "1.0"
            )
            .expect("ok"),
            None
        );
        let c = from_env(
            env(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318/"),
                ("OTEL_EXPORTER_OTLP_HEADERS", "x-api-key=abc%3D, team=ops"),
                ("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "2500"),
                (
                    "OTEL_RESOURCE_ATTRIBUTES",
                    "deployment.environment=prod,service.name=ignored",
                ),
                ("OTEL_SERVICE_NAME", "store-a"),
                ("OTEL_TRACES_SAMPLER", "traceidratio"),
                ("OTEL_TRACES_SAMPLER_ARG", "0.5"),
            ]),
            "https://n1:9000",
            "1.2.3",
        )
        .expect("ok")
        .expect("enabled");
        assert_eq!(c.endpoint, "http://c:4318/v1/traces");
        assert_eq!(
            c.headers,
            vec![
                ("x-api-key".into(), "abc=".into()),
                ("team".into(), "ops".into())
            ]
        );
        assert_eq!(c.timeout, Duration::from_millis(2500));
        assert_eq!(c.sampler, Sampler::Ratio(0.5));
        let attr = |k: &str| {
            c.resource
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(attr("service.name"), Some(Attr::Str("store-a".into())));
        assert_eq!(
            attr("deployment.environment"),
            Some(Attr::Str("prod".into()))
        );
        assert_eq!(attr("service.version"), Some(Attr::Str("1.2.3".into())));
        assert_eq!(
            attr("service.instance.id"),
            Some(Attr::Str("https://n1:9000".into()))
        );
        // The traces endpoint is used as given.
        let c = from_env(
            env(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://ignored:4318"),
                (
                    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                    "https://c/custom/path",
                ),
            ]),
            "n1",
            "1",
        )
        .expect("ok")
        .expect("enabled");
        assert_eq!(c.endpoint, "https://c/custom/path");
        assert_eq!(
            c.resource
                .iter()
                .find(|(n, _)| n == "service.name")
                .map(|(_, v)| v.clone()),
            Some(Attr::Str("flashscribe".into()))
        );
        for bad in [
            &[("OTEL_EXPORTER_OTLP_ENDPOINT", "c:4318")][..],
            &[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4317"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ],
            &[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c"),
                ("OTEL_EXPORTER_OTLP_HEADERS", "novalue"),
            ],
            &[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c"),
                ("OTEL_EXPORTER_OTLP_TIMEOUT", "soon"),
            ],
            &[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c"),
                ("OTEL_TRACES_SAMPLER", "nope"),
            ],
            &[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c"),
                ("OTEL_TRACES_EXPORTER", "zipkin"),
            ],
        ] {
            assert!(from_env(env(bad), "n", "1").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn exports_batches_to_a_collector() {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (got_tx, got_rx) = std::sync::mpsc::channel::<(String, serde_json::Value)>();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { return };
                let mut r = BufReader::new(s.try_clone().expect("clone"));
                let mut head = String::new();
                let mut len = 0usize;
                let mut auth = String::new();
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).expect("read") == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        len = v.trim().parse().expect("length");
                    }
                    if let Some(v) = line
                        .strip_prefix("x-api-key:")
                        .or_else(|| line.strip_prefix("X-Api-Key:"))
                    {
                        auth = v.trim().to_string();
                    }
                    head.push_str(&line);
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).expect("body");
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
                let v = serde_json::from_slice(&body).expect("json");
                let _ = got_tx.send((format!("{head}{auth}"), v));
            }
        });
        let cfg = Config {
            endpoint: format!("http://{addr}/v1/traces"),
            headers: vec![("x-api-key".into(), "k1".into())],
            ca_file: None,
            timeout: Duration::from_secs(5),
            resource: vec![("service.name".into(), Attr::Str("flashscribe".into()))],
            sampler: Sampler::AlwaysOn,
        };
        let e = Exporter::start(&cfg).expect("exporter");
        for i in 0..3u8 {
            e.record(SpanData {
                trace_id: [i + 1; 16],
                span_id: [i + 1; 8],
                parent_span_id: None,
                name: format!("s3.op{i}"),
                start_unix_nanos: 1,
                end_unix_nanos: 2,
                attributes: Vec::new(),
                error: None,
            });
        }
        let (head, v) = got_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("an export");
        assert!(head.starts_with("POST /v1/traces HTTP/1.1"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: application/json"),
            "{head}"
        );
        assert!(
            head.ends_with("k1"),
            "the configured header is sent: {head}"
        );
        let spans = v["resourceSpans"][0]["scopeSpans"][0]["spans"]
            .as_array()
            .expect("spans");
        assert_eq!(spans.len(), 3, "one batch");
        assert_eq!(spans[2]["name"], "s3.op2");
    }
}
