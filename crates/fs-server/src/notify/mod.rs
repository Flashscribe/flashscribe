//! Event notification targets and delivery.
//!
//! Targets come from the environment, MinIO-style:
//! `FLASHSCRIBE_NOTIFY_<KIND>_<FIELD>_<ID>=...` or the same with `MINIO_`
//! (without `_<ID>` the id is `_`). A target is configured when its
//! primary field is set (`ENDPOINT` for webhooks, `ADDRESS`, `BROKER`,
//! `URL`, ... below) and `ENABLE` is not `off`. Its ARN is
//! `arn:minio:sqs::<ID>:<kind>`, which bucket notification configurations
//! name.
//!
//! | Kind | Primary field | Other fields | TLS |
//! |---|---|---|---|
//! | `webhook` | `ENDPOINT` | `AUTH_TOKEN` | `https://` |
//! | `redis` | `ADDRESS` (`host:port`) | `KEY`, `FORMAT` (`namespace`/`access`), `USER`, `PASSWORD` | `rediss://` or `TLS=on` |
//! | `nats` | `ADDRESS` | `SUBJECT`, `USERNAME`, `PASSWORD`, `TOKEN` | `TLS=on`; `CERT_AUTHORITY`, `CLIENT_CERT`, `CLIENT_KEY` |
//! | `nsq` | `NSQD_ADDRESS` | `TOPIC` | `TLS=on` (negotiated with `IDENTIFY`) |
//! | `mqtt` | `BROKER` (`tcp://host:1883`) | `TOPIC`, `QOS` (0/1), `USERNAME`, `PASSWORD` | `ssl://`, `tls://`, `tcps://`, `mqtts://` |
//! | `elasticsearch` | `URL` | `INDEX`, `FORMAT`, `USERNAME`, `PASSWORD` | `https://` |
//! | `kafka` | `BROKERS` (`host:port,...`) | `TOPIC`, `SASL_USERNAME`, `SASL_PASSWORD`, `SASL_MECHANISM` (`plain`, `sha256`, `sha512`) | `TLS=on`; `CLIENT_TLS_CERT`, `CLIENT_TLS_KEY` |
//! | `amqp` | `URL` (`amqp://user:pass@host:5672/vhost`) | `EXCHANGE`, `EXCHANGE_TYPE`, `ROUTING_KEY`, `MANDATORY`, `DURABLE`, `DELIVERY_MODE`, `PUBLISHER_CONFIRMS` (default on) | `amqps://` |
//! | `postgresql` | `CONNECTION_STRING` (libpq `key=value`) or `HOST` | `TABLE`, `FORMAT`, `PORT`, `USERNAME`, `PASSWORD`, `DATABASE` | libpq `sslmode` (default `prefer`), `sslrootcert`, `sslcert`, `sslkey` |
//! | `mysql` | `DSN_STRING` (`user:pass@tcp(host:3306)/db`) or `HOST` | `TABLE`, `FORMAT`, `PORT`, `USERNAME`, `PASSWORD`, `DATABASE` | DSN `tls=true\|skip-verify\|preferred`, or `TLS=on` |
//!
//! TLS (`tls.rs`, rustls) trusts the Mozilla roots plus `CA_FILE` (NATS:
//! `CERT_AUTHORITY`; PostgreSQL: `sslrootcert`); `TLS_SKIP_VERIFY=on`
//! encrypts without checking who signed the certificate; `CLIENT_CERT` and
//! `CLIENT_KEY` (Kafka: `CLIENT_TLS_CERT`/`CLIENT_TLS_KEY`) present a
//! client certificate. PostgreSQL, MySQL, NATS and NSQ start in plain text
//! and upgrade the connection as their protocols specify; the others use
//! TLS from the first byte.
//!
//! The protocol clients are written here against the public protocol
//! specifications; each module notes what it supports. With the
//! `namespace` format, a key-value target holds one entry per object,
//! removed when the object is deleted; with `access`, every event is
//! appended.
//!
//! Delivery drains the replicated outbox in order; a failing target is
//! retried with backoff (events wait, they are not dropped), so delivery
//! is at least once. Events for targets no longer configured are dropped.

mod amqp;
mod elasticsearch;
mod kafka;
mod mqtt;
mod mysql;
mod nats;
mod nsq;
mod postgresql;
mod redis;
mod scram;
pub mod tls;
mod webhook;

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fs_core_io::Disk;
use fs_store::ObjectStore;
use serde_json::{Value, json};

/// Network timeout for every target.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

/// One queued event.
#[derive(Debug, Clone)]
pub struct Event {
    /// `s3:ObjectCreated:Put`, ...
    pub name: String,
    /// `bucket/object`.
    pub key: String,
    /// The S3 event record.
    pub record: Value,
}

impl Event {
    /// Whether the event removes the object (namespace targets delete it).
    pub fn removes(&self) -> bool {
        self.name.starts_with("s3:ObjectRemoved")
    }

    /// The event as MinIO sends it: `{"EventName", "Key", "Records"}`.
    pub fn log(&self) -> String {
        json!({"EventName": self.name, "Key": self.key, "Records": [self.record]}).to_string()
    }

    /// The value a namespace-format target stores for the object.
    pub fn records(&self) -> String {
        json!({"Records": [self.record]}).to_string()
    }

    /// The event time from the record.
    pub fn time(&self) -> &str {
        self.record["eventTime"].as_str().unwrap_or("")
    }
}

/// A delivery target.
pub trait Sink: Send + Sync + std::fmt::Debug {
    /// Delivers one event; an error leaves it queued for a retry.
    fn send(&self, event: &Event) -> Result<(), String>;
}

/// Configured targets by ARN.
pub type Targets = BTreeMap<String, Arc<dyn Sink>>;

/// A target's fields, read from the environment.
#[derive(Debug, Clone, Default)]
pub struct Fields(BTreeMap<String, String>);

impl Fields {
    /// A field's value (`None` when unset or empty).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// A field, or `default`.
    pub fn or<'a>(&'a self, name: &str, default: &'a str) -> &'a str {
        self.get(name).unwrap_or(default)
    }

    /// From explicit pairs (tests).
    #[cfg(test)]
    pub fn from(pairs: &[(&str, &str)]) -> Self {
        Self(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        )
    }
}

/// Every configured `(id, fields)` of `kind` (lowercase), reading
/// `MINIO_NOTIFY_<KIND>_<FIELD>[_<ID>]` then the `FLASHSCRIBE_` forms.
/// `fields` lists the field names, longest-match first is handled here.
pub fn configs(
    vars: &BTreeMap<String, String>,
    kind: &str,
    fields: &[&str],
) -> Vec<(String, Fields)> {
    let mut by_id: BTreeMap<String, Fields> = BTreeMap::new();
    let mut names: Vec<&str> = fields.iter().copied().chain(["ENABLE"]).collect();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    // MinIO names PostgreSQL targets' variables `..._POSTGRES_...`.
    let upper = kind.to_ascii_uppercase();
    let env_kinds: Vec<&str> = if kind == "postgresql" {
        vec!["POSTGRES", "POSTGRESQL"]
    } else {
        vec![upper.as_str()]
    };
    let prefixes: Vec<String> = ["MINIO_NOTIFY_", "FLASHSCRIBE_NOTIFY_"]
        .iter()
        .flat_map(|p| env_kinds.iter().map(move |k| format!("{p}{k}_")))
        .collect();
    for prefix in prefixes {
        for (k, v) in vars {
            let Some(rest) = k.strip_prefix(&prefix) else {
                continue;
            };
            let Some(field) = names.iter().find(|n| {
                rest == **n
                    || rest
                        .strip_prefix(**n)
                        .is_some_and(|r| r.starts_with('_') && r.len() > 1)
            }) else {
                continue;
            };
            let id = rest[field.len()..].trim_start_matches('_');
            let id = if id.is_empty() { "_" } else { id };
            by_id
                .entry(id.to_string())
                .or_default()
                .0
                .insert((*field).to_string(), v.clone());
        }
    }
    by_id
        .into_iter()
        .filter(|(_, f)| {
            f.get("ENABLE")
                .is_none_or(|e| !e.eq_ignore_ascii_case("off"))
        })
        .collect()
}

/// Configured targets by ARN, from the environment.
pub fn targets() -> Result<Targets, String> {
    let vars: BTreeMap<String, String> = std::env::vars().collect();
    targets_from(&vars)
}

fn targets_from(vars: &BTreeMap<String, String>) -> Result<Targets, String> {
    type Make = fn(&Fields) -> Result<Option<Arc<dyn Sink>>, String>;
    let kinds: &[(&str, &[&str], Make)] = &[
        ("webhook", webhook::FIELDS, webhook::make),
        ("redis", redis::FIELDS, redis::make),
        ("nats", nats::FIELDS, nats::make),
        ("nsq", nsq::FIELDS, nsq::make),
        ("mqtt", mqtt::FIELDS, mqtt::make),
        ("elasticsearch", elasticsearch::FIELDS, elasticsearch::make),
        ("kafka", kafka::FIELDS, kafka::make),
        ("amqp", amqp::FIELDS, amqp::make),
        ("postgresql", postgresql::FIELDS, postgresql::make),
        ("mysql", mysql::FIELDS, mysql::make),
    ];
    let mut out = Targets::new();
    for (kind, fields, make) in kinds {
        for (id, f) in configs(vars, kind, fields) {
            if let Some(sink) =
                make(&f).map_err(|e| format!("notification target {kind} {id}: {e}"))?
            {
                out.insert(format!("arn:minio:sqs::{id}:{kind}"), sink);
            }
        }
    }
    Ok(out)
}

/// `host:port` from `addr`, which may carry a `scheme://` prefix.
pub(crate) fn host_port(addr: &str, default_port: u16) -> String {
    let a = addr.split_once("://").map_or(addr, |(_, r)| r);
    let a = a.trim_end_matches('/');
    if a.rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        a.to_string()
    } else {
        format!("{a}:{default_port}")
    }
}

/// Connects with timeouts on connect, reads and writes.
pub(crate) fn connect(addr: &str) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{addr}: no address"));
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, TIMEOUT) {
            Ok(s) => {
                s.set_read_timeout(Some(TIMEOUT))?;
                s.set_write_timeout(Some(TIMEOUT))?;
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// A reusable connection: opened on first use (with `open`), dropped after
/// an error so the next attempt reconnects.
#[derive(Debug, Default)]
pub(crate) struct Conn(Mutex<Option<tls::Stream>>);

impl Conn {
    pub fn with<T>(
        &self,
        open: impl FnOnce() -> io::Result<tls::Stream>,
        f: impl FnOnce(&mut tls::Stream) -> io::Result<T>,
    ) -> Result<T, String> {
        let mut g = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_none() {
            *g = Some(open().map_err(|e| format!("connect: {e}"))?);
        }
        let Some(s) = g.as_mut() else {
            return Err("no connection".into());
        };
        match f(s) {
            Ok(v) => Ok(v),
            Err(e) => {
                *g = None;
                Err(e.to_string())
            }
        }
    }
}

/// Reads one `\r\n`- (or `\n`-) terminated line, without the terminator.
pub(crate) fn read_line(s: &mut impl Read) -> io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if s.read(&mut b)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed",
            ));
        }
        if b[0] == b'\n' {
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
        out.push(b[0]);
        if out.len() > 1 << 20 {
            return Err(io::Error::other("line too long"));
        }
    }
}

/// Writes all of `data` and flushes.
pub(crate) fn write_all(s: &mut impl Write, data: &[u8]) -> io::Result<()> {
    s.write_all(data)?;
    s.flush()
}

/// Retry state of a failing target.
#[derive(Debug, Clone, Copy)]
struct Backoff {
    until: std::time::Instant,
    delay: Duration,
}

/// Events read per outbox page.
const PAGE: usize = 1000;
/// Events looked at per pass at most (a failing target's backlog is
/// skipped page by page; past this the pass starts over from the oldest).
const SCAN_PER_PASS: usize = 200_000;
/// Events delivered per pass at most, so delivered ones are removed from
/// the outbox regularly.
const SEND_PER_PASS: usize = 1000;

/// Per-target retry state across passes.
#[derive(Debug, Default)]
struct Delivery {
    failing: BTreeMap<String, Backoff>,
    /// Events looked at in the last pass.
    scanned: usize,
}

impl Delivery {
    /// One pass over the outbox: sends each target its events in order,
    /// skipping targets that are backing off (and, after a failure, the
    /// rest of that target's events), and returns the ids delivered or
    /// dropped. Pages past a blocked target's backlog, so one target that
    /// is down with a long queue does not hold up the others.
    fn pass(
        &mut self,
        mut fetch: impl FnMut(Option<u64>, usize) -> Result<Vec<(u64, String)>, String>,
        targets: &Targets,
    ) -> Result<Vec<u64>, String> {
        let first = Duration::from_millis(250);
        let now = std::time::Instant::now();
        let mut blocked: std::collections::BTreeSet<String> = self
            .failing
            .iter()
            .filter(|(_, b)| b.until > now)
            .map(|(a, _)| a.clone())
            .collect();
        let (mut done, mut sent, mut scanned) = (Vec::new(), 0usize, 0usize);
        let mut after = None;
        'pages: loop {
            let page = fetch(after, PAGE)?;
            let last_page = page.len() < PAGE;
            for (id, entry) in page {
                after = Some(id);
                scanned += 1;
                // Replication tasks share the outbox; their worker sends them.
                if fs_s3::replication::is_task(&entry) {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<Value>(&entry) else {
                    done.push(id);
                    continue;
                };
                let arn = v["arn"].as_str().unwrap_or("").to_string();
                let Some(t) = targets.get(&arn) else {
                    done.push(id); // the target was removed from the configuration
                    continue;
                };
                if blocked.contains(&arn) {
                    continue;
                }
                let event = Event {
                    name: v["eventName"].as_str().unwrap_or("").to_string(),
                    key: v["key"].as_str().unwrap_or("").to_string(),
                    record: v["record"].clone(),
                };
                match t.send(&event) {
                    Ok(()) => {
                        done.push(id);
                        sent += 1;
                        if self.failing.remove(&arn).is_some() {
                            eprintln!("events: delivery to {arn} recovered");
                        }
                    }
                    Err(e) => {
                        let delay = self
                            .failing
                            .get(&arn)
                            .map_or(first, |b| (b.delay * 2).min(Duration::from_secs(30)));
                        if delay == first || delay >= Duration::from_secs(8) {
                            eprintln!("events: delivery to {arn} failing ({e}); retrying");
                        }
                        self.failing.insert(
                            arn.clone(),
                            Backoff {
                                until: std::time::Instant::now() + delay,
                                delay,
                            },
                        );
                        blocked.insert(arn);
                    }
                }
                if sent >= SEND_PER_PASS || scanned >= SCAN_PER_PASS {
                    break 'pages;
                }
            }
            if last_page {
                break;
            }
        }
        self.scanned = scanned;
        Ok(done)
    }
}

/// Delivers queued events forever.
///
/// Each target receives its events in order. A failing target is retried
/// with its own backoff while the others keep receiving theirs: its
/// remaining events wait in the outbox (they are never dropped).
pub async fn deliver<D>(
    store: Arc<ObjectStore<D>>,
    targets: Targets,
    active: Arc<std::sync::atomic::AtomicBool>,
) where
    D: Disk + Clone + Send + Sync + 'static,
    D::File: std::fmt::Debug + 'static,
{
    let state = Arc::new(Mutex::new(Delivery::default()));
    loop {
        // In a cluster, one node (the coordinator) delivers.
        if !active.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        let (store2, targets2, state2) = (store.clone(), targets.clone(), state.clone());
        let r = tokio::task::spawn_blocking(move || {
            let mut st = state2
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let done = st.pass(
                |after, n| {
                    store2
                        .events_pending_after(after, n)
                        .map_err(|e| e.to_string())
                },
                &targets2,
            )?;
            store2.events_done(&done).map_err(|e| e.to_string())?;
            Ok::<(usize, usize), String>((done.len(), st.scanned))
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        match r {
            Ok((n, _)) if n > 0 => {}
            // Only a waiting backlog: look again less often.
            Ok((_, scanned)) if scanned > 10_000 => {
                tokio::time::sleep(Duration::from_secs(2)).await
            }
            Ok(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A one-connection fake server for protocol tests.

    use std::net::TcpListener;
    use std::thread::JoinHandle;

    /// Listens on a free port and runs `serve` on the first connection.
    pub fn serve<T: Send + 'static>(
        serve: impl FnOnce(std::net::TcpStream) -> T + Send + 'static,
    ) -> (String, JoinHandle<T>) {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().expect("accept");
            s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("timeout");
            serve(s)
        });
        (addr, h)
    }

    pub fn event(name: &str) -> super::Event {
        super::Event {
            name: name.into(),
            key: "bkt/obj.txt".into(),
            record: serde_json::json!({"eventTime": "2026-11-26T00:00:00.000Z", "eventName": name}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_split_fields_and_ids() {
        let vars: BTreeMap<String, String> = [
            ("MINIO_NOTIFY_WEBHOOK_ENDPOINT", "http://a"),
            ("MINIO_NOTIFY_WEBHOOK_AUTH_TOKEN", "t"),
            ("MINIO_NOTIFY_WEBHOOK_ENDPOINT_PRIMARY", "http://b"),
            ("FLASHSCRIBE_NOTIFY_REDIS_ADDRESS_R1", "127.0.0.1:6379"),
            ("FLASHSCRIBE_NOTIFY_REDIS_KEY_R1", "events"),
            ("MINIO_NOTIFY_NATS_ADDRESS_N", "127.0.0.1:4222"),
            ("MINIO_NOTIFY_NATS_ENABLE_N", "off"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let w = configs(&vars, "webhook", webhook::FIELDS);
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].0, "PRIMARY");
        assert_eq!(w[1].0, "_");
        assert_eq!(w[1].1.get("AUTH_TOKEN"), Some("t"));
        let t = targets_from(&vars).expect("targets");
        let arns: Vec<&str> = t.keys().map(String::as_str).collect();
        assert_eq!(
            arns,
            [
                "arn:minio:sqs::PRIMARY:webhook",
                "arn:minio:sqs::R1:redis",
                "arn:minio:sqs::_:webhook",
            ]
        );
    }

    /// A sink that records events, failing while `down` is set.
    #[derive(Debug, Default)]
    struct Fake {
        down: std::sync::atomic::AtomicBool,
        got: Mutex<Vec<String>>,
    }

    impl Sink for Fake {
        fn send(&self, e: &Event) -> Result<(), String> {
            if self.down.load(std::sync::atomic::Ordering::Relaxed) {
                return Err("down".into());
            }
            self.got.lock().expect("lock").push(e.key.clone());
            Ok(())
        }
    }

    #[test]
    fn a_down_target_with_a_long_backlog_does_not_starve_others() {
        let down = Arc::new(Fake::default());
        down.down.store(true, std::sync::atomic::Ordering::Relaxed);
        let up = Arc::new(Fake::default());
        let mut targets = Targets::new();
        targets.insert("arn:down".into(), down.clone() as Arc<dyn Sink>);
        targets.insert("arn:up".into(), up.clone() as Arc<dyn Sink>);
        // 5,000 events for the down target, then 3 for the other.
        let mut outbox: BTreeMap<u64, String> = BTreeMap::new();
        let ev = |arn: &str, k: String| {
            json!({"arn": arn, "eventName": "s3:ObjectCreated:Put", "key": k, "record": {}})
                .to_string()
        };
        for i in 0..5000u64 {
            outbox.insert(i, ev("arn:down", format!("d{i}")));
        }
        for i in 0..3u64 {
            outbox.insert(5000 + i, ev("arn:up", format!("u{i}")));
        }
        let mut d = Delivery::default();
        let mut pass = |outbox: &mut BTreeMap<u64, String>| {
            let snapshot = outbox.clone();
            let done = d
                .pass(
                    |after, n| {
                        Ok(snapshot
                            .range(after.map_or(0, |a| a + 1)..)
                            .take(n)
                            .map(|(k, v)| (*k, v.clone()))
                            .collect())
                    },
                    &targets,
                )
                .expect("pass");
            for id in done {
                outbox.remove(&id);
            }
        };
        pass(&mut outbox);
        assert_eq!(*up.got.lock().expect("lock"), ["u0", "u1", "u2"]);
        assert_eq!(outbox.len(), 5000, "the down target's events wait");
        // Once it is back (and its backoff over), it gets them in order.
        down.down.store(false, std::sync::atomic::Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(300));
        for _ in 0..10 {
            pass(&mut outbox);
        }
        let got = down.got.lock().expect("lock").clone();
        assert_eq!(got.len(), 5000);
        assert!(
            got.windows(2)
                .all(|w| w[0][1..].parse::<u32>().ok() < w[1][1..].parse::<u32>().ok())
        );
        assert!(outbox.is_empty());
    }

    #[test]
    fn host_ports() {
        assert_eq!(host_port("tcp://broker:1883", 1883), "broker:1883");
        assert_eq!(host_port("broker", 1883), "broker:1883");
        assert_eq!(host_port("nats://u@h:4222/", 4222), "u@h:4222");
    }
}
