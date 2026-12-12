//! Fuzz targets, shared by the libFuzzer entry points (`fuzz_targets/`,
//! nightly, CI) and the stable runner (`src/bin/run.rs`, anywhere).
//!
//! - [`request`]: a whole S3 request through the service, over simulated
//!   drives, signed as the root user (or sent anonymously, or with a wrong
//!   secret). The service keeps its state between inputs, so sequences of
//!   requests reach deeper states. Every parser behind the S3 API is
//!   reachable: XML bodies, policies, SQL, ranges, dates, chunked uploads,
//!   POST forms, tagging headers...
//! - [`parsers`]: the text parsers called directly.
//! - [`decode`]: the binary decoders for what is stored on drives and sent
//!   between nodes; whatever decodes must encode and decode back the same.
//!
//! A failure is a panic, anywhere (also in a task the request spawned), or,
//! with `FUZZ_STRICT_500=1`, an internal error (500) answered to a request.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};

use fs_core_io::{Clock, block_on};
use fs_s3::body::Raw;
use fs_s3::handler::{S3Config, S3Service};
use fs_sim::{FaultConfig, SimClock, SimDisk, SimRng};
use fs_store::{ObjectStore, StoreConfig};

static PANICKED: AtomicBool = AtomicBool::new(false);

/// Records panics on any thread (tasks spawned by a request included), so a
/// panic that tokio catches still fails the input.
pub fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICKED.store(true, Ordering::SeqCst);
            prev(info);
        }));
    });
}

fn check_panics() {
    if PANICKED.swap(false, Ordering::SeqCst) {
        panic!("a panic happened while handling the input (see above)");
    }
}

struct Server {
    svc: S3Service<SimDisk>,
    clock: Arc<SimClock>,
    rt: tokio::runtime::Runtime,
    requests: u64,
}

impl Server {
    fn new() -> Self {
        let disks: Vec<SimDisk> = (0..4)
            .map(|i| SimDisk::new(SimRng::new(i), FaultConfig::CRASH_ONLY))
            .collect();
        let clock = Arc::new(SimClock::new());
        let store = block_on(ObjectStore::open(
            disks,
            clock.clone(),
            Arc::new(SimRng::new(5)),
            StoreConfig::default(),
        ))
        .expect("open store")
        .0;
        let svc = S3Service::new(
            Arc::new(store),
            (ROOT.0.into(), ROOT.1.into()),
            clock.clone(),
            Arc::new(SimRng::new(6)),
            S3Config {
                sse_master_key: Some([7u8; 32]),
                sse_c_over_http: true,
                ..S3Config::default()
            },
        )
        .expect("service");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        Self {
            svc,
            clock,
            rt,
            requests: 0,
        }
    }
}

thread_local! {
    static SERVER: RefCell<Option<Server>> = const { RefCell::new(None) };
}

const ROOT: (&str, &str) = ("fuzzroot", "fuzzrootsecret");
const HOST: &str = "localhost:9000";

/// A request parsed from fuzz input (text, read leniently):
///
/// ```text
/// METHOD WHO            WHO: root (default), anon, or bad (a wrong secret)
/// /path                 decoded; percent-encoded for the wire
/// k=v&k2&k3=v3          query, decoded
/// header: value         any number of lines
///                       a blank line
/// body bytes
/// ```
#[derive(Debug, Default)]
pub struct Req {
    /// Method.
    pub method: String,
    /// `root`, `anon` or `bad`.
    pub who: String,
    /// Decoded path.
    pub path: String,
    /// Decoded query pairs.
    pub query: Vec<(String, String)>,
    /// Headers as given.
    pub headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
}

impl Req {
    /// Reads a request from fuzz input.
    pub fn parse(data: &[u8]) -> Self {
        // Three fixed lines, then header lines up to an empty line, then the body.
        let mut lines: Vec<&[u8]> = Vec::new();
        let mut at = 0;
        let mut body: &[u8] = &[];
        while at <= data.len() {
            let end = data[at..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(data.len(), |i| at + i);
            let line = &data[at..end];
            if lines.len() >= 3 && line.is_empty() {
                body = data.get(end + 1..).unwrap_or(&[]);
                break;
            }
            lines.push(line);
            at = end + 1;
        }
        let text =
            |i: usize| String::from_utf8_lossy(lines.get(i).copied().unwrap_or(b"")).into_owned();
        let first = text(0);
        let mut first = first.split(' ');
        let method = first.next().unwrap_or("GET").to_string();
        let who = first.next().unwrap_or("root").to_string();
        let path = text(1);
        let query = text(2)
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| match p.split_once('=') {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (p.to_string(), String::new()),
            })
            .collect();
        let headers = lines
            .iter()
            .skip(3)
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .filter_map(|l| {
                l.split_once(':')
                    .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            })
            .collect();
        Self {
            method,
            who,
            path,
            query,
            headers,
            body: body.to_vec(),
        }
    }

    /// The fuzz input for this request (for seeds).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut s = format!("{} {}\n{}\n", self.method, self.who, self.path);
        let q: Vec<String> = self
            .query
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    k.clone()
                } else {
                    format!("{k}={v}")
                }
            })
            .collect();
        s.push_str(&q.join("&"));
        s.push('\n');
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\n"));
        }
        s.push('\n');
        let mut out = s.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

/// Sends one request from fuzz input to the (per-thread) service.
pub fn request(data: &[u8]) {
    install_panic_hook();
    let req = Req::parse(data);
    let Ok(method) = http::Method::from_bytes(req.method.as_bytes()) else {
        return;
    };
    let path = if req.path.starts_with('/') {
        req.path.clone()
    } else {
        format!("/{}", req.path)
    };
    let enc = |s: &str| fs_client::sign::uri_encode(s, true);
    let qs: Vec<String> = req
        .query
        .iter()
        .map(|(k, v)| {
            if v.is_empty() {
                enc(k)
            } else {
                format!("{}={}", enc(k), enc(v))
            }
        })
        .collect();
    let mut uri = fs_client::sign::uri_encode(&path, false);
    if !qs.is_empty() {
        uri = format!("{uri}?{}", qs.join("&"));
    }
    SERVER.with(|cell| {
        let mut slot = cell.borrow_mut();
        let server = slot.get_or_insert_with(Server::new);
        // A fresh server now and then: state stays reachable without growing
        // without bound.
        server.requests += 1;
        if server.requests % 50_000 == 0 {
            *server = Server::new();
        }
        server.clock.advance(std::time::Duration::from_millis(7));
        let mut b = http::Request::builder().method(method.clone()).uri(&uri);
        let mut has_len = false;
        for (k, v) in &req.headers {
            has_len |= k == "content-length";
            b = b.header(k.as_str(), v.as_str());
        }
        b = b.header("host", HOST);
        if !has_len {
            b = b.header("content-length", req.body.len().to_string());
        }
        if req.who != "anon" {
            let secret = if req.who == "bad" { "wrong" } else { ROOT.1 };
            let signer = fs_client::sign::Signer {
                access_key: ROOT.0.into(),
                secret_key: secret.into(),
                region: "us-east-1".into(),
                session_token: None,
            };
            let payload = req
                .headers
                .iter()
                .find(|(k, _)| k == "x-amz-content-sha256")
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| fs_client::sign::hex(&Sha256::digest(&req.body)));
            let signed: Vec<(String, String)> = req
                .headers
                .iter()
                .filter(|(k, _)| k != "x-amz-content-sha256" && k != "x-amz-date")
                .cloned()
                .collect();
            let now = u64::try_from(server.clock.wall_unix_nanos() / 1_000_000_000).unwrap_or(0);
            for (k, v) in signer.sign(
                method.as_str(),
                HOST,
                &path,
                &req.query,
                &signed,
                &payload,
                now,
            ) {
                b = b.header(k, v);
            }
        }
        let Ok(r) = b.body(()) else {
            return;
        };
        let (parts, ()) = r.into_parts();
        let body = Raw::Bytes(Some(Bytes::from(req.body.clone())));
        let status = server.rt.block_on(async {
            let resp = server.svc.handle_parts(parts, body).await;
            let status = resp.status().as_u16();
            let body = resp.into_body().collect().await;
            if status >= 400
                && std::env::var_os("FUZZ_VERBOSE").is_some()
                && let Ok(b) = body
            {
                eprintln!("{}", String::from_utf8_lossy(&b.to_bytes()));
            }
            status
        });
        check_panics();
        if std::env::var_os("FUZZ_VERBOSE").is_some() {
            eprintln!("{status} {} {}", req.method, uri);
        }
        if status == 500 && std::env::var_os("FUZZ_STRICT_500").is_some() {
            panic!("internal error (500) for {req:?}");
        }
    });
}

/// The text parsers: the first byte picks one, the rest is its input.
pub fn parsers(data: &[u8]) {
    install_panic_hook();
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let s = String::from_utf8_lossy(rest);
    let s = s.as_ref();
    match which % 20 {
        0 => drop(fs_iam::Policy::parse(s, true)),
        1 => drop(fs_iam::Policy::parse(s, false)),
        2 => drop(fs_s3::select::sql::parse(s)),
        3 => drop(fs_s3::select::parse_request(s)),
        4 => drop(fs_s3::select::value::parse_json(s)),
        5 => drop(fs_s3::config::parse_lifecycle(s)),
        6 => drop(fs_s3::config::parse_cors(s)),
        7 => drop(fs_s3::config::parse_tagging(s, 10)),
        8 => drop(fs_s3::config::parse_tag_header(s)),
        9 => drop(fs_s3::xml::parse_complete(s)),
        10 => drop(fs_s3::xml::parse_delete(s)),
        11 => drop(fs_s3::replication::parse_rules(s)),
        12 => {
            let size = rest.len() as u64 * 977;
            let _ = fs_s3::handler::parse_range(s, size);
        }
        13 => {
            let _ = fs_s3::time::parse_http_date(s);
            let _ = fs_s3::time::parse_amz_date(s);
            let _ = fs_s3::time::parse_iso8601(s);
        }
        14 => drop(fs_s3::select::value::Ts::parse(s)),
        15 => drop(fs_s3::select::value::parse_num(s)),
        16 => drop(fs_iam::Acl::from_json(s)),
        17 => drop(fs_s3::select::event::decode(rest)),
        18 => drop(fs_s3::replication::Task::decode(s)),
        _ => drop(fs_cluster::token::verify(s, "cluster", b"secret", 1)),
    }
    check_panics();
}

/// The binary decoders: the first byte picks one. What decodes must encode
/// to bytes that decode to the same thing.
pub fn decode(data: &[u8]) {
    install_panic_hook();
    let Some((&which, b)) = data.split_first() else {
        return;
    };
    match which % 8 {
        0 => {
            if let Ok(r) = fs_meta::ObjectRecord::decode(b) {
                let e = r.encode();
                let r2 = fs_meta::ObjectRecord::decode(&e).expect("re-decode ObjectRecord");
                assert_eq!(r2.encode(), e, "ObjectRecord round trip");
            }
        }
        1 => {
            if let Ok(r) = fs_meta::BucketRecord::decode(b) {
                let e = r.encode();
                let r2 = fs_meta::BucketRecord::decode(&e).expect("re-decode BucketRecord");
                assert_eq!(r2.encode(), e, "BucketRecord round trip");
            }
        }
        2 => {
            if let Ok(r) = fs_meta::UploadRecord::decode(b) {
                let e = r.encode();
                let r2 = fs_meta::UploadRecord::decode(&e).expect("re-decode UploadRecord");
                assert_eq!(r2.encode(), e, "UploadRecord round trip");
            }
        }
        3 => {
            if let Ok(r) = fs_meta::versions::Versions::decode(b) {
                let e = r.encode();
                let r2 = fs_meta::versions::Versions::decode(&e).expect("re-decode Versions");
                assert_eq!(r2.encode(), e, "Versions round trip");
            }
        }
        4 => {
            if let Ok(h) = fs_ec::ShardHeader::decode(b) {
                let e = h.encode();
                let h2 = fs_ec::ShardHeader::decode(&e).expect("re-decode ShardHeader");
                assert_eq!(h2.encode(), e, "ShardHeader round trip");
            }
        }
        5 => {
            if let Ok((session, cmd)) = fs_cluster::sm::decode_cmd(b) {
                let e = fs_cluster::sm::encode_cmd(session, &cmd);
                let (s2, c2) = fs_cluster::sm::decode_cmd(&e).expect("re-decode Cmd");
                assert_eq!(fs_cluster::sm::encode_cmd(s2, &c2), e, "Cmd round trip");
            }
        }
        6 => {
            if let Ok(envs) = fs_cluster::wire::decode_batch(b) {
                let e = fs_cluster::wire::encode_batch(&envs);
                let e2 = fs_cluster::wire::decode_batch(&e).expect("re-decode batch");
                assert_eq!(fs_cluster::wire::encode_batch(&e2), e, "batch round trip");
            }
        }
        _ => {
            // Erasure decoding from damaged shards: any k shards must give the
            // block back; shorter or longer ones must be refused, not panic.
            if b.len() < 3 {
                return;
            }
            let drives = 2 + usize::from(b[0] % 10);
            let layout = fs_ec::Layout::for_drives(drives, 1 << 16);
            let content = &b[2..];
            let Ok(shards) = fs_ec::encode_block(&layout, content) else {
                return;
            };
            let mut have: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
            let lose = usize::from(b[1]) % (layout.m + 1);
            for i in 0..lose {
                let at = (usize::from(b[1]) / 7 + i * 3) % have.len();
                have[at] = None;
            }
            if have.iter().filter(|s| s.is_some()).count() >= layout.k {
                let got = fs_ec::decode_block(&layout, content.len(), &have)
                    .expect("decode with enough shards");
                assert_eq!(got, content, "erasure round trip");
            }
            if let Some(Some(s)) = have.iter_mut().find(|s| s.is_some()) {
                s.pop();
            }
            drop(fs_ec::decode_block(&layout, content.len(), &have));
        }
    }
    check_panics();
}
