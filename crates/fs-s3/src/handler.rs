//! Request routing and the S3 operations implemented in M1.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body::Frame;
use hyper::body::Incoming;

use fs_core_io::{Clock, Disk};
use fs_store::{
    ListEntry, ListQuery, ObjectRecord, ObjectStore, PutCondition, PutOptions, VersionEntry,
    VersionQuery, Versioning,
};

use crate::auth::{AuthContext, Credentials, SignedRequest, authenticate};
use crate::body::{Raw, RequestBody};
use crate::encode::{percent_decode, query_pairs, uri_encode};
use crate::error::S3Error;
use crate::time::{http_date, iso8601, parse_http_date};
use crate::xml::{DeleteEntry, Xml, parse_delete};
use authz::{Caller, DirSecrets};

mod acl;
pub mod admin;
mod authz;
mod batch;
pub mod compress;
mod console;
pub use console::PREFIX as CONSOLE_PREFIX;
pub mod agent;
pub mod ai;
pub mod aigraph;
mod cutover;
mod encrypt;
pub mod graph;
pub mod iceberg;
pub mod index;
mod lambda;
mod lock;
pub mod mcp;
mod notify;
mod post;
pub mod replicate;
#[cfg(test)]
mod request_tests;
mod restore;
pub mod search;
mod select;
mod site;
mod speedtest;
mod sts;
mod subres;
pub mod telemetry;
mod torrent;
pub mod vectors;

/// What the request was, for metrics and audit.
#[derive(Debug, Default)]
struct ReqInfo {
    api: String,
    bucket: String,
    object: String,
    access_key: String,
    /// Health and metrics probes (counted, not audited).
    internal: bool,
    /// The request was a CopyObject.
    copy: bool,
    /// A multipart step that is not the completion (create, part, copy-part).
    mpu_step: bool,
}

/// The canonical (owner) id S3 shows for an IAM user without an explicit one.
pub fn canonical_id_for(access_key: &str) -> String {
    use sha2::{Digest, Sha256};
    crate::encode::hex(&Sha256::digest(
        format!("flashscribe-user:{access_key}").as_bytes(),
    ))
}

/// Response body: a buffer or a stream of chunks.
#[derive(Debug)]
pub enum S3Body {
    /// A complete body.
    Full(Option<Bytes>),
    /// Streamed object content.
    Stream(tokio::sync::mpsc::Receiver<io::Result<Bytes>>),
}

impl http_body::Body for S3Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.get_mut() {
            Self::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => rx.poll_recv(cx).map(|o| o.map(|r| r.map(Frame::data))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }
}

/// A response.
pub type Resp = Response<S3Body>;

/// Cluster operations the admin API exposes (`/flashscribe/admin/v1/cluster/<op>`,
/// root only); implemented by the server when it runs in cluster mode.
pub trait ClusterAdmin: Send + Sync {
    /// Runs `op` with JSON `args`, answering JSON.
    fn call(
        &self,
        op: String,
        args: serde_json::Value,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<serde_json::Value, String>> + Send + '_>,
    >;
}

/// Front-end configuration.
#[derive(Debug, Clone)]
pub struct S3Config {
    /// Region reported to clients.
    pub region: String,
    /// Base domain for virtual-host-style requests (`bucket.<domain>`).
    pub domain: Option<String>,
    /// Owner ID shown in listings.
    pub owner_id: String,
    /// Owner display name.
    pub owner_name: String,
    /// Chunk size for streaming reads.
    pub read_chunk: usize,
    /// Master key for SSE-S3 (`None`: SSE-S3 requests are refused). Without
    /// `kms`, it also serves as the built-in KMS.
    pub sse_master_key: Option<[u8; 32]>,
    /// The key management service wrapping data keys.
    pub kms: Option<Arc<crate::kms::KmsHandle>>,
    /// Serve Prometheus metrics without a bearer token.
    pub prometheus_public: bool,
    /// Configured notification target ARNs (`arn:minio:sqs::ID:webhook`).
    pub notify_arns: Vec<String>,
    /// This binary's build id (reported by `info`; rollouts wait for it).
    pub build: String,
    /// Transparent compression of new objects (`None`: off).
    pub compression: Option<compress::CompressionConfig>,
    /// A lifecycle "day" in ms (restored copies are kept for days of
    /// this length; shortened only for tests).
    pub day_ms: u64,
    /// OpenID Connect provider for `AssumeRoleWithWebIdentity`.
    pub oidc: Option<Arc<crate::oidc::Oidc>>,
    /// LDAP directory for `AssumeRoleWithLDAPIdentity`.
    pub ldap: Option<Arc<crate::ldap::Ldap>>,
    /// Open Policy Agent deciding instead of IAM policies.
    pub opa: Option<Arc<crate::opa::Opa>>,
    /// Object Lambda webhooks (`arn:minio:s3-object-lambda::ID:webhook`).
    pub lambdas: Vec<Arc<crate::lambda::Lambda>>,
    /// The server answers over HTTPS (for URLs it hands out, and SSE-C).
    pub tls: bool,
    /// Accept SSE-C over plain HTTP (behind a TLS-terminating proxy, or in
    /// tests). Otherwise customer keys are refused unless the server
    /// answers over HTTPS, as on AWS and MinIO.
    pub sse_c_over_http: bool,
    /// This node's name in traces (its advertised URL or address).
    pub node: String,
    /// Bearer token for HTTP embedding endpoints (search).
    pub embed_token: Option<String>,
    /// The MCP server's `put_object` tool is offered (writes are still
    /// subject to IAM).
    pub mcp_writes: bool,
    /// The language model's OpenAI-compatible endpoint (AI features, I4).
    pub llm_endpoint: Option<String>,
    /// The model name sent to it.
    pub llm_model: Option<String>,
    /// Its bearer token.
    pub llm_token: Option<String>,
    /// Where anonymous usage reports go (`None`: telemetry is off, the
    /// default).
    pub telemetry_endpoint: Option<String>,
    /// Seconds between reports.
    pub telemetry_interval_s: u64,
}

impl Default for S3Config {
    fn default() -> Self {
        Self {
            region: "us-east-1".into(),
            domain: None,
            owner_id: "02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4".into(),
            owner_name: "flashscribe".into(),
            read_chunk: 1024 * 1024,
            sse_master_key: None,
            kms: None,
            prometheus_public: false,
            notify_arns: Vec::new(),
            build: String::new(),
            compression: None,
            day_ms: 86_400_000,
            oidc: None,
            ldap: None,
            opa: None,
            lambdas: Vec::new(),
            tls: false,
            sse_c_over_http: false,
            node: String::new(),
            embed_token: None,
            mcp_writes: false,
            llm_endpoint: None,
            llm_model: None,
            llm_token: None,
            telemetry_endpoint: None,
            telemetry_interval_s: 86_400,
        }
    }
}

/// The S3 service.
pub struct S3Service<D: Disk> {
    store: Arc<ObjectStore<D>>,
    iam: std::sync::RwLock<Arc<fs_iam::Directory>>,
    iam_root: fs_iam::Root,
    iam_write: std::sync::Mutex<()>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn fs_core_io::Entropy>,
    metrics: Arc<crate::metrics::Metrics>,
    audit: Option<Arc<dyn crate::metrics::AuditSink>>,
    cluster: Option<Arc<dyn ClusterAdmin>>,
    /// Node operations (`server/...`: upgrade, rollback).
    server_ops: Option<Arc<dyn ClusterAdmin>>,
    /// Live events for ListenBucketNotification: (bucket, name, key, record).
    events: tokio::sync::broadcast::Sender<(String, String, String, serde_json::Value)>,
    /// Finished requests, for `admin trace` subscribers.
    traces: tokio::sync::broadcast::Sender<Arc<crate::trace::TraceEntry>>,
    /// OpenTelemetry: where spans go and which requests get one.
    spans: Option<(Arc<dyn crate::otel::SpanSink>, crate::otel::Sampler)>,
    cfg: S3Config,
    next_id: AtomicU64,
    /// Search indexes loaded on this node.
    search: search::SearchCache,
    vector_cache: vectors::VectorCache,
    ai: ai::AiState,
    /// Waits (for search's `minSeq`); without it, queries do not wait.
    sleeper: Option<search::Sleeper>,
}

impl<D: Disk> std::fmt::Debug for S3Service<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Service")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

pub(crate) struct Query(pub(crate) Vec<(String, String)>);

impl Query {
    pub(crate) fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
    fn has(&self, k: &str) -> bool {
        self.0.iter().any(|(n, _)| n == k)
    }
    /// Fails if any S3 sub-resource other than `allowed` is present.
    fn only(&self, allowed: &[&str]) -> Result<(), S3Error> {
        const SUBRESOURCES: &[&str] = &[
            "accelerate",
            "acl",
            "analytics",
            "attributes",
            "cors",
            "delete",
            "encryption",
            "intelligent-tiering",
            "inventory",
            "legal-hold",
            "lifecycle",
            "location",
            "logging",
            "metrics",
            "notification",
            "object-lock",
            "ownershipControls",
            "partNumber",
            "policy",
            "policyStatus",
            "publicAccessBlock",
            "replication",
            "requestPayment",
            "restore",
            "retention",
            "select",
            "tagging",
            "torrent",
            "uploadId",
            "uploads",
            "versioning",
            "versions",
            "website",
        ];
        match self
            .0
            .iter()
            .find(|(k, _)| SUBRESOURCES.contains(&k.as_str()) && !allowed.contains(&k.as_str()))
        {
            Some((k, _)) => Err(S3Error::unsupported(&format!("The ?{k} sub-resource"))),
            None => Ok(()),
        }
    }
}

/// The query a write may carry besides its own: a replica write names its
/// version in `versionId` too (MinIO reads it there; the header says the same).
fn replica_query(h: &HeaderMap) -> &'static [&'static str] {
    if h.contains_key(crate::replication::headers::REQUEST) {
        &["versionId"]
    } else {
        &[]
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn quote(etag: &str) -> String {
    format!("\"{etag}\"")
}

fn hv(s: &str) -> HeaderValue {
    HeaderValue::from_bytes(s.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Inverse of the byte-preserving mapping used for stored header values.
fn hv_bytes(s: &str) -> HeaderValue {
    let bytes: Vec<u8> = s
        .chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect();
    HeaderValue::from_bytes(&bytes).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn full(status: u16, content_type: Option<&str>, body: impl Into<Bytes>) -> Resp {
    let body: Bytes = body.into();
    let mut r = Response::new(S3Body::Full(if body.is_empty() {
        None
    } else {
        Some(body.clone())
    }));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut()
        .insert("content-length", hv(&body.len().to_string()));
    if let Some(ct) = content_type {
        r.headers_mut().insert("content-type", hv(ct));
    }
    r
}

fn xml_resp(doc: String) -> Resp {
    full(200, Some("application/xml"), doc)
}

fn empty(status: u16) -> Resp {
    full(status, None, Bytes::new())
}

/// Headers stored with an object and replayed on GET/HEAD.
const STORED_HEADERS: &[&str] = &[
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "expires",
    "x-amz-storage-class",
];

/// Headers that imply features M1 does not implement; rejected rather than ignored.
const UNSUPPORTED_PUT_HEADERS: &[&str] = &[
    "x-amz-website-redirect-location",
    "x-amz-write-offset-bytes",
];

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Creates the service. `root` is the root user; IAM users, groups,
    /// policies and service accounts are loaded from the store.
    pub fn new(
        store: Arc<ObjectStore<D>>,
        root: (String, String),
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn fs_core_io::Entropy>,
        mut cfg: S3Config,
    ) -> Result<Self, S3Error> {
        if cfg.kms.is_none()
            && let Some(m) = cfg.sse_master_key
        {
            cfg.kms = Some(crate::kms::KmsHandle::new(Arc::new(
                crate::kms::Builtin::new(crate::kms::BUILTIN_DEFAULT, m),
            )));
        }
        let iam_root = fs_iam::Root {
            access_key: root.0,
            secret_key: root.1,
            canonical_id: cfg.owner_id.clone(),
            display_name: cfg.owner_name.clone(),
        };
        let mut dir = fs_iam::Directory::new(iam_root.clone());
        dir.load(store.iam_all()?);
        Ok(Self {
            store,
            iam: std::sync::RwLock::new(Arc::new(dir)),
            iam_root,
            iam_write: std::sync::Mutex::new(()),
            clock,
            entropy,
            metrics: Arc::new(crate::metrics::Metrics::default()),
            audit: None,
            cluster: None,
            server_ops: None,
            events: tokio::sync::broadcast::channel(1024).0,
            traces: tokio::sync::broadcast::channel(4096).0,
            spans: None,
            cfg,
            next_id: AtomicU64::new(1),
            search: search::SearchCache::default(),
            vector_cache: vectors::VectorCache::default(),
            ai: ai::AiState::default(),
            sleeper: None,
        })
    }

    /// Reloads IAM from the store (in a cluster, other nodes change it too).
    pub fn reload_iam(&self) -> Result<(), S3Error> {
        let _w = self
            .iam_write
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut dir = fs_iam::Directory::new(self.iam_root.clone());
        dir.load(self.store.iam_all()?);
        *self
            .iam
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(dir);
        Ok(())
    }

    /// Records an OpenTelemetry span for each request `sampler` picks.
    pub fn with_tracing(
        mut self,
        sink: Arc<dyn crate::otel::SpanSink>,
        sampler: crate::otel::Sampler,
    ) -> Self {
        self.spans = Some((sink, sampler));
        self
    }

    /// Lets search queries wait for their `minSeq` with `sleep`.
    pub fn with_sleeper(mut self, sleep: search::Sleeper) -> Self {
        self.sleeper = Some(sleep);
        self
    }

    /// Sends an audit record for every request to `sink`.
    pub fn with_audit(mut self, sink: Arc<dyn crate::metrics::AuditSink>) -> Self {
        self.audit = Some(sink);
        self
    }

    /// Exposes cluster operations on the admin API (`cluster/...`).
    pub fn with_cluster(mut self, cluster: Arc<dyn ClusterAdmin>) -> Self {
        self.cluster = Some(cluster);
        self
    }

    /// Exposes node operations on the admin API (`server/...`, root only).
    pub fn with_server_ops(mut self, ops: Arc<dyn ClusterAdmin>) -> Self {
        self.server_ops = Some(ops);
        self
    }

    /// The region requests are signed for.
    pub fn region(&self) -> &str {
        &self.cfg.region
    }

    /// The service's metrics.
    pub fn metrics(&self) -> Arc<crate::metrics::Metrics> {
        self.metrics.clone()
    }

    /// The store behind the service.
    pub fn store(&self) -> &Arc<ObjectStore<D>> {
        &self.store
    }

    /// The bearer token Prometheus must send (derived from the root secret).
    pub fn prometheus_token(&self) -> String {
        let root = self.directory().root().clone();
        crate::encode::hex(&crate::auth::hmac(
            root.secret_key.as_bytes(),
            b"flashscribe-prometheus-v1",
        ))
    }

    /// Counts objects, versions and bytes per bucket for the usage metrics.
    /// The bytes a request is about to add (`x-amz-decoded-content-length`
    /// for aws-chunked bodies).
    fn incoming(headers: &HeaderMap) -> u64 {
        header(headers, "x-amz-decoded-content-length")
            .or_else(|| header(headers, "content-length"))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    /// Whether a single-request write of `key` is to be compressed.
    pub(crate) fn compress_for(
        &self,
        key: &str,
        opts: &PutOptions,
        encrypted: bool,
        size_hint: u64,
    ) -> bool {
        let Some(c) = &self.cfg.compression else {
            return false;
        };
        // Small objects stay as sent: they are stored inline, and the block
        // index would cost more than compression saves.
        if size_hint > 0 && size_hint < 4096 {
            return false;
        }
        let ct = opts
            .content_type
            .as_deref()
            .unwrap_or("binary/octet-stream");
        let ce = opts
            .headers
            .iter()
            .find(|(k, _)| k == "content-encoding")
            .map(|(_, v)| v.as_str());
        c.wants(key, ct, ce, encrypted)
    }

    /// Refuses a write that would take `bucket` past its hard quota.
    pub(crate) fn check_quota(
        &self,
        b: &fs_store::BucketRecord,
        bucket: &str,
        incoming: u64,
    ) -> Result<(), S3Error> {
        let Some(limit) = b
            .config("quota")
            .and_then(|q| serde_json::from_str::<serde_json::Value>(q).ok())
            .and_then(|v| v["quota"].as_u64())
            .filter(|q| *q > 0)
        else {
            return Ok(());
        };
        if self.metrics.quota_usage(bucket) + incoming > limit {
            return Err(S3Error::quota_exceeded());
        }
        Ok(())
    }

    pub fn scan_usage(&self) -> Result<(), S3Error> {
        let mut usage = std::collections::BTreeMap::new();
        for (bucket, _) in self.store.list_buckets()? {
            let mut u = crate::metrics::BucketUsage::default();
            let mut marker: Option<(String, String)> = None;
            loop {
                let page = self.store.list_versions(
                    &bucket,
                    &VersionQuery {
                        key_marker: marker.as_ref().map(|m| m.0.clone()),
                        version_id_marker: marker.as_ref().map(|m| m.1.clone()),
                        max_keys: 1000,
                        ..VersionQuery::default()
                    },
                )?;
                for e in &page.entries {
                    if let VersionEntry::Version(k, r, latest) = e {
                        marker = Some((k.clone(), r.version_label().to_string()));
                        u.versions += 1;
                        u.bytes += compress::logical_size(r);
                        if *latest && !r.delete_marker {
                            u.objects += 1;
                        }
                    }
                }
                if !page.is_truncated {
                    break;
                }
            }
            usage.insert(bucket, u);
        }
        self.metrics.set_usage(usage);
        Ok(())
    }

    fn gauges(&self) -> crate::metrics::Gauges {
        let layout = self.store.layout();
        let online = self.store.online_drives().len();
        let total = layout.k + layout.m;
        crate::metrics::Gauges {
            drives_total: total,
            drives_online: online,
            meta_in_sync: self.store.meta_in_sync(),
            meta_replicas: total.min(3),
            healthy: self.ready(),
            buckets: self.store.list_buckets().map(|b| b.len()).unwrap_or(0),
            data_shards: layout.k,
            parity_shards: layout.m,
        }
    }

    /// Whether the server can take writes (metadata and data quorum).
    fn ready(&self) -> bool {
        !self.store.is_poisoned()
            && self.store.writable()
            && (self.store.is_shared()
                || self.store.meta_in_sync() * 2 > self.store.layout().n().min(3))
    }

    /// Ensures each key pair exists as a user with the given policies
    /// (bootstrap users from configuration). Existing users are updated.
    pub fn bootstrap_users(&self, creds: &Credentials, policies: &[&str]) -> Result<(), S3Error> {
        for (ak, sk) in creds.pairs() {
            let user = fs_iam::User {
                access_key: ak.to_string(),
                secret_key: sk.to_string(),
                status: fs_iam::Status::Enabled,
                policies: policies.iter().map(|p| (*p).to_string()).collect(),
                canonical_id: canonical_id_for(ak),
                display_name: ak.to_string(),
                email: String::new(),
            };
            self.iam_change(|d| Ok(vec![d.add_user(user)?]))?;
        }
        Ok(())
    }

    /// Handles one request. Never fails: errors become S3 error responses.
    pub async fn handle(&self, req: Request<Incoming>) -> Resp {
        let (parts, body) = req.into_parts();
        self.handle_parts(parts, Raw::Hyper(body)).await
    }

    /// Handles a request whose body is given as a [`Raw`] source.
    pub async fn handle_parts(&self, parts: http::request::Parts, body: Raw) -> Resp {
        let started = self.clock.now();
        self.metrics.begin();
        let rx: u64 = header(&parts.headers, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let user_agent = header(&parts.headers, "user-agent")
            .unwrap_or("")
            .to_string();
        let remote = parts
            .extensions
            .get::<std::net::SocketAddr>()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let info = std::sync::Mutex::new(ReqInfo::default());
        let method = parts.method.clone();
        let id = format!("{:016X}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let is_head = parts.method == Method::HEAD;
        let resource = parts.uri.path().to_string();
        // An actual (non-preflight) cross-origin request gets CORS headers,
        // error responses included.
        let cors_req = (parts.headers.contains_key("origin") && parts.method != Method::OPTIONS)
            .then(|| (parts.method.to_string(), parts.headers.clone()));
        let replica_write = replicate::is_replica(&parts.headers);
        let query = parts.uri.query().unwrap_or("").to_string();
        // OpenTelemetry: join the caller's trace, or start one.
        let span = self.spans.as_ref().and_then(|(_, sampler)| {
            let parent =
                header(&parts.headers, "traceparent").and_then(crate::otel::parse_traceparent);
            let trace_id = parent.map_or_else(
                || {
                    let mut t = [0u8; 16];
                    t[..8].copy_from_slice(&self.entropy.next_u64().to_be_bytes());
                    t[8..].copy_from_slice(&self.entropy.next_u64().to_be_bytes());
                    t
                },
                |p| p.trace_id,
            );
            sampler.sample(parent.as_ref(), &trace_id).then(|| {
                (
                    trace_id,
                    parent.map(|p| p.parent_id),
                    u64::try_from(self.clock.wall_unix_nanos()).unwrap_or(u64::MAX),
                    header(&parts.headers, "host").unwrap_or("").to_string(),
                )
            })
        });
        let mut error_code = "";
        let mut resp = match self.route(parts, body, &info).await {
            Ok(r) => r,
            Err(e) => {
                error_code = e.code;
                let mut x = Xml::bare("Error");
                x.elem("Code", e.code)
                    .elem("Message", &e.message)
                    .elem("Resource", &resource)
                    .elem("RequestId", &id);
                let mut r = full(e.status, Some("application/xml"), x.finish("Error"));
                for (n, v) in &e.headers {
                    r.headers_mut().insert(*n, hv(v));
                }
                if is_head {
                    *r.body_mut() = S3Body::Full(None);
                }
                r
            }
        };
        if let Some((method, headers)) = cors_req
            && let Some(path) = percent_decode(&resource)
        {
            let (bucket, _) = self.split_target(&headers, &path);
            if !bucket.is_empty()
                && let Some(c) = self.cors_headers(&bucket, &method, &headers)
            {
                resp.headers_mut().extend(c);
            }
        }
        let h = resp.headers_mut();
        h.insert("x-amz-request-id", hv(&id));
        h.insert("x-amz-id-2", hv(&id));
        h.insert("server", HeaderValue::from_static("Flashscribe"));
        // A write's sequence point: a search with this `minSeq` waits until
        // the index holds every change marked up to it (read your writes).
        if matches!(method, Method::PUT | Method::POST | Method::DELETE)
            && resp.status().is_success()
        {
            let seq = self.now_ms().to_string();
            resp.headers_mut().insert("x-flashscribe-seq", hv(&seq));
        }
        if is_head {
            *resp.body_mut() = S3Body::Full(None);
        }
        let info = info
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seconds = self.clock.now().saturating_sub(started).as_secs_f64();
        let status = resp.status().as_u16();
        let tx: u64 = if is_head {
            0
        } else {
            header(resp.headers(), "content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        let api = if info.api.is_empty() {
            "unknown"
        } else {
            info.api.as_str()
        };
        self.metrics.finish(api, status, rx, tx, seconds);
        if !info.internal && !info.mpu_step {
            self.after_request(
                &method,
                api,
                &info.bucket,
                &info.object,
                info.copy,
                status,
                resp.headers(),
                (&info.access_key, &remote, &user_agent, &id),
            );
            // A replica from another site is not replicated again (that
            // would loop between two buckets replicating to each other).
            if !replica_write {
                self.replicate_after(
                    &method,
                    api,
                    &info.bucket,
                    &info.object,
                    status,
                    resp.headers(),
                )
                .await;
                self.site_after(&method, &info.bucket, &info.object, status);
            }
        }
        // Health and metrics probes get no span (orchestrators send them
        // every few seconds).
        if let (Some((sink, _)), Some((trace_id, parent, start, host)), false) =
            (&self.spans, span, info.internal)
        {
            use crate::otel::Attr;
            let mut span_id = self.entropy.next_u64().to_be_bytes();
            if span_id == [0; 8] {
                span_id[7] = 1;
            }
            let s = |k: &str, v: &str| (k.to_string(), Attr::Str(v.to_string()));
            let mut attributes = vec![
                s("http.request.method", method.as_str()),
                s("url.path", &resource),
                (
                    "http.response.status_code".to_string(),
                    Attr::Int(i64::from(status)),
                ),
                s("rpc.system", "s3"),
                s("rpc.method", api),
                s("client.address", &remote),
                s("server.address", &host),
                s("flashscribe.node", &self.cfg.node),
                s("flashscribe.request_id", &id),
            ];
            if !query.is_empty() {
                attributes.push(s("url.query", &query));
            }
            if !user_agent.is_empty() {
                attributes.push(s("user_agent.original", &user_agent));
            }
            if !info.bucket.is_empty() {
                attributes.push(s("aws.s3.bucket", &info.bucket));
            }
            if !info.object.is_empty() {
                attributes.push(s("aws.s3.key", &info.object));
            }
            if !error_code.is_empty() {
                attributes.push(s("error.type", error_code));
            }
            if rx > 0 {
                attributes.push(("http.request.body.size".into(), Attr::Int(rx as i64)));
            }
            if tx > 0 {
                attributes.push(("http.response.body.size".into(), Attr::Int(tx as i64)));
            }
            sink.record(crate::otel::SpanData {
                trace_id,
                span_id,
                parent_span_id: parent,
                name: if api == "unknown" {
                    method.to_string()
                } else {
                    format!("s3.{api}")
                },
                start_unix_nanos: start,
                end_unix_nanos: start + (seconds * 1e9) as u64,
                attributes,
                // A server span is an error only for server errors.
                error: (status >= 500).then(|| error_code.to_string()),
            });
        }
        if self.traces.receiver_count() > 0 {
            let _ = self.traces.send(Arc::new(crate::trace::TraceEntry {
                time: crate::time::iso8601(
                    u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(0),
                ),
                node: self.cfg.node.clone(),
                request_id: id.clone(),
                api: api.to_string(),
                method: method.to_string(),
                path: resource,
                query,
                bucket: info.bucket.clone(),
                object: info.object.clone(),
                status,
                error: error_code.to_string(),
                rx,
                tx,
                duration_ms: seconds * 1000.0,
                access_key: info.access_key.clone(),
                remote: remote.clone(),
                user_agent: user_agent.clone(),
                internal: info.internal,
            }));
        }
        if let Some(sink) = &self.audit
            && !info.internal
        {
            sink.record(crate::metrics::AuditEntry {
                time: crate::time::iso8601(
                    u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(0),
                ),
                api: api.to_string(),
                bucket: info.bucket,
                object: info.object,
                status,
                rx,
                tx,
                seconds,
                request_id: id,
                access_key: info.access_key,
                remote_host: remote,
                user_agent,
            });
        }
        resp
    }

    fn now_secs(&self) -> u64 {
        u64::try_from(self.clock.wall_unix_nanos() / 1_000_000_000).unwrap_or(u64::MAX)
    }

    fn host_bucket(&self, headers: &HeaderMap) -> Option<String> {
        let (domain, host) = (self.cfg.domain.as_ref()?, header(headers, "host")?);
        let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
        host.strip_suffix(&format!(".{domain}")).map(str::to_string)
    }

    fn split_target(&self, headers: &HeaderMap, path: &str) -> (String, String) {
        if let Some(bucket) = self.host_bucket(headers) {
            return (bucket, path.trim_start_matches('/').to_string());
        }
        let p = path.strip_prefix('/').unwrap_or(path);
        match p.split_once('/') {
            Some((b, k)) => (b.to_string(), k.to_string()),
            None => (p.to_string(), String::new()),
        }
    }

    async fn route(
        &self,
        mut parts: http::request::Parts,
        body: Raw,
        info: &std::sync::Mutex<ReqInfo>,
    ) -> Result<Resp, S3Error> {
        let set = |f: &dyn Fn(&mut ReqInfo)| {
            f(&mut info
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner));
        };
        let raw_path = parts.uri.path();
        if let Some(which) = raw_path
            .strip_prefix("/health/")
            .or_else(|| raw_path.strip_prefix("/minio/health/"))
        {
            set(&|i| {
                i.api = "health".into();
                i.internal = true;
            });
            let ok = match which {
                "live" => !self.store.is_poisoned(),
                _ => self.ready(),
            };
            return Ok(if ok {
                full(200, Some("text/plain"), "ok\n")
            } else {
                full(503, Some("text/plain"), "not ready\n")
            });
        }
        // Customer keys over plain HTTP are refused before anything else.
        let sse_c = parts
            .headers
            .keys()
            .any(|k| k.as_str().contains("server-side-encryption-customer-"));
        if sse_c {
            self.check_secure(Some(&()))?;
        }
        if raw_path.starts_with("/minio/v2/metrics/")
            || raw_path == "/flashscribe/metrics"
            || raw_path == "/minio/metrics/v3"
        {
            set(&|i| {
                i.api = "metrics".into();
                i.internal = true;
            });
            if !self.cfg.prometheus_public {
                let want = format!("Bearer {}", self.prometheus_token());
                if header(&parts.headers, "authorization") != Some(want.as_str()) {
                    return Err(S3Error::access_denied().with_message(
                        "Prometheus scrapes need the bearer token from `fsc admin prometheus generate`",
                    ));
                }
            }
            let text = self.metrics.render(&self.gauges());
            return Ok(full(200, Some("text/plain; version=0.0.4"), text));
        }
        // The web console's static assets (it signs its own API requests).
        if parts.method == Method::GET || parts.method == Method::HEAD {
            if let Some(rest) = raw_path.strip_prefix(console::PREFIX)
                && let Some(r) = console::asset(rest)
            {
                set(&|i| {
                    i.api = "console".into();
                    i.internal = true;
                });
                return Ok(r);
            }
            if raw_path == "/flashscribe/console" {
                return Ok(console::redirect());
            }
            // A browser opening the endpoint lands on the console.
            if raw_path == "/"
                && parts.uri.query().is_none()
                && !parts.headers.contains_key("authorization")
                && header(&parts.headers, "accept").is_some_and(|a| a.contains("text/html"))
            {
                return Ok(console::redirect());
            }
        }
        let path = percent_decode(raw_path)
            .ok_or_else(|| S3Error::invalid_argument("Invalid percent-encoding in path"))?;
        let host_bucket = self.host_bucket(&parts.headers);
        if parts.method == Method::OPTIONS {
            // CORS preflight requests are never signed.
            let (bucket, _) = self.split_target(&parts.headers, &path);
            if bucket.is_empty() {
                return Err(S3Error::method_not_allowed());
            }
            return self.preflight(&bucket, &parts.headers);
        }
        // STS: `POST /` with a form body naming an `Action`.
        let mut body = body;
        if parts.method == Method::POST
            && path == "/"
            && host_bucket.is_none()
            && header(&parts.headers, "content-type")
                .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"))
        {
            let raw = body
                .read_all(sts::MAX_BODY)
                .await
                .map_err(|e| S3Error::invalid_request(e.to_string()))?;
            let mut params = parts.uri.query().and_then(query_pairs).unwrap_or_default();
            params.extend(sts::form_pairs(&raw).unwrap_or_default());
            if let Some((_, action)) = params.iter().find(|(k, _)| k == "Action")
                && sts::ACTIONS.contains(&action.as_str())
            {
                let api = format!("sts:{action}");
                set(&|i| i.api.clone_from(&api));
                return Ok(
                    match self
                        .sts(&parts, &path, host_bucket.as_deref(), &params, &raw)
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => sts::error_resp(&e, &crate::encode::hex(&self.random::<8>())),
                    },
                );
            }
            body = Raw::Bytes(Some(Bytes::from(raw)));
        }
        // MCP (agents): bearer credentials are checked here, SigV4 below.
        if raw_path == mcp::PATH {
            set(&|i| i.api = "mcp".into());
            if parts.method != Method::POST {
                return Ok(mcp::not_allowed());
            }
            if let Some(token) =
                header(&parts.headers, "authorization").and_then(|a| a.strip_prefix("Bearer "))
            {
                let token = token.to_string();
                return Ok(self.mcp_with_bearer(&parts, body, &token).await);
            }
        }
        if let Some(rest) = raw_path.strip_prefix(iceberg::PREFIX)
            && (rest.is_empty() || rest.starts_with('/'))
        {
            set(&|i| i.api = "iceberg".into());
            return Ok(self.iceberg(&parts, rest, body).await);
        }
        // Services other than S3 (s3vectors) sign the body's SHA-256
        // without sending it: compute it so the signature can be checked.
        if !parts.headers.contains_key("x-amz-content-sha256")
            && header(&parts.headers, "authorization")
                .is_some_and(|a| a.contains("/s3vectors/aws4_request"))
        {
            use sha2::{Digest, Sha256};
            let raw = body
                .read_all(vectors::MAX_BODY)
                .await
                .map_err(|e| S3Error::invalid_request(e.to_string()))?;
            let h = crate::encode::hex(&Sha256::digest(&raw));
            if let Ok(v) = http::HeaderValue::from_str(&h) {
                parts.headers.insert("x-amz-content-sha256", v);
            }
            body = Raw::Bytes(Some(Bytes::from(raw)));
        }
        let dir = self.directory();
        let auth = authenticate(
            &SignedRequest {
                method: parts.method.as_str(),
                path: &path,
                raw_query: parts.uri.query(),
                headers: &parts.headers,
                raw_path,
                host_bucket: host_bucket.as_deref(),
            },
            &DirSecrets {
                dir: &dir,
                now_ms: self.now_ms(),
            },
            self.now_secs(),
        )?;
        drop(dir);
        let q = Query(
            parts
                .uri
                .query()
                .map(query_pairs)
                .unwrap_or(Some(Vec::new()))
                .ok_or_else(|| S3Error::invalid_argument("Invalid query string"))?,
        );
        if raw_path == mcp::PATH {
            let ak = auth.access_key.clone();
            set(&|i| i.access_key.clone_from(&ak));
            return Ok(self.mcp(&parts, body, &auth).await);
        }
        if let Some(op) = raw_path.strip_prefix(admin::PREFIX) {
            let (name, ak) = (format!("admin:{op}"), auth.access_key.clone());
            set(&|i| {
                i.api.clone_from(&name);
                i.access_key.clone_from(&ak);
            });
            return self
                .admin(&parts.method, op, &q, &parts.headers, body, &auth)
                .await;
        }
        if vectors::is_vectors(&parts.method, &path, q.0.is_empty()) {
            let ak = auth.access_key.clone();
            let api = format!("s3vectors:{}", path.trim_start_matches('/'));
            set(&|i| {
                i.api.clone_from(&api);
                i.access_key.clone_from(&ak);
            });
            let caller = self.caller(&auth)?;
            let raw = self
                .collect(body, &parts.headers, &auth, vectors::MAX_BODY)
                .await?;
            let req: serde_json::Value = if raw.is_empty() {
                serde_json::json!({})
            } else {
                match serde_json::from_slice(&raw) {
                    Ok(v) => v,
                    Err(_) => serde_json::Value::Null,
                }
            };
            return Ok(self.vectors(&parts.method, &path, &q, &caller, &req).await);
        }
        if let Some(op) = raw_path.strip_prefix(agent::PREFIX) {
            let (ak, api) = (auth.access_key.clone(), format!("ai:{op}"));
            set(&|i| {
                i.api.clone_from(&api);
                i.access_key.clone_from(&ak);
            });
            if parts.method != Method::POST {
                return Err(S3Error::invalid_request("AI requests are POSTs"));
            }
            let raw = self.collect(body, &parts.headers, &auth, 1 << 20).await?;
            let req: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|_| S3Error::invalid_request("The request body is not valid JSON"))?;
            let out = self.agent_api(&parts, &auth, op, &req).await?;
            return Ok(admin::json_resp(200, &out));
        }
        if let Some(op) = raw_path.strip_prefix(graph::PREFIX) {
            let (ak, api) = (auth.access_key.clone(), format!("graph:{op}"));
            set(&|i| {
                i.api.clone_from(&api);
                i.access_key.clone_from(&ak);
            });
            if parts.method != Method::POST {
                return Err(S3Error::invalid_request("graph requests are POSTs"));
            }
            let caller = self.caller(&auth)?;
            let raw = self.collect(body, &parts.headers, &auth, 1 << 20).await?;
            let req: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|_| S3Error::invalid_request("The request body is not valid JSON"))?;
            let out = self
                .graph_query(&caller, &auth.access_key, op, &req)
                .await?;
            return Ok(admin::json_resp(200, &out));
        }
        if let Some(op) = raw_path.strip_prefix(search::PREFIX) {
            let ak = auth.access_key.clone();
            set(&|i| {
                i.api = "search:query".into();
                i.access_key.clone_from(&ak);
            });
            if op != "query" || parts.method != Method::POST {
                return Err(S3Error::invalid_request(format!(
                    "unknown search operation {op}"
                )));
            }
            let caller = self.caller(&auth)?;
            let raw = self.collect(body, &parts.headers, &auth, 1 << 20).await?;
            let req: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|_| S3Error::invalid_request("The request body is not valid JSON"))?;
            let out = self.search_query(&caller, &auth.access_key, &req).await?;
            return Ok(admin::json_resp(200, &out));
        }
        self.s3_op(&parts, &path, q, body, &auth, info).await
    }

    /// An S3 request after authentication (also the MCP tools' path to the
    /// same checks and handlers).
    async fn s3_op(
        &self,
        parts: &http::request::Parts,
        path: &str,
        q: Query,
        body: Raw,
        auth: &AuthContext,
        info: &std::sync::Mutex<ReqInfo>,
    ) -> Result<Resp, S3Error> {
        let set = |f: &dyn Fn(&mut ReqInfo)| {
            f(&mut info
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner));
        };
        let (bucket, key) = self.split_target(&parts.headers, path);
        let m = &parts.method;
        {
            let op = authz::op_for(m, &bucket, &key, &q, &parts.headers);
            let api = op.action.trim_start_matches("s3:").to_ascii_lowercase();
            let (b, k, ak) = (bucket.clone(), key.clone(), auth.access_key.clone());
            let copy = parts.headers.contains_key("x-amz-copy-source");
            let mpu_step = q.has("uploads") || q.has("partNumber");
            set(&|i| {
                i.copy = copy;
                i.mpu_step = mpu_step;
                i.api.clone_from(&api);
                i.bucket.clone_from(&b);
                i.object.clone_from(&k);
                i.access_key.clone_from(&ak);
            });
        }
        let caller = self.caller(auth)?;
        let peer = parts
            .extensions
            .get::<std::net::SocketAddr>()
            .map(std::net::SocketAddr::ip);
        if *m == Method::POST
            && key.is_empty()
            && !bucket.is_empty()
            && !q.has("delete")
            && header(&parts.headers, "content-type")
                .is_some_and(|c| c.to_ascii_lowercase().starts_with("multipart/form-data"))
        {
            return self.post_object(&bucket, &parts.headers, body, peer).await;
        }
        self.check_request(&caller, m, &bucket, &key, &q, &parts.headers, peer)?;
        if *m == Method::GET && key.is_empty() && q.has("events") {
            return self.listen(&bucket, &q);
        }
        if bucket.is_empty() {
            return if *m == Method::GET {
                self.list_buckets(&q, &caller)
            } else {
                Err(S3Error::method_not_allowed())
            };
        }
        if key.is_empty() {
            if q.has("acl") {
                q.only(&["acl"])?;
                return self
                    .bucket_acl_op(m, &bucket, &parts.headers, body, auth)
                    .await;
            }
            if q.has("object-lock") {
                q.only(&["object-lock"])?;
                return self
                    .bucket_lock_op(m, &bucket, &parts.headers, body, auth)
                    .await;
            }
            if q.has("policy") || q.has("policyStatus") {
                let status = q.has("policyStatus");
                q.only(&["policy", "policyStatus"])?;
                return self
                    .bucket_policy_op(m, &bucket, status, &parts.headers, body, auth)
                    .await;
            }
            if let Some(name) = subres::BUCKET_SUBRESOURCES.iter().find(|s| q.has(s)) {
                q.only(&[name])?;
                return self
                    .bucket_config(name, m, &bucket, &parts.headers, body, auth)
                    .await;
            }
            return match *m {
                Method::GET if q.has("location") => {
                    q.only(&["location"])?;
                    let rec = self.store.head_bucket(&bucket)?;
                    let loc = if rec.location.is_empty() && self.cfg.region != "us-east-1" {
                        self.cfg.region.clone()
                    } else {
                        rec.location
                    };
                    Ok(xml_resp(format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{}</LocationConstraint>",
                        crate::xml::escape(&loc)
                    )))
                }
                Method::GET if q.has("versioning") => {
                    q.only(&["versioning"])?;
                    let b = self.store.head_bucket(&bucket)?;
                    let mut x = Xml::root("VersioningConfiguration");
                    match b.versioning {
                        Versioning::Unversioned => {}
                        Versioning::Enabled => {
                            x.elem("Status", "Enabled");
                        }
                        Versioning::Suspended => {
                            x.elem("Status", "Suspended");
                        }
                    }
                    Ok(xml_resp(x.finish("VersioningConfiguration")))
                }
                Method::PUT if q.has("versioning") => {
                    q.only(&["versioning"])?;
                    let doc = self.collect(body, &parts.headers, auth, 64 * 1024).await?;
                    let doc = String::from_utf8(doc).map_err(|_| S3Error::malformed_xml())?;
                    let status = crate::xml::element_text(&doc, "Status")
                        .ok_or_else(S3Error::malformed_xml)?;
                    let state = match status.as_deref() {
                        Some("Enabled") => Versioning::Enabled,
                        Some("Suspended") => Versioning::Suspended,
                        _ => return Err(S3Error::malformed_xml()),
                    };
                    if crate::xml::element_text(&doc, "MfaDelete")
                        .flatten()
                        .is_some_and(|m| m == "Enabled")
                    {
                        return Err(S3Error::unsupported("MFA delete"));
                    }
                    self.site_allows_versioning(state)?;
                    self.store.set_versioning(&bucket, state)?;
                    Ok(empty(200))
                }
                Method::GET if q.has("versions") => {
                    q.only(&["versions"])?;
                    self.list_versions(&bucket, &q)
                }
                Method::GET if q.has("uploads") => {
                    q.only(&["uploads"])?;
                    self.list_uploads(&bucket, &q)
                }
                Method::GET => {
                    q.only(&[])?;
                    if q.get("list-type") == Some("2") {
                        self.list_v2(&bucket, &q).await
                    } else {
                        self.list_v1(&bucket, &q).await
                    }
                }
                Method::PUT => {
                    q.only(&[])?;
                    let object_lock = header(&parts.headers, "x-amz-bucket-object-lock-enabled")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                    let ownership = match header(&parts.headers, "x-amz-object-ownership") {
                        None => None,
                        Some(
                            o @ ("BucketOwnerEnforced" | "BucketOwnerPreferred" | "ObjectWriter"),
                        ) => Some(subres::ownership_doc(o)),
                        Some(_) => {
                            return Err(S3Error::invalid_argument(
                                "Invalid x-amz-object-ownership header",
                            ));
                        }
                    };
                    let cfg = self.collect(body, &parts.headers, auth, 64 * 1024).await?;
                    let cfg = String::from_utf8(cfg).map_err(|_| S3Error::malformed_xml())?;
                    let location = if cfg.trim().is_empty() {
                        String::new()
                    } else {
                        crate::xml::element_text(&cfg, "LocationConstraint")
                            .ok_or_else(S3Error::malformed_xml)?
                            .unwrap_or_default()
                    };
                    let acl = self.new_bucket_acl(&caller, &parts.headers)?;
                    let mut configs = vec![("acl".to_string(), acl.to_json())];
                    if let Some(o) = ownership {
                        if o.contains("BucketOwnerEnforced") && acl.grants.len() > 1 {
                            return Err(S3Error::invalid_bucket_acl_with_ownership());
                        }
                        configs.push(("ownershipControls".to_string(), o));
                    }
                    match self
                        .store
                        .create_bucket_with(&bucket, &location, object_lock, configs)
                    {
                        Err(fs_store::StoreError::BucketExists) => {
                            let existing = self.store.head_bucket(&bucket)?;
                            let owner = self.bucket_acl(&existing).owner_id;
                            // Another owner, or the owner asking for a different
                            // ACL: a conflict (as on RGW).
                            if caller.canonical_id() != Some(owner.as_str())
                                || self.bucket_acl(&existing) != acl
                            {
                                return Err(S3Error::bucket_already_exists());
                            }
                            // The owner re-creating it unchanged: AWS answers 200
                            // in us-east-1 (and leaves the bucket as it is), 409
                            // BucketAlreadyOwnedByYou in every other region. A
                            // request that would change it (object lock, another
                            // region) is still a conflict. Clients written for
                            // MinIO's 409 treat "already yours" as success, so
                            // they are unaffected; `fsc mb` and the SFTP/FTP
                            // bridge check for the bucket first, as `mc mb` does.
                            let region = |l: &str| {
                                if l.is_empty() {
                                    self.cfg.region.clone()
                                } else {
                                    l.to_string()
                                }
                            };
                            let same_region = region(&location) == region(&existing.location);
                            if self.cfg.region == "us-east-1"
                                && same_region
                                && (!object_lock || existing.object_lock)
                            {
                                let mut r = empty(200);
                                r.headers_mut()
                                    .insert("location", hv(&format!("/{bucket}")));
                                return Ok(r);
                            }
                            return Err(S3Error::bucket_exists());
                        }
                        r => r?,
                    }
                    let mut r = empty(200);
                    r.headers_mut()
                        .insert("location", hv(&format!("/{bucket}")));
                    Ok(r)
                }
                Method::HEAD => {
                    q.only(&[])?;
                    self.store.head_bucket(&bucket)?;
                    let mut r = empty(200);
                    r.headers_mut()
                        .insert("x-amz-bucket-region", hv(&self.cfg.region));
                    Ok(r)
                }
                Method::DELETE => {
                    q.only(&[])?;
                    self.store.delete_bucket(&bucket).await?;
                    Ok(empty(204))
                }
                Method::POST if q.has("delete") => {
                    q.only(&["delete"])?;
                    self.delete_objects(&bucket, body, &parts.headers, auth)
                        .await
                }
                _ => {
                    q.only(&[])?;
                    Err(S3Error::method_not_allowed())
                }
            };
        }
        if q.has("acl") {
            q.only(&["acl"])?;
            return self
                .object_acl_op(m, &bucket, &key, &q, &parts.headers, body, auth)
                .await;
        }
        if q.has("retention") {
            q.only(&["retention"])?;
            return self
                .retention_op(m, &bucket, &key, &q, &parts.headers, body, auth)
                .await;
        }
        if q.has("legal-hold") {
            q.only(&["legal-hold"])?;
            return self
                .legal_hold_op(m, &bucket, &key, &q, &parts.headers, body, auth)
                .await;
        }
        if q.has("tagging") {
            q.only(&["tagging"])?;
            return self
                .object_tagging(m, &bucket, &key, &q, &parts.headers, body, auth)
                .await;
        }
        match *m {
            Method::GET if q.has("attributes") => {
                q.only(&["attributes"])?;
                self.get_object_attributes(&bucket, &key, &q, &parts.headers)
            }
            Method::GET if q.has("uploadId") => {
                q.only(&["uploadId"])?;
                self.list_parts(&bucket, &key, &q)
            }
            Method::GET if q.has("torrent") => {
                q.only(&["torrent"])?;
                self.get_object_torrent(&bucket, &key, &q, &parts.headers)
                    .await
            }
            Method::GET if q.has("lambdaArn") => {
                q.only(&[])?;
                self.lambda_get(&bucket, &key, &q, &parts.headers, &auth.access_key)
                    .await
            }
            Method::GET | Method::HEAD => {
                q.only(&["partNumber"])?;
                self.get_object(&bucket, &key, &q, &parts.headers, *m == Method::HEAD)
                    .await
            }
            Method::PUT if q.has("partNumber") || q.has("uploadId") => {
                q.only(&["partNumber", "uploadId"])?;
                if parts.headers.contains_key("x-amz-copy-source") {
                    self.upload_part_copy(&bucket, &key, &q, &parts.headers, body, auth)
                        .await
                } else {
                    self.upload_part(&bucket, &key, &q, &parts.headers, body, auth)
                        .await
                }
            }
            Method::PUT => {
                q.only(replica_query(&parts.headers))?;
                if parts.headers.contains_key("x-amz-copy-source") {
                    self.copy_object(&bucket, &key, &parts.headers, body, auth)
                        .await
                } else {
                    self.put_object(&bucket, &key, &parts.headers, body, auth)
                        .await
                }
            }
            Method::POST if q.has("restore") => {
                q.only(&["restore", "versionId"])?;
                self.restore_object(&bucket, &key, &q, &parts.headers, body, auth)
                    .await
            }
            Method::POST if q.has("select") => {
                q.only(&["select"])?;
                self.select_object(&bucket, &key, &q, &parts.headers, body, auth)
                    .await
            }
            Method::POST if q.has("uploads") => {
                q.only(if replica_query(&parts.headers).is_empty() {
                    &["uploads"][..]
                } else {
                    &["uploads", "versionId"][..]
                })?;
                self.create_multipart(&bucket, &key, &parts.headers, body, auth)
                    .await
            }
            Method::POST if q.has("uploadId") => {
                q.only(if replica_query(&parts.headers).is_empty() {
                    &["uploadId"][..]
                } else {
                    &["uploadId", "versionId"][..]
                })?;
                self.complete_multipart(&bucket, &key, &q, &parts.headers, body, auth)
                    .await
            }
            Method::DELETE if q.has("uploadId") => {
                q.only(&["uploadId"])?;
                let id = q.get("uploadId").unwrap_or_default();
                self.store.abort_multipart(&bucket, &key, id).await?;
                Ok(empty(204))
            }
            Method::DELETE
                if replicate::is_replica(&parts.headers)
                    && header(&parts.headers, crate::replication::headers::DELETE_MARKER)
                        .is_some_and(|v| v.eq_ignore_ascii_case("true")) =>
            {
                // A delete marker replicated from another site (its id in
                // `versionId`, as MinIO sends it, or in the replica header).
                q.only(&["versionId"])?;
                let mut r = replicate::replica_of(&parts.headers).unwrap_or_default();
                if let Some(v) = q.get("versionId").filter(|v| !v.is_empty() && *v != "null") {
                    r.version_id = canonical_version_id(v);
                }
                let rec = self
                    .store
                    .put_replica_marker(&bucket, &key, &r.version_id, r.mtime_ms)
                    .await?;
                let mut resp = empty(204);
                resp.headers_mut()
                    .insert("x-amz-version-id", hv(rec.version_label()));
                resp.headers_mut()
                    .insert("x-amz-delete-marker", HeaderValue::from_static("true"));
                Ok(resp)
            }
            Method::DELETE => {
                q.only(&[])?;
                let vid = version_param(&q)?;
                let bypass = header(&parts.headers, "x-amz-bypass-governance-retention")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                if let Some(v) = vid.as_deref().filter(|v| *v != "null")
                    && replicate::is_replica(&parts.headers)
                {
                    // A removal replicated from another site: also when the
                    // version has not arrived yet (it must not, later).
                    self.store.note_removed(&bucket, &key, v)?;
                }
                let out = self
                    .store
                    .delete_version(&bucket, &key, vid.as_deref(), bypass)
                    .await?;
                let mut r = empty(204);
                if let Some(v) = &out.version_id {
                    r.headers_mut().insert("x-amz-version-id", hv(v));
                }
                if out.delete_marker {
                    r.headers_mut()
                        .insert("x-amz-delete-marker", HeaderValue::from_static("true"));
                }
                Ok(r)
            }
            _ => {
                q.only(&[])?;
                Err(S3Error::method_not_allowed())
            }
        }
    }

    /// Reads and verifies a small request body.
    async fn collect(
        &self,
        body: Raw,
        headers: &HeaderMap,
        auth: &AuthContext,
        limit: usize,
    ) -> Result<Vec<u8>, S3Error> {
        use fs_store::BodySource;
        let mut b = RequestBody::new(body, headers, &auth.payload, &auth.signer)?;
        let mut out = Vec::new();
        loop {
            match b.next_chunk().await {
                Ok(Some(c)) => {
                    out.extend_from_slice(&c);
                    if out.len() > limit {
                        return Err(S3Error::invalid_request("Request body too large"));
                    }
                }
                Ok(None) => return Ok(out),
                Err(e) => return Err(fs_store::StoreError::Body(e).into()),
            }
        }
    }

    fn owner(x: &mut Xml, tag: &str, owner: &(String, String)) {
        x.open(tag)
            .elem("ID", &owner.0)
            .elem("DisplayName", &owner.1)
            .close(tag);
    }

    /// The bucket owner's `(id, display name)`.
    fn bucket_owner(&self, bucket: &str) -> Result<(String, String), S3Error> {
        let acl = self.bucket_acl(&self.store.head_bucket(bucket)?);
        Ok((acl.owner_id, acl.owner_name))
    }

    /// An object's (or upload's) owner, from its recorded ACL.
    fn owner_from_sys(
        sys: &[(String, String)],
        bucket_owner: &(String, String),
    ) -> (String, String) {
        sys.iter()
            .find(|(k, _)| k == "acl")
            .and_then(|(_, v)| fs_iam::Acl::from_json(v))
            .map_or_else(|| bucket_owner.clone(), |a| (a.owner_id, a.owner_name))
    }

    fn list_buckets(&self, q: &Query, caller: &Caller) -> Result<Resp, S3Error> {
        let max = match q.get("max-buckets") {
            None => usize::MAX,
            Some(v) => v
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=10_000).contains(n))
                .ok_or_else(|| {
                    S3Error::invalid_argument("max-buckets must be between 1 and 10000")
                })?,
        };
        let prefix = q.get("prefix").unwrap_or("");
        let after = match q.get("continuation-token") {
            None => None,
            Some(t) => Some(
                B64URL
                    .decode(t)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or_else(|| {
                        S3Error::invalid_argument("The continuation token provided is incorrect")
                    })?,
            ),
        };
        let all: Vec<_> = self
            .store
            .list_buckets()?
            .into_iter()
            .filter(|(n, _)| n.starts_with(prefix) && after.as_ref().is_none_or(|a| n > a))
            .filter(|(n, _)| !search::is_system_bucket(n))
            .filter(|(n, r)| self.lists_bucket(caller, n, r))
            .collect();
        let truncated = all.len() > max;
        let page = &all[..all.len().min(max)];
        let mut x = Xml::root("ListAllMyBucketsResult");
        x.open("Owner")
            .elem("ID", caller.canonical_id().unwrap_or(&self.cfg.owner_id))
            .elem("DisplayName", caller.display_name())
            .close("Owner");
        x.open("Buckets");
        for (name, rec) in page {
            x.open("Bucket")
                .elem("Name", name)
                .elem("CreationDate", iso8601(rec.created_ms))
                .close("Bucket");
        }
        x.close("Buckets");
        if truncated {
            x.opt(
                "ContinuationToken",
                page.last().map(|(n, _)| B64URL.encode(n)),
            );
        }
        x.opt("Prefix", q.get("prefix"));
        Ok(xml_resp(x.finish("ListAllMyBucketsResult")))
    }

    fn list_params(q: &Query) -> Result<(String, Option<String>, usize, bool), S3Error> {
        let max = match q.get("max-keys") {
            None => 1000,
            Some(v) => v.parse::<i64>().ok().filter(|n| *n >= 0).ok_or_else(|| {
                S3Error::invalid_argument(
                    "Provided max-keys not an integer or within integer range",
                )
            })?,
        };
        let url = match q.get("encoding-type") {
            None => false,
            Some(v) if v.eq_ignore_ascii_case("url") => true,
            Some(_) => {
                return Err(S3Error::invalid_argument(
                    "Invalid Encoding Method specified in Request",
                ));
            }
        };
        let delimiter = q
            .get("delimiter")
            .filter(|d| !d.is_empty())
            .map(str::to_string);
        Ok((
            q.get("prefix").unwrap_or("").to_string(),
            delimiter,
            usize::try_from(max.min(1000)).unwrap_or(1000),
            url,
        ))
    }

    /// A name in a listing, URL-encoded when the client asked for
    /// `encoding-type=url` (`/` stays; a space is `%20`, as s3-tests expect,
    /// where MinIO sends `+`).
    fn enc(url: bool, s: &str) -> String {
        if url {
            uri_encode(s, false)
        } else {
            s.to_string()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn contents(
        &self,
        x: &mut Xml,
        tag: &str,
        key: &str,
        r: &ObjectRecord,
        url: bool,
        owner: Option<&(String, String)>,
        version: bool,
    ) {
        x.open(tag).elem("Key", Self::enc(url, key));
        if version {
            x.elem("VersionId", "null").elem("IsLatest", "true");
        }
        x.elem("LastModified", iso8601(r.last_modified_ms))
            .elem("ETag", quote(&r.etag))
            .elem("Size", compress::logical_size(r).to_string());
        if let Some(bo) = owner {
            Self::owner(x, "Owner", &Self::owner_from_sys(&r.sys, bo));
        }
        let class = r
            .headers
            .iter()
            .find(|(k, _)| k == "x-amz-storage-class")
            .map_or("STANDARD", |(_, v)| v.as_str());
        x.elem("StorageClass", class).close(tag);
    }

    fn prefixes(x: &mut Xml, entries: &[ListEntry], url: bool) {
        for e in entries {
            if let ListEntry::Prefix(p) = e {
                x.open("CommonPrefixes")
                    .elem("Prefix", Self::enc(url, p))
                    .close("CommonPrefixes");
            }
        }
    }

    async fn list_v1(&self, bucket: &str, q: &Query) -> Result<Resp, S3Error> {
        let bowner = self.bucket_owner(bucket)?;
        let (prefix, delimiter, max, url) = Self::list_params(q)?;
        let marker = q.get("marker").unwrap_or("").to_string();
        let page = self
            .list_page(
                bucket,
                ListQuery {
                    prefix: prefix.clone(),
                    delimiter: delimiter.clone(),
                    start_after: Some(marker.clone()).filter(|m| !m.is_empty()),
                    max_keys: max,
                },
            )
            .await?;
        let mut x = Xml::root("ListBucketResult");
        // V1 URL-encodes keys, markers and the delimiter, but not the
        // top-level prefix (clients decode only the former).
        x.elem("Name", bucket)
            .elem("Prefix", &prefix)
            .elem("Marker", Self::enc(url, &marker))
            .elem("MaxKeys", max.to_string());
        x.opt("Delimiter", delimiter.as_deref().map(|d| Self::enc(url, d)));
        x.elem("IsTruncated", page.is_truncated.to_string());
        if page.is_truncated && delimiter.is_some() {
            x.opt(
                "NextMarker",
                page.entries.last().map(|e| Self::enc(url, e.name())),
            );
        }
        if url {
            x.elem("EncodingType", "url");
        }
        for e in &page.entries {
            if let ListEntry::Object(k, r) = e {
                self.contents(&mut x, "Contents", k, r, url, Some(&bowner), false);
            }
        }
        Self::prefixes(&mut x, &page.entries, url);
        Ok(xml_resp(x.finish("ListBucketResult")))
    }

    async fn list_v2(&self, bucket: &str, q: &Query) -> Result<Resp, S3Error> {
        let bowner = self.bucket_owner(bucket)?;
        let (prefix, delimiter, max, url) = Self::list_params(q)?;
        let token = q.get("continuation-token");
        let start_after = q.get("start-after").filter(|s| !s.is_empty());
        let resume = match token {
            Some(t) => Some(
                B64URL
                    .decode(t)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or_else(|| {
                        S3Error::invalid_argument("The continuation token provided is incorrect")
                    })?,
            ),
            None => start_after.map(str::to_string),
        };
        let page = self
            .list_page(
                bucket,
                ListQuery {
                    prefix: prefix.clone(),
                    delimiter: delimiter.clone(),
                    start_after: resume,
                    max_keys: max,
                },
            )
            .await?;
        let fetch_owner = q.get("fetch-owner") == Some("true");
        let mut x = Xml::root("ListBucketResult");
        x.elem("Name", bucket)
            .elem("Prefix", Self::enc(url, &prefix))
            .elem("MaxKeys", max.to_string());
        x.opt("Delimiter", delimiter.as_deref().map(|d| Self::enc(url, d)));
        x.elem("KeyCount", page.entries.len().to_string())
            .elem("IsTruncated", page.is_truncated.to_string());
        x.opt("ContinuationToken", token);
        if page.is_truncated {
            x.opt(
                "NextContinuationToken",
                page.entries.last().map(|e| B64URL.encode(e.name())),
            );
        }
        x.opt("StartAfter", start_after.map(|s| Self::enc(url, s)));
        if url {
            x.elem("EncodingType", "url");
        }
        for e in &page.entries {
            if let ListEntry::Object(k, r) = e {
                self.contents(
                    &mut x,
                    "Contents",
                    k,
                    r,
                    url,
                    fetch_owner.then_some(&bowner),
                    false,
                );
            }
        }
        Self::prefixes(&mut x, &page.entries, url);
        Ok(xml_resp(x.finish("ListBucketResult")))
    }

    fn list_versions(&self, bucket: &str, q: &Query) -> Result<Resp, S3Error> {
        let bowner = self.bucket_owner(bucket)?;
        let (prefix, delimiter, max, url) = Self::list_params(q)?;
        let key_marker = q.get("key-marker").unwrap_or("").to_string();
        let vid_marker = q.get("version-id-marker").unwrap_or("").to_string();
        if !vid_marker.is_empty() && key_marker.is_empty() {
            return Err(S3Error::invalid_argument(
                "A version-id marker cannot be specified without a key marker.",
            ));
        }
        if !vid_marker.is_empty() && vid_marker != "null" && !valid_version_id(&vid_marker) {
            return Err(S3Error::invalid_version_id());
        }
        let page = self.store.list_versions(
            bucket,
            &VersionQuery {
                prefix: prefix.clone(),
                delimiter: delimiter.clone(),
                key_marker: Some(key_marker.clone()).filter(|m| !m.is_empty()),
                version_id_marker: Some(vid_marker.clone()).filter(|m| !m.is_empty()),
                max_keys: max,
            },
        )?;
        let mut x = Xml::root("ListVersionsResult");
        x.elem("Name", bucket)
            .elem("Prefix", Self::enc(url, &prefix))
            .elem("KeyMarker", Self::enc(url, &key_marker));
        x.elem("VersionIdMarker", &vid_marker)
            .elem("MaxKeys", max.to_string());
        x.opt("Delimiter", delimiter.as_deref().map(|d| Self::enc(url, d)));
        x.elem("IsTruncated", page.is_truncated.to_string());
        if page.is_truncated {
            match page.entries.last() {
                Some(VersionEntry::Version(k, r, _)) => {
                    x.elem("NextKeyMarker", Self::enc(url, k))
                        .elem("NextVersionIdMarker", r.version_label());
                }
                Some(VersionEntry::Prefix(p)) => {
                    x.elem("NextKeyMarker", Self::enc(url, p));
                }
                None => {}
            }
        }
        if url {
            x.elem("EncodingType", "url");
        }
        for e in &page.entries {
            if let VersionEntry::Version(k, r, latest) = e {
                if r.delete_marker {
                    x.open("DeleteMarker")
                        .elem("Key", Self::enc(url, k))
                        .elem("VersionId", r.version_label())
                        .elem("IsLatest", latest.to_string())
                        .elem("LastModified", iso8601(r.last_modified_ms));
                    Self::owner(&mut x, "Owner", &Self::owner_from_sys(&r.sys, &bowner));
                    x.close("DeleteMarker");
                } else {
                    x.open("Version")
                        .elem("Key", Self::enc(url, k))
                        .elem("VersionId", r.version_label())
                        .elem("IsLatest", latest.to_string())
                        .elem("LastModified", iso8601(r.last_modified_ms))
                        .elem("ETag", quote(&r.etag))
                        .elem("Size", compress::logical_size(r).to_string());
                    Self::owner(&mut x, "Owner", &Self::owner_from_sys(&r.sys, &bowner));
                    x.elem("StorageClass", storage_class(r));
                    x.close("Version");
                }
            }
        }
        for e in &page.entries {
            if let VersionEntry::Prefix(p) = e {
                x.open("CommonPrefixes")
                    .elem("Prefix", Self::enc(url, p))
                    .close("CommonPrefixes");
            }
        }
        Ok(xml_resp(x.finish("ListVersionsResult")))
    }

    async fn delete_objects(
        &self,
        bucket: &str,
        body: Raw,
        headers: &HeaderMap,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let raw = self.collect(body, headers, auth, 2 * 1024 * 1024).await?;
        if let Some(md5) = header(headers, "content-md5") {
            use md5::{Digest, Md5};
            let given = B64
                .decode(md5.trim())
                .map_err(|_| S3Error::invalid_digest())?;
            if given != Md5::digest(&raw).to_vec() {
                return Err(S3Error::bad_digest());
            }
        }
        let text = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
        let (entries, quiet) = parse_delete(&text).ok_or_else(S3Error::malformed_xml)?;
        if entries.is_empty() || entries.len() > 1000 {
            return Err(S3Error::malformed_xml());
        }
        self.store.head_bucket(bucket)?;
        let mut x = Xml::root("DeleteResult");
        let bypass = header(headers, "x-amz-bypass-governance-retention")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let caller = self.caller(auth)?;
        let b = self.store.head_bucket(bucket)?;
        let empty_q = Query(Vec::new());
        let ctx = self.context(&caller, headers, &empty_q, None, None);
        // Authorize every key first, then delete them concurrently so their
        // metadata writes share group commits (one at a time, a 1,000-key
        // request is 1,000 commits).
        let mut results: Vec<Option<Result<fs_store::Deleted, S3Error>>> =
            Vec::with_capacity(entries.len());
        for e in &entries {
            let op = authz::Op {
                action: if e.version_id.is_some() {
                    "s3:DeleteObjectVersion"
                } else {
                    "s3:DeleteObject"
                },
                object: true,
            };
            let denied = self
                .authorize(&caller, op, bucket, &e.key, Some(&b), None, &ctx)
                .is_err();
            results.push(match e.version_id.as_deref() {
                _ if denied => Some(Err(S3Error::access_denied())),
                Some(v) if v != "null" && !valid_version_id(v) => {
                    Some(Err(S3Error::no_such_version()))
                }
                _ => None,
            });
        }
        self.delete_all(bucket, &entries, &mut results, bypass)
            .await;
        for (e, result) in entries.into_iter().zip(results) {
            let result = result
                .unwrap_or_else(|| Err(S3Error::internal().with_message("delete did not run")));
            if let Ok(out) = &result
                && out.existed
            {
                let (op, vid) = if out.delete_marker && e.version_id.is_none() {
                    (crate::replication::Op::DeleteMarker, out.version_id.clone())
                } else {
                    (crate::replication::Op::DeleteVersion, e.version_id.clone())
                };
                self.replicate_change(bucket, &e.key, vid.as_deref().unwrap_or("null"), op)
                    .await;
            }
            if let Ok(out) = &result
                && out.existed
                && self.events_wanted(bucket)
            {
                self.emit(notify::Happened {
                    name: if out.delete_marker && e.version_id.is_none() {
                        "s3:ObjectRemoved:DeleteMarkerCreated".into()
                    } else {
                        "s3:ObjectRemoved:Delete".into()
                    },
                    bucket: bucket.to_string(),
                    key: e.key.clone(),
                    access_key: auth.access_key.clone(),
                    version_id: out.version_id.clone(),
                    ..notify::Happened::default()
                });
            }
            match result {
                Ok(_) if quiet => {}
                Ok(out) => {
                    x.open("Deleted").elem("Key", &e.key);
                    x.opt("VersionId", e.version_id.as_deref());
                    if out.delete_marker {
                        x.elem("DeleteMarker", "true");
                        x.opt("DeleteMarkerVersionId", out.version_id.as_deref());
                    }
                    x.close("Deleted");
                }
                Err(err) => {
                    x.open("Error")
                        .elem("Key", &e.key)
                        .opt("VersionId", e.version_id.as_deref());
                    x.elem("Code", err.code)
                        .elem("Message", &err.message)
                        .close("Error");
                }
            }
        }
        Ok(xml_resp(x.finish("DeleteResult")))
    }

    /// Runs the deletions still to do (`None` in `results`) concurrently,
    /// as separate tasks so that their metadata writes can share a commit. A
    /// key listed more than once is deleted in list order: each wave holds
    /// distinct keys. Without a runtime they run one at a time.
    async fn delete_all(
        &self,
        bucket: &str,
        entries: &[DeleteEntry],
        results: &mut [Option<Result<fs_store::Deleted, S3Error>>],
        bypass: bool,
    ) {
        let mut todo: Vec<usize> = (0..entries.len())
            .filter(|&i| results[i].is_none())
            .collect();
        while !todo.is_empty() {
            let mut keys = std::collections::HashSet::new();
            let (wave, rest): (Vec<usize>, Vec<usize>) = todo
                .into_iter()
                .partition(|&i| keys.insert(entries[i].key.as_str()));
            todo = rest;
            if tokio::runtime::Handle::try_current().is_err() || wave.len() == 1 {
                for i in wave {
                    let e = &entries[i];
                    results[i] = Some(
                        self.store
                            .delete_version(bucket, &e.key, e.version_id.as_deref(), bypass)
                            .await
                            .map_err(S3Error::from),
                    );
                }
                continue;
            }
            let tasks: Vec<_> = wave
                .iter()
                .map(|&i| {
                    let store = self.store.clone();
                    let (bucket, key, version) = (
                        bucket.to_string(),
                        entries[i].key.clone(),
                        entries[i].version_id.clone(),
                    );
                    tokio::spawn(async move {
                        store
                            .delete_version(&bucket, &key, version.as_deref(), bypass)
                            .await
                            .map_err(S3Error::from)
                    })
                })
                .collect();
            for (i, task) in wave.into_iter().zip(tasks) {
                results[i] = Some(task.await.unwrap_or_else(|_| {
                    Err(S3Error::internal().with_message("delete task failed"))
                }));
            }
        }
    }

    /// Records the new object's owner/ACL (from the caller and ACL headers).
    fn add_object_acl(
        &self,
        opts: &mut PutOptions,
        bucket: &str,
        headers: &HeaderMap,
        auth: &AuthContext,
    ) -> Result<(), S3Error> {
        let caller = self.caller(auth)?;
        let b = self.store.head_bucket(bucket)?;
        if let Some(acl) = self.new_object_acl(&caller, &b, headers)? {
            opts.sys.retain(|(k, _)| k != "acl");
            opts.sys.push(("acl".into(), acl));
        }
        for (k, v) in self.new_object_lock(&b, headers)? {
            opts.sys.retain(|(n, _)| *n != k);
            opts.sys.push((k, v));
        }
        Ok(())
    }

    fn put_options(&self, headers: &HeaderMap) -> Result<PutOptions, S3Error> {
        let mut opts = PutOptions {
            content_type: header(headers, "content-type").map(str::to_string),
            ..PutOptions::default()
        };
        let mut meta_size = 0;
        for (name, value) in headers {
            let n = name.as_str();
            // Header bytes are preserved exactly (clients differ: Python sends
            // Latin-1, Go and mc send UTF-8). Each byte maps to one char and back.
            let owned: String = value.as_bytes().iter().map(|&b| char::from(b)).collect();
            let v = owned.as_str();
            if let Some(m) = n.strip_prefix("x-amz-meta-") {
                meta_size += m.len() + v.len();
                opts.user_meta.push((m.to_string(), v.to_string()));
            } else if n == "content-encoding" {
                let rest: Vec<&str> = v
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.eq_ignore_ascii_case("aws-chunked") && !t.is_empty())
                    .collect();
                if !rest.is_empty() {
                    opts.headers.push((n.to_string(), rest.join(", ")));
                }
            } else if n == "x-amz-storage-class" {
                match v {
                    "STANDARD" => {}
                    "REDUCED_REDUNDANCY" => opts.headers.push((n.to_string(), v.to_string())),
                    _ => {
                        return Err(S3Error {
                            status: 400,
                            code: "InvalidStorageClass",
                            message: "The storage class you specified is not valid".into(),
                            headers: Vec::new(),
                        });
                    }
                }
            } else if STORED_HEADERS.contains(&n) {
                opts.headers.push((n.to_string(), v.to_string()));
            }
        }
        if let Some(t) = header(headers, "x-amz-tagging") {
            opts.tags = crate::config::parse_tag_header(t)?;
        }
        if meta_size > 2048 {
            return Err(S3Error {
                status: 400,
                code: "MetadataTooLarge",
                message: "Your metadata headers exceed the maximum allowed metadata size.".into(),
                headers: Vec::new(),
            });
        }
        opts.user_meta.sort();
        Ok(opts)
    }

    async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        if let Some(h) = UNSUPPORTED_PUT_HEADERS
            .iter()
            .find(|h| headers.contains_key(**h))
        {
            return Err(S3Error::unsupported(&format!("The {h} header")));
        }
        let chunked = matches!(
            auth.payload,
            crate::auth::Payload::StreamingSigned { .. }
                | crate::auth::Payload::StreamingUnsignedTrailer
        );
        let transfer_chunked = header(headers, "transfer-encoding")
            .is_some_and(|t| t.to_ascii_lowercase().contains("chunked"));
        if !chunked && !transfer_chunked && !headers.contains_key("content-length") {
            return Err(S3Error::missing_content_length());
        }
        let mut opts = self.put_options(headers)?;
        opts.replica = replicate::replica_of(headers);
        self.add_object_acl(&mut opts, bucket, headers, auth)?;
        if let Some(md5) = header(headers, "content-md5") {
            let raw = B64
                .decode(md5.trim())
                .map_err(|_| S3Error::invalid_digest())?;
            opts.content_md5 = Some(raw.try_into().map_err(|_| S3Error::invalid_digest())?);
        }
        opts.condition = put_condition(
            header(headers, "if-none-match"),
            header(headers, "if-match"),
        );
        if opts.condition.needs_object() && self.store.head_object(bucket, key).is_err() {
            // AWS reports a missing object for If-Match as NoSuchKey.
            self.store.head_bucket(bucket)?;
            return Err(S3Error::no_such_key());
        }
        let b = self.store.head_bucket(bucket)?;
        self.check_quota(&b, bucket, Self::incoming(headers))?;
        let wk = self.write_key(&b, bucket, key, headers)?;
        let compress = self.compress_for(key, &opts, wk.is_some(), Self::incoming(headers));
        let expected_md5 = if wk.is_some() || compress {
            opts.content_md5.take()
        } else {
            None
        };
        if let Some(w) = &wk {
            opts.sys.extend(w.sys.iter().cloned());
        }
        let mut body = RequestBody::new(body, headers, &auth.payload, &auth.signer)?;
        let (comp_md5, enc_md5) = if compress {
            (expected_md5, None)
        } else {
            (None, expected_md5)
        };
        let mut comp = compress::CompressBody::new(&mut body, comp_md5, compress);
        let mut enc = encrypt::EncryptBody::new(
            &mut comp,
            wk.as_ref().map(|w| &w.key),
            1,
            enc_md5,
            self.random(),
        );
        let result = self.store.put_object(bucket, key, &mut enc, opts).await?;
        drop(enc);
        self.metrics
            .add_written(bucket, compress::logical_size(&result.record));
        let mut r = empty(200);
        for (n, v) in wk.iter().flat_map(|w| w.headers.iter()) {
            r.headers_mut().insert(*n, hv(v));
        }
        r.headers_mut()
            .insert("etag", hv(&quote(&result.record.etag)));
        if !result.record.version_id.is_empty() {
            r.headers_mut()
                .insert("x-amz-version-id", hv(&result.record.version_id));
        }
        if let Some(e) = self.expiration(bucket, key, &result.record) {
            r.headers_mut().insert("x-amz-expiration", e);
        }
        if let Some((name, value)) = &body.computed_checksum
            && let Ok(n) = HeaderName::from_bytes(name.as_bytes())
        {
            r.headers_mut().insert(n, hv(value));
        }
        Ok(r)
    }

    async fn copy_object(
        &self,
        bucket: &str,
        key: &str,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        if let Some(h) = UNSUPPORTED_PUT_HEADERS
            .iter()
            .find(|h| headers.contains_key(**h))
        {
            return Err(S3Error::unsupported(&format!("The {h} header")));
        }
        if headers.contains_key("x-amz-copy-source-range") {
            return Err(S3Error::invalid_request(
                "x-amz-copy-source-range is only valid for UploadPartCopy",
            ));
        }
        let _ = self.collect(body, headers, auth, 0).await?;
        let replace = match header(headers, "x-amz-metadata-directive") {
            None | Some("COPY") => false,
            Some("REPLACE") => true,
            Some(_) => return Err(S3Error::invalid_argument("Unknown metadata directive.")),
        };
        let (reader, sb, sk) = self.open_copy_source(headers).await?;
        self.authorize_copy_source(auth, headers, &sb, &sk, &reader.record)?;
        let changes_encryption = headers.contains_key("x-amz-server-side-encryption")
            || headers.contains_key("x-amz-server-side-encryption-customer-algorithm");
        if sb == bucket && sk == key && !replace && !changes_encryption {
            return Err(S3Error::invalid_request(
                "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata, storage class, website redirect location or encryption attributes.",
            ));
        }
        let rec = reader.record.clone();
        let mut opts = if replace {
            self.put_options(headers)?
        } else {
            PutOptions {
                content_type: Some(rec.content_type.clone()),
                headers: rec.headers.clone(),
                user_meta: rec.user_meta.clone(),
                ..PutOptions::default()
            }
        };
        self.add_object_acl(&mut opts, bucket, headers, auth)?;
        opts.tags = match header(headers, "x-amz-tagging-directive") {
            None | Some("COPY") => rec.tags.clone(),
            Some("REPLACE") => match header(headers, "x-amz-tagging") {
                Some(t) => crate::config::parse_tag_header(t)?,
                None => Vec::new(),
            },
            Some(_) => return Err(S3Error::invalid_argument("Unknown tagging directive.")),
        };
        let src_key = self
            .read_key(&rec.sys, &sb, &sk, headers, "x-amz-copy-source-")?
            .map(|(k, _)| k);
        let db = self.store.head_bucket(bucket)?;
        let size = compress::logical_size(&rec);
        self.check_quota(&db, bucket, size)?;
        let wk = self.write_key(&db, bucket, key, headers)?;
        opts.sys
            .retain(|(k, _)| !k.starts_with("sse") && !k.starts_with(compress::SYS_SCHEME));
        if let Some(w) = &wk {
            opts.sys.extend(w.sys.iter().cloned());
        }
        let compress = self.compress_for(key, &opts, wk.is_some(), size.max(1));
        let mut plain = compress::PlainStream::new(reader, src_key, 0, size, self.cfg.read_chunk)?;
        let mut comp = compress::CompressBody::new(&mut plain, None, compress);
        let mut enc = encrypt::EncryptBody::new(
            &mut comp,
            wk.as_ref().map(|w| &w.key),
            1,
            None,
            self.random(),
        );
        let result = self.store.put_object(bucket, key, &mut enc, opts).await?;
        drop(enc);
        self.metrics
            .add_written(bucket, compress::logical_size(&result.record));
        let mut x = Xml::root("CopyObjectResult");
        x.elem("LastModified", iso8601(result.record.last_modified_ms))
            .elem("ETag", quote(&result.record.etag));
        let mut r = xml_resp(x.finish("CopyObjectResult"));
        for (n, v) in wk.iter().flat_map(|w| w.headers.iter()) {
            r.headers_mut().insert(*n, hv(v));
        }
        if !result.record.version_id.is_empty() {
            r.headers_mut()
                .insert("x-amz-version-id", hv(&result.record.version_id));
        }
        if !rec.version_id.is_empty() {
            r.headers_mut()
                .insert("x-amz-copy-source-version-id", hv(&rec.version_id));
        }
        Ok(r)
    }

    /// The caller must be allowed to read the copy source.
    fn authorize_copy_source(
        &self,
        auth: &AuthContext,
        headers: &HeaderMap,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<(), S3Error> {
        let caller = self.caller(auth)?;
        let b = self.store.head_bucket(bucket)?;
        let q = Query(Vec::new());
        let ctx = self.context(&caller, headers, &q, None, Some(rec));
        let action = if rec.version_id.is_empty() {
            "s3:GetObject"
        } else {
            "s3:GetObjectVersion"
        };
        self.authorize(
            &caller,
            authz::Op {
                action,
                object: true,
            },
            bucket,
            key,
            Some(&b),
            Some(rec),
            &ctx,
        )
    }

    /// Parses `x-amz-copy-source`, opens the source object and applies the
    /// copy-source conditionals (all failures are 412).
    async fn open_copy_source(
        &self,
        headers: &HeaderMap,
    ) -> Result<(fs_store::ObjectReader<D::File>, String, String), S3Error> {
        let src = header(headers, "x-amz-copy-source").unwrap_or_default();
        let (src_path, version) = src
            .split_once('?')
            .map_or((src, None), |(p, v)| (p, Some(v)));
        let version = match version {
            None => None,
            Some(v) => {
                let id = v
                    .strip_prefix("versionId=")
                    .filter(|id| *id == "null" || valid_version_id(id))
                    .ok_or_else(S3Error::invalid_version_id)?;
                Some(id.to_string())
            }
        };
        let src_path = percent_decode(src_path)
            .ok_or_else(|| S3Error::invalid_argument("Invalid copy source encoding"))?;
        let (sb, sk) = src_path
            .trim_start_matches('/')
            .split_once('/')
            .filter(|(b, k)| !b.is_empty() && !k.is_empty())
            .map(|(b, k)| (b.to_string(), k.to_string()))
            .ok_or_else(|| {
                S3Error::invalid_argument(
                    "Copy Source must mention the source bucket and key: sourcebucket/sourcekey",
                )
            })?;
        let reader = self
            .store
            .open_version(&sb, &sk, version.as_deref())
            .await?;
        let rec = &reader.record;
        let etag_matches = |v: &str| {
            v.split(',').any(|e| {
                let e = e.trim().trim_matches('"');
                e == "*" || e == rec.etag
            })
        };
        let lm = rec.last_modified_ms / 1000 * 1000;
        if let Some(v) = header(headers, "x-amz-copy-source-if-match") {
            if !etag_matches(v) {
                return Err(S3Error::precondition_failed());
            }
        } else if let Some(t) =
            header(headers, "x-amz-copy-source-if-unmodified-since").and_then(parse_http_date)
            && lm > t
        {
            return Err(S3Error::precondition_failed());
        }
        if let Some(v) = header(headers, "x-amz-copy-source-if-none-match") {
            if etag_matches(v) {
                return Err(S3Error::precondition_failed());
            }
        } else if let Some(t) =
            header(headers, "x-amz-copy-source-if-modified-since").and_then(parse_http_date)
            && lm <= t
        {
            return Err(S3Error::precondition_failed());
        }
        Ok((reader, sb, sk))
    }

    async fn get_object(
        &self,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        head: bool,
    ) -> Result<Resp, S3Error> {
        let vid = version_param(q)?;
        let reader = match self.store.open_version(bucket, key, vid.as_deref()).await {
            Ok(r) => r,
            Err(fs_store::StoreError::NoSuchKey) => {
                // A bucket being migrated answers from the old server.
                if vid.is_none()
                    && let Some(remote) = self.cutover(bucket)
                    && let Some(r) = self
                        .read_through(remote, bucket, key, headers, head)
                        .await?
                {
                    return Ok(r);
                }
                return Err(S3Error::no_such_key().with_header("x-amz-delete-marker", "false"));
            }
            Err(e) => return Err(e.into()),
        };
        let rec = reader.record.clone();
        // ?partNumber=N selects one part of a multipart object (1 for others).
        let part_number: Option<u32> = q.get("partNumber").and_then(|n| n.parse().ok());
        let part_range = match q.get("partNumber") {
            None => None,
            Some(n) => {
                if headers.contains_key("range") {
                    return Err(S3Error::invalid_request(
                        "Cannot specify both Range header and partNumber query parameter",
                    ));
                }
                let n: u32 = n
                    .parse()
                    .ok()
                    .filter(|n| (1..=fs_store::MAX_PART_NUMBER).contains(n))
                    .ok_or_else(|| {
                        S3Error::invalid_argument(
                            "Part number must be an integer between 1 and 10000, inclusive",
                        )
                    })?;
                Some(part_bounds(&rec, n)?)
            }
        };

        if headers.contains_key("x-amz-server-side-encryption")
            || headers.contains_key("x-amz-server-side-encryption-aws-kms-key-id")
        {
            return Err(S3Error::invalid_argument(
                "x-amz-server-side-encryption headers are not allowed on reads",
            ));
        }
        let sse = self.read_key(&rec.sys, bucket, key, headers, "")?;
        // Conditional requests (RFC 7232 order, as S3 applies it).
        let etag_matches = |v: &str| {
            v.split(',').any(|e| {
                let e = e.trim().trim_matches('"');
                e == "*" || e == rec.etag
            })
        };
        let lm = rec.last_modified_ms / 1000 * 1000;
        if let Some(v) = header(headers, "if-match") {
            if !etag_matches(v) {
                return Err(S3Error::precondition_failed());
            }
        } else if let Some(t) = header(headers, "if-unmodified-since").and_then(parse_http_date)
            && lm > t
        {
            return Err(S3Error::precondition_failed());
        }
        let not_modified = if let Some(v) = header(headers, "if-none-match") {
            etag_matches(v)
        } else {
            header(headers, "if-modified-since")
                .and_then(parse_http_date)
                .is_some_and(|t| lm <= t)
        };

        let mut status = 200;
        let size = compress::logical_size(&rec);
        let (mut start, mut end) = (0, size);
        let mut parts_count = None;
        if let Some((s0, e0, count)) = part_range {
            (start, end) = (s0, e0);
            if count.is_some() {
                status = 206; // a part of a multipart object
            }
            parts_count = count;
        }
        if let Some(range) = header(headers, "range") {
            match parse_range(range, size) {
                RangeSpec::None => {}
                RangeSpec::Satisfiable(s, e) => {
                    status = 206;
                    (start, end) = (s, e);
                }
                RangeSpec::Unsatisfiable => {
                    let e = S3Error::invalid_range();
                    let mut x = Xml::bare("Error");
                    x.elem("Code", e.code)
                        .elem("Message", &e.message)
                        .elem("RangeRequested", range)
                        .elem("ActualObjectSize", size.to_string());
                    let mut r = full(416, Some("application/xml"), x.finish("Error"));
                    r.headers_mut()
                        .insert("content-range", hv(&format!("bytes */{size}")));
                    return Ok(r);
                }
            }
        }

        let mut h = HeaderMap::new();
        h.insert("etag", hv(&quote(&rec.etag)));
        h.insert("last-modified", hv(&http_date(rec.last_modified_ms)));
        if !rec.version_id.is_empty() || vid.is_some() {
            h.insert("x-amz-version-id", hv(rec.version_label()));
        }
        if not_modified {
            let mut r = empty(304);
            r.headers_mut().remove("content-length");
            r.headers_mut().extend(h);
            return Ok(r);
        }
        h.insert("content-type", hv(&rec.content_type));
        if let Some(until) = rec
            .sys(fs_store::RESTORE_UNTIL)
            .and_then(|t| t.parse::<u64>().ok())
            .filter(|_| !rec.content_remote())
        {
            h.insert(
                "x-amz-restore",
                hv(&format!(
                    "ongoing-request=\"false\", expiry-date=\"{}\"",
                    http_date(until)
                )),
            );
        }
        h.insert("accept-ranges", HeaderValue::from_static("bytes"));
        h.insert("content-length", hv(&(end - start).to_string()));
        if let Some(c) = parts_count {
            h.insert("x-amz-mp-parts-count", hv(&c.to_string()));
        }
        if !rec.tags.is_empty() {
            h.insert("x-amz-tagging-count", hv(&rec.tags.len().to_string()));
        }
        if let Some(e) = self.expiration(bucket, key, &rec) {
            h.insert("x-amz-expiration", e);
        }
        lock::lock_headers(&rec, &mut h);
        if let Some(st) = rec.sys(fs_store::REPLICATION_STATUS) {
            h.insert("x-amz-replication-status", hv(st));
        }
        for (n, v) in sse.iter().flat_map(|(_, hs)| hs.iter()) {
            h.insert(*n, hv(v));
        }
        if status == 206 {
            h.insert(
                "content-range",
                hv(&format!("bytes {start}-{}/{}", end.saturating_sub(1), size)),
            );
        }
        let checksum_mode = header(headers, "x-amz-checksum-mode")
            .is_some_and(|m| m.eq_ignore_ascii_case("enabled"));
        let object_checksum_type = rec
            .headers
            .iter()
            .find(|(k, _)| k == "x-amz-checksum-type")
            .map_or("FULL_OBJECT", |(_, v)| v.as_str())
            .to_string();
        let parts = rec.parts();
        if let Some(n) = part_number
            && let Some((name, value)) = parts
                .iter()
                .find(|p| p.number == n)
                .and_then(|p| p.checksum.as_ref())
            && let Ok(hn) = HeaderName::from_bytes(name.as_bytes())
        {
            // A part read returns that part's own checksum.
            h.insert(hn, hv(value));
            h.insert("x-amz-checksum-type", hv(&object_checksum_type));
        }
        for (k, v) in &rec.headers {
            // Stored checksums cover the whole object; S3 returns them only on
            // request, and never for range or part reads.
            if k.starts_with("x-amz-checksum-")
                && (!checksum_mode || status == 206 || part_number.is_some())
            {
                continue;
            }
            if let Ok(n) = HeaderName::from_bytes(k.as_bytes()) {
                h.insert(n, hv_bytes(v));
            }
        }
        if checksum_mode
            && part_number.is_none()
            && status == 200
            && rec
                .headers
                .iter()
                .any(|(k, _)| k.starts_with("x-amz-checksum-") && k != "x-amz-checksum-type")
        {
            h.insert("x-amz-checksum-type", hv(&object_checksum_type));
        }
        for (k, v) in &rec.user_meta {
            if let Ok(n) = HeaderName::from_bytes(format!("x-amz-meta-{k}").as_bytes()) {
                h.insert(n, hv_bytes(v));
            }
        }
        for (param, name) in [
            ("response-content-type", "content-type"),
            ("response-content-language", "content-language"),
            ("response-expires", "expires"),
            ("response-cache-control", "cache-control"),
            ("response-content-disposition", "content-disposition"),
            ("response-content-encoding", "content-encoding"),
        ] {
            if let Some(v) = q.get(param) {
                h.insert(name, hv(v));
            }
        }

        let body = if head || end == start {
            S3Body::Full(None)
        } else {
            let mut stream = compress::PlainStream::new(
                reader,
                sse.map(|(k, _)| k),
                start,
                end,
                self.cfg.read_chunk,
            )?;
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                loop {
                    match stream.next().await {
                        Ok(Some(c)) => {
                            if tx.send(Ok(Bytes::from(c))).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            // Aborts the response mid-stream rather than serving bad data.
                            let _ = tx.send(Err(io::Error::other(e.to_string()))).await;
                            break;
                        }
                    }
                }
            });
            S3Body::Stream(rx)
        };
        let mut r = Response::new(body);
        *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
        *r.headers_mut() = h;
        Ok(r)
    }
}

/// Verifies a flexible checksum declared outside the body (form fields)
/// and records it with the object.
pub(crate) struct ChecksumBody<'a, B> {
    inner: &'a mut B,
    check: Option<(crate::checksum::Checksum, String)>,
    stored: Option<(String, String)>,
}

impl<'a, B: fs_store::BodySource> ChecksumBody<'a, B> {
    fn new(inner: &'a mut B, declared: Option<(String, String)>) -> Result<Self, S3Error> {
        let check = match declared {
            Some((algo, value)) => Some((
                crate::checksum::Checksum::new(&algo).ok_or_else(|| {
                    S3Error::invalid_request(format!("Unsupported checksum algorithm {algo}"))
                })?,
                value,
            )),
            None => None,
        };
        Ok(Self {
            inner,
            check,
            stored: None,
        })
    }
}

impl<B: fs_store::BodySource> fs_store::BodySource for ChecksumBody<'_, B> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        let c = self.inner.next_chunk().await?;
        match (&c, self.check.take()) {
            (Some(data), Some((mut ck, v))) => {
                ck.update(data);
                self.check = Some((ck, v));
            }
            (None, Some((ck, v))) => {
                let name = ck.name();
                let got = ck.finish_base64();
                if got != v {
                    return Err(io::Error::other(S3Error::checksum_mismatch(name)));
                }
                self.stored = Some((format!("x-amz-checksum-{name}"), got));
            }
            _ => {}
        }
        Ok(c)
    }

    fn trailing_headers(&self) -> Vec<(String, String)> {
        let mut h = self.inner.trailing_headers();
        h.extend(self.stored.clone());
        h
    }

    fn etag_override(&self) -> Option<String> {
        self.inner.etag_override()
    }

    fn trailing_sys(&self) -> Vec<(String, String)> {
        self.inner.trailing_sys()
    }
}

/// The write condition from `If-None-Match` / `If-Match`.
fn put_condition(none_match: Option<&str>, if_match: Option<&str>) -> PutCondition {
    let etag = |v: &str| v.trim().trim_matches('"').to_string();
    let a = match none_match {
        None => PutCondition::Always,
        Some(v) if v.trim() == "*" => PutCondition::IfAbsent,
        Some(v) => PutCondition::IfNotEtag(etag(v)),
    };
    let b = match if_match {
        None => PutCondition::Always,
        Some(v) if v.trim() == "*" => PutCondition::IfExists,
        Some(v) => PutCondition::IfEtag(etag(v)),
    };
    match (a, b) {
        (PutCondition::Always, x) | (x, PutCondition::Always) => x,
        (x, y) => PutCondition::Both(Box::new(x), Box::new(y)),
    }
}

/// Whether `v` has the shape of a version id this server issues.
fn valid_version_id(v: &str) -> bool {
    v.len() == 32
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A version id as stored: 32 lowercase hex digits. The UUID form (with
/// dashes, any case: how MinIO writes ids, and ours once on MinIO) is
/// accepted; anything else is returned as is (and refused where checked).
pub(crate) fn canonical_version_id(v: &str) -> String {
    let b = v.as_bytes();
    if b.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && v.bytes()
            .filter(|c| *c != b'-')
            .all(|c| c.is_ascii_hexdigit())
    {
        return v.replace('-', "").to_ascii_lowercase();
    }
    v.to_string()
}

/// The `versionId` query parameter, validated (`"null"` is kept as is).
fn version_param(q: &Query) -> Result<Option<String>, S3Error> {
    match q.get("versionId").map(canonical_version_id) {
        None => Ok(None),
        Some(v) if v == "null" || valid_version_id(&v) => Ok(Some(v)),
        Some(_) => Err(S3Error::invalid_version_id()),
    }
}

/// The storage class shown in listings.
fn storage_class(r: &ObjectRecord) -> &str {
    r.headers
        .iter()
        .find(|(k, _)| k == "x-amz-storage-class")
        .map_or("STANDARD", |(_, v)| v.as_str())
}

fn q_num(headers: &HeaderMap, name: &str) -> Option<u64> {
    header(headers, name).and_then(|v| v.trim().parse().ok())
}

/// S3's default multipart checksum type for an algorithm.
fn default_checksum_type(algo: &str) -> &'static str {
    if algo == "crc64nvme" {
        "FULL_OBJECT"
    } else {
        "COMPOSITE"
    }
}

/// Byte range and part count for `?partNumber=n`.
fn part_bounds(rec: &ObjectRecord, n: u32) -> Result<(u64, u64, Option<u32>), S3Error> {
    let unsatisfiable = || S3Error {
        status: 400,
        code: "InvalidPart",
        message: "The requested partnumber is not satisfiable".into(),
        headers: Vec::new(),
    };
    let parts = rec.parts();
    match &parts {
        parts if !parts.is_empty() && (parts.len() > 1 || rec.etag.contains('-')) => {
            let mut start = 0;
            for p in parts {
                let size = encrypt::part_plain_size(&rec.sys, p.size);
                if p.number == n {
                    return Ok((start, start + size, Some(parts.len() as u32)));
                }
                start += size;
            }
            Err(unsatisfiable())
        }
        _ if n == 1 => Ok((0, compress::logical_size(rec), None)),
        _ => Err(unsatisfiable()),
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    fn upload_id(q: &Query) -> Result<&str, S3Error> {
        q.get("uploadId")
            .filter(|u| !u.is_empty())
            .ok_or_else(S3Error::no_such_upload)
    }

    fn part_number(q: &Query) -> Result<u32, S3Error> {
        q.get("partNumber")
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|n| (1..=fs_store::MAX_PART_NUMBER).contains(n))
            .ok_or_else(|| {
                S3Error::invalid_argument(
                    "Part number must be an integer between 1 and 10000, inclusive",
                )
            })
    }

    async fn create_multipart(
        &self,
        bucket: &str,
        key: &str,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        if let Some(h) = UNSUPPORTED_PUT_HEADERS
            .iter()
            .find(|h| headers.contains_key(**h))
        {
            return Err(S3Error::unsupported(&format!("The {h} header")));
        }
        let _ = self.collect(body, headers, auth, 0).await?;
        let mut opts = self.put_options(headers)?;
        // A replica arriving in parts: its source version, kept with the
        // upload until completion.
        if let Some(r) = replicate::replica_of(headers) {
            opts.sys.push(("replica-vid".into(), r.version_id));
            opts.sys
                .push(("replica-mtime".into(), r.mtime_ms.to_string()));
            if let Some(e) = r.etag {
                opts.sys.push(("replica-etag".into(), e));
            }
        }
        self.add_object_acl(&mut opts, bucket, headers, auth)?;
        let mb = self.store.head_bucket(bucket)?;
        let mpu_key = self.write_key(&mb, bucket, key, headers)?;
        if let Some(w) = &mpu_key {
            opts.sys.extend(w.sys.iter().cloned());
        }
        let algo = header(headers, "x-amz-checksum-algorithm").map(str::to_ascii_lowercase);
        if let Some(a) = &algo
            && crate::checksum::Checksum::new(a).is_none()
        {
            return Err(S3Error::invalid_request(format!(
                "Unsupported checksum algorithm {a}"
            )));
        }
        let kind = header(headers, "x-amz-checksum-type").map(str::to_ascii_uppercase);
        if let Some(k) = &kind {
            let full_ok = algo.as_deref().is_some_and(|a| a.starts_with("crc"));
            if !(k == "COMPOSITE" || (k == "FULL_OBJECT" && full_ok)) {
                return Err(S3Error::invalid_request(format!(
                    "Checksum type {k} is not valid for this algorithm"
                )));
            }
        }
        opts.checksum_algorithm = algo.clone();
        opts.checksum_type = kind.clone();
        let id = self.store.create_multipart(bucket, key, opts)?;
        let mut x = Xml::root("InitiateMultipartUploadResult");
        x.elem("Bucket", bucket)
            .elem("Key", key)
            .elem("UploadId", &id);
        let mut r = xml_resp(x.finish("InitiateMultipartUploadResult"));
        for (n, v) in mpu_key.iter().flat_map(|w| w.headers.iter()) {
            r.headers_mut().insert(*n, hv(v));
        }
        if let Some(a) = &algo {
            r.headers_mut()
                .insert("x-amz-checksum-algorithm", hv(&a.to_ascii_uppercase()));
            let k = kind.unwrap_or_else(|| default_checksum_type(a).to_string());
            r.headers_mut().insert("x-amz-checksum-type", hv(&k));
        }
        Ok(r)
    }

    async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let id = Self::upload_id(q)?;
        let number = Self::part_number(q)?;
        let chunked = matches!(
            auth.payload,
            crate::auth::Payload::StreamingSigned { .. }
                | crate::auth::Payload::StreamingUnsignedTrailer
        );
        let transfer_chunked = header(headers, "transfer-encoding")
            .is_some_and(|t| t.to_ascii_lowercase().contains("chunked"));
        if !chunked && !transfer_chunked && !headers.contains_key("content-length") {
            return Err(S3Error::missing_content_length());
        }
        let content_md5 = match header(headers, "content-md5") {
            Some(m) => {
                let raw = B64
                    .decode(m.trim())
                    .map_err(|_| S3Error::invalid_digest())?;
                Some(raw.try_into().map_err(|_| S3Error::invalid_digest())?)
            }
            None => None,
        };
        let up = self.store.list_parts(bucket, key, id)?;
        let incoming = Self::incoming(headers);
        self.check_quota(&self.store.head_bucket(bucket)?, bucket, incoming)?;
        let pk = self.read_key(&up.sys, bucket, key, headers, "")?;
        let (store_md5, enc_md5) = if pk.is_some() {
            (None, content_md5)
        } else {
            (content_md5, None)
        };
        let mut body = RequestBody::new(body, headers, &auth.payload, &auth.signer)?;
        let mut enc = encrypt::EncryptBody::new(
            &mut body,
            pk.as_ref().map(|(k, _)| k),
            number,
            enc_md5,
            self.random(),
        );
        let part = self
            .store
            .upload_part(bucket, key, id, number, &mut enc, store_md5)
            .await?;
        drop(enc);
        self.metrics
            .add_written(bucket, encrypt::part_plain_size(&up.sys, part.size));
        let mut r = empty(200);
        r.headers_mut().insert("etag", hv(&quote(&part.etag)));
        for (n, v) in pk.iter().flat_map(|(_, hs)| hs.iter()) {
            r.headers_mut().insert(*n, hv(v));
        }
        if let Some((name, value)) = &body.computed_checksum
            && let Ok(n) = HeaderName::from_bytes(name.as_bytes())
        {
            r.headers_mut().insert(n, hv(value));
        }
        Ok(r)
    }

    async fn upload_part_copy(
        &self,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let id = Self::upload_id(q)?;
        let number = Self::part_number(q)?;
        let _ = self.collect(body, headers, auth, 0).await?;
        let (reader, sb, sk) = self.open_copy_source(headers).await?;
        self.authorize_copy_source(auth, headers, &sb, &sk, &reader.record)?;
        let size = compress::logical_size(&reader.record);
        let (start, end) = match header(headers, "x-amz-copy-source-range") {
            None => (0, size),
            Some(r) => {
                let spec = r.trim().strip_prefix("bytes=").ok_or_else(|| {
                    S3Error::invalid_argument(
                        "The x-amz-copy-source-range value must be of the form bytes=first-last",
                    )
                })?;
                let (a, b) = spec
                    .split_once('-')
                    .ok_or_else(|| S3Error::invalid_argument("Invalid x-amz-copy-source-range"))?;
                let (a, b): (u64, u64) = (
                    a.trim().parse().map_err(|_| {
                        S3Error::invalid_argument("Invalid x-amz-copy-source-range")
                    })?,
                    b.trim().parse().map_err(|_| {
                        S3Error::invalid_argument("Invalid x-amz-copy-source-range")
                    })?,
                );
                if a > b || b >= size {
                    return Err(S3Error::invalid_range());
                }
                (a, b + 1)
            }
        };
        let src_key = self
            .read_key(&reader.record.sys, &sb, &sk, headers, "x-amz-copy-source-")?
            .map(|(k, _)| k);
        let up = self.store.list_parts(bucket, key, id)?;
        let pk = self.read_key(&up.sys, bucket, key, headers, "")?;
        let mut plain =
            compress::PlainStream::new(reader, src_key, start, end, self.cfg.read_chunk)?;
        let mut enc = encrypt::EncryptBody::new(
            &mut plain,
            pk.as_ref().map(|(k, _)| k),
            number,
            None,
            self.random(),
        );
        let part = self
            .store
            .upload_part(bucket, key, id, number, &mut enc, None)
            .await?;
        drop(enc);
        let mut x = Xml::root("CopyPartResult");
        x.elem("LastModified", iso8601(self.now_secs() * 1000))
            .elem("ETag", quote(&part.etag));
        let mut r = xml_resp(x.finish("CopyPartResult"));
        for (n, v) in pk.iter().flat_map(|(_, hs)| hs.iter()) {
            r.headers_mut().insert(*n, hv(v));
        }
        Ok(r)
    }

    async fn complete_multipart(
        &self,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let id = Self::upload_id(q)?;
        // An SSE-C upload completes only with its key.
        if let Ok(up) = self.store.list_parts(bucket, key, id) {
            self.read_key(&up.sys, bucket, key, headers, "")?;
        }
        // x-amz-checksum-* on a complete request describe the *object*, not
        // this XML body (which SigV4 already covers).
        let mut body_headers = headers.clone();
        let object_checksum_headers: Vec<HeaderName> = body_headers
            .keys()
            .filter(|k| k.as_str().starts_with("x-amz-checksum-"))
            .cloned()
            .collect();
        for k in object_checksum_headers {
            body_headers.remove(k);
        }
        let raw = self
            .collect(body, &body_headers, auth, 4 * 1024 * 1024)
            .await?;
        let text = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
        let parts = crate::xml::parse_complete(&text).ok_or_else(S3Error::malformed_xml)?;
        if parts.is_empty() {
            return Err(S3Error::malformed_xml().with_message("You must specify at least one part"));
        }
        let condition = put_condition(
            header(headers, "if-none-match"),
            header(headers, "if-match"),
        );
        if condition.needs_object() && self.store.head_object(bucket, key).is_err() {
            self.store.head_bucket(bucket)?;
            return Err(S3Error::no_such_key());
        }
        // Checksums: listed part checksums must match what was uploaded; the
        // object checksum (composite or full-object) is computed here and
        // checked against x-amz-checksum-<algo> on the request, if given.
        let mut extra = Vec::new();
        let mut checksum_out: Option<(String, String, String)> = None;
        if let Ok(up) = self.store.list_parts(bucket, key, id) {
            // Encrypted parts are stored larger than sent: the minimum part
            // size applies to what the client sent.
            if encrypt::packaged(&up.sys) {
                let min = self.store.config().min_part_size;
                for p in &parts[..parts.len() - 1] {
                    if let Some(s) = up.parts.iter().find(|s| s.number == p.number)
                        && encrypt::part_plain_size(&up.sys, s.size) < min
                    {
                        return Err(S3Error::entity_too_small());
                    }
                }
            }
            for p in &parts {
                if let (Some((algo, value)), Some(stored)) =
                    (&p.checksum, up.parts.iter().find(|s| s.number == p.number))
                {
                    let name = format!("x-amz-checksum-{algo}");
                    if stored
                        .checksum
                        .as_ref()
                        .is_some_and(|(n, v)| *n == name && v.trim() != value.trim())
                    {
                        return Err(S3Error::invalid_part());
                    }
                }
            }
            if !up.checksum_algorithm.is_empty() {
                let algo = up.checksum_algorithm.clone();
                let kind = if up.checksum_type.is_empty() {
                    default_checksum_type(&algo).to_string()
                } else {
                    up.checksum_type.clone()
                };
                let used: Vec<(String, u64)> = parts
                    .iter()
                    .filter_map(|p| up.parts.iter().find(|s| s.number == p.number))
                    .filter_map(|s| {
                        s.checksum
                            .as_ref()
                            .map(|(_, v)| (v.clone(), encrypt::part_plain_size(&up.sys, s.size)))
                    })
                    .collect();
                let computed = (used.len() == parts.len())
                    .then(|| crate::checksum::multipart_checksum(&algo, &kind, &used))
                    .flatten();
                if let Some(expected) = header(headers, &format!("x-amz-checksum-{algo}"))
                    && computed.as_deref() != Some(expected.trim())
                {
                    return Err(S3Error::checksum_mismatch(&algo.to_ascii_uppercase()));
                }
                if let Some(c) = computed {
                    extra.push((format!("x-amz-checksum-{algo}"), c.clone()));
                    extra.push(("x-amz-checksum-type".to_string(), kind.clone()));
                    checksum_out = Some((algo, c, kind));
                }
            }
        }
        let pairs: Vec<(u32, String)> = parts.iter().map(|p| (p.number, p.etag.clone())).collect();
        let rec = self
            .store
            .complete_multipart(bucket, key, id, &pairs, condition, extra)
            .await?;
        let host = header(headers, "host").unwrap_or("localhost");
        let mut x = Xml::root("CompleteMultipartUploadResult");
        x.elem(
            "Location",
            format!("http://{host}/{bucket}/{}", uri_encode(key, false)),
        )
        .elem("Bucket", bucket)
        .elem("Key", key)
        .elem("ETag", quote(&rec.etag));
        // A repeated (idempotent) complete reports the stored object checksum.
        let checksum_out = checksum_out.or_else(|| {
            let (name, value) = rec
                .headers
                .iter()
                .find(|(k, _)| k.starts_with("x-amz-checksum-") && k != "x-amz-checksum-type")?;
            let kind = rec
                .headers
                .iter()
                .find(|(k, _)| k == "x-amz-checksum-type")
                .map_or("COMPOSITE", |(_, v)| v.as_str());
            Some((
                name.trim_start_matches("x-amz-checksum-").to_string(),
                value.clone(),
                kind.to_string(),
            ))
        });
        if let Some((algo, value, kind)) = &checksum_out {
            x.elem(&format!("Checksum{}", algo.to_ascii_uppercase()), value)
                .elem("ChecksumType", kind);
        }
        let mut r = xml_resp(x.finish("CompleteMultipartUploadResult"));
        for (n, v) in encrypt::stored_headers(&rec) {
            r.headers_mut().insert(n, hv(&v));
        }
        if !rec.version_id.is_empty() {
            r.headers_mut()
                .insert("x-amz-version-id", hv(&rec.version_id));
        }
        Ok(r)
    }

    fn get_object_attributes(
        &self,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
    ) -> Result<Resp, S3Error> {
        let vid = version_param(q)?;
        let want: Vec<String> = header(headers, "x-amz-object-attributes")
            .unwrap_or_default()
            .split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        const KNOWN: [&str; 5] = [
            "ETag",
            "Checksum",
            "ObjectParts",
            "StorageClass",
            "ObjectSize",
        ];
        if want.is_empty() || want.iter().any(|a| !KNOWN.contains(&a.as_str())) {
            return Err(S3Error::invalid_argument(
                "Invalid attribute name specified",
            ));
        }
        let rec = self.store.head_version(bucket, key, vid.as_deref())?;
        self.read_key(&rec.sys, bucket, key, headers, "")?;
        let has = |a: &str| want.iter().any(|w| w == a);
        let checksum = rec
            .headers
            .iter()
            .find(|(k, _)| k.starts_with("x-amz-checksum-") && k != "x-amz-checksum-type")
            .map(|(k, v)| {
                (
                    k.trim_start_matches("x-amz-checksum-").to_ascii_uppercase(),
                    v.clone(),
                )
            });
        let kind = rec
            .headers
            .iter()
            .find(|(k, _)| k == "x-amz-checksum-type")
            .map_or("FULL_OBJECT", |(_, v)| v.as_str());
        let mut x = Xml::root("GetObjectAttributesResponse");
        if has("ETag") {
            x.elem("ETag", &rec.etag);
        }
        if has("Checksum")
            && let Some((algo, value)) = &checksum
        {
            x.open("Checksum")
                .elem(&format!("Checksum{algo}"), value)
                .elem("ChecksumType", kind)
                .close("Checksum");
        }
        let parts = rec.parts();
        if has("ObjectParts") && !parts.is_empty() && rec.etag.contains('-') {
            let max = q_num(headers, "x-amz-max-parts").unwrap_or(1000).min(1000) as usize;
            let marker = q_num(headers, "x-amz-part-number-marker").unwrap_or(0) as u32;
            let after: Vec<_> = parts.iter().filter(|p| p.number > marker).collect();
            let page = &after[..after.len().min(max)];
            x.open("ObjectParts")
                .elem("PartsCount", parts.len().to_string())
                .elem("PartNumberMarker", marker.to_string())
                .elem(
                    "NextPartNumberMarker",
                    page.last().map_or(marker, |p| p.number).to_string(),
                )
                .elem("MaxParts", max.to_string())
                .elem("IsTruncated", (after.len() > page.len()).to_string());
            for p in page {
                x.open("Part")
                    .elem("PartNumber", p.number.to_string())
                    .elem(
                        "Size",
                        encrypt::part_plain_size(&rec.sys, p.size).to_string(),
                    );
                if let Some((name, value)) = &p.checksum {
                    let algo = name
                        .trim_start_matches("x-amz-checksum-")
                        .to_ascii_uppercase();
                    x.elem(&format!("Checksum{algo}"), value);
                }
                x.close("Part");
            }
            x.close("ObjectParts");
        }
        if has("StorageClass") {
            let class = rec
                .headers
                .iter()
                .find(|(k, _)| k == "x-amz-storage-class")
                .map_or("STANDARD", |(_, v)| v.as_str());
            x.elem("StorageClass", class);
        }
        if has("ObjectSize") {
            x.elem("ObjectSize", compress::logical_size(&rec).to_string());
        }
        let mut r = xml_resp(x.finish("GetObjectAttributesResponse"));
        r.headers_mut()
            .insert("last-modified", hv(&http_date(rec.last_modified_ms)));
        if !rec.version_id.is_empty() || vid.is_some() {
            r.headers_mut()
                .insert("x-amz-version-id", hv(rec.version_label()));
        }
        Ok(r)
    }

    fn list_parts(&self, bucket: &str, key: &str, q: &Query) -> Result<Resp, S3Error> {
        let id = Self::upload_id(q)?;
        let up = self.store.list_parts(bucket, key, id)?;
        let max = match q.get("max-parts") {
            None => 1000,
            Some(v) => v
                .parse::<usize>()
                .map_err(|_| S3Error::invalid_argument("max-parts must be an integer"))?
                .min(1000),
        };
        let marker: u32 = match q.get("part-number-marker") {
            None | Some("") => 0,
            Some(v) => v
                .parse()
                .map_err(|_| S3Error::invalid_argument("part-number-marker must be an integer"))?,
        };
        let after: Vec<_> = up.parts.iter().filter(|p| p.number > marker).collect();
        let page = &after[..after.len().min(max)];
        let truncated = after.len() > page.len();
        let mut x = Xml::root("ListPartsResult");
        x.elem("Bucket", bucket)
            .elem("Key", key)
            .elem("UploadId", id);
        let uowner = Self::owner_from_sys(&up.sys, &self.bucket_owner(bucket)?);
        Self::owner(&mut x, "Initiator", &uowner);
        Self::owner(&mut x, "Owner", &uowner);
        x.elem("StorageClass", "STANDARD")
            .elem("PartNumberMarker", marker.to_string());
        x.elem(
            "NextPartNumberMarker",
            page.last().map_or(marker, |p| p.number).to_string(),
        );
        x.elem("MaxParts", max.to_string())
            .elem("IsTruncated", truncated.to_string());
        for p in page {
            x.open("Part")
                .elem("PartNumber", p.number.to_string())
                .elem("LastModified", iso8601(up.initiated_ms))
                .elem("ETag", quote(&p.etag))
                .elem(
                    "Size",
                    encrypt::part_plain_size(&up.sys, p.size).to_string(),
                );
            if let Some((name, value)) = &p.checksum {
                let algo = name
                    .trim_start_matches("x-amz-checksum-")
                    .to_ascii_uppercase();
                x.elem(&format!("Checksum{algo}"), value);
            }
            x.close("Part");
        }
        Ok(xml_resp(x.finish("ListPartsResult")))
    }

    fn list_uploads(&self, bucket: &str, q: &Query) -> Result<Resp, S3Error> {
        let bowner = self.bucket_owner(bucket)?;
        let prefix = q.get("prefix").unwrap_or("");
        let key_marker = q.get("key-marker").unwrap_or("");
        let id_marker = q.get("upload-id-marker").unwrap_or("");
        let max = match q.get("max-uploads") {
            None => 1000,
            Some(v) => v
                .parse::<usize>()
                .map_err(|_| S3Error::invalid_argument("max-uploads must be an integer"))?
                .min(1000),
        };
        let delimiter = q.get("delimiter").filter(|d| !d.is_empty());
        let mut all: Vec<(String, fs_store::UploadRecord)> = self
            .store
            .list_uploads(bucket)?
            .into_iter()
            .filter(|(_, u)| u.key.starts_with(prefix))
            .filter(|(id, u)| {
                key_marker.is_empty()
                    || u.key.as_str() > key_marker
                    || (u.key == key_marker && !id_marker.is_empty() && id.as_str() > id_marker)
            })
            .collect();
        all.sort_by(|a, b| {
            (a.1.key.as_str(), a.1.initiated_ms, a.0.as_str()).cmp(&(
                b.1.key.as_str(),
                b.1.initiated_ms,
                b.0.as_str(),
            ))
        });
        let mut prefixes: Vec<String> = Vec::new();
        let mut uploads = Vec::new();
        for (id, u) in &all {
            if let Some(d) = delimiter
                && let Some(i) = u.key[prefix.len()..].find(d)
            {
                let cp = format!(
                    "{prefix}{}",
                    &u.key[prefix.len()..prefix.len() + i + d.len()]
                );
                if !prefixes.contains(&cp) {
                    prefixes.push(cp);
                }
                continue;
            }
            uploads.push((id, u));
        }
        let truncated = uploads.len() > max;
        uploads.truncate(max);
        let mut x = Xml::root("ListMultipartUploadsResult");
        x.elem("Bucket", bucket)
            .elem("KeyMarker", key_marker)
            .elem("UploadIdMarker", id_marker);
        if let Some((id, u)) = uploads.last() {
            x.elem("NextKeyMarker", &u.key)
                .elem("NextUploadIdMarker", id.as_str());
        }
        x.elem("Prefix", prefix).opt("Delimiter", delimiter);
        x.elem("MaxUploads", max.to_string())
            .elem("IsTruncated", truncated.to_string());
        for (id, u) in uploads {
            x.open("Upload")
                .elem("Key", &u.key)
                .elem("UploadId", id.as_str());
            let uowner = Self::owner_from_sys(&u.sys, &bowner);
            Self::owner(&mut x, "Initiator", &uowner);
            Self::owner(&mut x, "Owner", &uowner);
            x.elem("StorageClass", "STANDARD")
                .elem("Initiated", iso8601(u.initiated_ms))
                .close("Upload");
        }
        for p in prefixes {
            x.open("CommonPrefixes")
                .elem("Prefix", p)
                .close("CommonPrefixes");
        }
        Ok(xml_resp(x.finish("ListMultipartUploadsResult")))
    }
}

/// A parsed `Range` header.
#[derive(Debug, PartialEq, Eq)]
pub enum RangeSpec {
    /// No usable range: serve the whole object.
    None,
    /// Bytes `start..end`.
    Satisfiable(u64, u64),
    /// Valid syntax, but outside the object.
    Unsatisfiable,
}

/// Parses a single-range `bytes=` header against an object of `size` bytes.
pub fn parse_range(v: &str, size: u64) -> RangeSpec {
    let Some(spec) = v.trim().strip_prefix("bytes=") else {
        return RangeSpec::None;
    };
    if spec.contains(',') {
        return RangeSpec::None; // multiple ranges are not supported by S3 either
    }
    let Some((a, b)) = spec.split_once('-') else {
        return RangeSpec::None;
    };
    let (a, b) = (a.trim(), b.trim());
    match (a.parse::<u64>().ok(), b.parse::<u64>().ok()) {
        (None, Some(n)) if a.is_empty() => {
            if n == 0 {
                RangeSpec::Unsatisfiable
            } else {
                RangeSpec::Satisfiable(size.saturating_sub(n), size)
            }
        }
        (Some(s), None) if b.is_empty() => {
            if s >= size {
                RangeSpec::Unsatisfiable
            } else {
                RangeSpec::Satisfiable(s, size)
            }
        }
        (Some(s), Some(e)) if s <= e => {
            if s >= size {
                RangeSpec::Unsatisfiable
            } else {
                RangeSpec::Satisfiable(s, (e + 1).min(size))
            }
        }
        _ => RangeSpec::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), RangeSpec::Satisfiable(0, 10));
        assert_eq!(
            parse_range("bytes=90-", 100),
            RangeSpec::Satisfiable(90, 100)
        );
        assert_eq!(
            parse_range("bytes=-10", 100),
            RangeSpec::Satisfiable(90, 100)
        );
        assert_eq!(
            parse_range("bytes=-200", 100),
            RangeSpec::Satisfiable(0, 100)
        );
        assert_eq!(
            parse_range("bytes=50-1000", 100),
            RangeSpec::Satisfiable(50, 100)
        );
        assert_eq!(parse_range("bytes=100-", 100), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-", 0), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range("bytes=5-1", 100), RangeSpec::None);
        assert_eq!(parse_range("bytes=0-1,5-6", 100), RangeSpec::None);
        assert_eq!(parse_range("items=0-1", 100), RangeSpec::None);
    }
}
