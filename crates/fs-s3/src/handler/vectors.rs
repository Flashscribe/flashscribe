//! The Amazon S3 Vectors API (`s3vectors`, REST-JSON, SigV4).
//!
//! Vector buckets hold vector indexes; an index holds vectors of a fixed
//! dimension under string keys, each with optional JSON metadata, and is
//! queried for the nearest neighbours of a vector (cosine or Euclidean),
//! optionally filtered on metadata. Every operation of the 2025-07-15 API
//! is served except the ENHANCED index mode and its text queries.
//!
//! Storage: buckets, indexes and vectors are system records in the
//! replicated metadata store (`vxb/<bucket>`, `vxi/<bucket>/<index>`,
//! `vxv/<uid>/<key>`), so every write is durable and visible on every node
//! once acknowledged (as on AWS, writes are strongly consistent). An
//! index's vectors are keyed by a random id given at creation, so a
//! deleted and re-created index starts empty while the old one's vectors
//! are cleared.
//!
//! Queries: each node keeps an in-memory IVF index per vector index
//! ([`fs_search::ivf`]). A write also records the keys it changed in a
//! change log (`vxl/<uid>/<stamp><nonce>`) and a new generation
//! (`vxg/<uid>`, the same stamp), in the same transaction. Stamps are
//! hybrid logical: the writer's clock, but past the previous write's
//! stamp, so they increase whatever the skew between nodes. A query whose
//! generation is not the node's re-reads the keys logged since its last
//! stamp (less a minute, for two writes racing from nodes with skewed
//! clocks), or reloads everything when its copy is older than the log
//! (kept 10 minutes of stamps). Each result is then checked against the
//! stored record (a hash of it), and stale ones are replaced, so a query
//! never returns a deleted or overwritten vector.
//!
//! Permissions: IAM actions `s3vectors:<Operation>` on the bucket or index
//! ARN (`arn:aws:s3vectors:<region>:000000000000:bucket/<b>[/index/<i>]`),
//! from the caller's policies and the vector bucket's policy. A query that
//! filters or returns metadata also needs `s3vectors:GetVectors`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use base64::Engine;
use fs_core_io::Disk;
use fs_iam::{Decision, Policy};
use fs_search::filter::Filter;
use fs_search::ivf::{Ivf, Metric};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::authz::Caller;
use super::{Resp, S3Service};

/// The account id in ARNs.
pub const ACCOUNT: &str = "000000000000";
/// The operations served at `POST /<Operation>`.
pub const OPS: &[&str] = &[
    "CreateVectorBucket",
    "GetVectorBucket",
    "ListVectorBuckets",
    "DeleteVectorBucket",
    "PutVectorBucketPolicy",
    "GetVectorBucketPolicy",
    "DeleteVectorBucketPolicy",
    "PutVectorBucketDefaultIndexMode",
    "CreateIndex",
    "GetIndex",
    "ListIndexes",
    "DeleteIndex",
    "UpdateIndexMode",
    "UpdateMetadataConfiguration",
    "PutVectors",
    "GetVectors",
    "ListVectors",
    "DeleteVectors",
    "QueryVectors",
];
/// Largest request body (500 vectors of 4,096 dimensions as JSON).
pub const MAX_BODY: usize = 64 << 20;
/// The tagging operations' path prefix (`/tags/<arn>`).
pub const TAGS_PREFIX: &str = "/tags/";

const BUCKET_PREFIX: &str = "vxb/";
const INDEX_PREFIX: &str = "vxi/";
const VECTOR_PREFIX: &str = "vxv/";
const LOG_PREFIX: &str = "vxl/";
const GEN_PREFIX: &str = "vxg/";
/// Change-log entries are kept this long; a node whose copy is older
/// reloads the index.
const LOG_KEEP_MS: u64 = 10 * 60_000;
/// Clock skew tolerated between nodes writing the log.
const SKEW_MS: u64 = 60_000;
/// Largest topK.
const MAX_TOP_K: u64 = 100;
/// Vectors compared at least per query (more lists are probed when the
/// index is small).
const MIN_SCAN: usize = 20_000;
/// Candidates examined at most per query (stale ones are replaced).
const MAX_CANDIDATES: usize = 4096;
/// Metadata limits per vector (serialized JSON bytes): all of it, and the
/// filterable part.
const MAX_METADATA: usize = 40 << 10;
const MAX_FILTERABLE: usize = 2 << 10;
const MAX_METADATA_KEYS: usize = 50;
/// Indexes per vector bucket.
const MAX_INDEXES: usize = 10_000;

/// An error in the S3 Vectors wire format.
#[derive(Debug)]
pub(crate) struct VErr {
    status: u16,
    code: &'static str,
    message: String,
}

impl VErr {
    fn validation(m: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "ValidationException",
            message: m.into(),
        }
    }
    fn not_found(m: impl Into<String>) -> Self {
        Self {
            status: 404,
            code: "NotFoundException",
            message: m.into(),
        }
    }
    fn conflict(m: impl Into<String>) -> Self {
        Self {
            status: 409,
            code: "ConflictException",
            message: m.into(),
        }
    }
    fn quota(m: impl Into<String>) -> Self {
        Self {
            status: 402,
            code: "ServiceQuotaExceededException",
            message: m.into(),
        }
    }
    fn denied() -> Self {
        Self {
            status: 403,
            code: "AccessDeniedException",
            message: "Access Denied".into(),
        }
    }
    fn internal(m: impl std::fmt::Display) -> Self {
        Self {
            status: 500,
            code: "InternalServerException",
            message: m.to_string(),
        }
    }
}

impl From<fs_store::StoreError> for VErr {
    fn from(e: fs_store::StoreError) -> Self {
        match e {
            fs_store::StoreError::InsufficientDrives { .. } | fs_store::StoreError::Poisoned => {
                Self {
                    status: 503,
                    code: "ServiceUnavailableException",
                    message: e.to_string(),
                }
            }
            _ => Self::internal(e),
        }
    }
}

fn err_resp(e: &VErr) -> Resp {
    let mut r = super::admin::json_resp(e.status, &json!({"message": e.message}));
    if let Ok(v) = http::HeaderValue::from_str(e.code) {
        r.headers_mut().insert("x-amzn-errortype", v);
    }
    r
}

/// Whether a request is for this API: `POST /<Operation>` with no query,
/// or the tagging paths.
pub(crate) fn is_vectors(method: &http::Method, path: &str, query_empty: bool) -> bool {
    if path.starts_with("/tags/arn:") && path.contains(":s3vectors:") {
        return true;
    }
    method == http::Method::POST
        && query_empty
        && path.strip_prefix('/').is_some_and(|op| OPS.contains(&op))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VBucket {
    /// Creation time (Unix seconds).
    created: f64,
    #[serde(default)]
    encryption: Option<Value>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VIndex {
    created: f64,
    dimension: usize,
    /// `cosine` or `euclidean`.
    metric: String,
    #[serde(default)]
    non_filterable: Vec<String>,
    /// Names this index's vectors, log and generation.
    uid: u64,
    #[serde(default)]
    encryption: Option<Value>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

impl VIndex {
    fn metric(&self) -> Metric {
        if self.metric == "euclidean" {
            Metric::Euclidean
        } else {
            Metric::Cosine
        }
    }
}

/// A stored vector: its floats (little-endian f32, base64) and metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VRec {
    d: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    m: Option<Value>,
}

impl VRec {
    fn floats(&self) -> Option<Vec<f32>> {
        let b = base64::engine::general_purpose::STANDARD
            .decode(&self.d)
            .ok()?;
        if b.len() % 4 != 0 {
            return None;
        }
        Some(
            b.chunks_exact(4)
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect(),
        )
    }
}

fn encode_floats(v: &[f32]) -> String {
    let mut b = Vec::with_capacity(v.len() * 4);
    for x in v {
        b.extend_from_slice(&x.to_le_bytes());
    }
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// FNV-1a, to tell a stored record from the one a node indexed.
fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn bucket_name(b: &str) -> String {
    format!("{BUCKET_PREFIX}{b}")
}
fn index_name(b: &str, i: &str) -> String {
    format!("{INDEX_PREFIX}{b}/{i}")
}
fn vector_prefix(uid: u64) -> String {
    format!("{VECTOR_PREFIX}{uid:016x}/")
}
fn vector_name(uid: u64, key: &str) -> String {
    format!("{VECTOR_PREFIX}{uid:016x}/{key}")
}
fn log_prefix(uid: u64) -> String {
    format!("{LOG_PREFIX}{uid:016x}/")
}
fn gen_name(uid: u64) -> String {
    format!("{GEN_PREFIX}{uid:016x}")
}

/// Bucket and index names: 3 to 63 of `[a-z0-9-.]`, starting and ending
/// with a letter or digit.
fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    (3..=63).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'.')
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
}

fn str_field<'a>(req: &'a Value, name: &str) -> Result<Option<&'a str>, VErr> {
    match &req[name] {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        _ => Err(VErr::validation(format!("{name} must be a string"))),
    }
}

fn bool_field(req: &Value, name: &str) -> Result<bool, VErr> {
    match &req[name] {
        Value::Null => Ok(false),
        Value::Bool(b) => Ok(*b),
        _ => Err(VErr::validation(format!("{name} must be a boolean"))),
    }
}

fn int_field(req: &Value, name: &str, min: u64, max: u64) -> Result<Option<u64>, VErr> {
    match &req[name] {
        Value::Null => Ok(None),
        v => match v.as_u64() {
            Some(n) if (min..=max).contains(&n) => Ok(Some(n)),
            _ => Err(VErr::validation(format!(
                "{name} must be an integer from {min} to {max}"
            ))),
        },
    }
}

/// Parses a bucket ARN's or index ARN's names.
fn parse_arn(arn: &str) -> Option<(String, Option<String>)> {
    let rest = arn.strip_prefix("arn:aws")?;
    let mut parts = rest.splitn(6, ':');
    let _partition_suffix = parts.next()?;
    if parts.next()? != "s3vectors" {
        return None;
    }
    let _region = parts.next()?;
    let _account = parts.next()?;
    let res = parts.next()?;
    let mut segs = res.split('/');
    if segs.next()? != "bucket" {
        return None;
    }
    let b = segs.next()?.to_string();
    match (segs.next(), segs.next(), segs.next()) {
        (None, _, _) => Some((b, None)),
        (Some("index"), Some(i), None) => Some((b, Some(i.to_string()))),
        _ => None,
    }
}

fn token_encode(s: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

fn token_decode(t: &str) -> Result<String, VErr> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| VErr::validation("invalid nextToken"))
}

/// A node's copy of an index for queries.
struct Loaded {
    /// The generation it reflects (`None`: not loaded).
    generation: Option<Option<String>>,
    ivf: Ivf,
    ids: HashMap<String, u32>,
    /// By id: the key, the record's hash and its filterable metadata.
    keys: Vec<String>,
    hashes: Vec<u64>,
    meta: Vec<Option<Map<String, Value>>>,
    dead: usize,
    /// Log entries from this stamp (less the skew) are re-read.
    cursor_ms: u64,
}

impl Loaded {
    fn new(ix: &VIndex) -> Self {
        Self {
            generation: None,
            ivf: Ivf::new(ix.dimension, ix.metric()),
            ids: HashMap::new(),
            keys: Vec::new(),
            hashes: Vec::new(),
            meta: Vec::new(),
            dead: 0,
            cursor_ms: 0,
        }
    }

    /// Replaces `key`'s entry with the stored record `raw` (none: deleted).
    fn apply(&mut self, ix: &VIndex, key: &str, raw: Option<&str>) {
        if let Some(id) = self.ids.remove(key) {
            self.ivf.remove(id);
            self.meta[id as usize] = None;
            self.dead += 1;
        }
        let Some(raw) = raw else { return };
        let Ok(rec) = serde_json::from_str::<VRec>(raw) else {
            return;
        };
        let Some(v) = rec.floats().filter(|v| v.len() == ix.dimension) else {
            return;
        };
        let id = self.ivf.add(&v);
        debug_assert_eq!(id as usize, self.keys.len());
        self.keys.push(key.to_string());
        self.hashes.push(fnv(raw));
        let meta = match rec.m {
            Some(Value::Object(mut m)) => {
                m.retain(|k, _| !ix.non_filterable.contains(k));
                Some(m)
            }
            _ => None,
        };
        self.meta.push(meta);
        self.ids.insert(key.to_string(), id);
    }
}

/// Per-node query state of vector indexes.
#[derive(Default)]
pub(crate) struct VectorCache {
    map: Mutex<HashMap<u64, Arc<Mutex<Loaded>>>>,
    /// Testing only: never refresh a loaded index.
    frozen: std::sync::atomic::AtomicBool,
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    fn vector_arn(&self, b: &str, i: Option<&str>) -> String {
        let region = self.region();
        match i {
            Some(i) => format!("arn:aws:s3vectors:{region}:{ACCOUNT}:bucket/{b}/index/{i}"),
            None => format!("arn:aws:s3vectors:{region}:{ACCOUNT}:bucket/{b}"),
        }
    }

    fn now_secs_f(&self) -> f64 {
        self.now_ms() as f64 / 1000.0
    }

    fn vbucket(&self, b: &str) -> Result<Option<VBucket>, VErr> {
        Ok(self
            .store
            .sys_get(&bucket_name(b))?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    fn vindex(&self, b: &str, i: &str) -> Result<Option<VIndex>, VErr> {
        Ok(self
            .store
            .sys_get(&index_name(b, i))?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    fn need_bucket(&self, b: &str) -> Result<VBucket, VErr> {
        self.vbucket(b)?
            .ok_or_else(|| VErr::not_found(format!("vector bucket {b} does not exist")))
    }

    fn need_index(&self, b: &str, i: &str) -> Result<VIndex, VErr> {
        self.need_bucket(b)?;
        self.vindex(b, i)?
            .ok_or_else(|| VErr::not_found(format!("index {i} does not exist in {b}")))
    }

    /// The bucket a request names (by name or ARN).
    fn target_bucket(&self, req: &Value) -> Result<String, VErr> {
        if let Some(arn) = str_field(req, "vectorBucketArn")? {
            return match parse_arn(arn) {
                Some((b, None)) => Ok(b),
                _ => Err(VErr::validation("invalid vectorBucketArn")),
            };
        }
        str_field(req, "vectorBucketName")?
            .map(str::to_string)
            .ok_or_else(|| VErr::validation("vectorBucketName or vectorBucketArn is required"))
    }

    /// The index a request names (by bucket and name, or ARN).
    fn target_index(&self, req: &Value) -> Result<(String, String), VErr> {
        if let Some(arn) = str_field(req, "indexArn")? {
            return match parse_arn(arn) {
                Some((b, Some(i))) => Ok((b, i)),
                _ => Err(VErr::validation("invalid indexArn")),
            };
        }
        let b = str_field(req, "vectorBucketName")?
            .ok_or_else(|| VErr::validation("vectorBucketName or indexArn is required"))?;
        let i = str_field(req, "indexName")?
            .ok_or_else(|| VErr::validation("indexName or indexArn is required"))?;
        Ok((b.to_string(), i.to_string()))
    }

    /// Allows `s3vectors:<action>` on `resource` when the caller's policies
    /// or the bucket's policy allow it and neither denies it.
    fn vector_allow(
        &self,
        caller: &Caller,
        action: &str,
        bucket: Option<&VBucket>,
        resource: &str,
    ) -> Result<(), VErr> {
        if caller.is_root() {
            return Ok(());
        }
        let action = format!("s3vectors:{action}");
        let principal = caller.principal();
        let ctx = BTreeMap::new();
        let req = fs_iam::Request {
            action: &action,
            resource,
            principal: Some(&principal),
            context: &ctx,
        };
        let identity = caller.id.as_ref().map_or(Decision::NotApplicable, |i| {
            self.identity_decision(i, &req, "", "")
        });
        let bucket_policy = bucket
            .and_then(|b| b.policy.as_deref())
            .and_then(|p| Policy::parse(p, true).ok())
            .map_or(Decision::NotApplicable, |p| p.evaluate(&req));
        if identity == Decision::Deny || bucket_policy == Decision::Deny {
            return Err(VErr::denied());
        }
        if identity == Decision::Allow || bucket_policy == Decision::Allow {
            return Ok(());
        }
        Err(VErr::denied())
    }

    /// Runs operation `op` as the identity with `access_key` (empty:
    /// anonymous), as the API does after authenticating a request; errors
    /// are `(code, message)`.
    pub async fn vectors_as(
        &self,
        access_key: &str,
        op: &str,
        req: &Value,
    ) -> Result<Value, (String, String)> {
        let caller = if access_key.is_empty() {
            Caller::anonymous()
        } else {
            match self.directory().resolve(access_key) {
                Some(id) => Caller { id: Some(id) },
                None => return Err(("AccessDeniedException".into(), "unknown key".into())),
            }
        };
        self.vector_op(op, &caller, req)
            .await
            .map_err(|e| (e.code.to_string(), e.message))
    }

    /// Testing only: with `true`, a node never refreshes an index it has
    /// loaded (the simulator's canary that its checker sees missed writes).
    #[doc(hidden)]
    pub fn vectors_freeze_cache_for_testing(&self, frozen: bool) {
        self.vector_cache
            .frozen
            .store(frozen, std::sync::atomic::Ordering::SeqCst);
    }

    /// Serves an S3 Vectors request (already authenticated).
    pub(crate) async fn vectors(
        &self,
        method: &http::Method,
        path: &str,
        query: &super::Query,
        caller: &Caller,
        req: &Value,
    ) -> Resp {
        let out = if let Some(arn) = path.strip_prefix(TAGS_PREFIX) {
            self.vector_tags(method, arn, query, caller, req)
        } else {
            let op = path.trim_start_matches('/');
            self.vector_op(op, caller, req).await
        };
        match out {
            Ok(v) => super::admin::json_resp(200, &v),
            Err(e) => err_resp(&e),
        }
    }

    async fn vector_op(&self, op: &str, caller: &Caller, req: &Value) -> Result<Value, VErr> {
        if !req.is_object() {
            return Err(VErr::validation("the request body must be a JSON object"));
        }
        match op {
            "CreateVectorBucket" => {
                let b = str_field(req, "vectorBucketName")?
                    .ok_or_else(|| VErr::validation("vectorBucketName is required"))?;
                if !valid_name(b) {
                    return Err(VErr::validation("invalid vector bucket name"));
                }
                let arn = self.vector_arn(b, None);
                self.vector_allow(caller, op, None, &arn)?;
                if self.vbucket(b)?.is_some() {
                    return Err(VErr::conflict(format!("vector bucket {b} already exists")));
                }
                let vb = VBucket {
                    created: self.now_secs_f(),
                    encryption: Some(encryption(req)?),
                    policy: None,
                    tags: tags(req)?,
                };
                self.put_bucket(b, &vb)?;
                Ok(json!({"vectorBucketArn": arn}))
            }
            "GetVectorBucket" => {
                let b = self.target_bucket(req)?;
                let vb = self.vbucket(&b)?;
                let arn = self.vector_arn(&b, None);
                self.vector_allow(caller, op, vb.as_ref(), &arn)?;
                let vb =
                    vb.ok_or_else(|| VErr::not_found(format!("vector bucket {b} does not exist")))?;
                Ok(json!({"vectorBucket": {
                    "vectorBucketName": b,
                    "vectorBucketArn": arn,
                    "creationTime": vb.created,
                    "encryptionConfiguration": vb.encryption.unwrap_or_else(default_encryption),
                }}))
            }
            "ListVectorBuckets" => {
                let arn = format!("arn:aws:s3vectors:{}:{ACCOUNT}:bucket/*", self.region());
                self.vector_allow(caller, op, None, &arn)?;
                let max = int_field(req, "maxResults", 1, 500)?.unwrap_or(500) as usize;
                let prefix = str_field(req, "prefix")?.unwrap_or("");
                let after = str_field(req, "nextToken")?
                    .map(token_decode)
                    .transpose()?
                    .map(|b| bucket_name(&b));
                let rows = self.store.sys_scan(
                    &format!("{BUCKET_PREFIX}{prefix}"),
                    after.as_deref(),
                    max + 1,
                )?;
                let more = rows.len() > max;
                let mut out = Vec::new();
                let mut last = None;
                for (n, v) in rows.into_iter().take(max) {
                    let b = n.trim_start_matches(BUCKET_PREFIX).to_string();
                    let created = serde_json::from_str::<VBucket>(&v).map_or(0.0, |x| x.created);
                    out.push(json!({
                        "vectorBucketName": b,
                        "vectorBucketArn": self.vector_arn(&b, None),
                        "creationTime": created,
                    }));
                    last = Some(b);
                }
                let mut r = json!({"vectorBuckets": out});
                if more && let Some(l) = last {
                    r["nextToken"] = json!(token_encode(&l));
                }
                Ok(r)
            }
            "DeleteVectorBucket" => {
                let b = self.target_bucket(req)?;
                let vb = self.vbucket(&b)?;
                self.vector_allow(caller, op, vb.as_ref(), &self.vector_arn(&b, None))?;
                if vb.is_none() {
                    return Err(VErr::not_found(format!("vector bucket {b} does not exist")));
                }
                if !self
                    .store
                    .sys_scan(&format!("{INDEX_PREFIX}{b}/"), None, 1)?
                    .is_empty()
                {
                    return Err(VErr::conflict(format!("vector bucket {b} is not empty")));
                }
                self.store.sys_set(&bucket_name(&b), None)?;
                Ok(json!({}))
            }
            "PutVectorBucketPolicy" | "GetVectorBucketPolicy" | "DeleteVectorBucketPolicy" => {
                let b = self.target_bucket(req)?;
                let vb = self.vbucket(&b)?;
                self.vector_allow(caller, op, vb.as_ref(), &self.vector_arn(&b, None))?;
                let mut vb =
                    vb.ok_or_else(|| VErr::not_found(format!("vector bucket {b} does not exist")))?;
                match op {
                    "GetVectorBucketPolicy" => match vb.policy {
                        Some(p) => Ok(json!({"policy": p})),
                        None => Err(VErr::not_found("the vector bucket has no policy")),
                    },
                    "DeleteVectorBucketPolicy" => {
                        vb.policy = None;
                        self.put_bucket(&b, &vb)?;
                        Ok(json!({}))
                    }
                    _ => {
                        let p = str_field(req, "policy")?
                            .ok_or_else(|| VErr::validation("policy is required"))?;
                        Policy::parse(p, true).map_err(|e| VErr::validation(e.to_string()))?;
                        vb.policy = Some(p.to_string());
                        self.put_bucket(&b, &vb)?;
                        Ok(json!({}))
                    }
                }
            }
            "PutVectorBucketDefaultIndexMode" | "UpdateIndexMode" => {
                let field = if op == "UpdateIndexMode" {
                    "indexMode"
                } else {
                    "defaultIndexMode"
                };
                let (b, i) = if op == "UpdateIndexMode" {
                    let (b, i) = self.target_index(req)?;
                    (b, Some(i))
                } else {
                    (self.target_bucket(req)?, None)
                };
                let vb = self.vbucket(&b)?;
                self.vector_allow(caller, op, vb.as_ref(), &self.vector_arn(&b, i.as_deref()))?;
                match &i {
                    Some(i) => {
                        self.need_index(&b, i)?;
                    }
                    None => {
                        self.need_bucket(&b)?;
                    }
                }
                index_mode(req, field)?;
                Ok(json!({}))
            }
            "CreateIndex" => {
                let b = self.target_bucket(req)?;
                let i = str_field(req, "indexName")?
                    .ok_or_else(|| VErr::validation("indexName is required"))?;
                let vb = self.vbucket(&b)?;
                let arn = self.vector_arn(&b, Some(i));
                self.vector_allow(caller, op, vb.as_ref(), &arn)?;
                if !valid_name(i) {
                    return Err(VErr::validation("invalid index name"));
                }
                if vb.is_none() {
                    return Err(VErr::not_found(format!("vector bucket {b} does not exist")));
                }
                if str_field(req, "dataType")? != Some("float32") {
                    return Err(VErr::validation("dataType must be float32"));
                }
                let dimension = int_field(req, "dimension", 1, 4096)?
                    .ok_or_else(|| VErr::validation("dimension is required"))?
                    as usize;
                let metric = match str_field(req, "distanceMetric")? {
                    Some(m @ ("cosine" | "euclidean")) => m.to_string(),
                    _ => {
                        return Err(VErr::validation(
                            "distanceMetric must be cosine or euclidean",
                        ));
                    }
                };
                index_mode(req, "indexMode")?;
                let mut non_filterable = Vec::new();
                match &req["metadataConfiguration"] {
                    Value::Null => {}
                    Value::Object(m) => {
                        if m.get("textSearchConfigurations")
                            .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
                        {
                            return Err(VErr::validation("text search is not supported"));
                        }
                        if let Some(keys) = m.get("nonFilterableMetadataKeys") {
                            let keys = keys.as_array().ok_or_else(|| {
                                VErr::validation("nonFilterableMetadataKeys must be a list")
                            })?;
                            if keys.len() > 10 {
                                return Err(VErr::validation(
                                    "at most 10 non-filterable metadata keys",
                                ));
                            }
                            for k in keys {
                                match k.as_str() {
                                    Some(k) if !k.is_empty() && k.len() <= 63 => {
                                        non_filterable.push(k.to_string());
                                    }
                                    _ => {
                                        return Err(VErr::validation(
                                            "invalid non-filterable metadata key",
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    _ => return Err(VErr::validation("metadataConfiguration must be an object")),
                }
                if self.vindex(&b, i)?.is_some() {
                    return Err(VErr::conflict(format!("index {i} already exists")));
                }
                if self
                    .store
                    .sys_scan(&format!("{INDEX_PREFIX}{b}/"), None, MAX_INDEXES)?
                    .len()
                    >= MAX_INDEXES
                {
                    return Err(VErr::quota("too many indexes in the vector bucket"));
                }
                let ix = VIndex {
                    created: self.now_secs_f(),
                    dimension,
                    metric,
                    non_filterable,
                    uid: self.entropy.next_u64(),
                    encryption: Some(match &req["encryptionConfiguration"] {
                        Value::Null => vb
                            .and_then(|v| v.encryption)
                            .unwrap_or_else(default_encryption),
                        _ => encryption(req)?,
                    }),
                    tags: tags(req)?,
                };
                self.put_index(&b, i, &ix)?;
                Ok(json!({"indexArn": arn}))
            }
            "GetIndex" => {
                let (b, i) = self.target_index(req)?;
                let vb = self.vbucket(&b)?;
                let arn = self.vector_arn(&b, Some(&i));
                self.vector_allow(caller, op, vb.as_ref(), &arn)?;
                let ix = self.need_index(&b, &i)?;
                let mut index = json!({
                    "vectorBucketName": b,
                    "indexName": i,
                    "indexArn": arn,
                    "creationTime": ix.created,
                    "dataType": "float32",
                    "dimension": ix.dimension,
                    "distanceMetric": ix.metric,
                    "indexMode": "CLASSIC",
                    "encryptionConfiguration": ix.encryption.clone().unwrap_or_else(default_encryption),
                });
                if !ix.non_filterable.is_empty() {
                    index["metadataConfiguration"] =
                        json!({"nonFilterableMetadataKeys": ix.non_filterable});
                }
                Ok(json!({"index": index}))
            }
            "ListIndexes" => {
                let b = self.target_bucket(req)?;
                let vb = self.vbucket(&b)?;
                self.vector_allow(caller, op, vb.as_ref(), &self.vector_arn(&b, None))?;
                if vb.is_none() {
                    return Err(VErr::not_found(format!("vector bucket {b} does not exist")));
                }
                let max = int_field(req, "maxResults", 1, 500)?.unwrap_or(500) as usize;
                let prefix = str_field(req, "prefix")?.unwrap_or("");
                let after = str_field(req, "nextToken")?
                    .map(token_decode)
                    .transpose()?
                    .map(|i| index_name(&b, &i));
                let rows = self.store.sys_scan(
                    &format!("{INDEX_PREFIX}{b}/{prefix}"),
                    after.as_deref(),
                    max + 1,
                )?;
                let more = rows.len() > max;
                let mut out = Vec::new();
                let mut last = None;
                let p = format!("{INDEX_PREFIX}{b}/");
                for (n, v) in rows.into_iter().take(max) {
                    let i = n.trim_start_matches(&p).to_string();
                    let created = serde_json::from_str::<VIndex>(&v).map_or(0.0, |x| x.created);
                    out.push(json!({
                        "vectorBucketName": b,
                        "indexName": i,
                        "indexArn": self.vector_arn(&b, Some(&i)),
                        "creationTime": created,
                    }));
                    last = Some(i);
                }
                let mut r = json!({"indexes": out});
                if more && let Some(l) = last {
                    r["nextToken"] = json!(token_encode(&l));
                }
                Ok(r)
            }
            "DeleteIndex" => {
                let (b, i) = self.target_index(req)?;
                let vb = self.vbucket(&b)?;
                self.vector_allow(caller, op, vb.as_ref(), &self.vector_arn(&b, Some(&i)))?;
                let ix = self.need_index(&b, &i)?;
                // Gone at once; its vectors are cleared after.
                self.store.sys_set(&index_name(&b, &i), None)?;
                self.drop_index_data(ix.uid)?;
                Ok(json!({}))
            }
            "UpdateMetadataConfiguration" => {
                let (b, i) = self.target_index(req)?;
                let vb = self.vbucket(&b)?;
                let arn = self.vector_arn(&b, Some(&i));
                self.vector_allow(caller, op, vb.as_ref(), &arn)?;
                self.need_index(&b, &i)?;
                for f in ["add", "delete"] {
                    if req[f]["textSearchConfigurations"]
                        .as_array()
                        .is_some_and(|a| !a.is_empty())
                    {
                        return Err(VErr::validation("text search is not supported"));
                    }
                }
                Ok(json!({"indexArn": arn}))
            }
            "PutVectors" | "GetVectors" | "ListVectors" | "DeleteVectors" | "QueryVectors" => {
                let (b, i) = self.target_index(req)?;
                let vb = self.vbucket(&b)?;
                let arn = self.vector_arn(&b, Some(&i));
                self.vector_allow(caller, op, vb.as_ref(), &arn)?;
                if op == "QueryVectors"
                    && (bool_field(req, "returnMetadata")? || !req["filter"].is_null())
                {
                    self.vector_allow(caller, "GetVectors", vb.as_ref(), &arn)?;
                }
                let ix = self.need_index(&b, &i)?;
                match op {
                    "PutVectors" => self.put_vectors(&ix, req),
                    "GetVectors" => self.get_vectors(&ix, req),
                    "ListVectors" => self.list_vectors(&ix, req),
                    "DeleteVectors" => self.delete_vectors(&ix, req),
                    _ => self.query_vectors(&ix, req),
                }
            }
            _ => Err(VErr::validation(format!("unknown operation {op}"))),
        }
    }

    fn put_bucket(&self, b: &str, vb: &VBucket) -> Result<(), VErr> {
        let v = serde_json::to_string(vb).map_err(VErr::internal)?;
        Ok(self.store.sys_set(&bucket_name(b), Some(&v))?)
    }

    fn put_index(&self, b: &str, i: &str, ix: &VIndex) -> Result<(), VErr> {
        let v = serde_json::to_string(ix).map_err(VErr::internal)?;
        Ok(self.store.sys_set(&index_name(b, i), Some(&v))?)
    }

    /// Removes an index's vectors, log and generation.
    fn drop_index_data(&self, uid: u64) -> Result<(), VErr> {
        for prefix in [vector_prefix(uid), log_prefix(uid)] {
            loop {
                let names: Vec<String> = self
                    .store
                    .sys_scan(&prefix, None, 1000)?
                    .into_iter()
                    .map(|(n, _)| n)
                    .collect();
                if names.is_empty() {
                    break;
                }
                self.store.sys_remove(&names)?;
            }
        }
        self.store.sys_set(&gen_name(uid), None)?;
        if let Ok(mut m) = self.vector_cache.map.lock() {
            m.remove(&uid);
        }
        Ok(())
    }

    /// Writes vector records and the change-log entry and new generation
    /// that make other nodes see them, in one transaction.
    fn write_vectors(
        &self,
        ix: &VIndex,
        mut changes: Vec<(String, Option<String>)>,
        keys: Vec<String>,
    ) -> Result<(), VErr> {
        // A hybrid logical stamp: this node's time, but after the last
        // write's stamp, so log order does not depend on clock skew.
        let last = stamp_of(self.store.sys_get(&gen_name(ix.uid))?.as_deref());
        let ts = self.now_ms().max(last + 1);
        let nonce = self.entropy.next_u64();
        let entry = format!("{}{ts:016x}{nonce:016x}", log_prefix(ix.uid));
        let keys = serde_json::to_string(&keys).map_err(VErr::internal)?;
        changes.push((entry, Some(keys)));
        changes.push((gen_name(ix.uid), Some(format!("{ts:016x}{nonce:016x}"))));
        self.store.sys_apply(&changes)?;
        // Trim log entries past their keep time (in stamps).
        let horizon = ts.saturating_sub(LOG_KEEP_MS);
        let old: Vec<String> = self
            .store
            .sys_scan(&log_prefix(ix.uid), None, 256)?
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| {
                let t = &n[n.len().saturating_sub(32)..n.len().saturating_sub(16)];
                u64::from_str_radix(t, 16).is_ok_and(|t| t < horizon)
            })
            .collect();
        if !old.is_empty() {
            self.store.sys_remove(&old)?;
        }
        Ok(())
    }

    fn put_vectors(&self, ix: &VIndex, req: &Value) -> Result<Value, VErr> {
        let list = req["vectors"]
            .as_array()
            .filter(|a| (1..=500).contains(&a.len()))
            .ok_or_else(|| VErr::validation("vectors must hold 1 to 500 vectors"))?;
        let mut recs: BTreeMap<String, String> = BTreeMap::new();
        for (n, v) in list.iter().enumerate() {
            let key = v["key"]
                .as_str()
                .filter(|k| (1..=1024).contains(&k.len()))
                .ok_or_else(|| {
                    VErr::validation(format!("vectors[{n}].key must be 1 to 1024 characters"))
                })?;
            let data = floats(&v["data"], ix.dimension)
                .map_err(|e| VErr::validation(format!("vectors[{n}].data: {e}")))?;
            if ix.metric == "cosine" && data.iter().all(|x| *x == 0.0) {
                return Err(VErr::validation(format!(
                    "vectors[{n}].data: a zero vector has no cosine distance"
                )));
            }
            let m = match &v["metadata"] {
                Value::Null => None,
                Value::Object(m) => {
                    check_metadata(m, &ix.non_filterable)
                        .map_err(|e| VErr::validation(format!("vectors[{n}].metadata: {e}")))?;
                    Some(Value::Object(m.clone()))
                }
                _ => {
                    return Err(VErr::validation(format!(
                        "vectors[{n}].metadata must be an object"
                    )));
                }
            };
            let rec = VRec {
                d: encode_floats(&data),
                m,
            };
            recs.insert(
                key.to_string(),
                serde_json::to_string(&rec).map_err(VErr::internal)?,
            );
        }
        let keys: Vec<String> = recs.keys().cloned().collect();
        let changes = recs
            .into_iter()
            .map(|(k, v)| (vector_name(ix.uid, &k), Some(v)))
            .collect();
        self.write_vectors(ix, changes, keys)?;
        Ok(json!({}))
    }

    fn delete_vectors(&self, ix: &VIndex, req: &Value) -> Result<Value, VErr> {
        let keys = key_list(req, 500)?;
        let changes = keys
            .iter()
            .map(|k| (vector_name(ix.uid, k), None))
            .collect();
        self.write_vectors(ix, changes, keys)?;
        Ok(json!({}))
    }

    fn get_vectors(&self, ix: &VIndex, req: &Value) -> Result<Value, VErr> {
        let keys = key_list(req, 100)?;
        let (data, meta) = (
            bool_field(req, "returnData")?,
            bool_field(req, "returnMetadata")?,
        );
        let mut out = Vec::new();
        for k in keys {
            if let Some(raw) = self.store.sys_get(&vector_name(ix.uid, &k))? {
                out.push(vector_json(&k, &raw, data, meta)?);
            }
        }
        Ok(json!({"vectors": out}))
    }

    fn list_vectors(&self, ix: &VIndex, req: &Value) -> Result<Value, VErr> {
        let max = int_field(req, "maxResults", 1, 1000)?.unwrap_or(500) as usize;
        let count = int_field(req, "segmentCount", 1, 16)?;
        let index = int_field(req, "segmentIndex", 0, 15)?;
        let segment = match (count, index) {
            (None, None) => None,
            (Some(c), Some(i)) if i < c => Some((c, i)),
            (Some(_), Some(_)) => {
                return Err(VErr::validation("segmentIndex must be below segmentCount"));
            }
            _ => {
                return Err(VErr::validation(
                    "segmentCount and segmentIndex go together",
                ));
            }
        };
        let (data, meta) = (
            bool_field(req, "returnData")?,
            bool_field(req, "returnMetadata")?,
        );
        let prefix = vector_prefix(ix.uid);
        let mut after = str_field(req, "nextToken")?
            .map(token_decode)
            .transpose()?
            .map(|k| vector_name(ix.uid, &k));
        let mut out = Vec::new();
        let mut more = false;
        // Bounded work per call: a segment's keys are spread over the scan.
        let mut budget = max * 16;
        'scan: loop {
            let rows = self.store.sys_scan(&prefix, after.as_deref(), 1000)?;
            let full = rows.len() == 1000;
            for (n, raw) in rows {
                after = Some(n.clone());
                let k = &n[prefix.len()..];
                let mine = segment.is_none_or(|(c, i)| fnv(k) % c == i);
                if mine {
                    if out.len() == max {
                        more = true;
                        break 'scan;
                    }
                    out.push(vector_json(k, &raw, data, meta)?);
                }
                budget = budget.saturating_sub(1);
                if budget == 0 {
                    more = true;
                    break 'scan;
                }
            }
            if !full {
                break;
            }
        }
        let mut r = json!({"vectors": out});
        if more && let Some(a) = after {
            // Resume after the last key returned or passed over.
            let last = if out_len(&r) == max {
                r["vectors"][max - 1]["key"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_default()
            } else {
                a[prefix.len()..].to_string()
            };
            r["nextToken"] = json!(token_encode(&last));
        }
        Ok(r)
    }

    /// The node's copy of an index, brought up to date.
    fn vector_loaded(&self, ix: &VIndex) -> Result<Arc<Mutex<Loaded>>, VErr> {
        let entry = {
            let mut m = self
                .vector_cache
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            m.entry(ix.uid)
                .or_insert_with(|| Arc::new(Mutex::new(Loaded::new(ix))))
                .clone()
        };
        let generation = self.store.sys_get(&gen_name(ix.uid))?;
        let mut l = entry.lock().unwrap_or_else(|e| e.into_inner());
        let frozen = self
            .vector_cache
            .frozen
            .load(std::sync::atomic::Ordering::SeqCst);
        if l.generation.as_ref() == Some(&generation) || frozen && l.generation.is_some() {
            drop(l);
            return Ok(entry);
        }
        // Reload when the log may have been trimmed past this copy.
        let stamp = stamp_of(generation.as_deref());
        let full = l.generation.is_none()
            || l.cursor_ms + LOG_KEEP_MS <= stamp + SKEW_MS
            || l.dead > 1024 && l.dead > l.ids.len();
        if full {
            let mut fresh = Loaded::new(ix);
            let prefix = vector_prefix(ix.uid);
            let mut after: Option<String> = None;
            loop {
                let rows = self.store.sys_scan(&prefix, after.as_deref(), 1000)?;
                let done = rows.len() < 1000;
                for (n, raw) in &rows {
                    fresh.apply(ix, &n[prefix.len()..], Some(raw));
                }
                after = rows.last().map(|(n, _)| n.clone());
                if done {
                    break;
                }
            }
            fresh.cursor_ms = stamp;
            *l = fresh;
        } else {
            // Re-read the keys of every log entry since the cursor (less
            // the skew: entries from another node may be slightly older).
            let prefix = log_prefix(ix.uid);
            let from = format!("{prefix}{:016x}", l.cursor_ms.saturating_sub(SKEW_MS));
            let mut after = Some(from);
            let mut keys: HashSet<String> = HashSet::new();
            let mut newest = l.cursor_ms;
            loop {
                let rows = self.store.sys_scan(&prefix, after.as_deref(), 1000)?;
                let done = rows.len() < 1000;
                for (n, v) in &rows {
                    if let Some(t) = n
                        .get(prefix.len()..prefix.len() + 16)
                        .and_then(|t| u64::from_str_radix(t, 16).ok())
                    {
                        newest = newest.max(t);
                    }
                    if let Ok(ks) = serde_json::from_str::<Vec<String>>(v) {
                        keys.extend(ks);
                    }
                }
                after = rows.last().map(|(n, _)| n.clone());
                if done {
                    break;
                }
            }
            for k in keys {
                let raw = self.store.sys_get(&vector_name(ix.uid, &k))?;
                l.apply(ix, &k, raw.as_deref());
            }
            l.cursor_ms = newest;
        }
        l.generation = Some(generation);
        drop(l);
        Ok(entry)
    }

    fn query_vectors(&self, ix: &VIndex, req: &Value) -> Result<Value, VErr> {
        let k = int_field(req, "topK", 1, MAX_TOP_K)?
            .ok_or_else(|| VErr::validation("topK is required"))? as usize;
        if !req["queryTexts"].is_null() {
            return Err(VErr::validation("text queries are not supported"));
        }
        index_mode(req, "queryMode")?;
        let q = floats(&req["queryVector"], ix.dimension)
            .map_err(|e| VErr::validation(format!("queryVector: {e}")))?;
        let filter = match &req["filter"] {
            Value::Null => None,
            f => Some(Filter::parse(f).map_err(|e| VErr::validation(format!("filter: {}", e.0)))?),
        };
        let (want_meta, want_dist) = (
            bool_field(req, "returnMetadata")?,
            bool_field(req, "returnDistance")?,
        );
        let loaded = self.vector_loaded(ix)?;
        let empty = Map::new();
        let mut hits: Vec<(String, f32, String)> = Vec::new();
        let mut rejected: HashSet<u32> = HashSet::new();
        let mut fetch = (k * 2).max(16);
        loop {
            let cands: Vec<(u32, f32, String, u64)> = {
                let l = loaded.lock().unwrap_or_else(|e| e.into_inner());
                let keep = |id: u32| {
                    !rejected.contains(&id)
                        && filter.as_ref().is_none_or(|f| {
                            f.matches(l.meta[id as usize].as_ref().unwrap_or(&empty))
                        })
                };
                // At least MIN_SCAN vectors are compared: small indexes
                // exactly, large ones over enough lists.
                let (n, lists) = (l.ivf.len().max(1), l.ivf.lists().max(1));
                let nprobe = l.ivf.default_nprobe().max((lists * MIN_SCAN).div_ceil(n));
                l.ivf
                    .search(&q, fetch, nprobe, keep)
                    .into_iter()
                    .map(|(id, d)| (id, d, l.keys[id as usize].clone(), l.hashes[id as usize]))
                    .collect()
            };
            let exhausted = cands.len() < fetch;
            hits.clear();
            let mut stale = false;
            for (id, d, key, hash) in cands {
                // The stored record must still be the one indexed.
                match self.store.sys_get(&vector_name(ix.uid, &key))? {
                    Some(raw) if fnv(&raw) == hash => {
                        hits.push((key, d, raw));
                        if hits.len() == k {
                            break;
                        }
                    }
                    _ => {
                        rejected.insert(id);
                        stale = true;
                    }
                }
            }
            if hits.len() >= k || exhausted || fetch >= MAX_CANDIDATES || !stale {
                break;
            }
            fetch = (fetch * 4).min(MAX_CANDIDATES);
        }
        let mut out = Vec::with_capacity(hits.len());
        for (key, d, raw) in hits {
            let mut v = json!({"key": key});
            if want_dist {
                v["distance"] = json!(d);
            }
            if want_meta {
                let rec: VRec = serde_json::from_str(&raw).map_err(VErr::internal)?;
                if let Some(m) = rec.m {
                    v["metadata"] = m;
                }
            }
            out.push(v);
        }
        Ok(json!({"vectors": out, "distanceMetric": ix.metric}))
    }

    /// `GET|POST|DELETE /tags/<arn>`.
    fn vector_tags(
        &self,
        method: &http::Method,
        arn: &str,
        query: &super::Query,
        caller: &Caller,
        req: &Value,
    ) -> Result<Value, VErr> {
        let (b, i) = parse_arn(arn).ok_or_else(|| VErr::validation("invalid resource ARN"))?;
        let vb = self.vbucket(&b)?;
        let op = match *method {
            http::Method::GET => "ListTagsForResource",
            http::Method::POST => "TagResource",
            http::Method::DELETE => "UntagResource",
            _ => return Err(VErr::validation("unsupported method")),
        };
        self.vector_allow(caller, op, vb.as_ref(), arn)?;
        let mut vb =
            vb.ok_or_else(|| VErr::not_found(format!("vector bucket {b} does not exist")))?;
        let mut ix = match &i {
            Some(i) => Some(self.need_index(&b, i)?),
            None => None,
        };
        let tags = match &mut ix {
            Some(ix) => &mut ix.tags,
            None => &mut vb.tags,
        };
        match op {
            "ListTagsForResource" => return Ok(json!({"tags": tags})),
            "TagResource" => {
                let add = self::tags(req)?;
                if add.is_empty() {
                    return Err(VErr::validation("tags is required"));
                }
                tags.extend(add);
                if tags.len() > 50 {
                    return Err(VErr::validation("at most 50 tags"));
                }
            }
            _ => {
                for (k, v) in &query.0 {
                    if k == "tagKeys" {
                        tags.remove(v);
                    }
                }
            }
        }
        match (&ix, &i) {
            (Some(ix), Some(i)) => self.put_index(&b, i, ix)?,
            _ => self.put_bucket(&b, &vb)?,
        }
        Ok(json!({}))
    }
}

/// The stamp in a generation value (0 for none).
fn stamp_of(generation: Option<&str>) -> u64 {
    generation
        .and_then(|g| g.get(..16))
        .and_then(|t| u64::from_str_radix(t, 16).ok())
        .unwrap_or(0)
}

fn out_len(r: &Value) -> usize {
    r["vectors"].as_array().map_or(0, Vec::len)
}

fn default_encryption() -> Value {
    json!({"sseType": "AES256"})
}

fn encryption(req: &Value) -> Result<Value, VErr> {
    match &req["encryptionConfiguration"] {
        Value::Null => Ok(default_encryption()),
        Value::Object(m) => match m.get("sseType").and_then(Value::as_str) {
            None | Some("AES256") => Ok(default_encryption()),
            Some("aws:kms") => Err(VErr::validation(
                "SSE-KMS vector buckets are not supported; use AES256",
            )),
            Some(_) => Err(VErr::validation("sseType must be AES256 or aws:kms")),
        },
        _ => Err(VErr::validation(
            "encryptionConfiguration must be an object",
        )),
    }
}

fn tags(req: &Value) -> Result<BTreeMap<String, String>, VErr> {
    match &req["tags"] {
        Value::Null => Ok(BTreeMap::new()),
        Value::Object(m) => m
            .iter()
            .map(|(k, v)| match v.as_str() {
                Some(v) if !k.is_empty() && k.len() <= 128 && v.len() <= 256 => {
                    Ok((k.clone(), v.to_string()))
                }
                _ => Err(VErr::validation("invalid tag")),
            })
            .collect(),
        _ => Err(VErr::validation("tags must be an object")),
    }
}

/// Only the CLASSIC index mode is supported.
fn index_mode(req: &Value, field: &str) -> Result<(), VErr> {
    match str_field(req, field)? {
        None | Some("CLASSIC") => Ok(()),
        Some("ENHANCED") => Err(VErr::validation("the ENHANCED index mode is not supported")),
        Some(_) => Err(VErr::validation(format!(
            "{field} must be CLASSIC or ENHANCED"
        ))),
    }
}

/// `{"float32": [...]}` of `dims` finite numbers.
fn floats(v: &Value, dims: usize) -> Result<Vec<f32>, String> {
    let list = v["float32"]
        .as_array()
        .ok_or("must be {\"float32\": [numbers]}")?;
    if list.len() != dims {
        return Err(format!("has {} dimensions, the index {dims}", list.len()));
    }
    list.iter()
        .map(|x| {
            x.as_f64()
                .map(|f| f as f32)
                .filter(|f| f.is_finite())
                .ok_or_else(|| "holds a value that is not a finite number".to_string())
        })
        .collect()
}

fn key_list(req: &Value, max: usize) -> Result<Vec<String>, VErr> {
    let list = req["keys"]
        .as_array()
        .filter(|a| (1..=max).contains(&a.len()))
        .ok_or_else(|| VErr::validation(format!("keys must hold 1 to {max} keys")))?;
    list.iter()
        .map(|k| {
            k.as_str()
                .filter(|k| (1..=1024).contains(&k.len()))
                .map(str::to_string)
                .ok_or_else(|| VErr::validation("each key is 1 to 1024 characters"))
        })
        .collect()
}

fn check_metadata(m: &Map<String, Value>, non_filterable: &[String]) -> Result<(), String> {
    if m.len() > MAX_METADATA_KEYS {
        return Err(format!("at most {MAX_METADATA_KEYS} keys"));
    }
    let size = serde_json::to_string(m).map_or(usize::MAX, |s| s.len());
    if size > MAX_METADATA {
        return Err(format!("larger than {MAX_METADATA} bytes"));
    }
    let filterable: Map<String, Value> = m
        .iter()
        .filter(|(k, _)| !non_filterable.contains(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let fsize = serde_json::to_string(&filterable).map_or(usize::MAX, |s| s.len());
    if fsize > MAX_FILTERABLE {
        return Err(format!(
            "filterable metadata is larger than {MAX_FILTERABLE} bytes"
        ));
    }
    Ok(())
}

fn vector_json(key: &str, raw: &str, data: bool, meta: bool) -> Result<Value, VErr> {
    let mut v = json!({"key": key});
    if !data && !meta {
        return Ok(v);
    }
    let rec: VRec = serde_json::from_str(raw).map_err(VErr::internal)?;
    if data {
        let f = rec
            .floats()
            .ok_or_else(|| VErr::internal("a stored vector is damaged"))?;
        v["data"] = json!({"float32": f});
    }
    if meta && let Some(m) = rec.m {
        v["metadata"] = m;
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arns_parse() {
        assert_eq!(
            parse_arn("arn:aws:s3vectors:us-east-1:000000000000:bucket/b1"),
            Some(("b1".into(), None))
        );
        assert_eq!(
            parse_arn("arn:aws:s3vectors:us-east-1:000000000000:bucket/b1/index/i-2"),
            Some(("b1".into(), Some("i-2".into())))
        );
        assert_eq!(parse_arn("arn:aws:s3:::b1"), None);
        assert_eq!(parse_arn("arn:aws:s3vectors:r:1:bucket/b/index/i/x"), None);
    }

    #[test]
    fn names_and_floats() {
        assert!(valid_name("my-bucket.1"));
        assert!(!valid_name("My"));
        assert!(!valid_name("-ab"));
        assert!(!valid_name("ab"));
        let v = vec![1.5f32, -0.25, 3.0];
        let r = VRec {
            d: encode_floats(&v),
            m: None,
        };
        assert_eq!(r.floats(), Some(v));
        assert!(floats(&json!({"float32": [1, 2]}), 3).is_err());
        assert!(floats(&json!({"float32": [1, 2, "x"]}), 3).is_err());
        assert_eq!(
            floats(&json!({"float32": [1, 2, 3]}), 3),
            Ok(vec![1.0, 2.0, 3.0])
        );
    }
}
