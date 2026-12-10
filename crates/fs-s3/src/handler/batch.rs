//! Batch jobs, as MinIO's `mc batch`: one-off jobs over a bucket's
//! objects, run in the background by the server (in a cluster, by the
//! coordinator) and resumed after a restart.
//!
//! - `replicate`: copies objects (every version, delete markers included,
//!   with their ids, through MinIO's replication protocol) from a local
//!   bucket to a remote one, or the latest objects from a remote bucket into
//!   a local one. Filters: age, creation time, tags, metadata.
//! - `expire`: removes objects by rules (name, age, tags, metadata, size;
//!   `purge.retainVersions`), and objects whose latest version is a delete
//!   marker (rule type `deleted`).
//! - `keyrotate`: rewraps encrypted objects' keys under another key (see
//!   the KMS module).
//! - `reencrypt`: rewrites SSE-S3 and SSE-KMS versions written in content
//!   format 1 (AES-CTR, not authenticated) in format 2, in place: same
//!   version ids, ETags, checksums and metadata (see `crate::sse`).
//!
//! A job is a JSON document with MinIO's field names (`fsc batch start`
//! also reads MinIO's YAML job files). Its state, kept in the system
//! setting `batch/job/{id}`, records where it got to, so a pass handles
//! one page and a restart continues from there.

use fs_core_io::Disk;
use fs_store::{ObjectRecord, StoreError, VersionEntry, VersionQuery};
use serde_json::{Value, json};

use super::S3Service;
use super::replicate::HttpRemote;
use crate::replication::{Op, Target, Task};

/// System settings holding jobs.
pub const PREFIX: &str = "batch/job/";

/// Versions looked at per pass.
const PAGE: usize = 500;

/// A duration such as `7d`, `12h`, `30m`, `45s`, `2w` (ms).
pub fn parse_duration_ms(s: &str) -> Option<u64> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = n.parse().ok()?;
    let mul = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        "w" => 7 * 86_400_000,
        _ => return None,
    };
    n.checked_mul(mul)
}

fn parse_size(s: &str) -> Option<u64> {
    let t = s.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (n, unit) = t.split_at(split);
    let n: u64 = n.parse().ok()?;
    let mul: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "ki" | "kib" => 1 << 10,
        "m" | "mb" => 1_000_000,
        "mi" | "mib" => 1 << 20,
        "g" | "gb" => 1_000_000_000,
        "gi" | "gib" => 1 << 30,
        "t" | "tb" => 1_000_000_000_000,
        "ti" | "tib" => 1 << 40,
        _ => return None,
    };
    n.checked_mul(mul)
}

/// What versions a job (or an expire rule) takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// Key glob (`*`, `?`), on the key after the prefix... or the whole key.
    pub name: Option<String>,
    /// Written at least this long ago (ms).
    pub older_than: Option<u64>,
    /// Written at most this long ago (ms).
    pub newer_than: Option<u64>,
    /// Written before (ms since the epoch).
    pub created_before: Option<u64>,
    /// Written after (ms since the epoch).
    pub created_after: Option<u64>,
    /// Tags that must all match (values are globs).
    pub tags: Vec<(String, String)>,
    /// User metadata that must all match (values are globs).
    pub metadata: Vec<(String, String)>,
    /// Smaller than (bytes).
    pub size_lt: Option<u64>,
    /// Larger than (bytes).
    pub size_gt: Option<u64>,
}

fn pairs(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    Some((
                        p["key"].as_str()?.to_string(),
                        p["value"].as_str().unwrap_or("*").to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

impl Filter {
    /// From a filter object (`flags.filter`, or an expire rule).
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let dur = |k: &str| -> Result<Option<u64>, String> {
            match v[k].as_str().filter(|s| !s.is_empty()) {
                None => Ok(None),
                Some(s) => parse_duration_ms(s)
                    .map(Some)
                    .ok_or_else(|| format!("{k}: {s:?} is not a duration (7d, 12h, 30m)")),
            }
        };
        let time = |k: &str| -> Result<Option<u64>, String> {
            match v[k].as_str().filter(|s| !s.is_empty()) {
                None => Ok(None),
                Some(s) => crate::time::parse_iso8601(s)
                    .map(Some)
                    .ok_or_else(|| format!("{k}: {s:?} is not an RFC 3339 time")),
            }
        };
        let size = |k: &str| -> Result<Option<u64>, String> {
            match v["size"][k].as_str().filter(|s| !s.is_empty()) {
                None => Ok(v["size"][k].as_u64()),
                Some(s) => parse_size(s)
                    .map(Some)
                    .ok_or_else(|| format!("size.{k}: {s:?} is not a size")),
            }
        };
        Ok(Self {
            name: v["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            older_than: dur("olderThan")?,
            newer_than: dur("newerThan")?,
            created_before: time("createdBefore")?,
            created_after: time("createdAfter")?,
            tags: pairs(&v["tags"]),
            metadata: pairs(&v["metadata"]),
            size_lt: size("lessThan")?,
            size_gt: size("greaterThan")?,
        })
    }

    /// Whether version `r` of `key` matches, at `now_ms`.
    pub fn matches(&self, key: &str, r: &ObjectRecord, now_ms: u64) -> bool {
        let age = now_ms.saturating_sub(r.last_modified_ms);
        let size = super::compress::logical_size(r);
        self.name
            .as_ref()
            .is_none_or(|g| crate::config::wildcard(g, key, false))
            && self.older_than.is_none_or(|d| age >= d)
            && self.newer_than.is_none_or(|d| age <= d)
            && self.created_before.is_none_or(|t| r.last_modified_ms < t)
            && self.created_after.is_none_or(|t| r.last_modified_ms > t)
            && self.size_lt.is_none_or(|n| size < n)
            && self.size_gt.is_none_or(|n| size > n)
            && self.tags.iter().all(|(k, g)| {
                r.tags
                    .iter()
                    .any(|(tk, tv)| tk == k && crate::config::wildcard(g, tv, false))
            })
            && self.metadata.iter().all(|(k, g)| {
                let k = k.to_ascii_lowercase();
                let k = k.strip_prefix("x-amz-meta-").unwrap_or(&k);
                r.user_meta
                    .iter()
                    .any(|(mk, mv)| mk == k && crate::config::wildcard(g, mv, false))
                    || r.headers
                        .iter()
                        .any(|(hk, hv)| *hk == k && crate::config::wildcard(g, hv, false))
            })
    }
}

/// An endpoint of a replicate job: local when `endpoint` is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Side {
    /// Bucket.
    pub bucket: String,
    /// Key prefix.
    pub prefix: String,
    /// `http(s)://host:port` of a remote side.
    pub endpoint: String,
    /// Remote credentials.
    pub access_key: String,
    /// Remote secret.
    pub secret_key: String,
}

impl Side {
    fn from_json(v: &Value) -> Result<Self, String> {
        let s = |x: &Value| x.as_str().unwrap_or_default().trim().to_string();
        let side = Self {
            bucket: s(&v["bucket"]),
            prefix: s(&v["prefix"]),
            endpoint: s(&v["endpoint"]).trim_end_matches('/').to_string(),
            access_key: s(&v["credentials"]["accessKey"]),
            secret_key: s(&v["credentials"]["secretKey"]),
        };
        if side.bucket.is_empty() {
            return Err("a bucket is required".into());
        }
        if !side.endpoint.is_empty() && (side.access_key.is_empty() || side.secret_key.is_empty()) {
            return Err(format!("{}: credentials are required", side.endpoint));
        }
        Ok(side)
    }

    fn remote(&self) -> bool {
        !self.endpoint.is_empty()
    }
}

/// An expire rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpireRule {
    /// `object` (latest versions that are objects) or `deleted` (keys whose
    /// latest version is a delete marker).
    pub deleted: bool,
    /// Which.
    pub filter: Filter,
    /// Keep this many newest versions and remove the rest (`object` rules;
    /// without it the object is deleted as a DELETE would).
    pub retain_versions: Option<usize>,
}

/// A job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    /// Copy objects between a local and a remote bucket.
    Replicate {
        /// From.
        source: Side,
        /// To.
        target: Side,
        /// Which.
        filter: Filter,
    },
    /// Remove objects.
    Expire {
        /// Bucket.
        bucket: String,
        /// Prefix.
        prefix: String,
        /// Rules; a key goes if any rule matches.
        rules: Vec<ExpireRule>,
    },
    /// Rewrap encrypted objects' keys.
    KeyRotate {
        /// Bucket.
        bucket: String,
        /// Prefix.
        prefix: String,
        /// `sse-s3` or `sse-kms`.
        kind: String,
        /// The KMS key (`sse-kms`).
        key: String,
        /// Which.
        filter: Filter,
    },
    /// Rewrite format 1 encrypted versions in format 2.
    Reencrypt {
        /// Bucket.
        bucket: String,
        /// Prefix.
        prefix: String,
        /// Which.
        filter: Filter,
    },
}

impl Spec {
    /// From a job document (`{"replicate": {...}}`, `{"expire": ...}`,
    /// `{"keyrotate": ...}`).
    pub fn from_json(v: &Value) -> Result<Self, String> {
        if let Some(r) = v.get("replicate") {
            let source = Side::from_json(&r["source"]).map_err(|e| format!("source: {e}"))?;
            let target = Side::from_json(&r["target"]).map_err(|e| format!("target: {e}"))?;
            if source.remote() == target.remote() {
                return Err("one side of a replicate job must be this server (no endpoint), the other remote".into());
            }
            return Ok(Self::Replicate {
                source,
                target,
                filter: Filter::from_json(&r["flags"]["filter"])?,
            });
        }
        if let Some(e) = v.get("expire") {
            let bucket = e["bucket"].as_str().unwrap_or_default().to_string();
            if bucket.is_empty() {
                return Err("expire: a bucket is required".into());
            }
            let rules = e["rules"]
                .as_array()
                .ok_or("expire: rules are required")?
                .iter()
                .map(|r| {
                    let deleted = match r["type"].as_str().unwrap_or("object") {
                        "object" => false,
                        "deleted" => true,
                        t => return Err(format!("expire: rule type {t:?} (object or deleted)")),
                    };
                    Ok(ExpireRule {
                        deleted,
                        filter: Filter::from_json(r)?,
                        retain_versions: r["purge"]["retainVersions"]
                            .as_u64()
                            .and_then(|n| usize::try_from(n).ok()),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            if rules.is_empty() {
                return Err("expire: at least one rule is required".into());
            }
            return Ok(Self::Expire {
                bucket,
                prefix: e["prefix"].as_str().unwrap_or_default().to_string(),
                rules,
            });
        }
        if let Some(k) = v.get("keyrotate") {
            let bucket = k["bucket"].as_str().unwrap_or_default().to_string();
            if bucket.is_empty() {
                return Err("keyrotate: a bucket is required".into());
            }
            let kind = k["encryption"]["type"]
                .as_str()
                .unwrap_or("sse-s3")
                .to_ascii_lowercase();
            let key = k["encryption"]["key"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            match kind.as_str() {
                "sse-s3" => {}
                "sse-kms" if !key.is_empty() => {}
                "sse-kms" => return Err("keyrotate: sse-kms needs a key".into()),
                t => {
                    return Err(format!(
                        "keyrotate: encryption type {t:?} (sse-s3 or sse-kms)"
                    ));
                }
            }
            return Ok(Self::KeyRotate {
                bucket,
                prefix: k["prefix"].as_str().unwrap_or_default().to_string(),
                kind,
                key,
                filter: Filter::from_json(&k["flags"]["filter"])?,
            });
        }
        if let Some(k) = v.get("reencrypt") {
            let bucket = k["bucket"].as_str().unwrap_or_default().to_string();
            if bucket.is_empty() {
                return Err("reencrypt: a bucket is required".into());
            }
            return Ok(Self::Reencrypt {
                bucket,
                prefix: k["prefix"].as_str().unwrap_or_default().to_string(),
                filter: Filter::from_json(&k["flags"]["filter"])?,
            });
        }
        Err("a job is one of replicate, expire, keyrotate or reencrypt".into())
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Replicate { .. } => "replicate",
            Self::Expire { .. } => "expire",
            Self::KeyRotate { .. } => "keyrotate",
            Self::Reencrypt { .. } => "reencrypt",
        }
    }

    /// The local bucket the job works on.
    pub fn local_bucket(&self) -> &str {
        match self {
            Self::Replicate { source, target, .. } => {
                if source.remote() {
                    &target.bucket
                } else {
                    &source.bucket
                }
            }
            Self::Expire { bucket, .. }
            | Self::KeyRotate { bucket, .. }
            | Self::Reencrypt { bucket, .. } => bucket,
        }
    }
}

/// Removes credentials from a job document (for listings).
fn redact(mut v: Value) -> Value {
    for side in ["source", "target"] {
        if v["replicate"][side]["credentials"].is_object() {
            v["replicate"][side]["credentials"] = json!({"accessKey": v["replicate"][side]["credentials"]["accessKey"], "secretKey": "*REDACTED*"});
        }
    }
    v
}

/// A key and its versions, newest first.
type KeyVersions = (String, Vec<ObjectRecord>);

/// Lists versions key by key: whole keys only, in order, after key
/// `after`. Returns the keys and whether there are more.
fn next_keys<D>(
    svc: &S3Service<D>,
    bucket: &str,
    prefix: &str,
    after: Option<&str>,
) -> Result<(Vec<KeyVersions>, bool), StoreError>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    let mut keys: Vec<(String, Vec<ObjectRecord>)> = Vec::new();
    let mut q = VersionQuery {
        prefix: prefix.to_string(),
        key_marker: after.map(str::to_string),
        max_keys: PAGE,
        ..VersionQuery::default()
    };
    loop {
        let page = svc.store.list_versions(bucket, &q)?;
        for e in &page.entries {
            let VersionEntry::Version(key, rec, _) = e else {
                continue;
            };
            match keys.last_mut() {
                Some((k, v)) if k == key => v.push(rec.clone()),
                _ => keys.push((key.clone(), vec![rec.clone()])),
            }
        }
        if !page.is_truncated {
            return Ok((keys, false));
        }
        // The last key may go on in the next page: drop it, unless it is
        // the only one (then read on).
        if keys.len() > 1 {
            keys.pop();
            return Ok((keys, true));
        }
        let Some((k, v)) = keys.last() else {
            return Ok((keys, false));
        };
        q.key_marker = Some(k.clone());
        q.version_id_marker = v.last().map(|r| r.version_label().to_string());
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Starts a job; returns its id.
    pub(super) fn batch_start(&self, doc: &Value, user: &str) -> Result<String, String> {
        let spec = Spec::from_json(doc)?;
        self.store
            .head_bucket(spec.local_bucket())
            .map_err(|e| format!("{}: {e}", spec.local_bucket()))?;
        let id = format!(
            "{}-{:012x}",
            spec.kind(),
            (self.now_ms() << 8) ^ (self.entropy() & 0xFFFF)
        );
        let state = json!({"id": id, "type": spec.kind(), "spec": doc, "status": "running",
            "user": user, "startedMs": self.now_ms(), "objects": 0, "failed": 0, "bytes": 0,
            "marker": Value::Null});
        self.store
            .sys_set(&format!("{PREFIX}{id}"), Some(&state.to_string()))
            .map_err(|e| e.to_string())?;
        Ok(id)
    }

    /// Every job's state (credentials removed).
    pub(super) fn batch_list(&self) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .store
                .sys_scan(PREFIX, after.as_deref(), 1000)
                .map_err(|e| e.to_string())?;
            let last = page.len() < 1000;
            for (_, v) in &page {
                if let Ok(mut j) = serde_json::from_str::<Value>(v) {
                    j["spec"] = redact(j["spec"].take());
                    out.push(j);
                }
            }
            after = page.last().map(|p| p.0.clone());
            if last {
                return Ok(out);
            }
        }
    }

    fn batch_get(&self, id: &str) -> Option<Value> {
        self.store
            .sys_get(&format!("{PREFIX}{id}"))
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str(&v).ok())
    }

    /// One job's state (credentials removed).
    pub(super) fn batch_describe(&self, id: &str) -> Option<Value> {
        let mut j = self.batch_get(id)?;
        j["spec"] = redact(j["spec"].take());
        Some(j)
    }

    fn batch_put(&self, j: &Value) {
        if let Some(id) = j["id"].as_str() {
            let _ = self
                .store
                .sys_set(&format!("{PREFIX}{id}"), Some(&j.to_string()));
        }
    }

    /// Cancels a running job.
    pub(super) fn batch_cancel(&self, id: &str) -> Result<(), String> {
        let mut j = self.batch_get(id).ok_or_else(|| format!("no job {id}"))?;
        if j["status"] != "running" {
            return Err(format!(
                "job {id} is {}",
                j["status"].as_str().unwrap_or("?")
            ));
        }
        j["status"] = json!("canceled");
        j["endedMs"] = json!(self.now_ms());
        self.batch_put(&j);
        Ok(())
    }

    /// Removes a finished job's record.
    pub(super) fn batch_remove(&self, id: &str) -> Result<(), String> {
        let j = self.batch_get(id).ok_or_else(|| format!("no job {id}"))?;
        if j["status"] == "running" {
            return Err(format!("job {id} is running; cancel it first"));
        }
        self.store
            .sys_set(&format!("{PREFIX}{id}"), None)
            .map_err(|e| e.to_string())
    }

    /// Runs one step (a page) of the oldest running job. Returns whether
    /// there was one.
    pub async fn batch_pass(&self) -> bool {
        let Ok(jobs) = self.batch_list() else {
            return false;
        };
        let Some(id) = jobs
            .iter()
            .filter(|j| j["status"] == "running")
            .min_by_key(|j| j["startedMs"].as_u64().unwrap_or(0))
            .and_then(|j| j["id"].as_str().map(str::to_string))
        else {
            return false;
        };
        // The stored form (with credentials).
        let Some(mut job) = self.batch_get(&id) else {
            return false;
        };
        let spec = match Spec::from_json(&job["spec"]) {
            Ok(s) => s,
            Err(e) => {
                self.batch_finish(&mut job, "failed", Some(e));
                return true;
            }
        };
        let r = match &spec {
            Spec::Replicate {
                source,
                target,
                filter,
            } if !source.remote() => self.batch_push(&mut job, source, target, filter).await,
            Spec::Replicate {
                source,
                target,
                filter,
            } => self.batch_pull(&mut job, source, target, filter).await,
            Spec::Expire {
                bucket,
                prefix,
                rules,
            } => self.batch_expire(&mut job, bucket, prefix, rules).await,
            Spec::KeyRotate {
                bucket,
                prefix,
                kind,
                key,
                filter,
            } => {
                self.batch_keyrotate(&mut job, bucket, prefix, kind, key, filter)
                    .await
            }
            Spec::Reencrypt {
                bucket,
                prefix,
                filter,
            } => self.batch_reencrypt(&mut job, bucket, prefix, filter).await,
        };
        // Cancelled meanwhile?
        if self
            .batch_get(&id)
            .is_some_and(|j| j["status"] != "running")
        {
            return true;
        }
        match r {
            Ok(true) => self.batch_finish(&mut job, "complete", None),
            Ok(false) => self.batch_put(&job),
            Err(e) => self.batch_finish(&mut job, "failed", Some(e)),
        }
        true
    }

    fn batch_finish(&self, job: &mut Value, status: &str, error: Option<String>) {
        job["status"] = json!(status);
        job["endedMs"] = json!(self.now_ms());
        if let Some(e) = error {
            job["error"] = json!(e);
        }
        self.batch_put(job);
    }

    fn count(job: &mut Value, field: &str, n: u64) {
        job[field] = json!(job[field].as_u64().unwrap_or(0) + n);
    }

    /// Local to remote: every version of each matching key, oldest first,
    /// with its id (MinIO's replication protocol).
    async fn batch_push(
        &self,
        job: &mut Value,
        source: &Side,
        target: &Side,
        filter: &Filter,
    ) -> Result<bool, String> {
        let t = Target {
            arn: String::new(),
            endpoint: target.endpoint.clone(),
            access_key: target.access_key.clone(),
            secret_key: target.secret_key.clone(),
            bucket: target.bucket.clone(),
            sync: false,
        };
        let remote = HttpRemote::<D::File>::new(&t)?;
        let after = job["marker"].as_str().map(str::to_string);
        let (keys, more) = next_keys(self, &source.bucket, &source.prefix, after.as_deref())
            .map_err(|e| e.to_string())?;
        let now = job["startedMs"].as_u64().unwrap_or_else(|| self.now_ms());
        for (key, versions) in &keys {
            let rkey = format!(
                "{}{}",
                target.prefix,
                key.strip_prefix(&source.prefix).unwrap_or(key)
            );
            let want: Vec<&ObjectRecord> = versions
                .iter()
                .rev()
                .filter(|r| r.delete_marker || filter.matches(key, r, now))
                .collect();
            // Markers only travel with versions of the key.
            if want.iter().all(|r| r.delete_marker) {
                continue;
            }
            for r in want {
                let task = Task {
                    bucket: source.bucket.clone(),
                    key: key.clone(),
                    version_id: r.version_id.clone(),
                    op: if r.delete_marker {
                        Op::DeleteMarker
                    } else {
                        Op::Put
                    },
                    arn: String::new(),
                    mtime_ms: r.last_modified_ms,
                };
                // Read from `key`, written as `rkey` (the target's prefix).
                let to = RenameRemote {
                    inner: &remote,
                    to: &rkey,
                };
                let mut sent = Err(String::new());
                for _ in 0..3 {
                    sent = self.deliver_to(&task, &to).await;
                    if sent.is_ok() {
                        break;
                    }
                }
                match sent {
                    Ok(()) => {
                        Self::count(job, "objects", 1);
                        Self::count(job, "bytes", super::compress::logical_size(r));
                    }
                    Err(e) => {
                        Self::count(job, "failed", 1);
                        job["lastError"] = json!(format!("{key}: {e}"));
                    }
                }
            }
        }
        if let Some((k, _)) = keys.last() {
            job["marker"] = json!(k);
        }
        Ok(!more)
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// What a request making this change would set off: events,
    /// replication, site replication.
    async fn batch_changed(
        &self,
        method: &http::Method,
        api: &str,
        bucket: &str,
        key: &str,
        resp: &http::HeaderMap,
        user: &str,
    ) {
        self.after_request(
            method,
            api,
            bucket,
            key,
            false,
            200,
            resp,
            (user, "", "batch", ""),
        );
        self.replicate_after(method, api, bucket, key, 200, resp)
            .await;
        self.site_after(method, bucket, key, 200);
    }

    /// Remote to local: the latest objects, written as PUTs here (so bucket
    /// encryption, compression, quotas, events and replication apply).
    async fn batch_pull(
        &self,
        job: &mut Value,
        source: &Side,
        target: &Side,
        filter: &Filter,
    ) -> Result<bool, String> {
        let client = std::sync::Arc::new(fs_client::Client::new(
            fs_client::agent(None)?,
            &source.endpoint,
            &source.access_key,
            &source.secret_key,
        ));
        let after = job["marker"].as_str().unwrap_or_default().to_string();
        let (c, b, p) = (client.clone(), source.bucket.clone(), source.prefix.clone());
        let (entries, more) = tokio::task::spawn_blocking(move || {
            // Up to a page of keys after the marker.
            enum Stop {
                Err(fs_client::S3Error),
                Enough,
            }
            impl From<fs_client::S3Error> for Stop {
                fn from(e: fs_client::S3Error) -> Self {
                    Self::Err(e)
                }
            }
            let mut out = Vec::new();
            let r = c.list_pages(&b, &p, true, |page| {
                out.extend(page.into_iter().filter(|e| !e.prefix && e.key > after));
                if out.len() >= PAGE {
                    Err(Stop::Enough)
                } else {
                    Ok(())
                }
            });
            match r {
                Ok(()) => Ok((out, false)),
                Err(Stop::Enough) => Ok((out, true)),
                Err(Stop::Err(e)) => Err(e.to_string()),
            }
        })
        .await
        .map_err(|e| e.to_string())??;
        let now = job["startedMs"].as_u64().unwrap_or_else(|| self.now_ms());
        let user = job["user"].as_str().unwrap_or_default().to_string();
        for e in &entries {
            let mut probe = ObjectRecord {
                size: e.size,
                last_modified_ms: crate::time::parse_iso8601(&e.modified).unwrap_or(0),
                ..ObjectRecord::default()
            };
            let lkey = format!(
                "{}{}",
                target.prefix,
                e.key.strip_prefix(&source.prefix).unwrap_or(&e.key)
            );
            let r = self
                .pull_one(
                    &client,
                    source,
                    &e.key,
                    &target.bucket,
                    &lkey,
                    filter,
                    &mut probe,
                    now,
                    &user,
                )
                .await;
            match r {
                Ok(true) => {
                    Self::count(job, "objects", 1);
                    Self::count(job, "bytes", e.size);
                }
                Ok(false) => {}
                Err(err) => {
                    Self::count(job, "failed", 1);
                    job["lastError"] = json!(format!("{}: {err}", e.key));
                }
            }
        }
        if let Some(e) = entries.last() {
            job["marker"] = json!(e.key);
        }
        Ok(!more)
    }

    /// Copies one remote object here; `Ok(false)`: filtered out.
    #[allow(clippy::too_many_arguments)]
    async fn pull_one(
        &self,
        client: &std::sync::Arc<fs_client::Client>,
        source: &Side,
        rkey: &str,
        bucket: &str,
        lkey: &str,
        filter: &Filter,
        probe: &mut ObjectRecord,
        now: u64,
        user: &str,
    ) -> Result<bool, String> {
        if !filter.tags.is_empty() {
            let (c, b, k) = (client.clone(), source.bucket.clone(), rkey.to_string());
            let xml = tokio::task::spawn_blocking(move || {
                c.text(
                    "GET",
                    &b,
                    &k,
                    &[("tagging", "")],
                    &[],
                    fs_client::Body::Empty,
                )
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            probe.tags = crate::config::parse_tagging(&xml, 50).map_err(|e| e.message)?;
        }
        // The object: headers first, then its content in chunks.
        let (htx, hrx) = tokio::sync::oneshot::channel();
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(4);
        let (c, b, k) = (client.clone(), source.bucket.clone(), rkey.to_string());
        let fetch = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let resp = match c.call("GET", &b, &k, &[], &[], fs_client::Body::Empty) {
                Ok(r) => r,
                Err(e) => {
                    let _ = htx.send(Err(e.to_string()));
                    return;
                }
            };
            let hs: Vec<(String, String)> = resp
                .headers_names()
                .into_iter()
                .filter_map(|n| resp.header(&n).map(|v| (n.clone(), v.to_string())))
                .collect();
            if htx.send(Ok(hs)).is_err() {
                return;
            }
            let mut r = resp.into_reader();
            loop {
                let mut buf = vec![0u8; 1 << 20];
                match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.truncate(n);
                        if tx.blocking_send(Ok(bytes::Bytes::from(buf))).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(e));
                        break;
                    }
                }
            }
        });
        let hs = hrx.await.map_err(|e| e.to_string())??;
        let mut h = http::HeaderMap::new();
        for (n, v) in &hs {
            let keep = n.starts_with("x-amz-meta-")
                || matches!(
                    n.as_str(),
                    "content-length"
                        | "content-type"
                        | "cache-control"
                        | "content-disposition"
                        | "content-encoding"
                        | "content-language"
                        | "expires"
                );
            if let (true, Ok(name), Ok(val)) = (
                keep,
                http::HeaderName::from_bytes(n.as_bytes()),
                http::HeaderValue::from_str(v),
            ) {
                h.insert(name, val);
            }
            if let Some(m) = n.strip_prefix("x-amz-meta-") {
                probe.user_meta.push((m.to_string(), v.clone()));
            }
        }
        if !filter.matches(rkey, probe, now) {
            fetch.abort();
            return Ok(false);
        }
        if !probe.tags.is_empty() {
            let q: Vec<String> = probe
                .tags
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        crate::encode::uri_encode(k, true),
                        crate::encode::uri_encode(v, true)
                    )
                })
                .collect();
            if let Ok(v) = http::HeaderValue::from_str(&q.join("&")) {
                h.insert("x-amz-tagging", v);
            }
        }
        let auth = crate::auth::AuthContext {
            access_key: user.to_string(),
            payload: crate::auth::Payload::Unsigned,
            signer: crate::auth::ChunkSigner::unused(),
        };
        let resp = self
            .put_object(bucket, lkey, &h, crate::body::Raw::Channel(rx), &auth)
            .await
            .map_err(|e| e.message)?;
        let _ = fetch.await;
        self.batch_changed(
            &http::Method::PUT,
            "putobject",
            bucket,
            lkey,
            resp.headers(),
            user,
        )
        .await;
        Ok(true)
    }

    /// Removes what the rules match.
    async fn batch_expire(
        &self,
        job: &mut Value,
        bucket: &str,
        prefix: &str,
        rules: &[ExpireRule],
    ) -> Result<bool, String> {
        let after = job["marker"].as_str().map(str::to_string);
        let (keys, more) =
            next_keys(self, bucket, prefix, after.as_deref()).map_err(|e| e.to_string())?;
        let now = job["startedMs"].as_u64().unwrap_or_else(|| self.now_ms());
        let user = job["user"].as_str().unwrap_or_default().to_string();
        for (key, versions) in &keys {
            let Some(latest) = versions.first() else {
                continue;
            };
            let Some(rule) = rules
                .iter()
                .find(|r| r.deleted == latest.delete_marker && r.filter.matches(key, latest, now))
            else {
                continue;
            };
            let remove: Vec<&ObjectRecord> = match (rule.deleted, rule.retain_versions) {
                (true, _) => versions.iter().collect(),
                (false, Some(n)) => versions.iter().skip(n).collect(),
                (false, None) => Vec::new(),
            };
            if !rule.deleted && rule.retain_versions.is_none() {
                // As a DELETE: a delete marker in a versioned bucket.
                match self.store.delete_version(bucket, key, None, false).await {
                    Ok(d) => {
                        Self::count(job, "objects", 1);
                        let mut h = http::HeaderMap::new();
                        if let Some(v) = d
                            .version_id
                            .as_deref()
                            .and_then(|v| http::HeaderValue::from_str(v).ok())
                        {
                            h.insert("x-amz-version-id", v);
                        }
                        if d.delete_marker {
                            h.insert(
                                "x-amz-delete-marker",
                                http::HeaderValue::from_static("true"),
                            );
                        }
                        self.batch_changed(
                            &http::Method::DELETE,
                            "deleteobject",
                            bucket,
                            key,
                            &h,
                            &user,
                        )
                        .await;
                    }
                    Err(e) => {
                        Self::count(job, "failed", 1);
                        job["lastError"] = json!(format!("{key}: {e}"));
                    }
                }
                continue;
            }
            for r in remove {
                match self
                    .store
                    .delete_version(bucket, key, Some(r.version_label()), false)
                    .await
                {
                    Ok(_) => {
                        Self::count(job, "objects", 1);
                        let mut h = http::HeaderMap::new();
                        if let Ok(v) = http::HeaderValue::from_str(r.version_label()) {
                            h.insert("x-amz-version-id", v);
                        }
                        self.batch_changed(
                            &http::Method::DELETE,
                            "deleteobjectversion",
                            bucket,
                            key,
                            &h,
                            &user,
                        )
                        .await;
                    }
                    Err(e) => {
                        Self::count(job, "failed", 1);
                        job["lastError"] = json!(format!("{key} {}: {e}", r.version_label()));
                    }
                }
            }
        }
        if let Some((k, _)) = keys.last() {
            job["marker"] = json!(k);
        }
        Ok(!more)
    }

    /// Rewrites SSE-S3 and SSE-KMS versions in content format 1 in format
    /// 2, in place, under a fresh data key wrapped by the same KMS key (by
    /// the configured KMS). SSE-C versions are skipped (the server does not
    /// have their keys), as are versions on a remote tier.
    async fn batch_reencrypt(
        &self,
        job: &mut Value,
        bucket: &str,
        prefix: &str,
        filter: &Filter,
    ) -> Result<bool, String> {
        let after = job["marker"].as_str().map(str::to_string);
        let (keys, more) =
            next_keys(self, bucket, prefix, after.as_deref()).map_err(|e| e.to_string())?;
        let now = job["startedMs"].as_u64().unwrap_or_else(|| self.now_ms());
        for (k, versions) in &keys {
            for r in versions {
                let Some(kind) = r.sys("sse").and_then(crate::sse::Kind::parse) else {
                    continue;
                };
                if r.delete_marker || super::encrypt::packaged(&r.sys) || !filter.matches(k, r, now)
                {
                    continue;
                }
                if kind == crate::sse::Kind::C || r.tiered().is_some() {
                    Self::count(job, "skipped", 1);
                    continue;
                }
                let vid = r.version_label().to_string();
                match self.reencrypt_version(bucket, k, r).await {
                    Ok(true) => Self::count(job, "objects", 1),
                    // Already in format 2, or changed meanwhile.
                    Ok(false) => {}
                    Err(e) => {
                        Self::count(job, "failed", 1);
                        job["lastError"] = json!(format!("{k} {vid}: {e}"));
                    }
                }
            }
        }
        if let Some((k, _)) = keys.last() {
            job["marker"] = json!(k);
        }
        Ok(!more)
    }

    /// Rewrites one version (see [`Self::batch_reencrypt`]). `Ok(false)`:
    /// nothing to do, or the version changed while it was rewritten.
    async fn reencrypt_version(
        &self,
        bucket: &str,
        key: &str,
        r: &ObjectRecord,
    ) -> Result<bool, String> {
        use super::encrypt::{DecryptStream, EncryptBody, Segments};
        let (old, _) = self
            .read_key(&r.sys, bucket, key, &http::HeaderMap::new(), "")
            .map_err(|e| e.message)?
            .ok_or("not encrypted")?;
        if old.authenticated() {
            return Ok(false);
        }
        let new = crate::sse::ObjectKey::generate(&self.random::<48>());
        let kms_key = match (r.sys("sse-dek"), r.sys("sse-kms-key")) {
            (Some(_), Some(k)) => k.to_string(),
            _ => self
                .kms()
                .map_err(|e| e.message)?
                .kms()
                .default_key()
                .to_string(),
        };
        let sys = self
            .seal_with_kms(
                &new,
                bucket,
                key,
                r.sys("sse-alg").unwrap_or("AES256"),
                &kms_key,
                r.sys("sse-context"),
            )
            .map_err(|e| e.message)?;
        let segments = Segments::of(r).map_err(|e| e.message)?;
        let vid = r.version_label().to_string();
        let mut rw = self.store.begin_rewrite(bucket, key, r);
        // Each part decrypted with the old key and sealed with the new one;
        // what lies under the encryption (compressed blocks) is unchanged.
        let written: Result<(), String> = async {
            if rw.multipart() {
                let mut at = 0u64;
                for p in r.parts() {
                    let reader = self
                        .store
                        .open_version(bucket, key, Some(&vid))
                        .await
                        .map_err(|e| e.to_string())?;
                    let range = (at, at + p.size);
                    at += p.size;
                    let stream = reader.stream(range.0, range.1, self.cfg.read_chunk);
                    let mut plain = DecryptStream::new(
                        stream,
                        Some(old.clone()),
                        segments.clone(),
                        range,
                        range,
                    );
                    let mut enc =
                        EncryptBody::new(&mut plain, Some(&new), p.number, None, self.random());
                    self.store
                        .rewrite_part(&mut rw, &p, &mut enc)
                        .await
                        .map_err(|e| e.to_string())?;
                }
            } else {
                let reader = self
                    .store
                    .open_version(bucket, key, Some(&vid))
                    .await
                    .map_err(|e| e.to_string())?;
                let range = (0, r.size);
                let stream = reader.stream(0, r.size, self.cfg.read_chunk);
                let mut plain =
                    DecryptStream::new(stream, Some(old.clone()), segments.clone(), range, range);
                let mut enc = EncryptBody::new(&mut plain, Some(&new), 1, None, self.random());
                self.store
                    .rewrite_whole(bucket, key, &mut rw, &mut enc)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = written {
            self.store.abandon_rewrite(rw).await;
            return Err(e);
        }
        let mut changes: Vec<(String, Option<String>)> = [
            "sse-key",
            "sse-dek",
            "sse-kms",
            "sse-kms-key",
            "sse-kms-key-id",
            "sse-context",
            "sse-format",
        ]
        .iter()
        .map(|n| ((*n).to_string(), None))
        .collect();
        changes.extend(sys.into_iter().map(|(k, v)| (k, Some(v))));
        self.store
            .commit_rewrite(bucket, key, rw, "sse-key", changes)
            .await
            .map_err(|e| e.to_string())
    }

    /// Rewraps the data keys of encrypted versions under a KMS key: `sse-s3`
    /// versions under the KMS's default key, `sse-kms` versions under `key`
    /// (their key id changes to it). Content is not rewritten. Versions
    /// written before the KMS (sealed under the master key) move to the KMS.
    async fn batch_keyrotate(
        &self,
        job: &mut Value,
        bucket: &str,
        prefix: &str,
        kind: &str,
        key: &str,
        filter: &Filter,
    ) -> Result<bool, String> {
        let kms = self.kms().map_err(|e| e.message)?.clone();
        let (alg_wanted, to) = if kind == "sse-kms" {
            ("aws:kms", key.to_string())
        } else {
            ("AES256", kms.kms().default_key().to_string())
        };
        kms.check(&to).map_err(|e| format!("KMS key {to}: {e}"))?;
        let after = job["marker"].as_str().map(str::to_string);
        let (keys, more) =
            next_keys(self, bucket, prefix, after.as_deref()).map_err(|e| e.to_string())?;
        let now = job["startedMs"].as_u64().unwrap_or_else(|| self.now_ms());
        for (k, versions) in &keys {
            for r in versions {
                let alg = r.sys("sse-alg").unwrap_or("AES256");
                let is_kms = alg.starts_with("aws:kms");
                if r.delete_marker
                    || r.sys("sse") != Some(crate::sse::Kind::S3.as_str())
                    || is_kms != (alg_wanted == "aws:kms")
                    || !filter.matches(k, r, now)
                {
                    continue;
                }
                // Already under the target key.
                if r.sys("sse-dek").is_some()
                    && r.sys("sse-kms-key") == Some(to.as_str())
                    && r.sys("sse-kms") == Some(kms.kms().kind())
                {
                    continue;
                }
                let vid = r.version_label().to_string();
                let res = (|| -> Result<(), String> {
                    let (ok, _) = self
                        .read_key(&r.sys, bucket, k, &http::HeaderMap::new(), "")
                        .map_err(|e| e.message)?
                        .ok_or("not encrypted")?;
                    let sys = self
                        .seal_with_kms(&ok, bucket, k, alg, &to, r.sys("sse-context"))
                        .map_err(|e| e.message)?;
                    let old_key = r.sys("sse-key").unwrap_or_default().to_string();
                    self.store
                        .update_version(bucket, k, Some(&vid), |rec| {
                            // Unchanged since it was read?
                            if rec.sys("sse-key") != Some(old_key.as_str()) {
                                return Err(fs_store::MetaError::InvalidState(
                                    "the version changed".into(),
                                ));
                            }
                            rec.sys.retain(|(n, _)| {
                                !matches!(
                                    n.as_str(),
                                    "sse"
                                        | "sse-key"
                                        | "sse-alg"
                                        | "sse-kms-key"
                                        | "sse-dek"
                                        | "sse-kms"
                                        | "sse-kms-key-id"
                                        | "sse-context"
                                        | "sse-format"
                                )
                            });
                            rec.sys.extend(sys.iter().cloned());
                            Ok(())
                        })
                        .map_err(|e| e.to_string())?;
                    Ok(())
                })();
                match res {
                    Ok(()) => Self::count(job, "objects", 1),
                    Err(e) => {
                        Self::count(job, "failed", 1);
                        job["lastError"] = json!(format!("{k} {vid}: {e}"));
                    }
                }
            }
        }
        if let Some((k, _)) = keys.last() {
            job["marker"] = json!(k);
        }
        Ok(!more)
    }
}

/// Writes to key `to` whatever key a task names (a target prefix).
struct RenameRemote<'a, R> {
    inner: &'a R,
    to: &'a str,
}

impl<R: crate::replication::Remote> crate::replication::Remote for RenameRemote<'_, R> {
    type Body = R::Body;
    async fn put_version(
        &self,
        _: &str,
        rec: &ObjectRecord,
        body: Self::Body,
    ) -> Result<(), String> {
        self.inner.put_version(self.to, rec, body).await
    }
    async fn put_marker(&self, _: &str, vid: &str, mtime_ms: u64) -> Result<(), String> {
        self.inner.put_marker(self.to, vid, mtime_ms).await
    }
    async fn delete_version(&self, _: &str, vid: &str) -> Result<(), String> {
        self.inner.delete_version(self.to, vid).await
    }
    async fn put_meta(&self, _: &str, rec: &ObjectRecord) -> Result<(), String> {
        self.inner.put_meta(self.to, rec).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_parse_and_check() {
        let r = Spec::from_json(&json!({"replicate": {"apiVersion": "v1",
            "source": {"type": "minio", "bucket": "src", "prefix": "a/"},
            "target": {"type": "minio", "bucket": "dst", "endpoint": "http://h:9000/",
                       "credentials": {"accessKey": "k", "secretKey": "s"}},
            "flags": {"filter": {"newerThan": "7d", "tags": [{"key": "t", "value": "v*"}]}}}}))
        .expect("replicate");
        let Spec::Replicate { target, filter, .. } = &r else {
            panic!("{r:?}")
        };
        assert_eq!(target.endpoint, "http://h:9000");
        assert_eq!(filter.newer_than, Some(7 * 86_400_000));
        assert_eq!(r.local_bucket(), "src");
        // Both sides local, or both remote: refused.
        assert!(
            Spec::from_json(
                &json!({"replicate": {"source": {"bucket": "a"}, "target": {"bucket": "b"}}})
            )
            .is_err()
        );
        let e = Spec::from_json(&json!({"expire": {"bucket": "b", "rules": [
            {"type": "object", "name": "*.log", "olderThan": "30d", "size": {"greaterThan": "1MiB"}, "purge": {"retainVersions": 2}},
            {"type": "deleted", "olderThan": "1d"}]}}))
        .expect("expire");
        let Spec::Expire { rules, .. } = &e else {
            panic!("{e:?}")
        };
        assert_eq!(rules[0].filter.size_gt, Some(1 << 20));
        assert_eq!(rules[0].retain_versions, Some(2));
        assert!(rules[1].deleted);
        assert!(
            Spec::from_json(&json!({"expire": {"bucket": "b", "rules": [{"olderThan": "soon"}]}}))
                .is_err()
        );
        assert!(
            Spec::from_json(
                &json!({"keyrotate": {"bucket": "b", "encryption": {"type": "sse-kms"}}})
            )
            .is_err()
        );
    }

    #[test]
    fn filters_match() {
        let rec = ObjectRecord {
            size: 10,
            last_modified_ms: 1_000_000,
            tags: vec![("team".into(), "media".into())],
            user_meta: vec![("owner".into(), "ann".into())],
            ..ObjectRecord::default()
        };
        let f = Filter::from_json(&json!({"name": "logs/*.txt", "olderThan": "1s",
            "tags": [{"key": "team", "value": "med*"}],
            "metadata": [{"key": "X-Amz-Meta-Owner", "value": "ann"}]}))
        .expect("filter");
        assert!(f.matches("logs/a.txt", &rec, 1_001_000));
        assert!(!f.matches("logs/a.txt", &rec, 1_000_500), "too young");
        assert!(!f.matches("logs/a.bin", &rec, 1_001_000));
        assert_eq!(parse_duration_ms("2w"), Some(14 * 86_400_000));
        assert_eq!(parse_duration_ms("5"), None);
    }
}
