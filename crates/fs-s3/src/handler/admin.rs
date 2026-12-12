//! The Flashscribe admin API (`/flashscribe/admin/v1/...`): JSON over HTTP,
//! signed with SigV4 like S3 requests. `fsc admin ...` is its client.
//!
//! Each operation needs the root user or an identity policy allowing its
//! `admin:` action. Users may always manage their own service accounts.

use http::{HeaderMap, Method};
use serde_json::{Value, json};

use fs_core_io::Disk;
use fs_iam::identity::{Change, IamError};
use fs_iam::{Decision, Directory, Kind, ServiceAccount, Status, User};

use super::authz::Caller;
use super::{Query, Resp, S3Body, S3Service, empty, hv};
use crate::auth::AuthContext;
use crate::body::Raw;
use crate::error::S3Error;

/// Path prefix of the admin API.
pub const PREFIX: &str = "/flashscribe/admin/v1/";

pub(super) fn json_resp(status: u16, v: &Value) -> Resp {
    let body = serde_json::to_vec(v).unwrap_or_default();
    let mut r = empty(status);
    r.headers_mut()
        .insert("content-type", hv("application/json"));
    r.headers_mut()
        .insert("content-length", hv(&body.len().to_string()));
    *r.body_mut() = S3Body::Full(Some(bytes::Bytes::from(body)));
    r
}

fn iam_err(e: IamError) -> S3Error {
    S3Error {
        status: e.status,
        code: if e.status == 404 {
            "NotFound"
        } else {
            "InvalidRequest"
        },
        message: e.message,
        headers: Vec::new(),
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn list(v: &Value, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Value::String(s)) => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn user_json(u: &User) -> Value {
    json!({
        "accessKey": u.access_key,
        "status": if u.status == Status::Enabled { "enabled" } else { "disabled" },
        "policies": u.policies,
        "canonicalId": u.canonical_id,
        "displayName": u.display_name,
        "email": u.email,
    })
}

fn svc_json(sa: &ServiceAccount) -> Value {
    json!({
        "accessKey": sa.access_key,
        "parent": sa.parent,
        "name": sa.name,
        "description": sa.description,
        "status": if sa.status == Status::Enabled { "enabled" } else { "disabled" },
        "policy": sa.policy,
        "expiresMs": sa.expires_ms,
    })
}

/// Random printable credentials.
fn random_key(n: usize, seed: u64, alphabet: &[u8]) -> String {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            // xorshift64*
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let r = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
            alphabet[(r % alphabet.len() as u64) as usize] as char
        })
        .collect()
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Applies an IAM change computed from the current directory: persists
    /// it (replicated), then updates the in-memory snapshot.
    pub fn iam_change(
        &self,
        f: impl FnOnce(&Directory) -> Result<Vec<Change>, IamError>,
    ) -> Result<(), S3Error> {
        let _w = self
            .iam_write
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = self.directory();
        let changes = f(&dir).map_err(iam_err)?;
        self.iam_commit_locked(&dir, &changes, true)
    }

    /// Applies IAM record changes from another site (not sent on).
    pub(crate) fn iam_commit(&self, changes: &[Change], send: bool) -> Result<(), S3Error> {
        let _w = self
            .iam_write
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = self.directory();
        self.iam_commit_locked(&dir, changes, send)
    }

    /// Persists IAM record changes and updates the in-memory snapshot
    /// (`iam_write` held); with `send`, also sends them to the other sites.
    fn iam_commit_locked(
        &self,
        dir: &Directory,
        changes: &[Change],
        send: bool,
    ) -> Result<(), S3Error> {
        self.store.iam_apply(changes)?;
        if send {
            self.site_after_iam(changes);
        }
        let mut next = dir.clone();
        for c in changes {
            next.apply(c);
        }
        *self
            .iam
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = std::sync::Arc::new(next);
        Ok(())
    }

    pub(crate) fn admin_allowed(&self, caller: &Caller, action: &str) -> bool {
        let Some(id) = &caller.id else { return false };
        if id.kind == Kind::Root {
            return true;
        }
        let ctx = std::collections::BTreeMap::new();
        let req = fs_iam::Request {
            action,
            resource: "arn:aws:s3:::*",
            principal: None,
            context: &ctx,
        };
        self.identity_decision(id, &req, "", "") == Decision::Allow
    }

    /// Entropy for generated credentials (request ids and the clock mixed).
    pub(super) fn entropy(&self) -> u64 {
        let n = self.next_id.load(std::sync::atomic::Ordering::Relaxed);
        let t = u64::try_from(self.clock.wall_unix_nanos() % u128::from(u64::MAX)).unwrap_or(0);
        t ^ n.rotate_left(32) ^ 0x9E37_79B9_7F4A_7C15
    }

    /// Handles an admin request (path after [`PREFIX`]).
    pub(super) async fn admin(
        &self,
        method: &Method,
        op: &str,
        q: &Query,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let caller = self.caller(auth)?;
        if caller.id.is_none() {
            return Err(S3Error::access_denied());
        }
        let raw = self.collect(body, headers, auth, 1024 * 1024).await?;
        let req: Value = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&raw)
                .map_err(|_| S3Error::invalid_request("The request body is not valid JSON"))?
        };
        let arg = |k: &str| s(&req, k).or_else(|| q.get(k).map(str::to_string));
        let need = |action: &str| -> Result<(), S3Error> {
            if self.admin_allowed(&caller, action) {
                Ok(())
            } else {
                Err(S3Error::access_denied())
            }
        };
        let post = *method == Method::POST || *method == Method::PUT;
        let ok = || json_resp(200, &json!({"ok": true}));
        if op.starts_with("index/") {
            let (b, rows) = (arg("bucket"), arg("rowsPerFile"));
            return Ok(json_resp(
                200,
                &self.index_admin(op, post, &caller, b, rows).await?,
            ));
        }
        if op.starts_with("search/") {
            return Ok(json_resp(
                200,
                &self.search_admin(op, post, &caller, &req, &arg).await?,
            ));
        }
        if op.starts_with("telemetry/") {
            need("admin:ServerInfo")?;
            return Ok(json_resp(200, &self.telemetry_admin(op, post).await?));
        }
        if op.starts_with("aigraph/") {
            return Ok(json_resp(
                200,
                &self.aigraph_admin(op, post, &caller, &req, &arg).await?,
            ));
        }
        if op.starts_with("ai/") {
            return Ok(json_resp(
                200,
                &self.ai_admin(op, post, &caller, &req, &arg).await?,
            ));
        }
        if op.starts_with("site-replication/") {
            return self.site_admin(op, post, &req, &need).await;
        }
        match (op, post) {
            ("info", false) => {
                need("admin:ServerInfo")?;
                let layout = self.store.layout();
                Ok(json_resp(
                    200,
                    &json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "build": self.cfg.build,
                        "region": self.cfg.region,
                        "drives": layout.k + layout.m,
                        "dataShards": layout.k,
                        "parityShards": layout.m,
                        "onlineDrives": self.store.online_drives(),
                        "metadataReplicasInSync": self.store.meta_in_sync(),
                                                "buckets": self.store.list_buckets()?.len(),
                        "ready": self.ready(),
                        "usage": self.metrics.usage().iter().map(|(b, u)| (b.clone(), json!({
                            "objects": u.objects, "versions": u.versions, "bytes": u.bytes,
                        }))).collect::<serde_json::Map<String, Value>>(),
                        "lastHeal": self.metrics.last_heal(),
                    }),
                ))
            }
            ("trace", false) => {
                need("admin:ServerTrace")?;
                let filter =
                    crate::trace::Filter::from_query(q).map_err(S3Error::invalid_argument)?;
                Ok(super::notify::json_lines(
                    self.traces.subscribe(),
                    true,
                    move |e: std::sync::Arc<crate::trace::TraceEntry>| {
                        filter
                            .wants(&e)
                            .then(|| serde_json::to_string(&*e).unwrap_or_default())
                    },
                ))
            }
            ("speedtest/object", true) => {
                need("admin:OBDInfo")?;
                let p =
                    super::speedtest::Params::from_args(arg).map_err(S3Error::invalid_argument)?;
                Ok(json_resp(200, &self.speedtest_object(p).await?))
            }
            ("pool/list", false) => {
                need("admin:ServerInfo")?;
                let pools = self.store.pools();
                let sets = self.store.sets();
                let online = self.store.online_drives();
                let list: Vec<Value> = pools
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        let sets: Vec<Value> = sets
                            .iter()
                            .filter(|s| s.pool == i)
                            .map(|s| {
                                json!({
                                    "drives": s.drives,
                                    "dataShards": s.layout.k,
                                    "parityShards": s.layout.m,
                                    "online": s.drives.iter().filter(|d| online.contains(d)).count(),
                                })
                            })
                            .collect();
                        json!({
                            "pool": i,
                            "state": match p.state {
                                fs_store::PoolState::Active => "active",
                                fs_store::PoolState::Draining => "draining",
                                fs_store::PoolState::Retired => "retired",
                            },
                            "freeBytes": p.free,
                            "totalBytes": p.total,
                            "sets": sets,
                        })
                    })
                    .collect();
                let job = |n: &str| {
                    self.store
                        .sys_get(n)
                        .ok()
                        .flatten()
                        .and_then(|v| serde_json::from_str::<Value>(&v).ok())
                        .unwrap_or(Value::Null)
                };
                Ok(json_resp(
                    200,
                    &json!({
                        "pools": list,
                        "decommission": job("job/decommission"),
                        "rebalance": job("job/rebalance"),
                    }),
                ))
            }
            ("pool/decommission" | "pool/cancel", true) => {
                need("admin:Decommission")?;
                let pool: usize = req["pool"]
                    .as_u64()
                    .or_else(|| arg("pool").and_then(|p| p.parse().ok()))
                    .and_then(|p| usize::try_from(p).ok())
                    .ok_or_else(|| S3Error::invalid_request("pool (a number) is required"))?;
                let state = if op == "pool/decommission" {
                    fs_store::PoolState::Draining
                } else {
                    fs_store::PoolState::Active
                };
                let current = self
                    .store
                    .pools()
                    .get(pool)
                    .map(|p| p.state)
                    .ok_or_else(|| S3Error::invalid_request(format!("no pool {pool}")))?;
                if current == fs_store::PoolState::Retired {
                    return Err(S3Error::invalid_request(format!(
                        "pool {pool} is already decommissioned"
                    )));
                }
                self.store
                    .set_pool_state(pool, state)
                    .map_err(|e| S3Error::invalid_request(e.to_string()))?;
                if op == "pool/decommission" {
                    let doc = json!({"pool": pool, "state": "running", "moved": 0, "bytes": 0,
                        "startedMs": self.now_secs() * 1000});
                    self.store
                        .sys_set("job/decommission", Some(&doc.to_string()))?;
                }
                Ok(ok())
            }
            ("rebalance/start" | "rebalance/stop", true) => {
                need("admin:Rebalance")?;
                let doc = if op == "rebalance/start" {
                    json!({"state": "running", "moved": 0, "bytes": 0, "startedMs": self.now_secs() * 1000})
                } else {
                    let mut d: Value = self
                        .store
                        .sys_get("job/rebalance")?
                        .and_then(|v| serde_json::from_str(&v).ok())
                        .unwrap_or_else(|| json!({}));
                    d["state"] = json!("stopped");
                    d
                };
                self.store
                    .sys_set("job/rebalance", Some(&doc.to_string()))?;
                Ok(ok())
            }
            (op, _) if op.starts_with("server/") => {
                // Measuring and profiling a node take an admin action, as on
                // MinIO; upgrades and rollbacks only the root user.
                match &op["server/".len()..] {
                    "drive-speedtest" => need("admin:OBDInfo")?,
                    "profile" => need("admin:Profiling")?,
                    _ if !caller.is_root() => return Err(S3Error::access_denied()),
                    _ => {}
                }
                let ops = self
                    .server_ops
                    .as_ref()
                    .ok_or_else(|| S3Error::invalid_request("node operations are not available"))?;
                match ops
                    .call(op["server/".len()..].to_string(), req.clone())
                    .await
                {
                    Ok(v) => Ok(json_resp(200, &v)),
                    Err(m) => Err(S3Error::invalid_request(&m)),
                }
            }
            (op, _) if op.starts_with("cluster/") => {
                // Cluster membership and tokens: the root user only.
                if !caller.is_root() {
                    return Err(S3Error::access_denied());
                }
                let Some(cluster) = &self.cluster else {
                    return Err(S3Error::invalid_request(
                        "This server is not running in cluster mode",
                    ));
                };
                let args = if req.is_null() {
                    serde_json::to_value(
                        q.0.iter()
                            .cloned()
                            .collect::<std::collections::BTreeMap<String, String>>(),
                    )
                    .unwrap_or(Value::Null)
                } else {
                    req.clone()
                };
                match cluster.call(op["cluster/".len()..].to_string(), args).await {
                    Ok(v) => Ok(json_resp(200, &v)),
                    Err(m) => Err(S3Error::invalid_request(&m)),
                }
            }
            ("iam/export", false) => {
                // Secrets included: the root user only.
                if !caller.is_root() {
                    return Err(S3Error::access_denied());
                }
                let records: Vec<Value> = self
                    .store
                    .iam_all()?
                    .into_iter()
                    .map(|(k, v)| json!({"key": k, "value": v}))
                    .collect();
                Ok(json_resp(
                    200,
                    &json!({"format": "flashscribe-iam-v1", "records": records}),
                ))
            }
            ("iam/import", true) => {
                if !caller.is_root() {
                    return Err(S3Error::access_denied());
                }
                let mut changes: Vec<Change> = Vec::new();
                for r in req
                    .get("records")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let (Some(k), Some(v)) = (
                        r.get("key").and_then(Value::as_str),
                        r.get("value").and_then(Value::as_str),
                    ) else {
                        return Err(S3Error::invalid_request(
                            "each record needs a key and a value",
                        ));
                    };
                    if ![
                        fs_iam::identity::USER,
                        fs_iam::identity::GROUP,
                        fs_iam::identity::POLICY,
                        fs_iam::identity::SVC,
                    ]
                    .iter()
                    .any(|p| k.starts_with(p))
                    {
                        return Err(S3Error::invalid_request(format!("unknown IAM record {k}")));
                    }
                    changes.push((k.to_string(), Some(v.to_string())));
                }
                let n = changes.len();
                self.iam_change(|_| Ok(changes))?;
                Ok(json_resp(200, &json!({"imported": n})))
            }
            ("cutover/set", true) => {
                need("admin:SetBucketTarget")?;
                let bucket =
                    arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                let remote: super::cutover::Remote =
                    serde_json::from_value(req.get("remote").cloned().unwrap_or(Value::Null))
                        .map_err(|e| S3Error::invalid_request(format!("remote: {e}")))?;
                let doc = serde_json::to_string(&remote).unwrap_or_default();
                self.set_bucket_config(&bucket, "cutover", Some(doc))?;
                Ok(ok())
            }
            ("cutover/clear", true) => {
                need("admin:SetBucketTarget")?;
                let bucket =
                    arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                self.set_bucket_config(&bucket, "cutover", None)?;
                Ok(ok())
            }
            ("quota/set", true) => {
                need("admin:SetBucketQuota")?;
                let bucket =
                    arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                let size = req
                    .get("size")
                    .and_then(Value::as_u64)
                    .or_else(|| arg("size").and_then(|v| v.parse().ok()))
                    .filter(|v| *v > 0)
                    .ok_or_else(|| S3Error::invalid_request("size (bytes, > 0) is required"))?;
                let doc = json!({"quota": size, "quotatype": "hard"}).to_string();
                self.set_bucket_config(&bucket, "quota", Some(doc))?;
                self.site_after(&Method::PUT, &bucket, "", 200);
                Ok(ok())
            }
            ("quota/clear", true) => {
                need("admin:SetBucketQuota")?;
                let bucket =
                    arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                self.set_bucket_config(&bucket, "quota", None)?;
                self.site_after(&Method::PUT, &bucket, "", 200);
                Ok(ok())
            }
            ("quota/get", false) => {
                need("admin:GetBucketQuota")?;
                let bucket =
                    arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                let b = self.store.head_bucket(&bucket)?;
                let quota = b
                    .config("quota")
                    .and_then(|q| serde_json::from_str::<Value>(q).ok())
                    .and_then(|v| v["quota"].as_u64())
                    .unwrap_or(0);
                Ok(json_resp(
                    200,
                    &json!({"bucket": bucket, "quota": quota, "quotatype": "hard",
                            "usage": self.metrics.quota_usage(&bucket)}),
                ))
            }
            ("replication/target/add", true) => {
                need("admin:SetBucketTarget")?;
                let req_s = |k: &str| {
                    arg(k).ok_or_else(|| S3Error::invalid_request(format!("{k} is required")))
                };
                let bucket = req_s("bucket")?;
                let b = self.store.head_bucket(&bucket)?;
                if b.versioning != fs_store::Versioning::Enabled {
                    return Err(S3Error::invalid_request(
                        "Versioning must be enabled on the source bucket for replication",
                    ));
                }
                let (endpoint, ak, sk, tb) = (
                    req_s("endpoint")?,
                    req_s("accessKey")?,
                    req_s("secretKey")?,
                    req_s("targetBucket")?,
                );
                // The remote must have versioning; a Flashscribe remote must
                // not share this site's order salt (versions written at once
                // on both would get equal ids).
                let my_salt = self.store.order_salt().unwrap_or(0);
                let check = {
                    let (endpoint, ak, sk, tb) =
                        (endpoint.clone(), ak.clone(), sk.clone(), tb.clone());
                    tokio::task::spawn_blocking(move || -> Result<Option<u64>, String> {
                        let agent = fs_client::agent(None)?;
                        let c = fs_client::Client::new(agent, &endpoint, &ak, &sk);
                        let v = c
                            .text(
                                "GET",
                                &tb,
                                "",
                                &[("versioning", "")],
                                &[],
                                fs_client::Body::Empty,
                            )
                            .map_err(|e| format!("cannot reach the remote bucket: {e}"))?;
                        if !v.contains("<Status>Enabled</Status>") {
                            return Err("Versioning must be enabled on the remote bucket".into());
                        }
                        let remote = c
                            .call(
                                "GET",
                                "flashscribe",
                                "admin/v1/replication/salt",
                                &[],
                                &[],
                                fs_client::Body::Empty,
                            )
                            .ok()
                            .and_then(|r| r.into_string().ok())
                            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                            .and_then(|v| v["salt"].as_u64());
                        Ok(remote)
                    })
                    .await
                    .map_err(|e| S3Error::internal().with_message(e.to_string()))?
                };
                match check {
                    Ok(Some(remote)) if remote == my_salt => {
                        return Err(S3Error::invalid_request(
                            "The remote site has the same version-order salt as this one; run `fsc admin replicate reroll-salt` on one of them",
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => return Err(S3Error::invalid_request(e)),
                }
                let arn = format!("arn:minio:replication::{:016x}:{tb}", self.entropy());
                let mut targets =
                    crate::replication::targets(b.config(crate::replication::TARGETS_CONFIG));
                targets.push(crate::replication::Target {
                    arn: arn.clone(),
                    endpoint,
                    access_key: ak,
                    secret_key: sk,
                    bucket: tb,
                    sync: req.get("sync").and_then(Value::as_bool).unwrap_or(false),
                });
                self.set_bucket_config(
                    &bucket,
                    crate::replication::TARGETS_CONFIG,
                    Some(crate::replication::targets_json(&targets)),
                )?;
                Ok(json_resp(200, &json!({"arn": arn})))
            }
            ("replication/target/remove", true) => {
                need("admin:SetBucketTarget")?;
                let bucket =
                    arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                let arn = arg("arn").ok_or_else(|| S3Error::invalid_request("arn is required"))?;
                let b = self.store.head_bucket(&bucket)?;
                let mut targets =
                    crate::replication::targets(b.config(crate::replication::TARGETS_CONFIG));
                targets.retain(|t| t.arn != arn);
                let doc = (!targets.is_empty()).then(|| crate::replication::targets_json(&targets));
                self.set_bucket_config(&bucket, crate::replication::TARGETS_CONFIG, doc)?;
                Ok(ok())
            }
            ("replication/target/list", false) => {
                need("admin:GetBucketTarget")?;
                let bucket =
                    arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                let b = self.store.head_bucket(&bucket)?;
                let backlog = self.replication_backlog();
                let list: Vec<Value> =
                    crate::replication::targets(b.config(crate::replication::TARGETS_CONFIG))
                        .iter()
                        .map(|t| {
                            json!({"arn": t.arn, "endpoint": t.endpoint, "accessKey": t.access_key,
                               "bucket": t.bucket, "sync": t.sync,
                               "pending": backlog.get(&t.arn).copied().unwrap_or(0)})
                        })
                        .collect();
                Ok(json_resp(200, &json!({"targets": list})))
            }
            ("replication/resync", true) => {
                need("admin:SetBucketTarget")?;
                let bucket =
                    arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                let arn = arg("arn").ok_or_else(|| S3Error::invalid_request("arn is required"))?;
                let n = self
                    .replication_resync(&bucket, &arn)
                    .map_err(|e| S3Error::internal().with_message(e))?;
                Ok(json_resp(200, &json!({"queued": n})))
            }
            ("replication/queue", false) => {
                need("admin:GetBucketTarget")?;
                let bucket = arg("bucket");
                let mut out = Vec::new();
                let mut after = None;
                'scan: loop {
                    let page = self
                        .store
                        .events_pending_after(after, 1000)
                        .map_err(|e| S3Error::internal().with_message(e.to_string()))?;
                    let last = page.len() < 1000;
                    for (id, e) in page {
                        after = Some(id);
                        if let Some(t) = crate::replication::Task::decode(&e)
                            && bucket.as_deref().is_none_or(|b| b == t.bucket)
                        {
                            out.push(json!({"id": id, "bucket": t.bucket, "key": t.key,
                                            "versionId": t.version_id, "op": format!("{:?}", t.op), "arn": t.arn}));
                            if out.len() >= 1000 {
                                break 'scan;
                            }
                        }
                    }
                    if last {
                        break;
                    }
                }
                Ok(json_resp(200, &json!({"tasks": out})))
            }
            ("replication/salt", false) => Ok(json_resp(
                200,
                &json!({"salt": self.store.order_salt().unwrap_or(0)}),
            )),
            ("replication/salt/reroll", true) => {
                need("admin:SetBucketTarget")?;
                let salt = self
                    .store
                    .reroll_order_salt()
                    .map_err(|e| S3Error::internal().with_message(e.to_string()))?;
                Ok(json_resp(200, &json!({"salt": salt})))
            }
            ("cutover/list", false) => {
                need("admin:GetBucketTarget")?;
                let list: Vec<Value> = self
                    .store
                    .list_buckets()?
                    .into_iter()
                    .filter_map(|(name, b)| {
                        let r: super::cutover::Remote =
                            serde_json::from_str(b.config("cutover")?).ok()?;
                        Some(json!({
                            "bucket": name, "endpoint": r.endpoint, "accessKey": r.access_key,
                            "sourceBucket": r.source_bucket, "copyOnRead": r.copy_on_read,
                        }))
                    })
                    .collect();
                Ok(json_resp(200, &json!({ "cutovers": list })))
            }
            ("kms/status", false) => {
                need("admin:KMSKeyStatus")?;
                let h = self.kms()?.clone();
                let k = h.kms();
                let name = k.default_key().to_string();
                let check = crate::kms::blocking(|| h.check(&name));
                Ok(json_resp(
                    200,
                    &json!({"kind": k.kind(), "endpoint": k.endpoint(), "defaultKey": name,
                            "online": check.is_ok(), "error": check.err()}),
                ))
            }
            ("kms/key/create", true) => {
                need("admin:KMSCreateKey")?;
                let name =
                    arg("name").ok_or_else(|| S3Error::invalid_request("name is required"))?;
                if name.is_empty() || name.contains('/') || name.len() > 128 {
                    return Err(S3Error::invalid_argument("invalid key name"));
                }
                self.kms()?
                    .create_key(&name)
                    .map_err(|e| S3Error::invalid_request(format!("KMS: {e}")))?;
                Ok(ok())
            }
            ("kms/key/list", false) => {
                need("admin:KMSKeyStatus")?;
                let keys = self
                    .kms()?
                    .list_keys(&arg("prefix").unwrap_or_default())
                    .map_err(|e| S3Error::internal().with_message(format!("KMS: {e}")))?;
                Ok(json_resp(200, &json!({"keys": keys})))
            }
            ("kms/key/status", false) => {
                need("admin:KMSKeyStatus")?;
                let h = self.kms()?;
                let name = arg("name").unwrap_or_else(|| h.kms().default_key().to_string());
                let r = h.check(&name);
                Ok(json_resp(
                    200,
                    &json!({"key": name, "encrypt": r.is_ok(), "decrypt": r.is_ok(), "error": r.err()}),
                ))
            }
            ("batch/start", true) => {
                need("admin:StartBatchJob")?;
                let id = self
                    .batch_start(&req, &auth.access_key)
                    .map_err(S3Error::invalid_argument)?;
                Ok(json_resp(200, &json!({"id": id})))
            }
            ("batch/list", false) => {
                need("admin:ListBatchJobs")?;
                let jobs = self
                    .batch_list()
                    .map_err(|e| S3Error::internal().with_message(e))?;
                Ok(json_resp(200, &json!({"jobs": jobs})))
            }
            ("batch/status", false) => {
                need("admin:DescribeBatchJob")?;
                let id = arg("id").ok_or_else(|| S3Error::invalid_request("id is required"))?;
                let job = self
                    .batch_describe(&id)
                    .ok_or_else(|| S3Error::invalid_argument(format!("no job {id}")))?;
                Ok(json_resp(200, &job))
            }
            ("batch/cancel" | "batch/remove", true) => {
                need("admin:CancelBatchJob")?;
                let id = arg("id").ok_or_else(|| S3Error::invalid_request("id is required"))?;
                if op == "batch/cancel" {
                    self.batch_cancel(&id)
                } else {
                    self.batch_remove(&id)
                }
                .map_err(S3Error::invalid_request)?;
                Ok(ok())
            }
            ("tier/list", false) => {
                need("admin:ListTier")?;
                let tiers = crate::tier::load(&self.store)?;
                Ok(json_resp(
                    200,
                    &json!({"tiers": tiers.iter().map(crate::tier::Tier::public_json).collect::<Vec<_>>()}),
                ))
            }
            ("tier/add" | "tier/edit", true) => {
                need("admin:SetTier")?;
                let mut tiers = crate::tier::load(&self.store)?;
                let name = crate::tier::tier_name(&arg("name").unwrap_or_default())
                    .map_err(S3Error::invalid_argument)?;
                let at = tiers.iter().position(|t| t.name == name);
                let tier = if op == "tier/add" {
                    if at.is_some() {
                        return Err(S3Error::invalid_argument(format!(
                            "tier {name} already exists"
                        )));
                    }
                    crate::tier::Tier::from_json(&req).map_err(S3Error::invalid_argument)?
                } else {
                    // New credentials for an existing tier.
                    let Some(i) = at else {
                        return Err(S3Error::invalid_argument(format!("no tier named {name}")));
                    };
                    let mut v = tiers[i].to_json();
                    for k in ["accessKey", "secretKey", "credentials"] {
                        if let Some(x) = req[k].as_str() {
                            v[k] = json!(x);
                        }
                    }
                    crate::tier::Tier::from_json(&v).map_err(S3Error::invalid_argument)?
                };
                if req["force"].as_bool() != Some(true) {
                    let client = crate::tier::Client::new(tier.clone(), self.clock.clone())
                        .map_err(S3Error::invalid_argument)?;
                    tokio::task::spawn_blocking(move || client.check())
                        .await
                        .map_err(|e| S3Error::invalid_request(e.to_string()))?
                        .map_err(|e| {
                            S3Error::invalid_request(format!("the tier cannot be used: {e}"))
                        })?;
                }
                match at {
                    Some(i) => tiers[i] = tier,
                    None => tiers.push(tier),
                }
                crate::tier::save(&self.store, &tiers)?;
                Ok(ok())
            }
            ("tier/remove", true) => {
                need("admin:SetTier")?;
                let name = crate::tier::tier_name(&arg("name").unwrap_or_default())
                    .map_err(S3Error::invalid_argument)?;
                let mut tiers = crate::tier::load(&self.store)?;
                if !tiers.iter().any(|t| t.name == name) {
                    return Err(S3Error::invalid_argument(format!("no tier named {name}")));
                }
                for (b, rec) in self.store.list_buckets()? {
                    let uses = rec
                        .config("lifecycle")
                        .and_then(|d| crate::config::parse_lifecycle(d).ok())
                        .is_some_and(|rules| {
                            rules.iter().any(|r| {
                                r.transition.as_ref().is_some_and(|t| t.1 == name)
                                    || r.noncurrent_transition
                                        .as_ref()
                                        .is_some_and(|t| t.1 == name)
                            })
                        });
                    if uses {
                        return Err(S3Error::invalid_request(format!(
                            "bucket {b}'s lifecycle rules transition to {name}"
                        )));
                    }
                }
                tiers.retain(|t| t.name != name);
                crate::tier::save(&self.store, &tiers)?;
                Ok(ok())
            }
            ("prometheus/token", false) => {
                need("admin:Prometheus")?;
                Ok(json_resp(
                    200,
                    &json!({
                        "token": self.prometheus_token(),
                        "path": "/minio/v2/metrics/cluster",
                        "public": self.cfg.prometheus_public,
                    }),
                ))
            }
            ("heal", true) => {
                need("admin:Heal")?;
                let deep = req.get("deep").and_then(Value::as_bool).unwrap_or(false);
                let r = self.store.heal(deep).await?;
                self.metrics.set_heal(format!("{r:?}"));
                Ok(json_resp(
                    200,
                    &json!({ "report": format!("{r:?}"), "clean": r.is_clean() }),
                ))
            }
            ("user/add", true) => {
                need("admin:CreateUser")?;
                let ak = arg("accessKey")
                    .ok_or_else(|| S3Error::invalid_request("accessKey is required"))?;
                let sk = arg("secretKey")
                    .ok_or_else(|| S3Error::invalid_request("secretKey is required"))?;
                let user = User {
                    canonical_id: arg("canonicalId")
                        .unwrap_or_else(|| super::canonical_id_for(&ak)),
                    display_name: arg("displayName").unwrap_or_else(|| ak.clone()),
                    email: arg("email").unwrap_or_default(),
                    policies: list(&req, "policies"),
                    status: Status::Enabled,
                    access_key: ak,
                    secret_key: sk,
                };
                self.iam_change(|d| Ok(vec![d.add_user(user)?]))?;
                Ok(ok())
            }
            ("user/remove", true) => {
                need("admin:DeleteUser")?;
                let ak = arg("accessKey").unwrap_or_default();
                self.iam_change(|d| d.remove_user(&ak))?;
                Ok(ok())
            }
            ("user/status", true) => {
                let ak = arg("accessKey").unwrap_or_default();
                let st = match arg("status").as_deref() {
                    Some("enabled" | "enable") => Status::Enabled,
                    Some("disabled" | "disable") => Status::Disabled,
                    _ => {
                        return Err(S3Error::invalid_request(
                            "status must be enabled or disabled",
                        ));
                    }
                };
                need(if st == Status::Enabled {
                    "admin:EnableUser"
                } else {
                    "admin:DisableUser"
                })?;
                self.iam_change(|d| Ok(vec![d.set_user_status(&ak, st)?]))?;
                Ok(ok())
            }
            ("user/list", false) => {
                need("admin:ListUsers")?;
                let d = self.directory();
                Ok(json_resp(
                    200,
                    &json!({ "users": d.users().map(user_json).collect::<Vec<_>>() }),
                ))
            }
            ("user/info", false) => {
                need("admin:GetUser")?;
                let ak = arg("accessKey").unwrap_or_default();
                let d = self.directory();
                let u = d.user(&ak).ok_or_else(|| {
                    iam_err(IamError {
                        status: 404,
                        message: format!("user {ak} does not exist"),
                    })
                })?;
                let mut v = user_json(u);
                v["groups"] = json!(
                    d.groups()
                        .filter(|g| g.members.contains(&ak))
                        .map(|g| g.name.clone())
                        .collect::<Vec<_>>()
                );
                Ok(json_resp(200, &v))
            }
            ("policy/add", true) => {
                need("admin:CreatePolicy")?;
                let name = arg("name").unwrap_or_default();
                let doc = match req.get("policy") {
                    Some(Value::String(p)) => p.clone(),
                    Some(v @ Value::Object(_)) => v.to_string(),
                    _ => return Err(S3Error::invalid_request("policy is required")),
                };
                self.iam_change(|d| Ok(vec![d.set_policy(&name, &doc)?]))?;
                Ok(ok())
            }
            ("policy/remove", true) => {
                need("admin:DeletePolicy")?;
                let name = arg("name").unwrap_or_default();
                self.iam_change(|d| Ok(vec![d.remove_policy(&name)?]))?;
                Ok(ok())
            }
            ("policy/list", false) => {
                need("admin:ListUserPolicies")?;
                Ok(json_resp(
                    200,
                    &json!({ "policies": self.directory().policy_names() }),
                ))
            }
            ("policy/info", false) => {
                need("admin:GetPolicy")?;
                let name = arg("name").unwrap_or_default();
                let doc = self.directory().policy(&name).ok_or_else(|| {
                    iam_err(IamError {
                        status: 404,
                        message: format!("policy {name} does not exist"),
                    })
                })?;
                let parsed: Value = serde_json::from_str(&doc).unwrap_or(Value::String(doc));
                Ok(json_resp(200, &json!({ "name": name, "policy": parsed })))
            }
            ("policy/attach" | "policy/detach", true) => {
                need("admin:AttachUserOrGroupPolicy")?;
                let policies = list(&req, "policies");
                let (user, group) = (arg("user"), arg("group"));
                let attach = op == "policy/attach";
                self.iam_change(|d| {
                    Ok(vec![d.attach(
                        &policies,
                        user.as_deref(),
                        group.as_deref(),
                        attach,
                    )?])
                })?;
                Ok(ok())
            }
            ("idp/ldap/policy/attach" | "idp/ldap/policy/detach", true) => {
                need("admin:AttachUserOrGroupPolicy")?;
                let policies = list(&req, "policies");
                let (dn, group) = match (arg("user"), arg("group")) {
                    (Some(u), None) => (u, false),
                    (None, Some(g)) => (g, true),
                    _ => return Err(S3Error::invalid_request("give a user DN or a group DN")),
                };
                let attach = op == "idp/ldap/policy/attach";
                self.iam_change(|d| {
                    let kind = if group { "group" } else { "user" };
                    let mut now: Vec<String> = d
                        .ldap_mappings()
                        .into_iter()
                        .find(|(k, m, _)| *k == kind && m.eq_ignore_ascii_case(dn.trim()))
                        .map(|(_, _, p)| p)
                        .unwrap_or_default();
                    if attach {
                        now.extend(policies.iter().cloned());
                        now.sort();
                        now.dedup();
                    } else {
                        now.retain(|p| !policies.contains(p));
                    }
                    Ok(vec![d.ldap_map(group, &dn, &now)?])
                })?;
                Ok(ok())
            }
            ("idp/ldap/policy/list", false) => {
                need("admin:ListUserPolicies")?;
                let dir = self.directory();
                let rows: Vec<Value> = dir
                    .ldap_mappings()
                    .into_iter()
                    .map(|(k, dn, p)| json!({"kind": k, "dn": dn, "policies": p}))
                    .collect();
                Ok(json_resp(200, &json!({ "mappings": rows })))
            }
            ("idp/info", false) => {
                need("admin:ServerInfo")?;
                Ok(json_resp(
                    200,
                    &json!({
                        "openid": self.cfg.oidc.as_ref().map(|o| o.config().config_url.clone()),
                        "ldap": self.cfg.ldap.as_ref().map(|l| l.config().server_addr.clone()),
                        "opa": self.cfg.opa.as_ref().map(|o| o.url().to_string()),
                    }),
                ))
            }
            ("sts/list", false) => {
                need("admin:ListTemporaryAccounts")?;
                let dir = self.directory();
                let rows: Vec<Value> = dir
                    .temporary()
                    .map(|t| {
                        json!({
                            "accessKey": t.access_key,
                            "parent": t.parent,
                            "subject": t.subject,
                            "provider": t.provider,
                            "expires": crate::time::iso8601(t.expires_ms),
                        })
                    })
                    .collect();
                Ok(json_resp(200, &json!({ "credentials": rows })))
            }
            ("sts/revoke", true) => {
                need("admin:RemoveTemporaryAccount")?;
                let ak = arg("accessKey").unwrap_or_default();
                self.iam_change(|d| Ok(vec![d.revoke_temporary(&ak)?]))?;
                Ok(ok())
            }
            ("group/add", true) => {
                need("admin:AddUserToGroup")?;
                let g = arg("group").unwrap_or_default();
                let members = list(&req, "members");
                self.iam_change(|d| Ok(vec![d.group_add(&g, &members)?]))?;
                Ok(ok())
            }
            ("group/remove", true) => {
                need("admin:RemoveUserFromGroup")?;
                let g = arg("group").unwrap_or_default();
                let members = list(&req, "members");
                self.iam_change(|d| Ok(vec![d.group_remove(&g, &members)?]))?;
                Ok(ok())
            }
            ("group/status", true) => {
                need("admin:EnableGroup")?;
                let g = arg("group").unwrap_or_default();
                let st = match arg("status").as_deref() {
                    Some("enabled" | "enable") => Status::Enabled,
                    Some("disabled" | "disable") => Status::Disabled,
                    _ => {
                        return Err(S3Error::invalid_request(
                            "status must be enabled or disabled",
                        ));
                    }
                };
                self.iam_change(|d| Ok(vec![d.set_group_status(&g, st)?]))?;
                Ok(ok())
            }
            ("group/list", false) => {
                need("admin:ListGroups")?;
                let names: Vec<String> =
                    self.directory().groups().map(|g| g.name.clone()).collect();
                Ok(json_resp(200, &json!({ "groups": names })))
            }
            ("group/info", false) => {
                need("admin:GetGroup")?;
                let g = arg("group").unwrap_or_default();
                let d = self.directory();
                let grp = d.group(&g).ok_or_else(|| {
                    iam_err(IamError {
                        status: 404,
                        message: format!("group {g} does not exist"),
                    })
                })?;
                Ok(json_resp(
                    200,
                    &json!({
                        "group": grp.name, "members": grp.members, "policies": grp.policies,
                        "status": if grp.status == Status::Enabled { "enabled" } else { "disabled" },
                    }),
                ))
            }
            ("svcacct/add", true) => {
                let me = caller
                    .id
                    .as_ref()
                    .map(|i| i.user.clone())
                    .unwrap_or_default();
                let parent = arg("parent").unwrap_or_else(|| me.clone());
                if parent != me {
                    need("admin:CreateServiceAccount")?;
                }
                let seed = self.entropy();
                let ak = arg("accessKey").unwrap_or_else(|| {
                    random_key(20, seed, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                });
                let sk = arg("secretKey").unwrap_or_else(|| {
                    random_key(
                        40,
                        seed.rotate_left(17) ^ 0xA5A5,
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                    )
                });
                let policy = match req.get("policy") {
                    Some(Value::String(p)) if !p.is_empty() => Some(p.clone()),
                    Some(v @ Value::Object(_)) => Some(v.to_string()),
                    _ => None,
                };
                let sa = ServiceAccount {
                    access_key: ak.clone(),
                    secret_key: sk.clone(),
                    parent,
                    policy,
                    status: Status::Enabled,
                    name: arg("name").unwrap_or_default(),
                    description: arg("description").unwrap_or_default(),
                    expires_ms: req.get("expiresMs").and_then(Value::as_u64),
                };
                self.iam_change(|d| Ok(vec![d.add_service_account(sa)?]))?;
                Ok(json_resp(200, &json!({ "accessKey": ak, "secretKey": sk })))
            }
            ("svcacct/remove", true) => {
                let ak = arg("accessKey").unwrap_or_default();
                let d = self.directory();
                let me = caller
                    .id
                    .as_ref()
                    .map(|i| i.user.clone())
                    .unwrap_or_default();
                if d.service_account(&ak).is_none_or(|sa| sa.parent != me) {
                    need("admin:RemoveServiceAccount")?;
                }
                self.iam_change(|d| Ok(vec![d.remove_service_account(&ak)?]))?;
                Ok(ok())
            }
            ("svcacct/list", false) => {
                let me = caller
                    .id
                    .as_ref()
                    .map(|i| i.user.clone())
                    .unwrap_or_default();
                let parent = arg("parent").unwrap_or_else(|| me.clone());
                if parent != me {
                    need("admin:ListServiceAccounts")?;
                }
                let d = self.directory();
                let accounts: Vec<Value> = d.service_accounts(&parent).map(svc_json).collect();
                Ok(json_resp(200, &json!({ "accounts": accounts })))
            }
            ("svcacct/info", false) => {
                let ak = arg("accessKey").unwrap_or_default();
                let d = self.directory();
                let sa = d.service_account(&ak).ok_or_else(|| {
                    iam_err(IamError {
                        status: 404,
                        message: format!("service account {ak} does not exist"),
                    })
                })?;
                let me = caller
                    .id
                    .as_ref()
                    .map(|i| i.user.clone())
                    .unwrap_or_default();
                if sa.parent != me {
                    need("admin:ListServiceAccounts")?;
                }
                Ok(json_resp(200, &svc_json(sa)))
            }
            _ => Err(S3Error {
                status: 404,
                code: "NotFound",
                message: format!("unknown admin operation {method} {op}"),
                headers: Vec::new(),
            }),
        }
    }
}
