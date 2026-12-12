//! Site replication (see [`crate::site`]): the admin operations, the hooks
//! that send local changes to the other sites, applying theirs, and wiring
//! every bucket's object replication to every other site.

use serde_json::{Value, json};

use fs_core_io::Disk;
use fs_store::{StoreError, Versioning};

use super::{Resp, S3Service};
use crate::error::S3Error;
use crate::replication as repl;
use crate::site::{self, Config, Peer, SiteTask, Stamp};

fn internal(e: impl std::fmt::Display) -> S3Error {
    S3Error::internal().with_message(e.to_string())
}

/// Calls a peer's admin API (blocking: run off the async threads).
fn peer_call(peer: &Peer, method: &str, op: &str, body: Option<&Value>) -> Result<Value, String> {
    let agent = fs_client::agent(None)?;
    let c = fs_client::Client::new(agent, &peer.endpoint, &peer.access_key, &peer.secret_key);
    let b = match body {
        Some(v) => fs_client::Body::Bytes(serde_json::to_vec(v).unwrap_or_default()),
        None => fs_client::Body::Empty,
    };
    let text = c
        .text(
            method,
            "flashscribe",
            &format!("admin/v1/{op}"),
            &[],
            &[],
            b,
        )
        .map_err(|e| format!("{}: {e}", peer.name))?;
    Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
}

async fn peer_call_async(
    peer: &Peer,
    method: &'static str,
    op: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let (peer, op) = (peer.clone(), op.to_string());
    tokio::task::spawn_blocking(move || peer_call(&peer, method, &op, body.as_ref()))
        .await
        .map_err(|e| e.to_string())?
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// This site's group, if site replication is set up.
    pub fn site_config(&self) -> Option<Config> {
        let raw = self.store.sys_get(site::CONFIG).ok()??;
        Config::from_json(&serde_json::from_str(&raw).ok()?).ok()
    }

    fn site_stamp(&self, cfg: &Config) -> Stamp {
        let ms = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(0);
        Stamp(ms, cfg.me.clone())
    }

    fn stored_stamp(&self, name: &str) -> Option<Stamp> {
        Stamp::decode(&self.store.sys_get(name).ok()??)
    }

    /// Queues `op` for every other site.
    fn site_send(&self, cfg: &Config, op: &Value) {
        let tasks: Vec<String> = cfg
            .others()
            .map(|p| {
                SiteTask {
                    peer: p.name.clone(),
                    op: op.clone(),
                }
                .encode()
            })
            .collect();
        if let Err(e) = self.store.events_enqueue(&tasks) {
            eprintln!("site replication: could not queue a change: {e}");
        }
    }

    /// After a bucket-level request: sends the bucket's state (or its
    /// removal) to the other sites.
    pub(super) fn site_after(&self, method: &http::Method, bucket: &str, key: &str, status: u16) {
        if !(200..300).contains(&status)
            || bucket.is_empty()
            || !key.is_empty()
            || !(*method == http::Method::PUT || *method == http::Method::DELETE)
        {
            return;
        }
        let Some(cfg) = self.site_config() else {
            return;
        };
        let stamp = self.site_stamp(&cfg);
        let _ = self
            .store
            .sys_set(&site::bucket_stamp_key(bucket), Some(&stamp.encode()));
        match self.store.head_bucket(bucket) {
            Ok(rec) => {
                if let Err(e) = self.site_wire(&cfg, bucket) {
                    eprintln!("site replication: {bucket}: {}", e.message);
                }
                self.site_send(&cfg, &site::bucket_op(bucket, &stamp, &rec));
            }
            Err(StoreError::NoSuchBucket) => {
                self.site_send(&cfg, &site::bucket_delete_op(bucket, &stamp));
            }
            Err(_) => {}
        }
    }

    /// After a local IAM change: sends the changed records.
    pub(super) fn site_after_iam(&self, changes: &[(String, Option<String>)]) {
        let Some(cfg) = self.site_config() else {
            return;
        };
        let stamp = self.site_stamp(&cfg);
        let mut out = Vec::new();
        for (k, v) in changes {
            let _ = self
                .store
                .sys_set(&site::iam_stamp_key(k), Some(&stamp.encode()));
            out.push((k.clone(), v.clone(), stamp.clone()));
        }
        if !out.is_empty() {
            self.site_send(&cfg, &site::iam_op(&out));
        }
    }

    /// Whether versioning may change to `state` (site-replicated buckets
    /// stay versioned, as object replication needs).
    pub(super) fn site_allows_versioning(&self, state: Versioning) -> Result<(), S3Error> {
        if state != Versioning::Enabled && self.site_config().is_some() {
            return Err(S3Error::invalid_request(
                "Versioning cannot be suspended on a bucket under site replication",
            ));
        }
        Ok(())
    }

    /// Makes `bucket` versioned and replicating to every other site.
    fn site_wire(&self, cfg: &Config, bucket: &str) -> Result<(), S3Error> {
        let b = self.store.head_bucket(bucket)?;
        if b.versioning != Versioning::Enabled {
            self.store.set_versioning(bucket, Versioning::Enabled)?;
        }
        let mut targets: Vec<repl::Target> = repl::targets(b.config(repl::TARGETS_CONFIG))
            .into_iter()
            .filter(|t| !t.arn.contains(&format!("::{}", site::ARN_TAG)))
            .collect();
        let mut arns = Vec::new();
        for p in cfg.others() {
            let arn = site::arn(&p.name, bucket);
            arns.push(arn.clone());
            targets.push(repl::Target {
                arn,
                endpoint: p.endpoint.clone(),
                access_key: p.access_key.clone(),
                secret_key: p.secret_key.clone(),
                bucket: bucket.to_string(),
                sync: false,
            });
        }
        let doc = repl::targets_json(&targets);
        let rules = site::rules_xml(&arns);
        if b.config(repl::TARGETS_CONFIG) == Some(doc.as_str())
            && b.config("replication") == Some(rules.as_str())
        {
            return Ok(());
        }
        self.store.update_bucket(bucket, |r| {
            r.set_config(repl::TARGETS_CONFIG, Some(doc.clone()));
            r.set_config("replication", Some(rules.clone()));
            Ok(())
        })?;
        Ok(())
    }

    /// Removes what [`Self::site_wire`] set on `bucket`.
    fn site_unwire(&self, bucket: &str) -> Result<(), S3Error> {
        let b = self.store.head_bucket(bucket)?;
        let targets: Vec<repl::Target> = repl::targets(b.config(repl::TARGETS_CONFIG))
            .into_iter()
            .filter(|t| !t.arn.contains(&format!("::{}", site::ARN_TAG)))
            .collect();
        let doc = (!targets.is_empty()).then(|| repl::targets_json(&targets));
        let ours = b
            .config("replication")
            .is_some_and(|r| r.contains("<ID>site-repl-"));
        self.store.update_bucket(bucket, |r| {
            r.set_config(repl::TARGETS_CONFIG, doc.clone());
            if ours {
                r.set_config("replication", None);
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Applies a change from another site.
    fn site_apply(&self, op: &Value) -> Result<(), S3Error> {
        let cfg = self
            .site_config()
            .ok_or_else(|| S3Error::invalid_request("Site replication is not set up here"))?;
        let stamp = Stamp::from_json(&op["stamp"]);
        match op["t"].as_str() {
            Some("bucket") => {
                let bucket = op["bucket"].as_str().unwrap_or_default();
                let stamp = stamp.ok_or_else(|| S3Error::invalid_request("stamp"))?;
                let key = site::bucket_stamp_key(bucket);
                if self.stored_stamp(&key).is_some_and(|s| s >= stamp) {
                    return Ok(()); // a newer change is here already
                }
                let configs: Vec<(String, String)> = op["configs"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|c| Some((c[0].as_str()?.into(), c[1].as_str()?.into())))
                            .filter(|(n, _): &(String, String)| {
                                !site::LOCAL_CONFIGS.contains(&n.as_str())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let lock = op["objectLock"].as_bool().unwrap_or(false);
                match self.store.head_bucket(bucket) {
                    Err(StoreError::NoSuchBucket) => {
                        let location = op["location"].as_str().unwrap_or_default();
                        match self
                            .store
                            .create_bucket_with(bucket, location, lock, configs)
                        {
                            Ok(()) | Err(StoreError::BucketExists) => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Ok(_) => {
                        self.store.update_bucket(bucket, |r| {
                            r.configs
                                .retain(|(n, _)| site::LOCAL_CONFIGS.contains(&n.as_str()));
                            for (n, d) in &configs {
                                r.set_config(n, Some(d.clone()));
                            }
                            r.object_lock |= lock;
                            Ok(())
                        })?;
                    }
                    Err(e) => return Err(e.into()),
                }
                self.store.sys_set(&key, Some(&stamp.encode()))?;
                self.site_wire(&cfg, bucket)
            }
            Some("bucket-delete") => {
                let bucket = op["bucket"].as_str().unwrap_or_default();
                let stamp = stamp.ok_or_else(|| S3Error::invalid_request("stamp"))?;
                let key = site::bucket_stamp_key(bucket);
                if self.stored_stamp(&key).is_some_and(|s| s >= stamp) {
                    return Ok(());
                }
                // (Applied by `site_apply_delete`: removing is async.)
                Err(S3Error::internal().with_message(format!("delete {bucket}: async")))
            }
            Some("iam") => {
                let mut apply = Vec::new();
                let mut stamps = Vec::new();
                for c in op["changes"].as_array().into_iter().flatten() {
                    let (Some(k), Some(s)) = (c[0].as_str(), Stamp::from_json(&c[2])) else {
                        continue;
                    };
                    let key = site::iam_stamp_key(k);
                    if self.stored_stamp(&key).is_some_and(|old| old >= s) {
                        continue;
                    }
                    apply.push((k.to_string(), c[1].as_str().map(str::to_string)));
                    stamps.push((key, s));
                }
                if apply.is_empty() {
                    return Ok(());
                }
                self.iam_commit(&apply, false)?;
                for (k, s) in stamps {
                    self.store.sys_set(&k, Some(&s.encode()))?;
                }
                Ok(())
            }
            _ => Err(S3Error::invalid_request("unknown site change")),
        }
    }

    /// Applies a bucket removal from another site (async: the store's
    /// delete is).
    async fn site_apply_delete(&self, op: &Value) -> Result<(), S3Error> {
        let bucket = op["bucket"].as_str().unwrap_or_default();
        let Some(stamp) = Stamp::from_json(&op["stamp"]) else {
            return Err(S3Error::invalid_request("stamp"));
        };
        let key = site::bucket_stamp_key(bucket);
        if self.stored_stamp(&key).is_some_and(|s| s >= stamp) {
            return Ok(());
        }
        match self.store.delete_bucket(bucket).await {
            Ok(()) | Err(StoreError::NoSuchBucket) => {}
            Err(StoreError::BucketNotEmpty) => {
                // Objects written here meanwhile (or not yet removed by
                // replication): the bucket stays, as an empty bucket would
                // not be removed from under a client either.
                eprintln!(
                    "site replication: {bucket} was removed on {}, but is not empty here; kept",
                    stamp.1
                );
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        }
        self.store.sys_set(&key, Some(&stamp.encode()))?;
        Ok(())
    }

    /// Queues this site's whole state (buckets, their configuration, IAM)
    /// for the other sites, wires every bucket and queues its objects.
    fn site_sync_all(&self, cfg: &Config) -> Result<u64, S3Error> {
        let mut objects = 0;
        for (name, rec) in self.store.list_buckets()? {
            if super::search::is_system_bucket(&name) {
                // Each site builds its own metadata tables.
                continue;
            }
            let stamp = self
                .stored_stamp(&site::bucket_stamp_key(&name))
                .unwrap_or(Stamp(rec.created_ms, cfg.me.clone()));
            self.site_wire(cfg, &name)?;
            let rec = self.store.head_bucket(&name)?;
            self.site_send(cfg, &site::bucket_op(&name, &stamp, &rec));
            for p in cfg.others() {
                objects += self
                    .replication_resync(&name, &site::arn(&p.name, &name))
                    .map_err(internal)?;
            }
        }
        let iam: Vec<(String, Option<String>, Stamp)> = self
            .store
            .iam_all()?
            .into_iter()
            .map(|(k, v)| {
                let s = self
                    .stored_stamp(&site::iam_stamp_key(&k))
                    .unwrap_or(Stamp(0, cfg.me.clone()));
                (k, Some(v), s)
            })
            .collect();
        if !iam.is_empty() {
            self.site_send(cfg, &site::iam_op(&iam));
        }
        Ok(objects)
    }

    /// Sends one queued site change to its peer.
    pub async fn deliver_site(&self, t: &SiteTask) -> Result<(), String> {
        let Some(cfg) = self.site_config() else {
            return Ok(()); // site replication was removed
        };
        let Some(peer) = cfg.peer(&t.peer) else {
            return Ok(());
        };
        peer_call_async(
            peer,
            "POST",
            "site-replication/apply",
            Some(json!({"from": cfg.me, "op": t.op})),
        )
        .await
        .map(|_| ())
    }

    /// Site-replication admin operations (`site-replication/...`).
    pub(super) async fn site_admin(
        &self,
        op: &str,
        post: bool,
        req: &Value,
        need: &(dyn Fn(&str) -> Result<(), S3Error> + Sync),
    ) -> Result<Resp, S3Error> {
        let resp = |v: Value| Ok(super::admin::json_resp(200, &v));
        match (op, post) {
            ("site-replication/info", false) => {
                need("admin:SiteReplicationInfo")?;
                let Some(cfg) = self.site_config() else {
                    return resp(json!({"enabled": false}));
                };
                let backlog = self.site_backlog();
                let sites: Vec<Value> = cfg
                    .sites
                    .iter()
                    .map(|p| {
                        json!({"name": p.name, "endpoint": p.endpoint,
                               "self": p.name == cfg.me,
                               "pending": backlog.get(&p.name).copied().unwrap_or(0)})
                    })
                    .collect();
                resp(json!({"enabled": true, "self": cfg.me, "sites": sites}))
            }
            ("site-replication/add", true) => {
                need("admin:SiteReplicationAdd")?;
                if self.site_config().is_some() {
                    return Err(S3Error::invalid_request(
                        "This site is already in a site-replication group",
                    ));
                }
                let cfg = Config::from_json(req).map_err(S3Error::invalid_request)?;
                // Every other site: reachable, not in a group, a distinct salt.
                let mut salts = vec![(cfg.me.clone(), self.store.order_salt()?)];
                for p in cfg.others() {
                    let info = peer_call_async(p, "GET", "site-replication/info", None)
                        .await
                        .map_err(|e| S3Error::invalid_request(format!("cannot reach {e}")))?;
                    if info["enabled"] == true {
                        return Err(S3Error::invalid_request(format!(
                            "{} is already in a site-replication group",
                            p.name
                        )));
                    }
                    let salt = peer_call_async(p, "GET", "replication/salt", None)
                        .await
                        .map_err(S3Error::invalid_request)?;
                    salts.push((p.name.clone(), salt["salt"].as_u64().unwrap_or(0)));
                }
                for (i, (a, sa)) in salts.iter().enumerate() {
                    if let Some((b, _)) = salts[i + 1..].iter().find(|(_, sb)| sb == sa) {
                        return Err(S3Error::invalid_request(format!(
                            "{a} and {b} have the same version-order salt; run `fsc admin replicate reroll-salt` on one of them"
                        )));
                    }
                }
                self.store
                    .sys_set(site::CONFIG, Some(&cfg.to_json().to_string()))?;
                let mut joined = Vec::new();
                for p in cfg.others() {
                    let mut j = cfg.to_json();
                    j["self"] = json!(p.name);
                    if let Err(e) =
                        peer_call_async(p, "POST", "site-replication/join", Some(j)).await
                    {
                        // Undo where it was done.
                        for q in &joined {
                            let _ = peer_call_async(
                                q,
                                "POST",
                                "site-replication/remove",
                                Some(json!({"local": true})),
                            )
                            .await;
                        }
                        self.site_leave()?;
                        return Err(S3Error::invalid_request(format!("joining {e}")));
                    }
                    joined.push(p.clone());
                }
                let objects = self.site_sync_all(&cfg)?;
                resp(json!({"ok": true, "self": cfg.me, "objectsQueued": objects}))
            }
            ("site-replication/join", true) => {
                need("admin:SiteReplicationAdd")?;
                if self.site_config().is_some() {
                    return Err(S3Error::invalid_request(
                        "This site is already in a site-replication group",
                    ));
                }
                let cfg = Config::from_json(req).map_err(S3Error::invalid_request)?;
                self.store
                    .sys_set(site::CONFIG, Some(&cfg.to_json().to_string()))?;
                let objects = self.site_sync_all(&cfg)?;
                resp(json!({"ok": true, "objectsQueued": objects}))
            }
            ("site-replication/apply", true) => {
                need("admin:SiteReplicationOperation")?;
                let op = &req["op"];
                if op["t"] == "bucket-delete" {
                    self.site_apply_delete(op).await?;
                } else {
                    self.site_apply(op)?;
                }
                resp(json!({"ok": true}))
            }
            ("site-replication/resync", true) => {
                need("admin:SiteReplicationResync")?;
                let cfg = self
                    .site_config()
                    .ok_or_else(|| S3Error::invalid_request("Site replication is not set up"))?;
                let objects = self.site_sync_all(&cfg)?;
                resp(json!({"ok": true, "objectsQueued": objects}))
            }
            ("site-replication/remove", true) => {
                need("admin:SiteReplicationRemove")?;
                let Some(cfg) = self.site_config() else {
                    return resp(json!({"ok": true}));
                };
                if req["local"] != true {
                    for p in cfg.others() {
                        if let Err(e) = peer_call_async(
                            p,
                            "POST",
                            "site-replication/remove",
                            Some(json!({"local": true})),
                        )
                        .await
                        {
                            eprintln!("site replication: removing on {e}");
                        }
                    }
                }
                self.site_leave()?;
                resp(json!({"ok": true}))
            }
            _ => Err(S3Error::invalid_request(format!("unknown operation {op}"))),
        }
    }

    /// Leaves the group here: forgets it and unwires every bucket.
    fn site_leave(&self) -> Result<(), S3Error> {
        self.store.sys_set(site::CONFIG, None)?;
        for (name, _) in self.store.list_buckets()? {
            self.site_unwire(&name)?;
        }
        Ok(())
    }

    /// Site changes waiting per peer.
    fn site_backlog(&self) -> std::collections::BTreeMap<String, u64> {
        let mut out = std::collections::BTreeMap::new();
        let mut after = None;
        while let Ok(page) = self.store.events_pending_after(after, 1000) {
            let last = page.len() < 1000;
            for (id, e) in page {
                after = Some(id);
                if let Some(t) = SiteTask::decode(&e) {
                    *out.entry(t.peer).or_insert(0) += 1;
                }
            }
            if last {
                break;
            }
        }
        out
    }
}
