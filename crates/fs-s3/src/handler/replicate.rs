//! Replication in the S3 front end: replica writes from another site, the
//! tasks a finished request queues (sync targets are sent at once), and the
//! delivery of queued tasks over HTTP (see [`crate::replication`]).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;

use fs_core_io::Disk;
use fs_store::{ObjectRecord, ReplicaOf, StoreError};

use super::{S3Service, header};
use crate::replication::{self as repl, Op, Remote, Target, Task, headers as rh};

/// The replica a request writes (MinIO's source-replication headers).
pub(crate) fn replica_of(h: &HeaderMap) -> Option<ReplicaOf> {
    if !is_replica(h) {
        return None;
    }
    Some(ReplicaOf {
        version_id: header(h, rh::VERSION_ID)
            .filter(|v| *v != "null")
            .map(super::canonical_version_id)
            .unwrap_or_default(),
        mtime_ms: header(h, rh::MTIME)
            .and_then(repl::parse_mtime)
            .unwrap_or(0),
        etag: header(h, rh::ETAG).map(|e| e.trim_matches('"').to_string()),
    })
}

/// Whether a request is a replica write (it is then not replicated again).
pub(crate) fn is_replica(h: &HeaderMap) -> bool {
    header(h, rh::REQUEST).is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// Per-target retry state of the worker.
#[derive(Debug, Default)]
pub struct Delivery {
    /// Per lane: retry not before (the service clock), current delay.
    failing: BTreeMap<String, (Duration, Duration)>,
}

/// Outbox entries looked at per pass, and tasks sent.
const PAGE: usize = 256;
const SCAN_PER_PASS: usize = 20_000;
const SEND_PER_PASS: usize = 500;

impl<D> S3Service<D>
where
    D: Disk + Clone + Send + Sync + 'static,
    D::File: std::fmt::Debug + Send + Sync + 'static,
{
    /// The bucket's rules and targets (`None`: not replicated).
    fn replication_of(&self, bucket: &str) -> Option<(Vec<repl::Rule>, Vec<Target>)> {
        let b = self.store.head_bucket(bucket).ok()?;
        let rules = repl::parse_rules(b.config("replication")?).ok()?;
        let targets = repl::targets(b.config(repl::TARGETS_CONFIG));
        (!targets.is_empty()).then_some((rules, targets))
    }

    /// Queues what a finished request changed (called with its response).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn replicate_after(
        &self,
        method: &http::Method,
        api: &str,
        bucket: &str,
        key: &str,
        status: u16,
        resp: &HeaderMap,
    ) {
        if !(200..300).contains(&status) || bucket.is_empty() || key.is_empty() {
            return;
        }
        let vid = header(resp, "x-amz-version-id")
            .unwrap_or("null")
            .to_string();
        let op = match api {
            "putobject" if *method == http::Method::PUT || *method == http::Method::POST => Op::Put,
            "deleteobject" if header(resp, "x-amz-delete-marker") == Some("true") => {
                Op::DeleteMarker
            }
            "deleteobjectversion" => Op::DeleteVersion,
            "putobjecttagging"
            | "putobjectversiontagging"
            | "deleteobjecttagging"
            | "deleteobjectversiontagging"
            | "putobjectretention"
            | "putobjectlegalhold" => Op::Meta,
            _ => return,
        };
        self.replicate_change(bucket, key, &vid, op).await;
    }

    /// Queues one change for the bucket's matching targets; a sync target is
    /// sent it at once (and queued only if that fails).
    pub async fn replicate_change(&self, bucket: &str, key: &str, vid: &str, op: Op) {
        let Some((rules, targets)) = self.replication_of(bucket) else {
            return;
        };
        let vid = if vid == "null" { "" } else { vid };
        let rec = self.version_record(bucket, key, vid);
        // A version or marker that is itself a replica is not sent on: the
        // requests that write one do not all carry the replica headers (a
        // multipart replica's completion does not), and sending it back
        // would bounce it between two buckets replicating to each other.
        if matches!(op, Op::Put | Op::DeleteMarker)
            && rec
                .as_ref()
                .is_some_and(|r| r.sys(fs_store::REPLICATION_STATUS) == Some("REPLICA"))
        {
            return;
        }
        let (tags, mtime) = rec
            .as_ref()
            .map_or((Vec::new(), 0), |r| (r.tags.clone(), r.last_modified_ms));
        let tasks = repl::plan(&rules, &targets, bucket, key, &tags, vid, op, mtime);
        if tasks.is_empty() {
            return;
        }
        let mut queue = Vec::new();
        for t in tasks {
            let sync = repl::resolve(&targets, &t.arn).is_some_and(|x| x.sync);
            if sync && self.deliver(&t).await.is_ok() {
                continue;
            }
            queue.push(t.encode());
        }
        if op == Op::Put {
            let status = if queue.is_empty() {
                "COMPLETED"
            } else {
                "PENDING"
            };
            let _ = self.store.set_replication_status(bucket, key, vid, status);
        }
        if !queue.is_empty()
            && let Err(e) = self.store.events_enqueue(&queue)
        {
            eprintln!("replication: could not queue {} task(s): {e}", queue.len());
        }
    }

    /// A version's record, delete markers included.
    fn version_record(&self, bucket: &str, key: &str, vid: &str) -> Option<ObjectRecord> {
        match self
            .store
            .head_version(bucket, key, Some(if vid.is_empty() { "null" } else { vid }))
        {
            Ok(r) => Some(r),
            Err(StoreError::DeleteMarker { .. }) => {
                self.store.version_any(bucket, key, vid).ok().flatten()
            }
            Err(_) => None,
        }
    }

    /// Sends one task to its target. A version or marker that is no longer
    /// here counts as done.
    pub async fn deliver(&self, t: &Task) -> Result<(), String> {
        let b = self
            .store
            .head_bucket(&t.bucket)
            .map_err(|e| e.to_string())?;
        let targets = repl::targets(b.config(repl::TARGETS_CONFIG));
        let Some(target) = repl::resolve(&targets, &t.arn) else {
            return Ok(()); // the target was removed
        };
        let remote = HttpRemote::<D::File>::new(target)?;
        let r = self.deliver_to(t, &remote).await;
        if t.op == Op::Put {
            let status = if r.is_ok() { "COMPLETED" } else { "FAILED" };
            let _ = self
                .store
                .set_replication_status(&t.bucket, &t.key, &t.version_id, status);
        }
        r
    }

    /// Sends one task through `remote`.
    pub async fn deliver_to<R>(&self, t: &Task, remote: &R) -> Result<(), String>
    where
        R: Remote<Body = super::compress::PlainStream<D::File>>,
    {
        let vid = (!t.version_id.is_empty()).then_some(t.version_id.as_str());
        let label = vid.unwrap_or("null");
        match t.op {
            Op::Put => {
                let reader = match self
                    .store
                    .open_version(&t.bucket, &t.key, Some(label))
                    .await
                {
                    Ok(r) => r,
                    Err(
                        StoreError::NoSuchKey
                        | StoreError::NoSuchVersion
                        | StoreError::NoSuchBucket,
                    ) => {
                        return Ok(());
                    }
                    Err(StoreError::DeleteMarker { .. }) => return Ok(()),
                    Err(e) => return Err(e.to_string()),
                };
                let rec = reader.record.clone();
                if rec.sys("sse") == Some("C") {
                    return Err("SSE-C objects are not replicated (the key is the client's)".into());
                }
                let key = self
                    .read_key(&rec.sys, &t.bucket, &t.key, &HeaderMap::new(), "")
                    .map_err(|e| e.message)?
                    .map(|(k, _)| k);
                let size = super::compress::logical_size(&rec);
                let body =
                    super::compress::PlainStream::new(reader, key, 0, size, self.cfg.read_chunk)
                        .map_err(|e| e.message)?;
                remote.put_version(&t.key, &rec, body).await
            }
            Op::DeleteMarker => remote.put_marker(&t.key, &t.version_id, t.mtime_ms).await,
            Op::DeleteVersion => remote.delete_version(&t.key, &t.version_id).await,
            Op::Meta => match self.store.head_version(&t.bucket, &t.key, Some(label)) {
                Ok(rec) => remote.put_meta(&t.key, &rec).await,
                Err(
                    StoreError::NoSuchKey
                    | StoreError::NoSuchVersion
                    | StoreError::DeleteMarker { .. },
                ) => Ok(()),
                Err(e) => Err(e.to_string()),
            },
        }
    }

    /// One pass over the queued tasks: each target is sent its tasks in
    /// order; a target that fails backs off (its tasks wait, in order) while
    /// the others go on. Returns how many tasks were delivered.
    pub async fn replication_pass(&self, st: &mut Delivery) -> Result<usize, String> {
        let now = self.clock.now();
        let mut blocked: std::collections::BTreeSet<String> = st
            .failing
            .iter()
            .filter(|(_, (until, _))| *until > now)
            .map(|(a, _)| a.clone())
            .collect();
        let (mut done, mut sent, mut scanned) = (Vec::new(), 0usize, 0usize);
        let mut after = None;
        'pages: loop {
            let page = self
                .store
                .events_pending_after(after, PAGE)
                .map_err(|e| e.to_string())?;
            let last = page.len() < PAGE;
            for (id, entry) in page {
                after = Some(id);
                scanned += 1;
                let (lane, r) = if let Some(t) = Task::decode(&entry) {
                    if blocked.contains(&t.arn) {
                        continue;
                    }
                    (t.arn.clone(), self.deliver(&t).await)
                } else if let Some(t) = crate::site::SiteTask::decode(&entry) {
                    let lane = t.lane();
                    if blocked.contains(&lane) {
                        continue;
                    }
                    (lane, self.deliver_site(&t).await)
                } else {
                    continue; // an event: notify's
                };
                match r {
                    Ok(()) => {
                        done.push(id);
                        sent += 1;
                        if st.failing.remove(&lane).is_some() {
                            eprintln!("replication: {} recovered", lane);
                        }
                    }
                    Err(e) => {
                        let first = Duration::from_millis(500);
                        let delay = st
                            .failing
                            .get(&lane)
                            .map_or(first, |(_, d)| (*d * 2).min(Duration::from_secs(60)));
                        if delay == first || delay >= Duration::from_secs(16) {
                            eprintln!("replication: {} failing ({e}); retrying", lane);
                        }
                        st.failing
                            .insert(lane.clone(), (self.clock.now() + delay, delay));
                        blocked.insert(lane);
                    }
                }
                if sent >= SEND_PER_PASS || scanned >= SCAN_PER_PASS {
                    break 'pages;
                }
            }
            if last {
                break;
            }
        }
        self.store.events_done(&done).map_err(|e| e.to_string())?;
        Ok(done.len())
    }

    /// Forgets removed-version tombstones past their time (see
    /// [`fs_store::ObjectStore::note_removed`]); run about hourly.
    pub fn replication_housekeeping(&self) {
        if let Err(e) = self.store.prune_removed(fs_store::REMOVED_TTL_MS) {
            eprintln!("replication: pruning removed-version records: {e}");
        }
    }

    /// Tasks waiting per target ARN (for status).
    pub fn replication_backlog(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        let mut after = None;
        while let Ok(page) = self.store.events_pending_after(after, 1000) {
            let last = page.len() < 1000;
            for (id, e) in page {
                after = Some(id);
                if let Some(t) = Task::decode(&e) {
                    *out.entry(t.arn).or_insert(0) += 1;
                }
            }
            if last {
                break;
            }
        }
        out
    }

    /// Queues every current version (and delete marker) of `bucket` for
    /// `arn` (existing-object replication, or a resync). Returns how many.
    pub fn replication_resync(&self, bucket: &str, arn: &str) -> Result<u64, String> {
        let mut n = 0u64;
        let mut q = fs_store::VersionQuery {
            max_keys: 1000,
            ..fs_store::VersionQuery::default()
        };
        loop {
            let page = self
                .store
                .list_versions(bucket, &q)
                .map_err(|e| e.to_string())?;
            let mut batch = Vec::new();
            let mut last = None;
            // Oldest first per key, so the target sees versions in order.
            let mut entries: Vec<(&String, &ObjectRecord)> = page
                .entries
                .iter()
                .filter_map(|e| match e {
                    fs_store::VersionEntry::Version(k, r, _) => Some((k, r)),
                    fs_store::VersionEntry::Prefix(_) => None,
                })
                .collect();
            if let Some((k, r)) = entries.last() {
                last = Some(((*k).clone(), r.version_label().to_string()));
            }
            entries.reverse();
            for (key, rec) in entries {
                let t = Task {
                    bucket: bucket.to_string(),
                    key: key.clone(),
                    version_id: rec.version_id.clone(),
                    op: if rec.delete_marker {
                        Op::DeleteMarker
                    } else {
                        Op::Put
                    },
                    arn: arn.to_string(),
                    mtime_ms: rec.last_modified_ms,
                };
                batch.push(t.encode());
            }
            n += batch.len() as u64;
            if !batch.is_empty() {
                self.store
                    .events_enqueue(&batch)
                    .map_err(|e| e.to_string())?;
            }
            match (page.is_truncated, last) {
                (true, Some((k, v))) => {
                    q.key_marker = Some(k);
                    q.version_id_marker = Some(v);
                }
                _ => break,
            }
        }
        Ok(n)
    }
}

/// A target reached over S3, with MinIO's replica headers.
pub struct HttpRemote<F> {
    client: Arc<fs_client::Client>,
    bucket: String,
    _file: std::marker::PhantomData<fn() -> F>,
}

impl<F> std::fmt::Debug for HttpRemote<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HttpRemote({})", self.bucket)
    }
}

impl<F> HttpRemote<F> {
    /// For a configured target.
    pub fn new(t: &Target) -> Result<Self, String> {
        let agent = fs_client::agent(None)?;
        Ok(Self {
            client: Arc::new(fs_client::Client::new(
                agent,
                &t.endpoint,
                &t.access_key,
                &t.secret_key,
            )),
            bucket: t.bucket.clone(),
            _file: std::marker::PhantomData,
        })
    }

    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&fs_client::Client, &str) -> Result<T, fs_client::S3Error> + Send + 'static,
    ) -> Result<T, String> {
        let (c, b) = (self.client.clone(), self.bucket.clone());
        tokio::task::spawn_blocking(move || f(&c, &b).map_err(|e| e.to_string()))
            .await
            .map_err(|e| e.to_string())?
    }
}

/// A version id as sent to a target: in UUID form, which is how MinIO
/// keeps ids (it looks a `versionId` up as given). Flashscribe takes both.
fn wire_vid(vid: &str) -> String {
    if vid.len() == 32 && vid.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!(
            "{}-{}-{}-{}-{}",
            &vid[..8],
            &vid[8..12],
            &vid[12..16],
            &vid[16..20],
            &vid[20..]
        )
    } else if vid.is_empty() {
        "null".into()
    } else {
        vid.to_string()
    }
}

fn replica_headers(vid: &str, mtime_ms: u64) -> Vec<(String, String)> {
    vec![
        (rh::REQUEST.into(), "true".into()),
        (rh::VERSION_ID.into(), wire_vid(vid)),
        (rh::MTIME.into(), repl::mtime_header(mtime_ms)),
    ]
}

fn refs(h: &[(String, String)]) -> Vec<(&str, String)> {
    h.iter().map(|(k, v)| (k.as_str(), v.clone())).collect()
}

use crate::tier::ChannelReader;

impl<F> Remote for HttpRemote<F>
where
    F: fs_core_io::DiskFile + std::fmt::Debug + Send + Sync + 'static,
{
    type Body = super::compress::PlainStream<F>;

    async fn put_version(
        &self,
        key: &str,
        rec: &ObjectRecord,
        mut body: Self::Body,
    ) -> Result<(), String> {
        let mut h = replica_headers(&rec.version_id, rec.last_modified_ms);
        h.push((rh::ETAG.to_string(), rec.etag.clone()));
        // MinIO marks the copy REPLICA from this header.
        h.push(("x-amz-replication-status".to_string(), "REPLICA".into()));
        h.push(("content-type".to_string(), rec.content_type.clone()));
        for (k, v) in &rec.headers {
            if matches!(
                k.as_str(),
                "cache-control"
                    | "content-disposition"
                    | "content-encoding"
                    | "content-language"
                    | "expires"
            ) {
                h.push((k.clone(), v.clone()));
            }
        }
        for (k, v) in &rec.user_meta {
            h.push((format!("x-amz-meta-{k}"), v.clone()));
        }
        if !rec.tags.is_empty() {
            let q: Vec<String> = rec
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
            h.push(("x-amz-tagging".to_string(), q.join("&")));
        }
        if let Some(m) = rec.sys("lock-mode") {
            h.push(("x-amz-object-lock-mode".to_string(), m.to_string()));
        }
        if let Some(u) = rec.sys("lock-until").and_then(|u| u.parse::<u64>().ok()) {
            h.push((
                "x-amz-object-lock-retain-until-date".to_string(),
                crate::time::iso8601(u),
            ));
        }
        if rec.sys("legal-hold") == Some("ON") {
            h.push(("x-amz-object-lock-legal-hold".to_string(), "ON".into()));
        }
        if rec.sys("sse").is_some() {
            h.push(("x-amz-server-side-encryption".to_string(), "AES256".into()));
        }
        let size = super::compress::logical_size(rec);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let pump = tokio::spawn(async move {
            loop {
                match body.next().await {
                    Ok(Some(c)) => {
                        if tx.send(Ok(c)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                        break;
                    }
                }
            }
        });
        let key = key.to_string();
        let wire = wire_vid(&rec.version_id);
        let r = self
            .blocking(move |c, b| {
                let reader = ChannelReader {
                    rx,
                    buf: Vec::new(),
                    at: 0,
                };
                let hs = refs(&h);
                // MinIO takes a replica's version id from the query.
                c.put_with(
                    b,
                    &key,
                    Box::new(reader),
                    Some(size),
                    &hs,
                    &[("versionId", wire.as_str())],
                )
                .map(|_| ())
            })
            .await;
        pump.abort();
        r
    }

    async fn put_marker(&self, key: &str, vid: &str, mtime_ms: u64) -> Result<(), String> {
        let mut h = replica_headers(vid, mtime_ms);
        h.push((rh::DELETE_MARKER.to_string(), "true".into()));
        let (key, vid) = (
            key.to_string(),
            if vid.is_empty() {
                String::new()
            } else {
                wire_vid(vid)
            },
        );
        self.blocking(move |c, b| {
            let hs = refs(&h);
            let q: Vec<(&str, &str)> = if vid.is_empty() {
                Vec::new()
            } else {
                vec![("versionId", vid.as_str())]
            };
            c.call("DELETE", b, &key, &q, &hs, fs_client::Body::Empty)
                .map(|_| ())
        })
        .await
    }

    async fn delete_version(&self, key: &str, vid: &str) -> Result<(), String> {
        let h = replica_headers(vid, 0);
        let (key, vid) = (key.to_string(), wire_vid(vid));
        self.blocking(move |c, b| {
            let hs = refs(&h);
            match c.call(
                "DELETE",
                b,
                &key,
                &[("versionId", vid.as_str())],
                &hs,
                fs_client::Body::Empty,
            ) {
                Ok(_) => Ok(()),
                Err(e) if e.status == 404 => Ok(()),
                Err(e) => Err(e),
            }
        })
        .await
    }

    async fn put_meta(&self, key: &str, rec: &ObjectRecord) -> Result<(), String> {
        let h = replica_headers(&rec.version_id, rec.last_modified_ms);
        let vid = wire_vid(&rec.version_id);
        let tags = crate::config::tagging_xml(&rec.tags);
        let hold = if rec.sys("legal-hold") == Some("ON") {
            "ON"
        } else {
            "OFF"
        };
        let retention = rec
            .sys("lock-mode")
            .map(str::to_string)
            .zip(rec.sys("lock-until").and_then(|u| u.parse::<u64>().ok()));
        let key = key.to_string();
        self.blocking(move |c, b| {
            let mut hs = refs(&h);
            let v = [("versionId", vid.as_str())];
            let at = |what: &str, mut e: fs_client::S3Error| {
                e.message = format!("{what} of version {}: {}", v[0].1, e.message);
                e
            };
            c.call("PUT", b, &key, &[("tagging", ""), v[0]], &hs, fs_client::Body::Bytes(tags.into_bytes()))
                .map_err(|e| at("tagging", e))?;
            let lockable = |e: &fs_client::S3Error| e.status == 400 && e.code.contains("InvalidRequest");
            let hold_xml = format!("<LegalHold><Status>{hold}</Status></LegalHold>");
            match c.call("PUT", b, &key, &[("legal-hold", ""), v[0]], &hs, fs_client::Body::Bytes(hold_xml.into_bytes())) {
                Ok(_) => {}
                Err(e) if lockable(&e) => {}
                Err(e) => return Err(at("legal hold", e)),
            }
            if let Some((mode, until)) = retention {
                hs.push(("x-amz-bypass-governance-retention", "true".to_string()));
                let x = format!(
                    "<Retention><Mode>{mode}</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
                    crate::time::iso8601(until)
                );
                match c.call("PUT", b, &key, &[("retention", ""), v[0]], &hs, fs_client::Body::Bytes(x.into_bytes())) {
                    Ok(_) => {}
                    Err(e) if lockable(&e) => {}
                    Err(e) => return Err(at("retention", e)),
                }
            }
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod wire_tests {
    #[test]
    fn version_ids_go_out_as_uuids_and_come_back() {
        let v = "0feb6fcf5b78d55d000688e4c572e599";
        let w = super::wire_vid(v);
        assert_eq!(w, "0feb6fcf-5b78-d55d-0006-88e4c572e599");
        assert_eq!(
            super::super::canonical_version_id(&w.to_ascii_uppercase()),
            v
        );
        assert_eq!(super::wire_vid(""), "null");
        assert_eq!(super::super::canonical_version_id("null"), "null");
    }
}
