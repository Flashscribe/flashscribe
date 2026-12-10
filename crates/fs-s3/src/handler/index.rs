//! Metadata tables (I1): each indexed bucket's object versions as an
//! Iceberg v2 table, kept up to date from the change marks the store writes
//! (see [`fs_store::changes`]) and served by the Iceberg REST catalog
//! (`iceberg.rs`).
//!
//! The tables live in the system bucket [`SYSTEM_BUCKET`], one prefix per
//! indexed bucket: `<bucket>/data/*.parquet`, `<bucket>/metadata/*` and the
//! indexer's own `<bucket>/state.json`. Nobody writes there through S3,
//! the root user included; reading a table's files needs the right to list
//! the versions of the bucket it describes.
//!
//! [`S3Service::index_pass`] runs on one node (the coordinator in a
//! cluster). For each table it reads up to [`MARKS_PER_PASS`] marks, finds
//! the key ranges they fall in, re-reads those ranges' versions from the
//! live metadata, writes their files again and commits a snapshot; then it
//! removes the marks it read. A reconcile (after any node starts, or on
//! request) rescans every range; ranges whose rows did not change keep
//! their files, so an up-to-date table gets no new snapshot.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

use fs_core_io::{Disk, EntropyExt};
use fs_index::iceberg::DataFile;
use fs_index::rows::Row;
use fs_index::table::{self, Range, Run, State};
use fs_store::{ChunkedBody, ObjectRecord, PutOptions, VersionEntry, VersionQuery, changes};

use super::S3Service;
use super::authz::{Caller, bop};
use crate::error::S3Error;

/// The bucket holding every metadata table.
pub const SYSTEM_BUCKET: &str = "flashscribe-tables";
/// The Iceberg namespace of metadata tables.
pub const NAMESPACE: &str = "metadata";
/// Marks read per table per pass.
pub const MARKS_PER_PASS: usize = 10_000;
/// Default rows per data file.
pub const ROWS_PER_FILE: usize = 50_000;
/// Default time snapshots and files stay after being replaced.
pub const RETAIN_SECS: u64 = 600;

const STATUS_PREFIX: &str = "ixstat/";
/// Ranges with fewer rows than this fraction of the target merge with a
/// neighbour when rewritten.
const SMALL_DIVISOR: u64 = 4;

/// A bucket's indexing configuration (`ixcfg/<bucket>`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    /// When indexing was enabled (ms since the epoch).
    pub enabled_ms: u64,
    /// Target rows per data file.
    pub rows_per_file: usize,
    /// How long replaced snapshots and files are kept, seconds.
    pub retain_secs: u64,
    /// The table's UUID.
    pub uuid: String,
}

/// A table's progress (`ixstat/<bucket>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// Every change marked before this time (ms) is in the table.
    pub watermark_ms: u64,
    /// The last snapshot's time.
    pub last_commit_ms: u64,
    /// The last reconcile's start (handles requests made before it).
    pub reconciled_ms: u64,
    /// Rows in the current snapshot.
    pub rows: u64,
    /// Data files in the current snapshot.
    pub files: u64,
    /// Retained snapshots.
    pub snapshots: u64,
    /// Snapshots committed so far.
    pub commits: u64,
    /// Marks waiting at the end of the last pass (at least).
    pub pending: u64,
    /// The current metadata file.
    #[serde(default)]
    pub metadata_location: Option<String>,
    /// The last pass's error, if it failed.
    #[serde(default)]
    pub error: Option<String>,
    /// A reconcile asked for this table alone (`fsc index rebuild`).
    #[serde(default)]
    pub reconcile_requested: bool,
}

fn config_name(bucket: &str) -> String {
    format!("{}{bucket}", changes::CONFIG_PREFIX)
}

fn status_name(bucket: &str) -> String {
    format!("{STATUS_PREFIX}{bucket}")
}

fn state_key(bucket: &str) -> String {
    format!("{bucket}/state.json")
}

/// The object key in the system bucket of a table location.
fn object_key(location: &str) -> Option<&str> {
    location
        .strip_prefix("s3://")?
        .strip_prefix(SYSTEM_BUCKET)?
        .strip_prefix('/')
}

fn store_err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// A version as a table row.
pub fn row(bucket: &str, key: &str, rec: &ObjectRecord, latest: bool) -> Row {
    let dm = rec.delete_marker;
    let some = |s: &str| (!dm && !s.is_empty()).then(|| s.to_string());
    let (encryption, kms_key) = match rec.sys("sse") {
        Some("SSE-C") => (Some("SSE-C".to_string()), None),
        Some(_) if rec.sys("sse-alg") == Some("aws:kms") => (
            Some("SSE-KMS".to_string()),
            rec.sys("sse-kms-key-id").map(str::to_string),
        ),
        Some(_) => (Some("SSE-S3".to_string()), None),
        None => (None, None),
    };
    let storage_class = (!dm).then(|| {
        rec.headers
            .iter()
            .find(|(k, _)| k == "x-amz-storage-class")
            .map_or("STANDARD", |(_, v)| v.as_str())
            .to_string()
    });
    Row {
        bucket: bucket.to_string(),
        key: key.to_string(),
        version_id: (!rec.version_id.is_empty()).then(|| rec.version_id.clone()),
        sequence_number: i64::try_from(rec.vseq).unwrap_or(i64::MAX),
        is_latest: latest,
        is_delete_marker: dm,
        size: (!dm).then(|| i64::try_from(rec.size).unwrap_or(i64::MAX)),
        last_modified_us: i64::try_from(rec.last_modified_ms)
            .unwrap_or(0)
            .saturating_mul(1000),
        e_tag: some(&rec.etag),
        content_type: some(&rec.content_type),
        storage_class,
        encryption_status: encryption,
        kms_key_arn: kms_key,
        object_lock_mode: rec.sys("lock-mode").map(str::to_string),
        object_lock_retain_until_us: rec
            .sys("lock-until")
            .and_then(|v| v.parse::<i64>().ok())
            .map(|ms| ms.saturating_mul(1000)),
        object_lock_legal_hold_status: rec.sys("legal-hold").map(str::to_string),
        replication_status: rec.sys(fs_store::REPLICATION_STATUS).map(str::to_string),
        user_metadata: rec.user_meta.clone(),
        object_tags: rec.tags.clone(),
    }
}

/// Rows of a run being written out, cut into files as they come.
struct Writer<'a> {
    old: &'a [Range],
    /// The run's first range: names its files apart from other runs'.
    run: usize,
    target: usize,
    snapshot_id: i64,
    location: String,
    out: Vec<Range>,
    cur: Vec<Row>,
    cur_after: Option<String>,
    written: Vec<String>,
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Indexed buckets and their configuration.
    pub(crate) fn index_configs(&self) -> Result<BTreeMap<String, Config>, S3Error> {
        let mut out = BTreeMap::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .store
                .sys_scan(changes::CONFIG_PREFIX, after.as_deref(), 1000)?;
            let full = page.len() == 1000;
            for (name, v) in &page {
                if let (Some(b), Ok(c)) = (
                    name.strip_prefix(changes::CONFIG_PREFIX),
                    serde_json::from_str::<Config>(v),
                ) {
                    out.insert(b.to_string(), c);
                }
            }
            after = page.last().map(|(n, _)| n.clone());
            if !full {
                return Ok(out);
            }
        }
    }

    pub(crate) fn index_config(&self, bucket: &str) -> Result<Option<Config>, S3Error> {
        Ok(self
            .store
            .sys_get(&config_name(bucket))?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    fn index_status(&self, bucket: &str) -> Status {
        self.store
            .sys_get(&status_name(bucket))
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default()
    }

    fn save_status(&self, bucket: &str, s: &Status) -> Result<(), S3Error> {
        let v = serde_json::to_string(s).unwrap_or_default();
        Ok(self.store.sys_set(&status_name(bucket), Some(&v))?)
    }

    /// Reads a whole object of the system bucket (`None`: no such key).
    pub(crate) async fn system_read(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let r = match self.store.open_object(SYSTEM_BUCKET, key).await {
            Ok(r) => r,
            Err(fs_store::StoreError::NoSuchKey | fs_store::StoreError::NoSuchBucket) => {
                return Ok(None);
            }
            Err(e) => return Err(store_err(e)),
        };
        let size = r.record.size;
        let mut s = r.stream(0, size, 1 << 20);
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        while let Some(c) = s.next().await.map_err(store_err)? {
            out.extend_from_slice(&c);
        }
        Ok(Some(out))
    }

    async fn system_write(
        &self,
        key: &str,
        data: Vec<u8>,
        content_type: &str,
    ) -> Result<(), String> {
        let mut body = ChunkedBody::whole(data);
        self.store
            .put_object(
                SYSTEM_BUCKET,
                key,
                &mut body,
                PutOptions {
                    content_type: Some(content_type.to_string()),
                    ..PutOptions::default()
                },
            )
            .await
            .map(|_| ())
            .map_err(store_err)
    }

    async fn system_delete(&self, key: &str) {
        let _ = self.store.delete_object(SYSTEM_BUCKET, key).await;
    }

    /// A table's state, if it was built.
    pub(crate) async fn table_state(&self, bucket: &str) -> Result<Option<State>, String> {
        match self.system_read(&state_key(bucket)).await? {
            None => Ok(None),
            Some(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| format!("table state of {bucket}: {e}")),
        }
    }

    /// Turns indexing on for `bucket`.
    pub(crate) fn index_enable(
        &self,
        bucket: &str,
        rows_per_file: Option<usize>,
    ) -> Result<Config, S3Error> {
        if bucket == SYSTEM_BUCKET {
            return Err(S3Error::invalid_argument(
                "the system bucket cannot be indexed",
            ));
        }
        self.store.head_bucket(bucket)?;
        if let Some(c) = self.index_config(bucket)? {
            return Ok(c);
        }
        match self.store.create_bucket(SYSTEM_BUCKET) {
            Ok(()) | Err(fs_store::StoreError::BucketExists) => {}
            Err(e) => return Err(e.into()),
        }
        let r = self.entropy.next_u64();
        let r2 = self.entropy.next_u64();
        let uuid = format!(
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            r >> 32,
            (r >> 16) & 0xffff,
            r & 0xfff,
            0x8000 | (r2 >> 48 & 0x3fff),
            r2 & 0xffff_ffff_ffff
        );
        let c = Config {
            enabled_ms: self.now_ms(),
            rows_per_file: rows_per_file.unwrap_or(ROWS_PER_FILE).clamp(1, 10_000_000),
            retain_secs: RETAIN_SECS,
            uuid,
        };
        let v = serde_json::to_string(&c).unwrap_or_default();
        self.store.sys_set(&config_name(bucket), Some(&v))?;
        self.save_status(bucket, &Status::default())?;
        Ok(c)
    }

    /// Turns indexing off for `bucket` and removes its table.
    pub(crate) async fn index_disable(&self, bucket: &str) -> Result<bool, S3Error> {
        if self.index_config(bucket)?.is_none() {
            return Ok(false);
        }
        self.store.sys_set(&config_name(bucket), None)?;
        self.drop_table(bucket).await?;
        Ok(true)
    }

    async fn drop_table(&self, bucket: &str) -> Result<(), S3Error> {
        // Marks.
        loop {
            let page = self
                .store
                .sys_scan(&changes::mark_prefix(bucket), None, 1000)?;
            if page.is_empty() {
                break;
            }
            let names: Vec<String> = page.into_iter().map(|(n, _)| n).collect();
            self.store.sys_remove(&names)?;
        }
        self.store.sys_set(&status_name(bucket), None)?;
        // Files.
        let prefix = format!("{bucket}/");
        loop {
            let q = fs_store::ListQuery {
                prefix: prefix.clone(),
                max_keys: 1000,
                ..fs_store::ListQuery::default()
            };
            let page = match self.store.list_objects(SYSTEM_BUCKET, &q) {
                Ok(p) => p,
                Err(fs_store::StoreError::NoSuchBucket) => break,
                Err(e) => return Err(e.into()),
            };
            let keys: Vec<String> = page
                .entries
                .iter()
                .filter_map(|e| match e {
                    fs_store::ListEntry::Object(k, _) => Some(k.clone()),
                    fs_store::ListEntry::Prefix(_) => None,
                })
                .collect();
            if keys.is_empty() {
                break;
            }
            for k in keys {
                self.system_delete(&k).await;
            }
        }
        Ok(())
    }

    /// Asks for a full reconcile of `bucket`'s table.
    pub(crate) fn index_rebuild(&self, bucket: &str) -> Result<bool, S3Error> {
        if self.index_config(bucket)?.is_none() {
            return Ok(false);
        }
        let mut s = self.index_status(bucket);
        s.reconcile_requested = true;
        self.save_status(bucket, &s)?;
        Ok(true)
    }

    /// Status of one table (or every table) as JSON.
    pub(crate) fn index_report(&self, bucket: Option<&str>) -> Result<Value, S3Error> {
        let configs = self.index_configs()?;
        let mut tables = Vec::new();
        for (b, c) in &configs {
            if bucket.is_some_and(|x| x != b) {
                continue;
            }
            let s = self.index_status(b);
            let now = self.now_ms();
            let pending = self
                .store
                .sys_scan(&changes::mark_prefix(b), None, 1001)
                .map(|p| p.len())
                .unwrap_or(0);
            tables.push(json!({
                "bucket": b,
                "table": format!("{NAMESPACE}.{b}"),
                "enabledMs": c.enabled_ms,
                "rowsPerFile": c.rows_per_file,
                "retainSecs": c.retain_secs,
                "built": s.metadata_location.is_some(),
                "watermarkMs": s.watermark_ms,
                "lagMs": if s.watermark_ms > 0 { now.saturating_sub(s.watermark_ms) } else { 0 },
                "lastCommitMs": s.last_commit_ms,
                "rows": s.rows,
                "files": s.files,
                "snapshots": s.snapshots,
                "commits": s.commits,
                "pendingMarks": if pending > 1000 { json!("1000+") } else { json!(pending) },
                "metadataLocation": s.metadata_location,
                "error": s.error,
                "rebuildPending": s.reconcile_requested,
            }));
        }
        if let Some(b) = bucket
            && tables.is_empty()
        {
            return Err(S3Error::invalid_argument(format!("{b} is not indexed")));
        }
        Ok(json!({ "tables": tables }))
    }

    /// One indexing pass over every table; whether any work was done.
    pub async fn index_pass(&self) -> bool {
        let Ok(configs) = self.index_configs() else {
            return false;
        };
        if configs.is_empty() {
            return false;
        }
        let reconcile_at: u64 = self
            .store
            .sys_get(changes::RECONCILE)
            .ok()
            .flatten()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut worked = false;
        for (bucket, cfg) in configs {
            match self.store.head_bucket(&bucket) {
                Ok(_) => {}
                Err(fs_store::StoreError::NoSuchBucket) => {
                    // The bucket is gone: so is its table.
                    let _ = self.store.sys_set(&config_name(&bucket), None);
                    let _ = self.drop_table(&bucket).await;
                    worked = true;
                    continue;
                }
                Err(_) => continue,
            }
            let mut status = self.index_status(&bucket);
            match self
                .index_table(&bucket, &cfg, &mut status, reconcile_at)
                .await
            {
                Ok(w) => {
                    worked |= w;
                    status.error = None;
                }
                Err(e) => status.error = Some(e),
            }
            let _ = self.save_status(&bucket, &status);
        }
        worked
    }

    /// Brings one table up to date; whether anything was done.
    async fn index_table(
        &self,
        bucket: &str,
        cfg: &Config,
        status: &mut Status,
        reconcile_at: u64,
    ) -> Result<bool, String> {
        let start = self.now_ms();
        // Other nodes start marking within the cache time of the enable:
        // the first build waits for them.
        let settle = 2 * changes::REFRESH.as_millis() as u64;
        let existing = self.table_state(bucket).await?;
        if existing.is_none() && start < cfg.enabled_ms + settle {
            return Ok(false);
        }
        let marks = self
            .store
            .sys_scan(&changes::mark_prefix(bucket), None, MARKS_PER_PASS)
            .map_err(store_err)?;
        let reconcile =
            existing.is_none() || status.reconcile_requested || reconcile_at > status.reconciled_ms;
        if marks.is_empty() && !reconcile {
            status.watermark_ms = start;
            status.pending = 0;
            return Ok(false);
        }
        let mut state = existing.unwrap_or_else(|| {
            State::new(
                cfg.uuid.clone(),
                format!("s3://{SYSTEM_BUCKET}/{bucket}"),
                BTreeMap::from([
                    ("flashscribe.source-bucket".to_string(), bucket.to_string()),
                    ("format-version".to_string(), "2".to_string()),
                ]),
            )
        });
        let runs = if reconcile {
            state.each()
        } else {
            let dirty: BTreeSet<usize> = marks
                .iter()
                .filter_map(|(n, _)| changes::mark_key(bucket, n))
                .map(|k| state.range_of(k))
                .collect();
            state.plan(&dirty, (cfg.rows_per_file as u64 / SMALL_DIVISOR).max(1))
        };
        let snapshot_id = i64::try_from(self.entropy.next_u64() >> 1)
            .unwrap_or(1)
            .max(1);
        let mut rewrites = Vec::with_capacity(runs.len());
        let mut written = Vec::new();
        for run in runs {
            let (new, files) = self
                .rewrite_run(bucket, &state, &run, cfg.rows_per_file, snapshot_id)
                .await?;
            written.extend(files);
            rewrites.push((run, new));
        }
        let now = self.now_ms();
        let mut sync = [0u8; 16];
        self.entropy.fill_bytes(&mut sync);
        let retain_ms = cfg.retain_secs.saturating_mul(1000);
        let commit = state.commit(rewrites, snapshot_id, now, retain_ms, sync);
        let committed = commit.is_some();
        if let Some(c) = commit {
            for (loc, bytes) in c.files {
                let key = object_key(&loc).ok_or("bad table location")?.to_string();
                let ct = if key.ends_with(".json") {
                    "application/json"
                } else {
                    "application/avro"
                };
                self.system_write(&key, bytes, ct).await?;
            }
            status.commits += 1;
            status.last_commit_ms = now;
            status.metadata_location = Some(c.metadata_location);
        }
        let garbage = state.take_garbage(now);
        let st = serde_json::to_vec(&state).map_err(store_err)?;
        self.system_write(&state_key(bucket), st, "application/json")
            .await?;
        // The marks read are applied: remove them (later ones stay).
        let names: Vec<String> = marks.iter().map(|(n, _)| n.clone()).collect();
        for chunk in names.chunks(1000) {
            self.store.sys_remove(chunk).map_err(store_err)?;
        }
        for loc in garbage {
            if let Some(k) = object_key(&loc) {
                self.system_delete(k).await;
            }
        }
        if !committed {
            // Every range came out as it was: nothing references the files.
            for k in &written {
                self.system_delete(k).await;
            }
        }
        if reconcile {
            status.reconciled_ms = start;
            status.reconcile_requested = false;
        }
        if marks.len() < MARKS_PER_PASS {
            // Every mark present when the pass began is applied.
            status.watermark_ms = start;
            status.pending = 0;
        } else {
            status.pending = marks.len() as u64;
        }
        let (rows, files) = state.totals();
        status.rows = rows;
        status.files = files;
        status.snapshots = state.snapshots.len() as u64;
        Ok(true)
    }

    /// Re-reads a run's versions and cuts them into ranges, writing a file
    /// for each range whose rows changed (unchanged ranges keep theirs).
    async fn rewrite_run(
        &self,
        bucket: &str,
        state: &State,
        run: &Run,
        target: usize,
        snapshot_id: i64,
    ) -> Result<(Vec<Range>, Vec<String>), String> {
        let mut w = Writer {
            old: &state.ranges[run.first..=run.last],
            run: run.first,
            target: target.max(1),
            snapshot_id,
            location: state.location.clone(),
            out: Vec::new(),
            cur: Vec::new(),
            cur_after: run.after.clone(),
            written: Vec::new(),
        };
        let mut marker: Option<(String, String)> = run.after.clone().map(|a| (a, String::new()));
        'scan: loop {
            let q = VersionQuery {
                prefix: String::new(),
                delimiter: None,
                key_marker: marker.as_ref().map(|m| m.0.clone()),
                version_id_marker: marker
                    .as_ref()
                    .filter(|m| !m.1.is_empty())
                    .map(|m| m.1.clone()),
                max_keys: 1000,
            };
            let page = self.store.list_versions(bucket, &q).map_err(store_err)?;
            for e in &page.entries {
                let VersionEntry::Version(key, rec, latest) = e else {
                    continue;
                };
                if !run.contains(key) {
                    break 'scan;
                }
                self.push_row(&mut w, row(bucket, key, rec, *latest))
                    .await?;
                let vid = if rec.version_id.is_empty() {
                    "null".to_string()
                } else {
                    rec.version_id.clone()
                };
                marker = Some((key.clone(), vid));
            }
            if !page.is_truncated {
                break;
            }
        }
        self.flush(&mut w).await?;
        Ok((w.out, w.written))
    }

    async fn push_row(&self, w: &mut Writer<'_>, r: Row) -> Result<(), String> {
        if w.cur.len() >= w.target && w.cur.last().is_some_and(|l| l.key != r.key) {
            let last = w.cur.last().map(|l| l.key.clone());
            self.flush(w).await?;
            w.cur_after = last;
        }
        w.cur.push(r);
        Ok(())
    }

    /// Ends the current range: reuses the old range at the same place if
    /// its rows are the same, else writes a file.
    async fn flush(&self, w: &mut Writer<'_>) -> Result<(), String> {
        let rows = std::mem::take(&mut w.cur);
        let after = w.cur_after.take();
        let hash = table::rows_hash(&rows);
        if let Some(o) = w.old.get(w.out.len())
            && o.after == after
            && o.hash == hash
        {
            w.out.push(o.clone());
            return Ok(());
        }
        let file = if rows.is_empty() {
            None
        } else {
            let bytes = fs_index::rows::parquet(&rows)?;
            // Unique within the snapshot: runs never share a first range.
            let (run, n) = (w.run, w.out.len());
            let key = format!(
                "{}/data/{:016x}-{run:05}-{n:05}.parquet",
                object_key(&w.location).ok_or("bad table location")?,
                w.snapshot_id
            );
            let size = bytes.len() as u64;
            self.system_write(&key, bytes, "application/vnd.apache.parquet")
                .await?;
            w.written.push(key.clone());
            Some(DataFile {
                path: format!("s3://{SYSTEM_BUCKET}/{key}"),
                size,
                records: rows.len() as u64,
                min_key: rows[0].key.clone(),
                max_key: rows[rows.len() - 1].key.clone(),
                snapshot_id: w.snapshot_id,
                sequence_number: 0,
            })
        };
        w.out.push(Range { after, file, hash });
        Ok(())
    }

    /// Whether `caller` may read `bucket`'s metadata table: the right to
    /// list its versions, which is what the table shows.
    pub(crate) fn may_read_table(&self, caller: &Caller, bucket: &str) -> bool {
        if caller.is_root() {
            return true;
        }
        let Ok(rec) = self.store.head_bucket(bucket) else {
            return false;
        };
        self.authorize(
            caller,
            bop("s3:ListBucketVersions"),
            bucket,
            "",
            Some(&rec),
            None,
            &BTreeMap::new(),
        )
        .is_ok()
    }

    /// Whether `caller` may perform a bucket action on `bucket`.
    pub(crate) fn may(
        &self,
        caller: &Caller,
        action: &'static str,
        bucket: &str,
    ) -> Result<(), S3Error> {
        if caller.is_root() {
            return Ok(());
        }
        let rec = self.store.head_bucket(bucket)?;
        self.authorize(
            caller,
            bop(action),
            bucket,
            "",
            Some(&rec),
            None,
            &BTreeMap::new(),
        )
    }

    /// The access check for requests to the system bucket: reads only, of
    /// one table's files (the first path segment names its bucket), by
    /// callers who may list that bucket's versions.
    pub(crate) fn check_system_bucket(
        &self,
        caller: &Caller,
        m: &http::Method,
        key: &str,
        q: &super::Query,
    ) -> Result<(), S3Error> {
        if *m != http::Method::GET && *m != http::Method::HEAD {
            return Err(S3Error::access_denied()
                .with_message("the metadata tables bucket is written by the server only"));
        }
        if caller.is_root() {
            return Ok(());
        }
        let path = if key.is_empty() {
            // Listing: only within one table.
            q.get("prefix").unwrap_or_default()
        } else {
            key
        };
        let table = path.split('/').next().unwrap_or_default();
        if table.is_empty() || !self.may_read_table(caller, table) {
            return Err(S3Error::access_denied());
        }
        Ok(())
    }
}

/// Index admin: `index/enable|disable|rebuild` (POST) and `index/status`.
impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    pub(super) async fn index_admin(
        &self,
        op: &str,
        post: bool,
        caller: &Caller,
        bucket: Option<String>,
        rows_per_file: Option<String>,
    ) -> Result<Value, S3Error> {
        let need_bucket = || {
            bucket
                .clone()
                .ok_or_else(|| S3Error::invalid_request("bucket is required"))
        };
        match (op, post) {
            ("index/enable", true) => {
                let b = need_bucket()?;
                self.may(caller, "s3:CreateBucketMetadataTableConfiguration", &b)?;
                let rows = match rows_per_file {
                    None => None,
                    Some(v) => Some(v.parse::<usize>().map_err(|_| {
                        S3Error::invalid_argument("rowsPerFile must be a whole number")
                    })?),
                };
                let c = self.index_enable(&b, rows)?;
                Ok(json!({"bucket": b, "table": format!("{NAMESPACE}.{b}"), "config": c}))
            }
            ("index/disable", true) => {
                let b = need_bucket()?;
                self.may(caller, "s3:DeleteBucketMetadataTableConfiguration", &b)?;
                Ok(json!({"bucket": b, "removed": self.index_disable(&b).await?}))
            }
            ("index/rebuild", true) => {
                let b = need_bucket()?;
                self.may(caller, "s3:CreateBucketMetadataTableConfiguration", &b)?;
                if !self.index_rebuild(&b)? {
                    return Err(S3Error::invalid_argument(format!("{b} is not indexed")));
                }
                Ok(json!({"bucket": b, "rebuild": true}))
            }
            ("index/status", false) => {
                let mut report = self.index_report(bucket.as_deref())?;
                // Only tables the caller may see.
                if let Some(tables) = report["tables"].as_array_mut() {
                    tables.retain(|t| {
                        t["bucket"].as_str().is_some_and(|b| {
                            self.may(caller, "s3:GetBucketMetadataTableConfiguration", b)
                                .is_ok()
                        })
                    });
                }
                Ok(report)
            }
            _ => Err(S3Error::invalid_request(format!(
                "unknown index operation {op}"
            ))),
        }
    }
}
