//! Search (I2): permission-correct hybrid search over a bucket's objects.
//!
//! **Indexing.** With search enabled (`search/enable`), every change to the
//! bucket leaves a mark in the search queue ([`changes::SEARCH_MARK_PREFIX`]).
//! [`S3Service::search_pass`] (on one node, the coordinator in a cluster)
//! reads a batch of marks and, for each key, the current version: its
//! plaintext (decrypted, decompressed), its text ([`fs_search::extract`]),
//! chunks and their embeddings. The batch becomes one segment, a Parquet
//! file in the system bucket [`SEARCH_BUCKET`] (`<bucket>/seg-*.parquet`),
//! listed by `<bucket>/manifest.json` with the index's **watermark**: every
//! change marked before it is searchable. Segments are compacted into one
//! when they pile up. A reconcile (on enable, on request, after any node
//! starts) compares the index with the bucket and marks what differs.
//!
//! **Querying** (`POST /flashscribe/search/v1/query`, signed like any S3
//! request). Each node keeps the index in memory, catching up from the
//! manifest. A query:
//! 1. with `minSeq` (the `x-flashscribe-seq` header of a write's
//!    response), waits until the watermark passes it;
//! 2. ranks candidates by BM25, vectors, or both fused (RRF);
//! 3. **rechecks every candidate against live metadata and IAM**: the
//!    object's current version must still be the one indexed (not deleted,
//!    not a delete marker, not overwritten), and the caller must be allowed
//!    `s3:GetObject` on it now. Rejected candidates are replaced by asking
//!    the index for more;
//! 4. writes an audit record (who asked, a hash of the query, the versions
//!    returned), hash-chained per node.
//!
//! So a delete or a permission change takes effect in search the moment it
//! commits, whatever the index lag.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest;

use fs_core_io::Disk;
use fs_search::embed::HashEmbedder;
use fs_search::index::Index;
use fs_search::segment::{self, Doc, DocChunk};
use fs_store::{ChunkedBody, PutOptions, changes};

use super::S3Service;
use super::authz::Caller;
use crate::error::S3Error;

/// The bucket holding search segments.
pub const SEARCH_BUCKET: &str = "flashscribe-search";
/// The query API's path.
pub const PREFIX: &str = "/flashscribe/search/v1/";
/// Marks read per bucket per pass (each costs an extraction and embeddings).
pub const MARKS_PER_PASS: usize = 256;
/// Segments before a compaction.
pub const MAX_SEGMENTS: usize = 16;
/// Largest object indexed by default.
pub const MAX_OBJECT_BYTES: u64 = 64 << 20;
/// Longest a query waits for `minSeq`.
pub const MAX_WAIT_MS: u64 = 30_000;
/// How long replaced segments stay (other nodes may be reading them).
const GARBAGE_MS: u64 = 120_000;
/// How long audit records are kept.
const AUDIT_RETAIN_MS: u64 = 7 * 86_400_000;
/// Most candidates examined per query.
const MAX_CANDIDATES: usize = 4096;

const AUDIT_PREFIX: &str = "sxaudit/";
const REBUILD_PREFIX: &str = "sxrebuild/";

/// A record's version id as indexed: `null` for an unversioned object.
pub(super) fn version_of(rec: &fs_store::ObjectRecord) -> &str {
    if rec.version_id.is_empty() {
        "null"
    } else {
        &rec.version_id
    }
}

/// How chunks are embedded.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Embedder {
    /// The built-in model-free embedder.
    Hash {
        /// Dimensions.
        dims: usize,
    },
    /// An OpenAI-compatible `/v1/embeddings` endpoint (Ollama, llama.cpp,
    /// TEI, vLLM...), queried with the server's embedding token if any.
    Http {
        /// The endpoint's base URL.
        endpoint: String,
        /// Model name.
        model: String,
        /// Dimensions the model returns.
        dims: usize,
    },
}

impl Embedder {
    /// Vector dimensions.
    pub fn dims(&self) -> usize {
        match self {
            Embedder::Hash { dims } | Embedder::Http { dims, .. } => *dims,
        }
    }

    fn name(&self) -> String {
        match self {
            Embedder::Hash { dims } => format!("hash-{dims}"),
            Embedder::Http { model, dims, .. } => format!("http:{model}:{dims}"),
        }
    }
}

/// A bucket's search configuration (`srcfg/<bucket>`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    /// When search was enabled (ms).
    pub enabled_ms: u64,
    /// How chunks are embedded.
    pub embedder: Embedder,
    /// Larger objects are not indexed.
    pub max_object_bytes: u64,
}

/// A bucket's index as committed (`<bucket>/manifest.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    /// Commits so far.
    pub generation: u64,
    /// The generation of the first segment (bumped by compaction: a node
    /// holding another base reloads from scratch).
    pub base: u64,
    /// Segment keys, oldest first.
    pub segments: Vec<String>,
    /// The embedder's name (a change needs a rebuild).
    pub embedder: String,
    /// Dimensions.
    pub dims: usize,
    /// Every change marked before this time (ms) is searchable.
    pub watermark_ms: u64,
    /// Keys and chunks indexed.
    pub keys: u64,
    /// Live chunks.
    pub chunks: u64,
    /// The last reconcile's start.
    pub reconciled_ms: u64,
    /// The last commit's time.
    pub last_commit_ms: u64,
    /// Replaced segments and when they were replaced.
    pub garbage: Vec<(String, u64)>,
    /// The last pass's error.
    pub error: Option<String>,
}

/// A node's copy of a bucket's index.
#[derive(Debug)]
pub(crate) struct Loaded {
    base: u64,
    dims: usize,
    pub(super) state: Mutex<LoadedState>,
    pub(super) index: RwLock<Index>,
    /// The GNN trained on this index: (segments applied, when, model).
    pub(super) gnn: Mutex<Option<(usize, u64, Arc<fs_search::gnn::Gnn>)>>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct LoadedState {
    /// Segments applied.
    pub(super) applied: usize,
    watermark_ms: u64,
}

/// Every bucket's loaded index on this node.
#[derive(Debug, Default)]
pub struct SearchCache {
    map: Mutex<HashMap<String, Arc<Loaded>>>,
    /// This node's audit chain: (next sequence number, last hash); `None`
    /// until recovered.
    audit: tokio::sync::Mutex<Option<(u64, String)>>,
    /// Testing only: skip the recheck.
    skip_recheck: std::sync::atomic::AtomicBool,
}

impl SearchCache {
    /// `bucket`'s loaded index on this node, if any.
    pub(super) fn get(&self, bucket: &str) -> Option<Arc<Loaded>> {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(bucket)
            .cloned()
    }
}

fn config_name(bucket: &str) -> String {
    format!("{}{bucket}", changes::SEARCH_CONFIG_PREFIX)
}

fn manifest_key(bucket: &str) -> String {
    format!("{bucket}/manifest.json")
}

fn err_s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn hex(b: &[u8]) -> String {
    crate::encode::hex(b)
}

/// Waits for the given duration (the server's timer; tests have none).
pub type Sleeper = Arc<
    dyn Fn(std::time::Duration) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    // --- configuration --------------------------------------------------------

    /// Every bucket's search configuration.
    pub(crate) fn search_configs(&self) -> Result<BTreeMap<String, Config>, S3Error> {
        let mut out = BTreeMap::new();
        let mut after: Option<String> = None;
        loop {
            let page =
                self.store
                    .sys_scan(changes::SEARCH_CONFIG_PREFIX, after.as_deref(), 1000)?;
            let full = page.len() == 1000;
            for (name, v) in &page {
                if let (Some(b), Ok(c)) = (
                    name.strip_prefix(changes::SEARCH_CONFIG_PREFIX),
                    serde_json::from_str::<Config>(v),
                ) {
                    out.insert(b.to_string(), c);
                }
            }
            after = page.last().map(|(n, _)| n.clone());
            if !full {
                break;
            }
        }
        Ok(out)
    }

    /// `bucket`'s search configuration, if enabled.
    pub(crate) fn search_config(&self, bucket: &str) -> Result<Option<Config>, S3Error> {
        Ok(self
            .store
            .sys_get(&config_name(bucket))?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// Turns search on for `bucket` (an unchanged configuration is kept;
    /// a different embedder rebuilds the index).
    pub async fn search_enable(
        &self,
        bucket: &str,
        embedder: Embedder,
        max_object_bytes: Option<u64>,
    ) -> Result<Config, S3Error> {
        if is_system_bucket(bucket) {
            return Err(S3Error::invalid_argument(
                "a system bucket cannot be searched",
            ));
        }
        if embedder.dims() == 0 || embedder.dims() > 4096 {
            return Err(S3Error::invalid_argument("dimensions must be 1 to 4096"));
        }
        if let Embedder::Http {
            endpoint, model, ..
        } = &embedder
            && (!(endpoint.starts_with("http://") || endpoint.starts_with("https://"))
                || model.is_empty())
        {
            return Err(S3Error::invalid_argument(
                "an HTTP embedder needs an http(s) endpoint and a model",
            ));
        }
        self.store.head_bucket(bucket)?;
        let max = max_object_bytes.unwrap_or(MAX_OBJECT_BYTES).max(1);
        if let Some(c) = self.search_config(bucket)? {
            if c.embedder == embedder && c.max_object_bytes == max {
                return Ok(c);
            }
            // Another embedder: vectors are not comparable; start over.
            self.drop_search(bucket).await?;
        }
        match self.store.create_bucket(SEARCH_BUCKET) {
            Ok(()) | Err(fs_store::StoreError::BucketExists) => {}
            Err(e) => return Err(e.into()),
        }
        let c = Config {
            enabled_ms: self.now_ms(),
            embedder,
            max_object_bytes: max,
        };
        let v = serde_json::to_string(&c).unwrap_or_default();
        self.store.sys_set(&config_name(bucket), Some(&v))?;
        Ok(c)
    }

    /// Turns search off for `bucket` and removes its index.
    pub(crate) async fn search_disable(&self, bucket: &str) -> Result<bool, S3Error> {
        if self.search_config(bucket)?.is_none() {
            return Ok(false);
        }
        self.store.sys_set(&config_name(bucket), None)?;
        self.drop_search(bucket).await?;
        Ok(true)
    }

    /// Asks for a reconcile of `bucket`'s index.
    pub(crate) fn search_rebuild(&self, bucket: &str) -> Result<bool, S3Error> {
        if self.search_config(bucket)?.is_none() {
            return Ok(false);
        }
        self.store.sys_set(
            &format!("{REBUILD_PREFIX}{bucket}"),
            Some(&self.now_ms().to_string()),
        )?;
        Ok(true)
    }

    async fn drop_search(&self, bucket: &str) -> Result<(), S3Error> {
        let prefix = changes::queue_mark_prefix(changes::SEARCH_MARK_PREFIX, bucket);
        loop {
            let page = self.store.sys_scan(&prefix, None, 1000)?;
            if page.is_empty() {
                break;
            }
            let names: Vec<String> = page.into_iter().map(|(n, _)| n).collect();
            self.store.sys_remove(&names)?;
        }
        self.store
            .sys_set(&format!("{REBUILD_PREFIX}{bucket}"), None)?;
        self.search_cache()
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(bucket);
        let prefix = format!("{bucket}/");
        loop {
            let q = fs_store::ListQuery {
                prefix: prefix.clone(),
                max_keys: 1000,
                ..fs_store::ListQuery::default()
            };
            let page = match self.store.list_objects(SEARCH_BUCKET, &q) {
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
                let _ = self.store.delete_object(SEARCH_BUCKET, &k).await;
            }
        }
        Ok(())
    }

    // --- system bucket I/O ------------------------------------------------------

    async fn search_read(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let r = match self.store.open_object(SEARCH_BUCKET, key).await {
            Ok(r) => r,
            Err(fs_store::StoreError::NoSuchKey | fs_store::StoreError::NoSuchBucket) => {
                return Ok(None);
            }
            Err(e) => return Err(err_s(e)),
        };
        let size = r.record.size;
        let mut s = r.stream(0, size, 1 << 20);
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        while let Some(c) = s.next().await.map_err(err_s)? {
            out.extend_from_slice(&c);
        }
        Ok(Some(out))
    }

    async fn search_write(&self, key: &str, data: Vec<u8>, ct: &str) -> Result<(), String> {
        let mut body = ChunkedBody::whole(data);
        self.store
            .put_object(
                SEARCH_BUCKET,
                key,
                &mut body,
                PutOptions {
                    content_type: Some(ct.to_string()),
                    ..PutOptions::default()
                },
            )
            .await
            .map(|_| ())
            .map_err(err_s)
    }

    pub(super) async fn manifest(&self, bucket: &str) -> Result<Option<Manifest>, String> {
        match self.search_read(&manifest_key(bucket)).await? {
            None => Ok(None),
            Some(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| format!("search manifest of {bucket}: {e}")),
        }
    }

    pub(crate) fn search_cache(&self) -> &SearchCache {
        &self.search
    }

    /// This node's index of `bucket`, caught up with the manifest `m`.
    pub(super) async fn loaded(&self, bucket: &str, m: &Manifest) -> Result<Arc<Loaded>, String> {
        let current = self
            .search_cache()
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(bucket)
            .cloned();
        let l = match current {
            Some(l) if l.base == m.base && l.dims == m.dims => l,
            _ => {
                let l = Arc::new(Loaded {
                    base: m.base,
                    dims: m.dims,
                    state: Mutex::new(LoadedState::default()),
                    gnn: Mutex::new(None),
                    index: RwLock::new(Index::new(m.dims)),
                });
                self.search_cache()
                    .map
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(bucket.to_string(), l.clone());
                l
            }
        };
        let applied = l.state.lock().unwrap_or_else(|e| e.into_inner()).applied;
        if applied < m.segments.len() {
            // Read outside the locks; apply in order, once.
            let mut read = Vec::new();
            for (i, key) in m.segments.iter().enumerate().skip(applied) {
                let bytes = self
                    .search_read(key)
                    .await?
                    .ok_or_else(|| format!("search segment {key} is missing"))?;
                let mut docs = segment::decode(bytes)?;
                // Segments written before the graph have no edge file.
                if let Some(e) = self.search_read(&segment::edges_name(key)).await? {
                    segment::attach_edges(&mut docs, e)?;
                }
                read.push((i, docs));
            }
            let mut st = l.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut index = l.index.write().unwrap_or_else(|e| e.into_inner());
            for (i, docs) in read {
                if i == st.applied {
                    for d in &docs {
                        index.apply(d);
                    }
                    st.applied += 1;
                }
            }
        }
        let mut st = l.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.applied >= m.segments.len() {
            st.watermark_ms = st.watermark_ms.max(m.watermark_ms);
        }
        drop(st);
        Ok(l)
    }

    // --- indexing -----------------------------------------------------------------

    /// One search indexing pass over every bucket with search; whether any
    /// work was done.
    pub async fn search_pass(&self) -> bool {
        let Ok(configs) = self.search_configs() else {
            return false;
        };
        let mut worked = false;
        let reconcile_at: u64 = self
            .store
            .sys_get(changes::SEARCH_RECONCILE)
            .ok()
            .flatten()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        for (bucket, cfg) in configs {
            match self.store.head_bucket(&bucket) {
                Ok(_) => {}
                Err(fs_store::StoreError::NoSuchBucket) => {
                    let _ = self.store.sys_set(&config_name(&bucket), None);
                    let _ = self.drop_search(&bucket).await;
                    worked = true;
                    continue;
                }
                Err(_) => continue,
            }
            match self.search_bucket(&bucket, &cfg, reconcile_at).await {
                Ok(w) => {
                    worked |= w;
                    // The LLM graph layer, once the bucket's index is current.
                    if let Ok(Some(m)) = self.manifest(&bucket).await
                        && let Ok(l) = self.loaded(&bucket, &m).await
                    {
                        worked |= self.aigraph_bucket(&bucket, &l).await.unwrap_or(false);
                    }
                }
                Err(e) => {
                    // Keep the marks; say why in the manifest.
                    if let Ok(Some(mut m)) = self.manifest(&bucket).await
                        && m.error.as_deref() != Some(&e)
                    {
                        m.error = Some(e);
                        if let Ok(b) = serde_json::to_vec(&m) {
                            let _ = self
                                .search_write(&manifest_key(&bucket), b, "application/json")
                                .await;
                        }
                    }
                }
            }
        }
        if worked {
            self.trim_audit();
        }
        worked
    }

    async fn search_bucket(
        &self,
        bucket: &str,
        cfg: &Config,
        reconcile_at: u64,
    ) -> Result<bool, String> {
        let start = self.now_ms();
        // Other nodes start marking within the cache time of the enable.
        let settle = 2 * changes::REFRESH.as_millis() as u64;
        let existing = self.manifest(bucket).await?;
        if existing.is_none() && start < cfg.enabled_ms + settle {
            return Ok(false);
        }
        let mut m = existing.clone().unwrap_or_else(|| Manifest {
            embedder: cfg.embedder.name(),
            dims: cfg.embedder.dims(),
            ..Manifest::default()
        });
        let rebuild_at: u64 = self
            .store
            .sys_get(&format!("{REBUILD_PREFIX}{bucket}"))
            .map_err(err_s)?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let loaded = self.loaded(bucket, &m).await?;
        let reconciled =
            existing.is_none() || rebuild_at > m.reconciled_ms || reconcile_at > m.reconciled_ms;
        if reconciled {
            // Mark every key whose indexed version differs from the bucket's.
            self.search_reconcile(bucket, &loaded).await?;
            m.reconciled_ms = start;
        }
        let prefix = changes::queue_mark_prefix(changes::SEARCH_MARK_PREFIX, bucket);
        let marks = self
            .store
            .sys_scan(&prefix, None, MARKS_PER_PASS)
            .map_err(err_s)?;
        let keys: BTreeSet<&str> = marks
            .iter()
            .filter_map(|(n, _)| changes::queue_mark_key(changes::SEARCH_MARK_PREFIX, bucket, n))
            .collect();
        let mut changed = reconciled;
        if !keys.is_empty() {
            let mut docs = Vec::with_capacity(keys.len());
            for key in keys {
                docs.push(self.search_doc(bucket, key, cfg, &loaded).await?);
            }
            add_similar(&loaded, &mut docs);
            let next = m.generation + 1;
            let seg = format!("{bucket}/seg-{next:016x}.parquet");
            self.write_segment(&seg, &docs).await?;
            m.generation = next;
            m.segments.push(seg);
            m.last_commit_ms = self.now_ms();
            changed = true;
        }
        if marks.len() < MARKS_PER_PASS && m.watermark_ms < start {
            // Every mark present when the pass began is applied.
            m.watermark_ms = start;
            changed = true;
        }
        if !changed {
            return Ok(false);
        }
        let loaded = self.loaded(bucket, &m).await?;
        if m.segments.len() > MAX_SEGMENTS {
            // Compaction: the live documents as one segment.
            let docs = loaded
                .index
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .docs();
            let next = m.generation + 1;
            let seg = format!("{bucket}/seg-{next:016x}.parquet");
            self.write_segment(&seg, &docs).await?;
            let now = self.now_ms();
            m.garbage.extend(m.segments.drain(..).map(|s| (s, now)));
            m.segments = vec![seg];
            m.generation = next;
            m.base = next;
        }
        {
            let ix = loaded.index.read().unwrap_or_else(|e| e.into_inner());
            m.keys = ix.keys() as u64;
            m.chunks = ix.live_chunks() as u64;
        }
        m.error = None;
        let now = self.now_ms();
        let (old, keep): (Vec<_>, Vec<_>) = m
            .garbage
            .drain(..)
            .partition(|(_, at)| now.saturating_sub(*at) >= GARBAGE_MS);
        m.garbage = keep;
        let b = serde_json::to_vec(&m).map_err(err_s)?;
        self.search_write(&manifest_key(bucket), b, "application/json")
            .await?;
        // The marks read are applied: remove them (later ones stay).
        let names: Vec<String> = marks.into_iter().map(|(n, _)| n).collect();
        for chunk in names.chunks(1000) {
            self.store.sys_remove(chunk).map_err(err_s)?;
        }
        for (k, _) in old {
            let _ = self.store.delete_object(SEARCH_BUCKET, &k).await;
            let _ = self
                .store
                .delete_object(SEARCH_BUCKET, &segment::edges_name(&k))
                .await;
        }
        Ok(true)
    }

    /// Writes a segment and its edge file (edges first: a manifest never
    /// lists a segment whose edges are missing).
    async fn write_segment(&self, seg: &str, docs: &[Doc]) -> Result<(), String> {
        self.search_write(
            &segment::edges_name(seg),
            segment::encode_edges(docs)?,
            "application/vnd.apache.parquet",
        )
        .await?;
        self.search_write(
            seg,
            segment::encode(docs)?,
            "application/vnd.apache.parquet",
        )
        .await
    }

    /// Marks each key whose current version (or its content, for an
    /// unversioned overwrite) differs from the indexed one.
    async fn search_reconcile(&self, bucket: &str, loaded: &Loaded) -> Result<(), String> {
        let indexed: BTreeMap<String, (String, String)> = loaded
            .index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .versions()
            .map(|(k, v, e)| (k.to_string(), (v.to_string(), e.to_string())))
            .collect();
        let mut seen = HashSet::new();
        let mut differ = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let q = fs_store::ListQuery {
                max_keys: 1000,
                start_after: after.clone(),
                ..fs_store::ListQuery::default()
            };
            let page = self.store.list_objects(bucket, &q).map_err(err_s)?;
            let mut last = None;
            for e in &page.entries {
                if let fs_store::ListEntry::Object(k, rec) = e {
                    seen.insert(k.clone());
                    let now = (version_of(rec).to_string(), rec.etag.clone());
                    if indexed.get(k) != Some(&now) {
                        differ.push(k.clone());
                    }
                    last = Some(k.clone());
                }
            }
            if !page.is_truncated || last.is_none() {
                break;
            }
            after = last;
        }
        differ.extend(indexed.keys().filter(|k| !seen.contains(*k)).cloned());
        let now = self.now_ms().to_string();
        for k in differ {
            let name = changes::queue_mark_name(
                changes::SEARCH_MARK_PREFIX,
                bucket,
                &k,
                self.entropy.next_u64(),
            );
            self.store.sys_set(&name, Some(&now)).map_err(err_s)?;
        }
        Ok(())
    }

    /// The document for `key`'s current version (no chunks when there is
    /// nothing to index; no version when there is no object).
    async fn search_doc(
        &self,
        bucket: &str,
        key: &str,
        cfg: &Config,
        loaded: &Loaded,
    ) -> Result<Doc, String> {
        let rec = match self.store.head_object(bucket, key) {
            Ok(r) => r,
            Err(fs_store::StoreError::NoSuchKey) => {
                return Ok(Doc {
                    key: key.to_string(),
                    ..Doc::default()
                });
            }
            Err(e) => return Err(err_s(e)),
        };
        if rec.delete_marker {
            return Ok(Doc {
                key: key.to_string(),
                ..Doc::default()
            });
        }
        let mut doc = Doc {
            key: key.to_string(),
            version_id: version_of(&rec).to_string(),
            etag: rec.etag.clone(),
            kind: String::new(),
            chunks: Vec::new(),
            edges: Vec::new(),
        };
        // Lineage and tags hold even without text.
        let derived = rec
            .user_meta
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("derived-from"))
            .map(|(_, v)| v.as_str());
        doc.edges =
            fs_search::graph::content_edges(bucket, key, "", derived, &rec.tags, &|_| false);
        let size = super::compress::logical_size(&rec);
        if size > cfg.max_object_bytes {
            doc.kind = "too-large".into();
            return Ok(doc);
        }
        let Some(data) = self.search_plaintext(bucket, key, &rec, size).await? else {
            doc.kind = "unreadable".into();
            return Ok(doc);
        };
        let Some((kind, text)) = fs_search::extract::extract(&rec.content_type, key, &data) else {
            doc.kind = "unsupported".into();
            return Ok(doc);
        };
        doc.kind = kind.name().to_string();
        {
            let ix = loaded.index.read().unwrap_or_else(|e| e.into_inner());
            doc.edges =
                fs_search::graph::content_edges(bucket, key, &text, derived, &rec.tags, &|k| {
                    ix.contains(k)
                });
        }
        let spans = fs_search::text::chunks(
            &text,
            fs_search::text::CHUNK_WORDS,
            fs_search::text::OVERLAP_WORDS,
        );
        let texts: Vec<String> = spans
            .iter()
            .map(|c| text[c.start..c.end].to_string())
            .collect();
        let vectors = self.embed(&cfg.embedder, &texts).await?;
        doc.chunks = spans
            .iter()
            .zip(texts)
            .zip(vectors)
            .map(|((c, t), v)| DocChunk {
                start: c.start as u64,
                end: c.end as u64,
                text: t,
                vector: v,
            })
            .collect();
        Ok(doc)
    }

    /// A version's plaintext; `None` if it cannot be read without the
    /// client (SSE-C) or is not there any more.
    pub(super) async fn search_plaintext(
        &self,
        bucket: &str,
        key: &str,
        rec: &fs_store::ObjectRecord,
        size: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let Ok(sse) = self.read_key(&rec.sys, bucket, key, &HeaderMap::new(), "") else {
            return Ok(None);
        };
        let reader = match self
            .store
            .open_version(bucket, key, Some(&rec.version_id))
            .await
        {
            Ok(r) => r,
            Err(fs_store::StoreError::NoSuchKey | fs_store::StoreError::NoSuchVersion) => {
                return Ok(None);
            }
            Err(e) => return Err(err_s(e)),
        };
        let mut s = super::compress::PlainStream::new(
            reader,
            sse.map(|(k, _)| k),
            0,
            size,
            self.cfg.read_chunk,
        )
        .map_err(|e| e.message)?;
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        while let Some(c) = s.next().await.map_err(err_s)? {
            out.extend_from_slice(&c);
        }
        Ok(Some(out))
    }

    /// Embeddings of `texts`, in order.
    async fn embed(&self, e: &Embedder, texts: &[String]) -> Result<Vec<Vec<f32>>, String> {
        match e {
            Embedder::Hash { dims } => {
                let h = HashEmbedder { dims: *dims };
                Ok(texts.iter().map(|t| h.embed(t)).collect())
            }
            Embedder::Http {
                endpoint,
                model,
                dims,
            } => {
                let mut out = Vec::with_capacity(texts.len());
                for batch in texts.chunks(64) {
                    let (endpoint, model, dims) = (endpoint.clone(), model.clone(), *dims);
                    let token = self.cfg.embed_token.clone();
                    let batch = batch.to_vec();
                    let v = fs_core_io::real::offload(move || {
                        http_embed(&endpoint, &model, dims, token.as_deref(), &batch)
                    })
                    .await?;
                    out.extend(v);
                }
                Ok(out)
            }
        }
    }

    // --- querying ---------------------------------------------------------------------

    /// Whether the candidate's version is still current and the caller may
    /// read it now.
    fn recheck(
        &self,
        caller: &Caller,
        bucket: &str,
        b: &fs_store::BucketRecord,
        key: &str,
        version_id: &str,
        etag: &str,
    ) -> Option<fs_store::ObjectRecord> {
        if self
            .search
            .skip_recheck
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return self.store.head_version(bucket, key, Some(version_id)).ok();
        }
        let rec = self.store.head_object(bucket, key).ok()?;
        // The same version and content (an unversioned overwrite keeps the
        // version id "null" but changes the ETag).
        if rec.delete_marker || version_of(&rec) != version_id || rec.etag != etag {
            return None;
        }
        let ctx = self.context(
            caller,
            &HeaderMap::new(),
            &super::Query(Vec::new()),
            None,
            Some(&rec),
        );
        self.authorize(
            caller,
            super::authz::oop("s3:GetObject"),
            bucket,
            key,
            Some(b),
            Some(&rec),
            &ctx,
        )
        .ok()?;
        Some(rec)
    }

    /// Runs a query as the identity with `access_key` (empty: anonymous),
    /// as the query API does after authenticating the request.
    pub async fn search_as(&self, access_key: &str, req: &Value) -> Result<Value, S3Error> {
        let caller = self.caller_for(access_key)?;
        self.search_query(&caller, access_key, req).await
    }

    /// The caller with `access_key` (empty: anonymous), without a request.
    pub(super) fn caller_for(&self, access_key: &str) -> Result<Caller, S3Error> {
        Ok(if access_key.is_empty() {
            Caller::anonymous()
        } else {
            Caller {
                id: Some(
                    self.directory()
                        .resolve(access_key)
                        .ok_or_else(S3Error::invalid_access_key)?,
                ),
            }
        })
    }

    /// Whether the recheck is off (the simulator's canary).
    pub(super) fn search_skips_recheck(&self) -> bool {
        self.search
            .skip_recheck
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Testing only: with `true`, queries skip the recheck against live
    /// metadata and IAM (the simulator's canary that its checker catches
    /// stale and unauthorised hits).
    #[doc(hidden)]
    pub fn search_skip_recheck_for_testing(&self, skip: bool) {
        self.search
            .skip_recheck
            .store(skip, std::sync::atomic::Ordering::SeqCst);
    }

    /// Answers `POST /flashscribe/search/v1/query`.
    pub(crate) async fn search_query(
        &self,
        caller: &Caller,
        access_key: &str,
        req: &Value,
    ) -> Result<Value, S3Error> {
        let bucket = req["bucket"]
            .as_str()
            .ok_or_else(|| S3Error::invalid_request("bucket is required"))?
            .to_string();
        let text = req["query"].as_str().filter(|q| !q.trim().is_empty());
        let vector: Option<Vec<f32>> = match &req["vector"] {
            Value::Null => None,
            Value::Array(a) => Some(
                a.iter()
                    .map(|x| x.as_f64().map(|f| f as f32))
                    .collect::<Option<_>>()
                    .ok_or_else(|| S3Error::invalid_argument("vector holds numbers"))?,
            ),
            _ => return Err(S3Error::invalid_argument("vector is a list of numbers")),
        };
        let mode = req["mode"].as_str().unwrap_or("hybrid");
        if !matches!(mode, "hybrid" | "text" | "vector") {
            return Err(S3Error::invalid_argument("mode is hybrid, text or vector"));
        }
        if text.is_none() && vector.is_none() {
            return Err(S3Error::invalid_argument("query or vector is required"));
        }
        let k = req["k"].as_u64().unwrap_or(10).clamp(1, 1000) as usize;
        let prefix = req["prefix"].as_str().unwrap_or("").to_string();
        let min_seq = req["minSeq"].as_u64();
        let expand = expansion(&req["expand"])?;
        let wait_ms = req["timeoutMs"].as_u64().unwrap_or(10_000).min(MAX_WAIT_MS);
        let brec = self.store.head_bucket(&bucket)?;
        let cfg = self
            .search_config(&bucket)?
            .ok_or_else(|| S3Error::invalid_argument(format!("{bucket} has no search")))?;
        // The index as of now, or once past minSeq.
        let started = self.clock.now();
        let manifest = loop {
            let m = self
                .manifest(&bucket)
                .await
                .map_err(|e| S3Error::internal().with_message(e))?
                .unwrap_or_default();
            let behind = min_seq.is_some_and(|s| m.watermark_ms <= s);
            if !behind {
                break m;
            }
            let waited = self.clock.now().saturating_sub(started).as_millis() as u64;
            match &self.sleeper {
                Some(sleep) if waited < wait_ms => {
                    sleep(std::time::Duration::from_millis(100)).await;
                }
                _ => {
                    return Err(S3Error::slow_down().with_message(format!(
                        "the search index of {bucket} is at {}, not yet past minSeq",
                        m.watermark_ms
                    )));
                }
            }
        };
        if manifest.dims == 0 {
            // Not built yet.
            return Ok(json!({"bucket": bucket, "hits": [], "watermarkMs": 0, "examined": 0}));
        }
        let loaded = self
            .loaded(&bucket, &manifest)
            .await
            .map_err(|e| S3Error::internal().with_message(e))?;
        let query_vector = match (mode, &vector, text) {
            ("text", _, _) => None,
            (_, Some(v), _) => {
                if v.len() != manifest.dims {
                    return Err(S3Error::invalid_argument(format!(
                        "the vector has {} dimensions, the index {}",
                        v.len(),
                        manifest.dims
                    )));
                }
                Some(v.clone())
            }
            (_, None, Some(t)) => self
                .embed(&cfg.embedder, &[t.to_string()])
                .await
                .map_err(|e| S3Error::internal().with_message(e))?
                .pop(),
            _ => None,
        };
        let query_text = if mode == "vector" { None } else { text };
        // Candidates, rechecked; rejected ones are replaced.
        let mut hits = Vec::new();
        let mut rejected: HashSet<String> = HashSet::new();
        let mut accepted: HashSet<String> = HashSet::new();
        let mut fetch = (k * 3).max(16);
        let mut examined = 0usize;
        loop {
            let cands = {
                let ix = loaded.index.read().unwrap_or_else(|e| e.into_inner());
                ix.search(query_text, query_vector.as_deref(), fetch, |key| {
                    key.starts_with(&prefix) && !rejected.contains(key) && !accepted.contains(key)
                })
            };
            let exhausted = cands.len() < fetch;
            for c in cands {
                examined += 1;
                match self.recheck(caller, &bucket, &brec, &c.key, &c.version_id, &c.etag) {
                    Some(rec) => {
                        accepted.insert(c.key.clone());
                        hits.push((c, rec));
                        if hits.len() == k {
                            break;
                        }
                    }
                    None => {
                        rejected.insert(c.key.clone());
                    }
                }
            }
            if hits.len() >= k || exhausted || examined >= MAX_CANDIDATES {
                break;
            }
            fetch = (fetch * 4).min(MAX_CANDIDATES);
        }
        let hits: Vec<super::graph::ExpandedHit> = match &expand {
            None => hits.into_iter().map(|(c, r)| (c, r, None)).collect(),
            Some((x, rerank)) => {
                let model = if *rerank {
                    Some(self.gnn_for(&loaded).await)
                } else {
                    None
                };
                let ix = loaded.index.read().unwrap_or_else(|e| e.into_inner());
                self.search_expand(
                    caller,
                    &bucket,
                    &brec,
                    &ix,
                    hits,
                    x,
                    (query_text, query_vector.as_deref()),
                    &prefix,
                    k,
                    model.as_deref(),
                )
            }
        };
        let terms = query_text.map(fs_search::text::tokens).unwrap_or_default();
        let watermark = loaded
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .watermark_ms;
        let out: Vec<Value> = hits
            .iter()
            .map(|(c, rec, via)| {
                let mut h = json!({
                    "bucket": bucket,
                    "key": c.key,
                    "versionId": c.version_id,
                    "etag": rec.etag,
                    "size": rec.size,
                    "lastModifiedMs": rec.last_modified_ms,
                    "score": c.score,
                    "start": c.start,
                    "end": c.end,
                    "snippet": fs_search::text::snippet(&c.text, &terms, 240),
                });
                if let Some((seed, kind)) = via {
                    h["via"] = json!({"key": seed, "kind": kind});
                }
                h
            })
            .collect();
        let returned: Vec<(String, String)> = hits
            .iter()
            .map(|(c, _, _)| (c.key.clone(), c.version_id.clone()))
            .collect();
        self.search_audit(access_key, &bucket, req, &returned)
            .await
            .map_err(|e| S3Error::internal().with_message(e))?;
        Ok(json!({
            "bucket": bucket,
            "hits": out,
            "watermarkMs": watermark,
            "examined": examined,
            "rejected": rejected.len(),
        }))
    }

    // --- audit ---------------------------------------------------------------------------

    fn audit_node(&self) -> String {
        if self.cfg.node.is_empty() {
            "local".into()
        } else {
            self.cfg.node.replace('/', "_")
        }
    }

    /// Appends an audit record to this node's hash chain.
    pub(super) async fn search_audit(
        &self,
        access_key: &str,
        bucket: &str,
        query: &Value,
        returned: &[(String, String)],
    ) -> Result<(), String> {
        let node = self.audit_node();
        let prefix = format!("{AUDIT_PREFIX}{node}/");
        let mut head = self.search_cache().audit.lock().await;
        if head.is_none() {
            // Recover the chain's end from the stored records.
            let mut last: Option<(String, String)> = None;
            let mut after: Option<String> = None;
            loop {
                let page = self
                    .store
                    .sys_scan(&prefix, after.as_deref(), 1000)
                    .map_err(err_s)?;
                let full = page.len() == 1000;
                if let Some(l) = page.last() {
                    after = Some(l.0.clone());
                    last = Some(l.clone());
                }
                if !full {
                    break;
                }
            }
            *head = Some(match last {
                None => (0, String::new()),
                Some((name, v)) => {
                    let seq =
                        u64::from_str_radix(name.trim_start_matches(&prefix), 16).unwrap_or(0);
                    let hash = serde_json::from_str::<Value>(&v)
                        .ok()
                        .and_then(|r| r["hash"].as_str().map(str::to_string))
                        .unwrap_or_default();
                    (seq + 1, hash)
                }
            });
        }
        let (seq, prev) = head.clone().unwrap_or_default();
        let mut rec = json!({
            "timeMs": self.now_ms(),
            "node": node,
            "seq": seq,
            "accessKey": access_key,
            "bucket": bucket,
            "queryHash": hex(&sha2::Sha256::digest(query.to_string().as_bytes())),
            "results": returned.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "prev": prev,
        });
        let hash = audit_hash(&rec);
        rec["hash"] = json!(hash);
        self.store
            .sys_set(&format!("{prefix}{seq:016x}"), Some(&rec.to_string()))
            .map_err(err_s)?;
        *head = Some((seq + 1, hash));
        Ok(())
    }

    /// Audit records (of `bucket`, or all), newest last, with each node's
    /// chain verified.
    pub(crate) fn search_audit_report(
        &self,
        bucket: Option<&str>,
        limit: usize,
    ) -> Result<Value, S3Error> {
        let mut records = Vec::new();
        let mut broken = Vec::new();
        let mut last: HashMap<String, String> = HashMap::new();
        let mut after: Option<String> = None;
        loop {
            let page = self.store.sys_scan(AUDIT_PREFIX, after.as_deref(), 1000)?;
            let full = page.len() == 1000;
            for (name, v) in &page {
                let Ok(r) = serde_json::from_str::<Value>(v) else {
                    broken.push(name.clone());
                    continue;
                };
                let node = r["node"].as_str().unwrap_or_default().to_string();
                let mut body = r.clone();
                if let Some(o) = body.as_object_mut() {
                    o.remove("hash");
                }
                let ok_hash = r["hash"].as_str() == Some(&audit_hash(&body));
                // The first record kept may follow trimmed ones.
                let ok_link = last
                    .get(&node)
                    .is_none_or(|p| r["prev"].as_str() == Some(p));
                if !ok_hash || !ok_link {
                    broken.push(name.clone());
                }
                last.insert(node, r["hash"].as_str().unwrap_or_default().to_string());
                if bucket.is_none_or(|b| r["bucket"].as_str() == Some(b)) {
                    records.push(r);
                }
            }
            after = page.last().map(|(n, _)| n.clone());
            if !full {
                break;
            }
        }
        records.sort_by_key(|r| r["timeMs"].as_u64().unwrap_or(0));
        let skip = records.len().saturating_sub(limit);
        Ok(json!({
            "records": records.split_off(skip),
            "verified": broken.is_empty(),
            "broken": broken,
        }))
    }

    /// Removes audit records past retention.
    fn trim_audit(&self) {
        let cutoff = self.now_ms().saturating_sub(AUDIT_RETAIN_MS);
        let Ok(page) = self.store.sys_scan(AUDIT_PREFIX, None, 1000) else {
            return;
        };
        let old: Vec<String> = page
            .into_iter()
            .filter(|(_, v)| {
                serde_json::from_str::<Value>(v)
                    .ok()
                    .and_then(|r| r["timeMs"].as_u64())
                    .is_some_and(|t| t < cutoff)
            })
            .map(|(n, _)| n)
            .collect();
        if !old.is_empty() {
            let _ = self.store.sys_remove(&old);
        }
    }

    // --- status and admin -------------------------------------------------------------

    pub(crate) async fn search_report(&self, bucket: Option<&str>) -> Result<Value, S3Error> {
        let mut out = Vec::new();
        for (b, c) in self.search_configs()? {
            if bucket.is_some_and(|x| x != b) {
                continue;
            }
            let m = self
                .manifest(&b)
                .await
                .map_err(|e| S3Error::internal().with_message(e))?;
            let prefix = changes::queue_mark_prefix(changes::SEARCH_MARK_PREFIX, &b);
            let pending = self
                .store
                .sys_scan(&prefix, None, 1001)
                .map(|p| p.len())
                .unwrap_or(0);
            let now = self.now_ms();
            let m = m.unwrap_or_default();
            let rebuild_at: u64 = self
                .store
                .sys_get(&format!("{REBUILD_PREFIX}{b}"))?
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            out.push(json!({
                "bucket": b,
                "enabledMs": c.enabled_ms,
                "embedder": c.embedder,
                "maxObjectBytes": c.max_object_bytes,
                "built": m.generation > 0 || m.reconciled_ms > 0,
                "watermarkMs": m.watermark_ms,
                "lagMs": if m.watermark_ms > 0 { now.saturating_sub(m.watermark_ms) } else { 0 },
                "keys": m.keys,
                "chunks": m.chunks,
                "segments": m.segments.len(),
                "generation": m.generation,
                "lastCommitMs": m.last_commit_ms,
                "pendingMarks": if pending > 1000 { json!("1000+") } else { json!(pending) },
                "rebuildPending": rebuild_at > m.reconciled_ms,
                "error": m.error,
            }));
        }
        if let Some(b) = bucket
            && out.is_empty()
        {
            return Err(S3Error::invalid_argument(format!("{b} has no search")));
        }
        Ok(json!({ "buckets": out }))
    }

    /// Search admin: `search/enable|disable|rebuild` (POST), `search/status`
    /// and `search/audit`.
    pub(super) async fn search_admin(
        &self,
        op: &str,
        post: bool,
        caller: &Caller,
        req: &Value,
        arg: &(dyn Fn(&str) -> Option<String> + Sync),
    ) -> Result<Value, S3Error> {
        let need_bucket =
            || arg("bucket").ok_or_else(|| S3Error::invalid_request("bucket is required"));
        match (op, post) {
            ("search/enable", true) => {
                let b = need_bucket()?;
                self.may(caller, "s3:PutBucketSearchConfiguration", &b)?;
                let dims =
                    match arg("dims") {
                        None => None,
                        Some(d) => Some(d.parse::<usize>().map_err(|_| {
                            S3Error::invalid_argument("dims must be a whole number")
                        })?),
                    };
                let embedder = match arg("embedder").as_deref() {
                    None | Some("hash") => Embedder::Hash {
                        dims: dims.unwrap_or(fs_search::embed::DIMS),
                    },
                    Some("http") => Embedder::Http {
                        endpoint: arg("endpoint").unwrap_or_default(),
                        model: arg("model").unwrap_or_default(),
                        dims: dims.ok_or_else(|| {
                            S3Error::invalid_argument("an HTTP embedder needs dims")
                        })?,
                    },
                    Some(o) => {
                        return Err(S3Error::invalid_argument(format!("unknown embedder {o}")));
                    }
                };
                let max = match req["maxObjectBytes"].as_u64() {
                    Some(m) => Some(m),
                    None => arg("maxObjectBytes").and_then(|v| v.parse().ok()),
                };
                let c = self.search_enable(&b, embedder, max).await?;
                Ok(json!({"bucket": b, "config": c}))
            }
            ("search/disable", true) => {
                let b = need_bucket()?;
                self.may(caller, "s3:PutBucketSearchConfiguration", &b)?;
                Ok(json!({"bucket": b, "removed": self.search_disable(&b).await?}))
            }
            ("search/rebuild", true) => {
                let b = need_bucket()?;
                self.may(caller, "s3:PutBucketSearchConfiguration", &b)?;
                if !self.search_rebuild(&b)? {
                    return Err(S3Error::invalid_argument(format!("{b} has no search")));
                }
                Ok(json!({"bucket": b, "rebuild": true}))
            }
            ("search/status", false) => {
                let mut report = self.search_report(arg("bucket").as_deref()).await?;
                if let Some(list) = report["buckets"].as_array_mut() {
                    list.retain(|t| {
                        t["bucket"].as_str().is_some_and(|b| {
                            self.may(caller, "s3:GetBucketSearchConfiguration", b)
                                .is_ok()
                        })
                    });
                }
                Ok(report)
            }
            ("search/audit", false) => {
                if !self.admin_allowed(caller, "admin:ServerInfo") {
                    return Err(S3Error::access_denied());
                }
                let limit = arg("limit").and_then(|v| v.parse().ok()).unwrap_or(100);
                self.search_audit_report(arg("bucket").as_deref(), limit)
            }
            _ => Err(S3Error::invalid_request(format!(
                "unknown search operation {op}"
            ))),
        }
    }

    /// Requests to the search bucket: reads by the root user only (it holds
    /// every indexed object's text).
    pub(crate) fn check_search_bucket(
        &self,
        caller: &Caller,
        m: &http::Method,
    ) -> Result<(), S3Error> {
        if *m != http::Method::GET && *m != http::Method::HEAD {
            return Err(S3Error::access_denied()
                .with_message("the search bucket is written by the server only"));
        }
        if caller.is_root() {
            Ok(())
        } else {
            Err(S3Error::access_denied())
        }
    }
}

/// Whether `bucket` is one the server keeps for itself.
pub fn is_system_bucket(bucket: &str) -> bool {
    bucket == super::index::SYSTEM_BUCKET || bucket == SEARCH_BUCKET
}

/// The `expand` field of a query: `true`, or `{hops, kinds, decay,
/// rerank: "gnn"}`; and whether to rerank with the GNN.
fn expansion(v: &Value) -> Result<Option<(fs_search::graph::Expansion, bool)>, S3Error> {
    let mut x = fs_search::graph::Expansion::default();
    let mut rerank = false;
    match v {
        Value::Null | Value::Bool(false) => return Ok(None),
        Value::Bool(true) => {}
        Value::Object(o) => {
            if let Some(h) = o.get("hops") {
                x.hops = h
                    .as_u64()
                    .filter(|h| (1..=2).contains(h))
                    .ok_or_else(|| S3Error::invalid_argument("expand.hops is 1 or 2"))?
                    as usize;
            }
            if let Some(d) = o.get("decay") {
                x.decay = d
                    .as_f64()
                    .filter(|d| *d > 0.0 && *d <= 1.0)
                    .ok_or_else(|| S3Error::invalid_argument("expand.decay is in (0, 1]"))?
                    as f32;
            }
            match o.get("rerank").map(|r| r.as_str()) {
                None | Some(Some("none")) => {}
                Some(Some("gnn")) => rerank = true,
                _ => return Err(S3Error::invalid_argument("expand.rerank is gnn or none")),
            }
            if let Some(k) = o.get("kinds") {
                let kinds = k
                    .as_array()
                    .ok_or_else(|| S3Error::invalid_argument("expand.kinds is a list"))?;
                x.kinds = Vec::new();
                for k in kinds {
                    let k = k.as_str().unwrap_or_default();
                    if !fs_search::graph::KINDS.contains(&k) {
                        return Err(S3Error::invalid_argument(format!("unknown edge kind {k}")));
                    }
                    x.kinds.push(k.to_string());
                }
            }
        }
        _ => {
            return Err(S3Error::invalid_argument(
                "expand is true or {hops, kinds, decay, rerank}",
            ));
        }
    }
    Ok(Some((x, rerank)))
}

/// Adds `similar_to` edges to a batch of documents: each one's nearest
/// objects by mean embedding, among the index (without the batch's keys,
/// whose indexed versions are being replaced) and the batch itself.
fn add_similar(loaded: &Loaded, docs: &mut [Doc]) {
    use fs_search::graph;
    let means: Vec<Option<Vec<f32>>> = docs
        .iter()
        .map(|d| graph::mean_vector(d.chunks.iter().map(|c| c.vector.as_slice())))
        .collect();
    let batch: HashSet<&str> = docs.iter().map(|d| d.key.as_str()).collect();
    let ix = loaded.index.read().unwrap_or_else(|e| e.into_inner());
    let mut add: Vec<Vec<fs_search::graph::Edge>> = Vec::with_capacity(docs.len());
    for (i, d) in docs.iter().enumerate() {
        let Some(m) = &means[i] else {
            add.push(Vec::new());
            continue;
        };
        let want = graph::SIMILAR_PER_OBJECT;
        let mut near: Vec<(String, f32)> = ix
            .similar_keys(m, want + batch.len().min(16), &d.key)
            .into_iter()
            .filter(|(k, _)| !batch.contains(k.as_str()))
            .collect();
        for (j, o) in docs.iter().enumerate() {
            if let (true, Some(v)) = (i != j, &means[j]) {
                near.push((o.key.clone(), graph::cosine(m, v)));
            }
        }
        near.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        add.push(graph::similar_edges(
            &d.key,
            &near,
            graph::SIMILAR_THRESHOLD,
            want,
        ));
    }
    drop(ix);
    for (d, e) in docs.iter_mut().zip(add) {
        d.edges.extend(e);
    }
}

/// The hash of an audit record (without its `hash` field), over its
/// canonical JSON (serde_json's maps are sorted).
fn audit_hash(rec: &Value) -> String {
    hex(&sha2::Sha256::digest(rec.to_string().as_bytes()))
}

/// Calls an OpenAI-compatible embeddings endpoint (blocking).
fn http_embed(
    endpoint: &str,
    model: &str,
    dims: usize,
    token: Option<&str>,
    texts: &[String],
) -> Result<Vec<Vec<f32>>, String> {
    let url = format!("{}/v1/embeddings", endpoint.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(60))
        .build();
    let mut r = agent.post(&url).set("content-type", "application/json");
    if let Some(t) = token {
        r = r.set("authorization", &format!("Bearer {t}"));
    }
    let body = json!({"model": model, "input": texts});
    let resp: Value = r
        .send_string(&body.to_string())
        .map_err(|e| format!("embedding endpoint {url}: {e}"))?
        .into_string()
        .map_err(|e| format!("embedding endpoint {url}: {e}"))
        .and_then(|b| {
            serde_json::from_str(&b).map_err(|e| format!("embedding endpoint {url}: {e}"))
        })?;
    let data = resp["data"]
        .as_array()
        .ok_or_else(|| format!("embedding endpoint {url}: no data in the answer"))?;
    let mut out = vec![Vec::new(); texts.len()];
    for (i, d) in data.iter().enumerate() {
        let at = d["index"].as_u64().map_or(i, |x| x as usize);
        let v: Vec<f32> = d["embedding"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_f64().map(|f| f as f32))
                    .collect()
            })
            .unwrap_or_default();
        if v.len() != dims {
            return Err(format!(
                "embedding endpoint {url}: {} dimensions, expected {dims}",
                v.len()
            ));
        }
        if let Some(slot) = out.get_mut(at) {
            *slot = v;
        }
    }
    if out.iter().any(Vec::is_empty) {
        return Err(format!("embedding endpoint {url}: missing embeddings"));
    }
    Ok(out)
}
