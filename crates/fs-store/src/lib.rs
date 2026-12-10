//! Flashscribe's object store: one erasure set of drives on one node (M2).
//!
//! # Layout
//!
//! * **Metadata** (buckets, object records, multipart uploads, GC queue)
//!   lives in [`ReplicatedMeta`] on up to three drives of the set. Writes are
//!   acknowledged by a majority, so losing a minority of metadata drives loses
//!   nothing.
//! * **Small objects** (up to `inline_max`) are stored inside their metadata
//!   record, so they share its replication.
//! * **Larger objects** are cut into blocks. Each block is Reed-Solomon coded
//!   into `k` data and `m` parity shards (`fs-ec`), with shard `i` going to
//!   drive `distribution[i]` in one shard file per part (`s-<part id>`).
//!   Every block of every shard carries a BLAKE3 hash bound to its identity.
//!
//! # Durability protocol (writes)
//!
//! A part's shard files are written block by block, then `sync`ed, and each
//! drive's directory is `sync_dir`ed. The part counts as written only if at
//! least `write_quorum` shards (k, plus 1 when there is parity) completed on
//! drives that are *still healthy right before the metadata commit*. The
//! commit is the point of acknowledgement. Crashes before it leave orphan
//! shard files, which the next open removes.
//!
//! # Drive failures
//!
//! An I/O error takes that **drive** offline, not the store. A failed fsync
//! is treated the same way. On Linux, a failed fsync can silently drop other
//! writers' unsynced data on that drive while later fsyncs report success
//! ("fsyncgate"), so the drive is not trusted again until a restart. Shards
//! on offline drives are not written, and are reconstructed from the others
//! when read. [`ObjectStore::heal`] rebuilds them once the drive is back or
//! replaced. The store is unavailable only when metadata loses its quorum,
//! or a write cannot reach its write quorum.
//!
//! # Reads
//!
//! Reads use the data shards when they can and fall back to parity for any
//! shard that is missing, unreadable or fails its block hash. A part read in
//! full is additionally checked against its CRC-32C, so corrupt data is never
//! served: the stream aborts instead.

pub mod changes;
mod heal;
mod multipart;
pub mod pools;
mod read;
mod rewrite;
mod tier;
mod write;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fs_core_io::{Clock, Disk, Entropy};
use fs_ec::Layout;
pub use fs_meta::{
    BucketRecord, DeleteRequest, Deleted, ErasureInfo, ErasurePart, ListEntry, ListPage, ListQuery,
    MetaError, MetaRecovery, MetaStore, ObjectRecord, PutCondition, RESTORE_UNTIL, ReplicatedMeta,
    Storage, TIER, TIER_GARBAGE, TIER_KEY, TIER_PARTS, UploadRecord, VersionEntry, VersionPage,
    VersionQuery, Versioning, encode_tier_parts, lock_blocks_delete, part_file_name,
};

/// Maps the S3 version id `null` to the stored (empty) id.
pub fn null_to_empty(version_id: &str) -> &str {
    if version_id == "null" { "" } else { version_id }
}

pub use heal::HealReport;
pub use multipart::MAX_PART_NUMBER;
pub use pools::{ErasureSet, PoolInfo, PoolState};
pub use read::{ContentStream, ObjectReader};
pub use rewrite::Rewrite;
pub use tier::{ReadFuture, TIER_GC_PREFIX, TierBackend, TierRead};

/// Name of the metadata database file (on each metadata drive).
pub const META_FILE: &str = "meta.redb";
const SHARD_PREFIX: &str = "s-";
/// Metadata replicas kept (or fewer, if the set has fewer drives).
pub const META_REPLICAS: usize = 3;

/// Store tunables.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Objects up to this size are stored inline in metadata.
    pub inline_max: usize,
    /// Content bytes per erasure-coded block.
    pub block_size: usize,
    /// Parity shards; `None` picks a default from the number of drives.
    pub parity: Option<usize>,
    /// Smallest allowed multipart part (except the last).
    pub min_part_size: u64,
    /// Pools and erasure sets: `topology[pool][set]` lists the set's drives
    /// (indices into the drive list). `None`: one pool, one set of all
    /// drives. Pools are only ever appended, so recorded drive indices stay
    /// valid.
    pub topology: Option<Vec<Vec<Vec<usize>>>>,
    /// The drives holding the metadata replicas (one node). `None`: the
    /// first ones.
    pub meta_drives: Option<Vec<usize>>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            inline_max: 128 * 1024,
            block_size: 1024 * 1024,
            parity: None,
            min_part_size: 5 * 1024 * 1024,
            topology: None,
            meta_drives: None,
        }
    }
}

/// Errors returned by the store.
#[derive(Debug)]
pub enum StoreError {
    /// The bucket does not exist.
    NoSuchBucket,
    /// The bucket already exists.
    BucketExists,
    /// The bucket is not empty.
    BucketNotEmpty,
    /// The object does not exist.
    NoSuchKey,
    /// The bucket name violates the naming rules.
    InvalidBucketName,
    /// The object key is empty or longer than 1024 bytes.
    KeyTooLong,
    /// `Content-MD5` did not match the received content.
    BadDigest,
    /// The request body could not be read (client error, checksum or signature mismatch).
    Body(io::Error),
    /// Stored data failed verification and could not be reconstructed.
    Corrupt(String),
    /// Not enough drives are healthy to complete the operation.
    InsufficientDrives {
        /// Usable drives (or shards).
        have: usize,
        /// Needed.
        need: usize,
    },
    /// Drive I/O failed.
    Io(io::Error),
    /// The metadata store failed.
    Meta(MetaError),
    /// A conditional write's precondition did not hold.
    PreconditionFailed,
    /// Metadata lost its write quorum; the store must be restarted.
    Poisoned,
    /// The multipart upload does not exist.
    NoSuchUpload,
    /// A part in CompleteMultipartUpload is missing or its ETag does not match.
    InvalidPart(u32),
    /// Parts in CompleteMultipartUpload are not in ascending order.
    InvalidPartOrder,
    /// A part other than the last is smaller than the minimum part size.
    EntityTooSmall(u32),
    /// The requested version does not exist.
    NoSuchVersion,
    /// The latest version (or the requested version) is a delete marker.
    DeleteMarker {
        /// The marker's version id.
        version_id: String,
        /// Whether the request named this version explicitly (then S3 answers
        /// 405 Method Not Allowed rather than 404).
        explicit: bool,
    },
    /// Object lock forbids the operation.
    ObjectLocked,
    /// The request conflicts with the bucket's state or configuration.
    InvalidState(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSuchBucket => f.write_str("no such bucket"),
            Self::BucketExists => f.write_str("bucket already exists"),
            Self::BucketNotEmpty => f.write_str("bucket not empty"),
            Self::NoSuchKey => f.write_str("no such key"),
            Self::InvalidBucketName => f.write_str("invalid bucket name"),
            Self::KeyTooLong => f.write_str("object key must be 1 to 1024 bytes"),
            Self::BadDigest => f.write_str("Content-MD5 mismatch"),
            Self::Body(e) => write!(f, "request body: {e}"),
            Self::Corrupt(m) => write!(f, "data corruption detected: {m}"),
            Self::InsufficientDrives { have, need } => {
                write!(f, "only {have} drives available, {need} needed")
            }
            Self::Io(e) => write!(f, "drive I/O: {e}"),
            Self::Meta(e) => write!(f, "{e}"),
            Self::PreconditionFailed => f.write_str("precondition failed"),
            Self::Poisoned => f.write_str("metadata quorum lost; restart required"),
            Self::NoSuchUpload => f.write_str("no such upload"),
            Self::InvalidPart(n) => {
                write!(f, "part {n} was not uploaded or its ETag does not match")
            }
            Self::InvalidPartOrder => f.write_str("parts must be listed in ascending order"),
            Self::EntityTooSmall(n) => write!(f, "part {n} is smaller than the minimum part size"),
            Self::NoSuchVersion => f.write_str("no such version"),
            Self::DeleteMarker { .. } => f.write_str("the version is a delete marker"),
            Self::ObjectLocked => f.write_str("object is protected by object lock"),
            Self::InvalidState(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<MetaError> for StoreError {
    fn from(e: MetaError) -> Self {
        match e {
            MetaError::NoSuchBucket => Self::NoSuchBucket,
            MetaError::BucketExists => Self::BucketExists,
            MetaError::BucketNotEmpty => Self::BucketNotEmpty,
            MetaError::Poisoned => Self::Poisoned,
            MetaError::PreconditionFailed => Self::PreconditionFailed,
            MetaError::NoSuchUpload => Self::NoSuchUpload,
            MetaError::NoSuchVersion => Self::NoSuchVersion,
            MetaError::ObjectLocked => Self::ObjectLocked,
            MetaError::InvalidState(m) => Self::InvalidState(m),
            other => Self::Meta(other),
        }
    }
}

/// Result alias.
pub type Result<T> = std::result::Result<T, StoreError>;

/// A source of request-body chunks.
pub trait BodySource: Send {
    /// Returns the next chunk, or `None` at the end. Errors abort the upload;
    /// sources report checksum/signature failures as errors from the final call.
    fn next_chunk(&mut self) -> impl Future<Output = io::Result<Option<Vec<u8>>>> + Send;

    /// Metadata the source produced while being read (for example a verified
    /// `x-amz-checksum-*`), stored with the object in the same commit. Called
    /// once, after `next_chunk` returned `None`.
    fn trailing_headers(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// The ETag to record instead of the hex MD5 of the bytes stored (an
    /// encrypting source reports the plaintext's MD5). Called once, after
    /// `next_chunk` returned `None`.
    fn etag_override(&self) -> Option<String> {
        None
    }

    /// System metadata the source produced while being read (for example a
    /// compressed object's block index), merged into the record's `sys` in
    /// the same commit. Called once, after `next_chunk` returned `None`.
    fn trailing_sys(&self) -> Vec<(String, String)> {
        Vec::new()
    }
}

/// A body held in memory, delivered in the given chunks.
#[derive(Debug, Clone, Default)]
pub struct ChunkedBody(pub std::collections::VecDeque<Vec<u8>>);

impl ChunkedBody {
    /// One chunk.
    pub fn whole(data: impl Into<Vec<u8>>) -> Self {
        Self(std::iter::once(data.into()).collect())
    }
}

impl BodySource for ChunkedBody {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.0.pop_front())
    }
}

/// Metadata supplied with a PUT.
#[derive(Debug, Clone, Default)]
pub struct PutOptions {
    /// `Content-Type` (defaults to `binary/octet-stream`).
    pub content_type: Option<String>,
    /// Other system headers to store and return, lowercased names.
    pub headers: Vec<(String, String)>,
    /// User metadata, lowercased names without `x-amz-meta-`.
    pub user_meta: Vec<(String, String)>,
    /// Expected MD5 from `Content-MD5`.
    pub content_md5: Option<[u8; 16]>,
    /// Condition checked atomically with the commit (`If-None-Match` / `If-Match`).
    pub condition: PutCondition,
    /// Multipart only: declared checksum algorithm (`sha256`, `crc32`, ...).
    pub checksum_algorithm: Option<String>,
    /// Multipart only: `COMPOSITE` or `FULL_OBJECT`.
    pub checksum_type: Option<String>,
    /// Object tags (`x-amz-tagging`).
    pub tags: Vec<(String, String)>,
    /// System metadata (object lock, encryption); see [`ObjectRecord::sys`].
    pub sys: Vec<(String, String)>,
    /// A version replicated from another site: kept with its version id,
    /// time and ETag, at its place in the order (see
    /// [`fs_meta::versions::Versions::install_replica`]).
    pub replica: Option<ReplicaOf>,
}

/// Where a replicated version comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicaOf {
    /// The source's version id (empty: the null version).
    pub version_id: String,
    /// The source's modification time, ms since the UNIX epoch.
    pub mtime_ms: u64,
    /// The source's ETag (a multipart ETag cannot be recomputed from a
    /// copy sent in one piece).
    pub etag: Option<String>,
}

/// Metadata setting holding this site's version-order salt.
const SALT_KEY: &str = "site/salt";

/// The `sys` entry for a version's replication status (`PENDING`,
/// `COMPLETED`, `FAILED` on the source; `REPLICA` on the target).
pub const REPLICATION_STATUS: &str = "replication-status";

/// How long a removed replicated version is remembered (see
/// [`ObjectStore::note_removed`]): longer than a replication target is
/// expected to stay unreachable with deliveries queued for it.
pub const REMOVED_TTL_MS: u64 = 30 * 24 * 3600 * 1000;

const REMOVED_PREFIX: &str = "repl-removed/";

fn removed_key(bucket: &str, key: &str, version_id: &str) -> String {
    // Neither bucket names nor version ids contain '/'.
    format!("{REMOVED_PREFIX}{bucket}/{version_id}/{key}")
}

/// Validates an S3 bucket name (the strict, DNS-compatible rules).
pub fn valid_bucket_name(name: &str) -> bool {
    let b = name.as_bytes();
    let ok_chars = b
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-');
    let edges = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (3..=63).contains(&b.len())
        && ok_chars
        && edges(b[0])
        && edges(b[b.len() - 1])
        && !name.contains("..")
        && !name.contains(".-")
        && !name.contains("-.")
        && !name.starts_with("xn--")
        && !name.ends_with("-s3alias")
        && name.parse::<std::net::Ipv4Addr>().is_err()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What recovery did at open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Metadata replica recovery.
    pub meta: MetaRecovery,
    /// Drives that could not be reached.
    pub offline_drives: Vec<usize>,
    /// Unreferenced shard files left by interrupted writes, removed.
    pub orphans_removed: u64,
    /// Queued GC deletions completed.
    pub gc_completed: u64,
}

/// Result of a successful PUT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutResult {
    /// The new record.
    pub record: ObjectRecord,
    /// Shards written per part (equal to k+m unless drives were offline).
    pub shards_written: usize,
}

/// The drives of a store and the erasure sets over them. Pools are only
/// ever appended, so a drive's index never changes: an operation holding
/// an older snapshot stays correct for the drives it knows.
pub(crate) struct Topo<D> {
    pub(crate) drives: Vec<D>,
    /// Drive health, shared with the metadata replicas (first drives).
    pub(crate) online: Arc<Vec<AtomicBool>>,
    /// Every erasure set of every pool.
    pub(crate) sets: Vec<pools::ErasureSet>,
}

/// The object store over one erasure set.
pub struct ObjectStore<D: Disk> {
    /// Drives, their health and the erasure sets over them: a snapshot,
    /// replaced whole when pools are added to a running store.
    topo: std::sync::RwLock<Arc<Topo<D>>>,
    meta: Arc<dyn fs_meta::MetaBackend>,
    /// State and free space per pool.
    pools: std::sync::RwLock<Vec<pools::PoolInfo>>,
    /// Other processes write to these drives too (cluster mode): files no
    /// record references may be another node's write in progress, so the
    /// orphan scan is skipped (only queued GC runs).
    shared: bool,
    layout: Layout,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    cfg: StoreConfig,
    /// Reads the content of versions transitioned to remote tiers.
    tiers: std::sync::RwLock<Option<Arc<dyn TierBackend>>>,
}

impl<D: Disk> std::fmt::Debug for ObjectStore<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectStore")
            .field("layout", &self.layout)
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Opens the store over `drives` (one erasure set) and runs recovery:
    /// metadata replicas, queued GC, and orphan shard files.
    pub async fn open(
        drives: Vec<D>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
        cfg: StoreConfig,
    ) -> Result<(Self, RecoveryReport)> {
        Self::open_inner(drives, None, clock, entropy, cfg).await
    }

    /// Opens the store over `drives` with metadata kept elsewhere (the
    /// cluster's ranges): no metadata replicas on the drives.
    pub async fn open_with_meta(
        drives: Vec<D>,
        meta: Arc<dyn fs_meta::MetaBackend>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
        cfg: StoreConfig,
    ) -> Result<(Self, RecoveryReport)> {
        Self::open_inner(drives, Some(meta), clock, entropy, cfg).await
    }

    async fn open_inner(
        drives: Vec<D>,
        external: Option<Arc<dyn fs_meta::MetaBackend>>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
        cfg: StoreConfig,
    ) -> Result<(Self, RecoveryReport)> {
        let n = drives.len();
        if n == 0 {
            return Err(StoreError::InsufficientDrives { have: 0, need: 1 });
        }
        let topology = cfg
            .topology
            .clone()
            .unwrap_or_else(|| vec![vec![(0..n).collect()]]);
        let sets = pools::sets(&topology, n, cfg.parity, cfg.block_size)?;
        let layout = sets[0].layout;
        let mut online = Vec::with_capacity(n);
        let mut offline_drives = Vec::new();
        for (i, d) in drives.iter().enumerate() {
            let ok = d.list().await.is_ok();
            if !ok {
                offline_drives.push(i);
            }
            online.push(AtomicBool::new(ok));
        }
        let online = Arc::new(online);
        let shared = external.is_some();
        let (meta, meta_report): (Arc<dyn fs_meta::MetaBackend>, MetaRecovery) = match external {
            Some(m) => (m, MetaRecovery::default()),
            None => {
                let at: Vec<usize> = match &cfg.meta_drives {
                    Some(v) if !v.is_empty() && v.iter().all(|i| *i < n) => v.clone(),
                    Some(_) => {
                        return Err(StoreError::Corrupt("bad metadata drive list".into()));
                    }
                    None => (0..META_REPLICAS.min(n)).collect(),
                };
                let meta_disks: Vec<D> = at.iter().map(|i| drives[*i].clone()).collect();
                let (meta, report) =
                    ReplicatedMeta::open_with_health_at(meta_disks, META_FILE, online.clone(), at)?;
                (Arc::new(meta), report)
            }
        };
        // Changes to indexed buckets leave marks for the metadata indexer.
        let tracked = Arc::new(changes::Tracked::new(meta, clock.clone(), entropy.clone()));
        if let Ok(indexed) = tracked.refresh()
            && !indexed.is_empty()
        {
            // Changes committed just before this node last stopped may have
            // no mark: ask for a reconcile.
            let now_ms = u64::try_from(clock.wall_unix_nanos() / 1_000_000).unwrap_or(0);
            let _ = changes::request_reconcile(&*tracked, now_ms);
        }
        let meta: Arc<dyn fs_meta::MetaBackend> = tracked;
        let npools = sets.iter().map(|s| s.pool + 1).max().unwrap_or(1);
        let store = Self {
            topo: std::sync::RwLock::new(Arc::new(Topo {
                drives,
                online,
                sets,
            })),
            meta,
            pools: std::sync::RwLock::new(vec![pools::PoolInfo::default(); npools]),
            shared,
            layout,
            clock,
            entropy,
            cfg,
            tiers: std::sync::RwLock::new(None),
        };
        store.load_pool_states()?;
        store.init_order_salt()?;
        let mut report = store.recover().await?;
        report.meta = meta_report;
        report.offline_drives = offline_drives;
        Ok((store, report))
    }

    /// The current drives and erasure sets.
    pub(crate) fn topo(&self) -> Arc<Topo<D>> {
        self.topo
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    async fn recover(&self) -> Result<RecoveryReport> {
        let mut report = RecoveryReport::default();
        if self.shared {
            self.run_gc().await;
            return Ok(report);
        }
        let referenced = self.meta.referenced_files()?;
        let pending: BTreeSet<String> = self.meta.gc_pending()?.into_iter().collect();
        for (i, d) in self.topo().drives.iter().enumerate() {
            if !self.is_online(i) {
                continue;
            }
            let Ok(files) = d.list().await else {
                self.take_offline(i);
                continue;
            };
            let mut removed = false;
            for f in files.iter().filter(|f| f.starts_with(SHARD_PREFIX)) {
                let base = f.strip_suffix(".heal").unwrap_or(f);
                if referenced.contains(base) && !f.ends_with(".heal") {
                    continue;
                }
                if d.remove(f).await.is_err() {
                    self.take_offline(i);
                    break;
                }
                removed = true;
                if pending.contains(base) {
                    report.gc_completed += 1;
                } else {
                    report.orphans_removed += 1;
                }
            }
            if removed && d.sync_dir().await.is_err() {
                self.take_offline(i);
            }
        }
        if self.topo().online.iter().all(|o| o.load(Ordering::SeqCst)) {
            self.meta
                .gc_done(&pending.into_iter().collect::<Vec<_>>())?;
        }
        Ok(report)
    }

    pub(crate) fn is_online(&self, drive: usize) -> bool {
        self.topo()
            .online
            .get(drive)
            .is_some_and(|o| o.load(Ordering::SeqCst))
    }

    /// Takes a drive out of service until the next open.
    pub(crate) fn take_offline(&self, drive: usize) {
        if let Some(o) = self.topo().online.get(drive) {
            o.store(false, Ordering::SeqCst);
        }
    }

    /// Puts drives that went offline back in service if they answer again
    /// (a restarted node's drives, in cluster mode). Missing shards on them
    /// are rebuilt by healing. Returns how many came back.
    pub async fn probe_offline(&self) -> usize {
        let mut back = 0;
        for (i, d) in self.topo().drives.iter().enumerate() {
            if !self.is_online(i) && d.list().await.is_ok() {
                if let Some(o) = self.topo().online.get(i) {
                    o.store(true, Ordering::SeqCst);
                }
                back += 1;
            }
        }
        back
    }

    /// Whether metadata is kept elsewhere and the drives are shared with
    /// other nodes (cluster mode).
    pub fn is_shared(&self) -> bool {
        self.shared
    }

    /// A system setting (job progress and the like).
    pub fn sys_get(&self, name: &str) -> Result<Option<String>> {
        Ok(self.meta.sys_get(name)?)
    }

    /// Sets (or removes) a system setting.
    pub fn sys_set(&self, name: &str, value: Option<&str>) -> Result<()> {
        Ok(self.meta.sys_set(name, value)?)
    }

    /// Removes system settings (in one transaction where possible).
    pub fn sys_remove(&self, names: &[String]) -> Result<()> {
        self.check()?;
        Ok(self.meta.sys_remove(names)?)
    }

    /// Sets (`Some`) or removes (`None`) system settings (in one
    /// transaction where possible).
    pub fn sys_apply(&self, changes: &[(String, Option<String>)]) -> Result<()> {
        self.check()?;
        Ok(self.meta.sys_apply(changes)?)
    }

    /// Up to `limit` settings under `prefix`, after `after`, in name order.
    pub fn sys_scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>> {
        Ok(self.meta.sys_scan(prefix, after, limit)?)
    }

    /// Drives in the erasure set.
    pub fn drive_count(&self) -> usize {
        self.topo().drives.len()
    }

    /// A drive's description (for messages).
    pub fn drive_name(&self, i: usize) -> String
    where
        D: std::fmt::Debug,
    {
        self.topo()
            .drives
            .get(i)
            .map_or_else(|| format!("drive {i}"), |d| format!("{d:?}"))
    }

    /// Indices of drives currently in service.
    pub fn online_drives(&self) -> Vec<usize> {
        (0..self.topo().drives.len())
            .filter(|&i| self.is_online(i))
            .collect()
    }

    /// The erasure geometry new objects use.
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// Shards that must be written for a write to be acknowledged (with
    /// the first set's geometry).
    pub fn write_quorum(&self) -> usize {
        self.layout.k + usize::from(self.layout.m > 0)
    }

    /// Whether every erasure set new objects may go to has a write quorum
    /// of drives in service.
    pub fn writable(&self) -> bool {
        let pools = self
            .pools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.topo()
            .sets
            .iter()
            .filter(|s| {
                pools
                    .get(s.pool)
                    .is_some_and(|p| p.state == pools::PoolState::Active)
            })
            .all(|s| {
                let up = s.drives.iter().filter(|&&d| self.is_online(d)).count();
                up >= s.layout.k + usize::from(s.layout.m > 0)
            })
    }

    /// Data files referenced by metadata (used by consistency checks).
    pub fn referenced_files(&self) -> Result<BTreeSet<String>> {
        Ok(self.meta.referenced_files()?)
    }

    /// Fails if metadata lost its write quorum.
    pub fn check(&self) -> Result<()> {
        if self.meta.is_poisoned() {
            Err(StoreError::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Whether metadata lost its write quorum.
    pub fn is_poisoned(&self) -> bool {
        self.meta.is_poisoned()
    }

    /// Metadata replicas currently in sync.
    pub fn meta_in_sync(&self) -> usize {
        self.meta.in_sync()
    }

    /// Drives whose metadata replica is currently in sync.
    pub fn meta_in_sync_drives(&self) -> Vec<usize> {
        self.meta.in_sync_indices()
    }

    /// The configuration.
    pub fn config(&self) -> &StoreConfig {
        &self.cfg
    }

    pub(crate) fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(u64::MAX)
    }

    pub(crate) fn new_id(&self) -> [u8; 16] {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&self.entropy.next_u64().to_le_bytes());
        id[8..].copy_from_slice(&self.entropy.next_u64().to_le_bytes());
        id
    }

    /// Shard placement for an object: a rotation of the set chosen by key.
    /// Where a new object goes: its set's geometry and shard placement
    /// (drive per shard index).
    pub(crate) fn distribution(&self, bucket: &str, key: &str) -> (Layout, Vec<u16>) {
        let pool = self.choose_pool();
        self.distribution_in(pool, bucket, key)
    }

    /// Creates a bucket.
    pub fn create_bucket(&self, name: &str) -> Result<()> {
        self.create_bucket_in(name, "")
    }

    /// Creates a bucket, recording its `LocationConstraint`.
    pub fn create_bucket_in(&self, name: &str, location: &str) -> Result<()> {
        self.check()?;
        if !valid_bucket_name(name) {
            return Err(StoreError::InvalidBucketName);
        }
        self.create_bucket_with(name, location, false, Vec::new())
    }

    /// Creates a bucket; `object_lock` also enables versioning, permanently.
    /// `configs` are stored with it in the same commit (owner ACL, ...).
    pub fn create_bucket_with(
        &self,
        name: &str,
        location: &str,
        object_lock: bool,
        mut configs: Vec<(String, String)>,
    ) -> Result<()> {
        self.check()?;
        if !valid_bucket_name(name) {
            return Err(StoreError::InvalidBucketName);
        }
        let rec = BucketRecord {
            created_ms: self.now_ms(),
            location: location.to_string(),
            versioning: if object_lock {
                Versioning::Enabled
            } else {
                Versioning::Unversioned
            },
            object_lock,
            configs: {
                configs.sort();
                configs
            },
        };
        Ok(self.meta.create_bucket(name, &rec)?)
    }

    /// Changes a bucket's versioning state. Object-lock buckets cannot be
    /// suspended, and a bucket can never return to unversioned.
    pub fn set_versioning(&self, name: &str, state: Versioning) -> Result<BucketRecord> {
        self.check()?;
        Ok(self.meta.update_bucket(name, &|b: &mut BucketRecord| {
            if b.object_lock && state != Versioning::Enabled {
                return Err(MetaError::InvalidState(
                    "versioning cannot be suspended on a bucket with object lock enabled".into(),
                ));
            }
            if state == Versioning::Unversioned {
                return Err(MetaError::InvalidState(
                    "versioning can only be enabled or suspended".into(),
                ));
            }
            b.versioning = state;
            Ok(())
        })?)
    }

    /// Changes a bucket's record (configurations). `f` may refuse.
    pub fn update_bucket(
        &self,
        name: &str,
        f: impl Fn(&mut BucketRecord) -> std::result::Result<(), MetaError> + Send + Sync,
    ) -> Result<BucketRecord> {
        self.check()?;
        Ok(self.meta.update_bucket(name, &f)?)
    }

    /// Applies IAM record changes atomically (replicated like all metadata).
    pub fn iam_apply(&self, changes: &[(String, Option<String>)]) -> Result<()> {
        self.check()?;
        Ok(self.meta.iam_apply(changes)?)
    }

    /// Appends event notifications to the replicated delivery outbox.
    pub fn events_enqueue(&self, events: &[String]) -> Result<u64> {
        self.check()?;
        Ok(self.meta.events_enqueue(events)?)
    }

    /// Up to `limit` oldest undelivered events.
    pub fn events_pending(&self, limit: usize) -> Result<Vec<(u64, String)>> {
        Ok(self.meta.events_pending_after(None, limit)?)
    }

    /// Up to `limit` undelivered events after event id `after`, oldest first.
    pub fn events_pending_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, String)>> {
        Ok(self.meta.events_pending_after(after, limit)?)
    }

    /// Removes delivered events from the outbox.
    pub fn events_done(&self, ids: &[u64]) -> Result<()> {
        self.check()?;
        Ok(self.meta.events_done(ids)?)
    }

    /// All IAM records.
    pub fn iam_all(&self) -> Result<Vec<(String, String)>> {
        Ok(self.meta.iam_all()?)
    }

    /// Lists versions and delete markers.
    pub fn list_versions(&self, bucket: &str, q: &VersionQuery) -> Result<VersionPage> {
        Ok(self.meta.list_versions(bucket, q)?)
    }

    /// Looks up a version's metadata: `None` for the latest version, `"null"`
    /// for the null version. A delete marker is reported as
    /// [`StoreError::DeleteMarker`].
    pub fn head_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<ObjectRecord> {
        self.head_bucket(bucket)?;
        let rec = self
            .meta
            .get_version(bucket, key, version_id.map(null_to_empty))?
            .ok_or(match version_id {
                Some(_) => StoreError::NoSuchVersion,
                None => StoreError::NoSuchKey,
            })?;
        if rec.delete_marker {
            return Err(StoreError::DeleteMarker {
                version_id: rec.version_label().to_string(),
                explicit: version_id.is_some(),
            });
        }
        Ok(rec)
    }

    /// A version's record, delete markers included (`""` names the null
    /// version).
    pub fn version_any(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<Option<ObjectRecord>> {
        Ok(self
            .meta
            .get_version(bucket, key, Some(null_to_empty(version_id)))?)
    }

    /// Changes a version's metadata in place (tags, retention, legal hold).
    /// `f` may refuse; delete markers are refused.
    pub fn update_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        f: impl Fn(&mut ObjectRecord) -> std::result::Result<(), MetaError> + Send + Sync,
    ) -> Result<ObjectRecord> {
        self.check()?;
        let explicit = version_id.is_some();
        let r = self.meta.update_version(
            bucket,
            key,
            version_id.map(null_to_empty),
            &|rec: &mut ObjectRecord| {
                if rec.delete_marker {
                    return Err(MetaError::InvalidState("delete-marker".into()));
                }
                f(rec)
            },
        );
        match r {
            Err(MetaError::InvalidState(m)) if m == "delete-marker" => {
                let vid = self
                    .meta
                    .get_version(bucket, key, version_id.map(null_to_empty))?
                    .map(|r| r.version_label().to_string())
                    .unwrap_or_default();
                Err(StoreError::DeleteMarker {
                    version_id: vid,
                    explicit,
                })
            }
            Err(MetaError::NoSuchVersion) if !explicit => Err(StoreError::NoSuchKey),
            r => Ok(r?),
        }
    }

    /// Deletes a bucket that holds no objects. In-progress multipart uploads
    /// do not block deletion (as on AWS); they are aborted and their parts
    /// collected.
    pub async fn delete_bucket(&self, name: &str) -> Result<()> {
        self.check()?;
        let probe = self.meta.list_objects(
            name,
            &ListQuery {
                max_keys: 1,
                ..ListQuery::default()
            },
        )?;
        if !probe.entries.is_empty() {
            return Err(StoreError::BucketNotEmpty);
        }
        for (id, _) in self.meta.list_uploads(name)? {
            match self.meta.abort_upload(&id) {
                Ok(_) | Err(MetaError::NoSuchUpload) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.meta.delete_bucket(name)?;
        self.run_gc().await;
        Ok(())
    }

    /// Looks up a bucket.
    pub fn head_bucket(&self, name: &str) -> Result<BucketRecord> {
        self.meta.get_bucket(name)?.ok_or(StoreError::NoSuchBucket)
    }

    /// Lists all buckets.
    pub fn list_buckets(&self) -> Result<Vec<(String, BucketRecord)>> {
        Ok(self.meta.list_buckets()?)
    }

    /// Lists objects.
    pub fn list_objects(&self, bucket: &str, q: &ListQuery) -> Result<ListPage> {
        Ok(self.meta.list_objects(bucket, q)?)
    }

    /// Looks up an object's metadata.
    pub fn head_object(&self, bucket: &str, key: &str) -> Result<ObjectRecord> {
        self.head_bucket(bucket)?;
        self.meta
            .get_object(bucket, key)?
            .ok_or(StoreError::NoSuchKey)
    }

    pub(crate) fn check_key(key: &str) -> Result<()> {
        if key.is_empty() || key.len() > 1024 {
            Err(StoreError::KeyTooLong)
        } else {
            Ok(())
        }
    }

    /// Deletes an object's current version. Deleting a missing key succeeds
    /// (`Ok(false)`). In a versioned bucket this adds a delete marker.
    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<bool> {
        Ok(self.delete_version(bucket, key, None, false).await?.existed)
    }

    /// Deletes an object (`version_id: None`, adding a delete marker in a
    /// versioned bucket) or permanently removes one version (`"null"` names
    /// the null version). Object lock is enforced on version removal.
    pub async fn delete_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        bypass_governance: bool,
    ) -> Result<Deleted> {
        Self::check_key(key)?;
        self.check()?;
        if let Some(vid) = version_id.filter(|v| *v != "null")
            && self
                .version_any(bucket, key, vid)?
                .is_some_and(|r| r.sys(REPLICATION_STATUS).is_some())
        {
            // Before the removal: a replica arriving in between must not
            // be installed (see `note_removed`).
            self.note_removed(bucket, key, vid)?;
        }
        let req = DeleteRequest {
            version_id: version_id.map(|v| null_to_empty(v).to_string()),
            now_ms: self.now_ms(),
            bypass_governance,
        };
        let out = self.meta.delete_object(bucket, key, &req)?;
        self.collect(&out.garbage).await;
        Ok(out)
    }

    /// This site's salt in new versions' order (see
    /// [`fs_meta::versions::next_vseq`]): drawn once, kept in the metadata
    /// (so every node of a cluster uses the same one).
    pub fn order_salt(&self) -> Result<u64> {
        Ok(self
            .meta
            .sys_get(SALT_KEY)?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    fn init_order_salt(&self) -> Result<()> {
        let salt = match self
            .meta
            .sys_get(SALT_KEY)?
            .and_then(|v| v.parse::<u64>().ok())
        {
            Some(s) => s,
            None => {
                self.meta.sys_set(
                    SALT_KEY,
                    Some(&(self.entropy.next_u64() & 0x3FF).to_string()),
                )?;
                // Another node may have drawn one at the same time: use
                // what the metadata kept.
                self.order_salt()?
            }
        };
        self.meta.set_order_salt(salt)?;
        Ok(())
    }

    /// Draws a new salt (if two replicating sites drew the same one).
    pub fn reroll_order_salt(&self) -> Result<u64> {
        let old = self.order_salt()?;
        let mut salt = self.entropy.next_u64() & 0x3FF;
        if salt == old {
            salt ^= 1;
        }
        self.meta.sys_set(SALT_KEY, Some(&salt.to_string()))?;
        self.meta.set_order_salt(salt)?;
        Ok(salt)
    }

    /// Records that version `version_id` of `key` was removed from a
    /// replicated bucket, so that a replica of it still on its way (a
    /// retried delivery from a site that did not hear back, or one that was
    /// in flight when the removal was sent) is not installed again: that
    /// would bring the version back on this site only. Kept for
    /// [`REMOVED_TTL_MS`] (see [`Self::prune_removed`]).
    pub fn note_removed(&self, bucket: &str, key: &str, version_id: &str) -> Result<()> {
        self.meta.sys_set(
            &removed_key(bucket, key, version_id),
            Some(&self.now_ms().to_string()),
        )?;
        Ok(())
    }

    /// Whether [`Self::note_removed`] recorded this version.
    pub fn replica_removed(&self, bucket: &str, key: &str, version_id: &str) -> Result<bool> {
        Ok(self
            .meta
            .sys_get(&removed_key(bucket, key, version_id))?
            .is_some())
    }

    /// Forgets removals older than `ttl_ms`; returns how many.
    pub fn prune_removed(&self, ttl_ms: u64) -> Result<usize> {
        let now = self.now_ms();
        let (mut after, mut n) = (None::<String>, 0);
        loop {
            let page = self.meta.sys_scan(REMOVED_PREFIX, after.as_deref(), 1000)?;
            let last = page.len() < 1000;
            for (name, at) in &page {
                if at
                    .parse::<u64>()
                    .is_ok_and(|t| now.saturating_sub(t) > ttl_ms)
                {
                    self.meta.sys_set(name, None)?;
                    n += 1;
                }
            }
            after = page.last().map(|(k, _)| k.clone());
            if last {
                return Ok(n);
            }
        }
    }

    /// A replica's stand-in result when the version was removed here
    /// (accepted, not installed).
    fn removed_replica(version_id: &str, mtime_ms: u64, marker: bool) -> ObjectRecord {
        ObjectRecord {
            version_id: version_id.to_string(),
            last_modified_ms: mtime_ms,
            delete_marker: marker,
            ..ObjectRecord::default()
        }
    }

    /// Installs a delete marker replicated from another site, with its
    /// version id and time, at its place in the order.
    pub async fn put_replica_marker(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        mtime_ms: u64,
    ) -> Result<ObjectRecord> {
        Self::check_key(key)?;
        self.check()?;
        if self.replica_removed(bucket, key, version_id)? {
            return Ok(Self::removed_replica(version_id, mtime_ms, true));
        }
        let rec = ObjectRecord {
            last_modified_ms: mtime_ms,
            version_id: version_id.to_string(),
            vseq: fs_meta::versions::replica_vseq(version_id, key, mtime_ms),
            delete_marker: true,
            sys: vec![(REPLICATION_STATUS.into(), "REPLICA".into())],
            ..ObjectRecord::default()
        };
        let installed = self.meta.install_replica(bucket, key, &rec)?;
        self.collect(&installed.garbage).await;
        Ok(installed.record)
    }

    /// Sets a version's replication status (if the version is still there).
    pub fn set_replication_status(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        status: &str,
    ) -> Result<()> {
        let r = self
            .meta
            .update_version(bucket, key, Some(null_to_empty(version_id)), &|r| {
                r.sys.retain(|(n, _)| n != REPLICATION_STATUS);
                r.sys.push((REPLICATION_STATUS.into(), status.to_string()));
                Ok(())
            });
        match r {
            Ok(_) | Err(fs_meta::MetaError::NoSuchVersion) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Removes shard files queued for GC from every online drive, and
    /// dequeues them if every drive was reachable. Failures are left for the
    /// next recovery.
    pub(crate) async fn collect(&self, files: &[String]) {
        if files.is_empty() {
            return;
        }
        let (remote, files): (Vec<String>, Vec<String>) = files
            .iter()
            .cloned()
            .partition(|f| f.starts_with(TIER_GARBAGE));
        if !remote.is_empty() && self.queue_tier_gc(&remote).is_ok() {
            let _ = self.meta.gc_done(&remote);
        }
        let files = &files[..];
        if files.is_empty() {
            return;
        }
        let mut complete = true;
        for (i, d) in self.topo().drives.iter().enumerate() {
            if !self.is_online(i) {
                complete = false;
                continue;
            }
            for f in files {
                match d.remove(f).await {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => {
                        self.take_offline(i);
                        complete = false;
                        break;
                    }
                }
            }
        }
        if complete {
            let _ = self.meta.gc_done(files);
        }
    }

    /// Runs the GC queue (garbage from multipart operations).
    pub(crate) async fn run_gc(&self) {
        if let Ok(pending) = self.meta.gc_pending() {
            self.collect(&pending).await;
        }
    }
}
