//! The metadata store API.

use std::collections::BTreeSet;
use std::ops::Bound;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fs_core_io::{Disk, DiskFile};
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};

use crate::backend::{close_db, create_atomically, open_db_flagged};
use crate::record::{BucketRecord, ErasurePart, ObjectRecord, UploadRecord, Versioning};

const BUCKETS: TableDefinition<&str, &[u8]> = TableDefinition::new("buckets");
/// The current version of each object, unless that is a delete marker.
/// Plain listings read only this table.
const OBJECTS: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("objects");
/// Every other version: noncurrent versions, and delete markers (current or
/// not). Keyed by `(bucket, key, !vseq)`, so a key's versions run newest first.
const VERSIONS: TableDefinition<(&str, &str, u64), &[u8]> = TableDefinition::new("versions");
/// Event notifications awaiting delivery, in order: id -> JSON.
const EVENTS: TableDefinition<u64, &str> = TableDefinition::new("events");
/// IAM records (users, groups, policies, service accounts) by key.
const IAM: TableDefinition<&str, &str> = TableDefinition::new("iam");
/// Small system settings (pool states, job progress), by name.
const SYS: TableDefinition<&str, &str> = TableDefinition::new("sys");
/// Version id -> `vseq` for entries of `VERSIONS` (the null version has id "").
const VIDX: TableDefinition<(&str, &str, &str), u64> = TableDefinition::new("version-ids");
/// Data files no longer referenced by any object, awaiting deletion.
const GC: TableDefinition<&str, u64> = TableDefinition::new("gc");
/// In-progress multipart uploads, by upload id.
const UPLOADS: TableDefinition<&str, &[u8]> = TableDefinition::new("uploads");
/// Store-level counters. `seq` counts committed mutations: replicas with
/// equal `seq` have applied the same history (see `replicated`).
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

/// Errors from the metadata store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaError {
    /// The bucket does not exist.
    NoSuchBucket,
    /// The bucket already exists.
    BucketExists,
    /// The bucket still contains objects.
    BucketNotEmpty,
    /// A stored record failed to decode.
    Corrupt(String),
    /// The underlying storage failed. The store is now poisoned.
    Storage(String),
    /// An earlier storage failure poisoned the store; reopen it.
    Poisoned,
    /// A conditional write's precondition did not hold.
    PreconditionFailed,
    /// The multipart upload does not exist (completed, aborted or never created).
    NoSuchUpload,
    /// The version does not exist.
    NoSuchVersion,
    /// Object lock (retention or legal hold) forbids deleting this version.
    ObjectLocked,
    /// The request conflicts with the bucket's configuration (for example,
    /// suspending versioning on an object-lock bucket).
    InvalidState(String),
}

/// Condition evaluated atomically with a write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PutCondition {
    /// Write unconditionally.
    #[default]
    Always,
    /// Only if no object exists under the key (`If-None-Match: *`).
    IfAbsent,
    /// Only if the current object's ETag equals this (`If-Match`).
    IfEtag(String),
    /// Only if an object exists (`If-Match: *`).
    IfExists,
    /// Only if no current object has this ETag (`If-None-Match: <etag>`).
    IfNotEtag(String),
    /// Both conditions.
    Both(Box<PutCondition>, Box<PutCondition>),
    /// Not a new version but one replicated from another site: installed
    /// with its own version id, order and time (see `install_replica`).
    Replica,
}

impl PutCondition {
    /// Whether the condition holds for the current object.
    pub fn holds(&self, current: Option<&ObjectRecord>) -> bool {
        match self {
            Self::Always => true,
            Self::IfAbsent => current.is_none(),
            Self::IfEtag(e) => current.is_some_and(|c| c.etag == *e),
            Self::IfExists => current.is_some(),
            Self::IfNotEtag(e) => current.is_none_or(|c| c.etag != *e),
            Self::Both(a, b) => a.holds(current) && b.holds(current),
            Self::Replica => true,
        }
    }

    /// Whether the condition requires an existing object (`If-Match`).
    pub fn needs_object(&self) -> bool {
        match self {
            Self::IfEtag(_) | Self::IfExists => true,
            Self::Both(a, b) => a.needs_object() || b.needs_object(),
            _ => false,
        }
    }
}

impl std::fmt::Display for MetaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSuchBucket => f.write_str("no such bucket"),
            Self::BucketExists => f.write_str("bucket already exists"),
            Self::BucketNotEmpty => f.write_str("bucket not empty"),
            Self::Corrupt(m) => write!(f, "corrupt metadata: {m}"),
            Self::Storage(m) => write!(f, "metadata storage error: {m}"),
            Self::Poisoned => {
                f.write_str("metadata store poisoned by an earlier storage error; restart required")
            }
            Self::PreconditionFailed => f.write_str("precondition failed"),
            Self::NoSuchUpload => f.write_str("no such upload"),
            Self::NoSuchVersion => f.write_str("no such version"),
            Self::ObjectLocked => f.write_str("object is locked"),
            Self::InvalidState(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for MetaError {}

/// A listing request. All keys are compared as raw UTF-8 bytes.
#[derive(Debug, Clone, Default)]
pub struct ListQuery {
    /// Only keys starting with this.
    pub prefix: String,
    /// Group keys by the first occurrence of this after the prefix.
    pub delimiter: Option<String>,
    /// Start strictly after this key or common prefix (marker, start-after, continuation token).
    pub start_after: Option<String>,
    /// Maximum entries (objects + common prefixes) to return.
    pub max_keys: usize,
}

/// One listing entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // almost every entry is the large variant
pub enum ListEntry {
    /// An object.
    Object(String, ObjectRecord),
    /// A common prefix (when a delimiter was given).
    Prefix(String),
}

impl ListEntry {
    /// The key or common prefix.
    pub fn name(&self) -> &str {
        match self {
            Self::Object(k, _) | Self::Prefix(k) => k,
        }
    }
}

/// A page of listing results.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListPage {
    /// Entries in key order.
    pub entries: Vec<ListEntry>,
    /// Whether more entries follow.
    pub is_truncated: bool,
}

/// Result of writing a new object version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The record as stored, with its version id and order assigned.
    pub record: ObjectRecord,
    /// Data files the write made unreachable (already queued for GC).
    pub garbage: Vec<String>,
}

/// A delete request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteRequest {
    /// `None`: delete the current version (adds a delete marker in a
    /// versioned bucket). `Some(id)`: remove that version (`""` is null).
    pub version_id: Option<String>,
    /// Time for the delete marker and for retention checks, ms since the epoch.
    pub now_ms: u64,
    /// `x-amz-bypass-governance-retention`.
    pub bypass_governance: bool,
}

/// Result of a delete.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deleted {
    /// Version id affected: the new delete marker's, or the removed version's
    /// (`None` in an unversioned bucket).
    pub version_id: Option<String>,
    /// Whether that version is (or was) a delete marker.
    pub delete_marker: bool,
    /// Whether a version was actually removed or a marker added.
    pub existed: bool,
    /// Data files made unreachable (already queued for GC).
    pub garbage: Vec<String>,
}

/// A version listing request (`ListObjectVersions`).
#[derive(Debug, Clone, Default)]
pub struct VersionQuery {
    /// Only keys starting with this.
    pub prefix: String,
    /// Group keys by this after the prefix.
    pub delimiter: Option<String>,
    /// Start after this key (all its versions), or with `version_id_marker`,
    /// after that version of it.
    pub key_marker: Option<String>,
    /// See `key_marker` (`"null"` names the null version).
    pub version_id_marker: Option<String>,
    /// Maximum entries (versions + common prefixes).
    pub max_keys: usize,
}

/// One version listing entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // almost every entry is the large variant
pub enum VersionEntry {
    /// A version or delete marker; `bool` is whether it is the latest.
    Version(String, ObjectRecord, bool),
    /// A common prefix.
    Prefix(String),
}

/// A page of version listing results.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionPage {
    /// Entries in key order, each key's versions newest first.
    pub entries: Vec<VersionEntry>,
    /// Whether more entries follow.
    pub is_truncated: bool,
}

/// Whether object lock protects `rec` from removal at `now_ms`.
pub fn lock_blocks_delete(rec: &ObjectRecord, now_ms: u64, bypass_governance: bool) -> bool {
    if rec.sys("legal-hold") == Some("ON") {
        return true;
    }
    let until: u64 = rec
        .sys("lock-until")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if until <= now_ms {
        return false;
    }
    match rec.sys("lock-mode") {
        Some("COMPLIANCE") => true,
        Some("GOVERNANCE") => !bypass_governance,
        _ => false,
    }
}

/// The version id a commit at `vseq` assigns in a versioning-enabled bucket.
pub(crate) fn version_id_for(vseq: u64, key: &str) -> String {
    // Opaque to clients. `vseq` never repeats under one key (and carries
    // the site's salt, so not across replicating sites either); mixing in
    // the key keeps ids distinct across keys, and the mix keeps them from
    // looking like a clock.
    let key_hash = key.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    let mixed = vseq.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x5bd1_e995_c3a5_c85c ^ key_hash;
    format!("{mixed:016x}{vseq:016x}")
}

/// The metadata store. Safe to share between threads.
///
/// redb can panic on some I/O error paths (an internal assertion after a
/// failed write, for example) instead of returning an error. The simulator
/// found several. Every call into redb is therefore wrapped in
/// `catch_unwind`. A panic is reported as [`MetaError::Storage`] and poisons
/// the store, exactly like an I/O error, so one failing drive cannot take
/// down the process. The database is reopened (running redb's crash
/// recovery) after a restart.
pub struct MetaStore {
    /// Always `Some` except while being dropped.
    db: Option<Database>,
    /// Set by the backend's first I/O error (also one while closing).
    io_failed: Arc<AtomicBool>,
    poisoned: AtomicBool,
    /// An open group-commit transaction: while set, mutations write into it
    /// instead of committing on their own (see `ReplicatedMeta`).
    batch: Mutex<Option<WriteTransaction>>,
    /// Removed versions' order not yet behind the clock.
    floors: crate::versions::Floors,
}

impl std::fmt::Debug for MetaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetaStore")
            .field("poisoned", &self.is_poisoned())
            .finish_non_exhaustive()
    }
}

impl MetaStore {
    /// Closes the store. Whether its file saw no I/O error, closing
    /// included: if one did, the file must not be reopened before a
    /// restart (a failed fsync leaves cached pages that are not durable).
    /// The close itself is checked too (see [`crate::backend::close_db`]).
    pub fn close(mut self) -> bool {
        let closed = match self.db.take() {
            Some(db) => close_db(db).is_ok(),
            None => true,
        };
        closed && !self.io_failed.load(Ordering::SeqCst)
    }
}

impl Drop for MetaStore {
    fn drop(&mut self) {
        // redb may write (and can panic) while closing; neither may escape.
        if let Some(db) = self.db.take() {
            let _ = catch_unwind(AssertUnwindSafe(move || drop(db)));
        }
    }
}

fn corrupt(e: crate::codec::DecodeError) -> MetaError {
    MetaError::Corrupt(e.0)
}

fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_else(|| "unknown panic".into())
}

/// Creates every table the store uses (a no-op for those that exist).
fn create_tables(txn: &WriteTransaction) -> Result<(), redb::TableError> {
    txn.open_table(BUCKETS)?;
    txn.open_table(OBJECTS)?;
    txn.open_table(GC)?;
    txn.open_table(META)?;
    txn.open_table(UPLOADS)?;
    txn.open_table(VERSIONS)?;
    txn.open_table(VIDX)?;
    txn.open_table(IAM)?;
    txn.open_table(EVENTS)?;
    Ok(())
}

/// Upper bound used to skip past every key starting with a common prefix.
const MAX_CHAR: char = '\u{10FFFF}';

impl MetaStore {
    /// Opens (recovering after a crash if needed) or creates the store in file `name` on `disk`.
    pub fn open<D>(disk: &D, name: &str) -> Result<Self, MetaError>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        Self::open_with(disk, name, true)
    }

    /// Opens an existing store; fails if it does not exist.
    pub fn open_existing<D>(disk: &D, name: &str) -> Result<Self, MetaError>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        Self::open_with(disk, name, false)
    }

    fn open_with<D>(disk: &D, name: &str, create: bool) -> Result<Self, MetaError>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        let storage = MetaError::Storage;
        if create {
            // Creation is atomic: built under a temporary name and renamed
            // into place once durable, so a crash or fsync error during it
            // never leaves a file that is not a redb database (which, on a
            // single drive, could never be opened again).
            create_atomically(disk, name, |db| {
                let mut txn = db.begin_write().map_err(|e| e.to_string())?;
                txn.set_durability(Durability::Immediate)
                    .map_err(|e| e.to_string())?;
                txn.set_two_phase_commit(true);
                create_tables(&txn).map_err(|e| e.to_string())?;
                txn.commit().map_err(|e| e.to_string())
            })
            .map_err(storage)?;
        }
        // Verify every committed page on open: a replica altered outside redb
        // (bit rot) then fails cleanly with `Corrupted` and is rebuilt from
        // the other replicas, instead of being trusted. A plain open may panic
        // on such a file, and redb can then panic again while unwinding, which
        // aborts the process (the simulator's bit-rot mode hit exactly this).
        // Cost: a full read of the metadata file per open.
        let (db, io_failed) = open_db_flagged(disk, name, false, None).map_err(storage)?;
        let store = Self {
            db: Some(db),
            io_failed,
            poisoned: AtomicBool::new(false),
            batch: Mutex::new(None),
            floors: crate::versions::Floors::default(),
        };
        // Create missing tables, for stores made by older versions (does not
        // count as a mutation: no seq bump).
        store.write_raw(|txn| create_tables(txn).map_err(|e| MetaError::Storage(e.to_string())))?;
        Ok(store)
    }

    fn check(&self) -> Result<(), MetaError> {
        if self.poisoned.load(Ordering::SeqCst) {
            Err(MetaError::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Converts a redb error, poisoning the store.
    fn fail(&self, e: impl Into<redb::Error>) -> MetaError {
        self.poisoned.store(true, Ordering::SeqCst);
        MetaError::Storage(e.into().to_string())
    }

    /// Runs `f` in a write transaction and commits it durably. If `f` fails the
    /// transaction is aborted and nothing changes.
    fn db(&self) -> Result<&Database, MetaError> {
        self.db.as_ref().ok_or(MetaError::Poisoned)
    }

    /// Runs `f`, converting a panic inside redb into a poisoning storage error.
    fn contain<T>(&self, f: impl FnOnce() -> Result<T, MetaError>) -> Result<T, MetaError> {
        self.check()?;
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(r) => r,
            Err(p) => {
                self.poisoned.store(true, Ordering::SeqCst);
                Err(MetaError::Storage(format!(
                    "redb panicked: {}",
                    panic_message(&p)
                )))
            }
        }
    }

    /// Opens a group-commit transaction: later mutations write into it until
    /// [`MetaStore::commit_batch`] makes them durable together (or
    /// [`MetaStore::abort_batch`] discards them).
    pub(crate) fn begin_batch(&self) -> Result<(), MetaError> {
        self.contain(|| {
            let mut txn = self.db()?.begin_write().map_err(|e| self.fail(e))?;
            txn.set_durability(Durability::Immediate)
                .map_err(|e| MetaError::Storage(e.to_string()))?;
            txn.set_two_phase_commit(true);
            *self.batch.lock().unwrap_or_else(|e| e.into_inner()) = Some(txn);
            Ok(())
        })
    }

    /// Commits the group-commit transaction, if one is open.
    pub(crate) fn commit_batch(&self) -> Result<(), MetaError> {
        let txn = self.batch.lock().unwrap_or_else(|e| e.into_inner()).take();
        match txn {
            Some(txn) => self.contain(|| txn.commit().map_err(|e| self.fail(e))),
            None => Ok(()),
        }
    }

    /// Discards the group-commit transaction, if one is open.
    pub(crate) fn abort_batch(&self) {
        let txn = self.batch.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(txn) = txn {
            let _ = catch_unwind(AssertUnwindSafe(move || txn.abort()));
        }
    }

    fn write_raw<T>(
        &self,
        f: impl FnOnce(&WriteTransaction) -> Result<T, MetaError>,
    ) -> Result<T, MetaError> {
        self.contain(|| {
            {
                let guard = self.batch.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(txn) = guard.as_ref() {
                    return f(txn);
                }
            }
            let mut txn = self.db()?.begin_write().map_err(|e| self.fail(e))?;
            txn.set_durability(Durability::Immediate)
                .map_err(|e| MetaError::Storage(e.to_string()))?;
            txn.set_two_phase_commit(true);
            let out = f(&txn)?;
            txn.commit().map_err(|e| self.fail(e))?;
            Ok(out)
        })
    }

    /// A mutation: like `write_raw`, and bumps `seq` in the same commit.
    fn write<T>(
        &self,
        f: impl FnOnce(&WriteTransaction) -> Result<T, MetaError>,
    ) -> Result<T, MetaError> {
        self.write_raw(|txn| {
            let out = f(txn)?;
            let mut meta = txn.open_table(META).map_err(|e| self.fail(e))?;
            let seq = meta
                .get("seq")
                .map_err(|e| self.fail(e))?
                .map_or(0, |g| g.value());
            meta.insert("seq", seq + 1).map_err(|e| self.fail(e))?;
            Ok(out)
        })
    }

    /// The replication term this replica last joined (see `replicated`).
    pub fn term(&self) -> Result<u64, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(META).map_err(|e| self.fail(e))?;
            Ok(t.get("term")
                .map_err(|e| self.fail(e))?
                .map_or(0, |g| g.value()))
        })
    }

    /// Records a new replication term (a mutation: bumps `seq`).
    pub fn set_term(&self, term: u64) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut t = txn.open_table(META).map_err(|e| self.fail(e))?;
            t.insert("term", term).map_err(|e| self.fail(e))?;
            Ok(())
        })
    }

    /// `(term, seq)`: the position of this replica's history.
    pub fn position(&self) -> Result<(u64, u64), MetaError> {
        Ok((self.term()?, self.seq()?))
    }

    /// Number of mutations committed so far.
    pub fn seq(&self) -> Result<u64, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(META).map_err(|e| self.fail(e))?;
            Ok(t.get("seq")
                .map_err(|e| self.fail(e))?
                .map_or(0, |g| g.value()))
        })
    }

    fn read<T>(
        &self,
        f: impl FnOnce(&redb::ReadTransaction) -> Result<T, MetaError>,
    ) -> Result<T, MetaError> {
        self.contain(|| {
            let txn = self.db()?.begin_read().map_err(|e| self.fail(e))?;
            f(&txn)
        })
    }

    /// Whether an earlier failure poisoned the store.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }

    /// Creates a bucket.
    pub fn create_bucket(&self, name: &str, rec: &BucketRecord) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut t = txn.open_table(BUCKETS).map_err(|e| self.fail(e))?;
            if t.get(name).map_err(|e| self.fail(e))?.is_some() {
                return Err(MetaError::BucketExists);
            }
            t.insert(name, rec.encode().as_slice())
                .map_err(|e| self.fail(e))?;
            Ok(())
        })
    }

    /// Deletes an empty bucket.
    pub fn delete_bucket(&self, name: &str) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut buckets = txn.open_table(BUCKETS).map_err(|e| self.fail(e))?;
            if buckets.get(name).map_err(|e| self.fail(e))?.is_none() {
                return Err(MetaError::NoSuchBucket);
            }
            let objects = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
            let mut it = objects.range((name, "")..).map_err(|e| self.fail(e))?;
            if let Some(item) = it.next() {
                let (k, _) = item.map_err(|e| self.fail(e))?;
                if k.value().0 == name {
                    return Err(MetaError::BucketNotEmpty);
                }
            }
            let versions = txn.open_table(VERSIONS).map_err(|e| self.fail(e))?;
            let mut it = versions.range((name, "", 0)..).map_err(|e| self.fail(e))?;
            if let Some(item) = it.next() {
                let (k, _) = item.map_err(|e| self.fail(e))?;
                if k.value().0 == name {
                    return Err(MetaError::BucketNotEmpty);
                }
            }
            buckets.remove(name).map_err(|e| self.fail(e))?;
            Ok(())
        })
    }

    /// Looks up a bucket.
    pub fn get_bucket(&self, name: &str) -> Result<Option<BucketRecord>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(BUCKETS).map_err(|e| self.fail(e))?;
            let v = t.get(name).map_err(|e| self.fail(e))?;
            v.map(|g| BucketRecord::decode(g.value()).map_err(corrupt))
                .transpose()
        })
    }

    /// All buckets, sorted by name.
    pub fn list_buckets(&self) -> Result<Vec<(String, BucketRecord)>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(BUCKETS).map_err(|e| self.fail(e))?;
            let mut out = Vec::new();
            for item in t.iter().map_err(|e| self.fail(e))? {
                let (k, v) = item.map_err(|e| self.fail(e))?;
                out.push((
                    k.value().to_string(),
                    BucketRecord::decode(v.value()).map_err(corrupt)?,
                ));
            }
            Ok(out)
        })
    }

    /// Looks up an object.
    pub fn get_object(&self, bucket: &str, key: &str) -> Result<Option<ObjectRecord>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
            let v = t.get((bucket, key)).map_err(|e| self.fail(e))?;
            v.map(|g| ObjectRecord::decode(g.value()).map_err(corrupt))
                .transpose()
        })
    }

    fn require_bucket(&self, txn: &WriteTransaction, bucket: &str) -> Result<(), MetaError> {
        self.bucket_in(txn, bucket).map(|_| ())
    }

    fn bucket_in(&self, txn: &WriteTransaction, bucket: &str) -> Result<BucketRecord, MetaError> {
        let t = txn.open_table(BUCKETS).map_err(|e| self.fail(e))?;
        let v = t
            .get(bucket)
            .map_err(|e| self.fail(e))?
            .ok_or(MetaError::NoSuchBucket)?;
        BucketRecord::decode(v.value()).map_err(corrupt)
    }

    /// Queues `files` for garbage collection, except those in `keep`.
    fn queue_gc(
        &self,
        txn: &WriteTransaction,
        files: &[String],
        keep: &[String],
    ) -> Result<(), MetaError> {
        let mut gc = txn.open_table(GC).map_err(|e| self.fail(e))?;
        for f in files.iter().filter(|f| !keep.contains(f)) {
            gc.insert(f.as_str(), 0).map_err(|e| self.fail(e))?;
        }
        Ok(())
    }

    /// The `seq` this transaction commits as (`write` bumps it on commit).
    fn current_in(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        let t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
        t.get((bucket, key))
            .map_err(|e| self.fail(e))?
            .map(|g| ObjectRecord::decode(g.value()).map_err(corrupt))
            .transpose()
    }

    /// Moves a version into `VERSIONS`.
    fn stash(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<(), MetaError> {
        let mut v = txn.open_table(VERSIONS).map_err(|e| self.fail(e))?;
        v.insert((bucket, key, !rec.vseq), rec.encode().as_slice())
            .map_err(|e| self.fail(e))?;
        let mut ix = txn.open_table(VIDX).map_err(|e| self.fail(e))?;
        ix.insert((bucket, key, rec.version_id.as_str()), rec.vseq)
            .map_err(|e| self.fail(e))?;
        Ok(())
    }

    /// Removes and returns a version from `VERSIONS`.
    fn unstash(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        let mut ix = txn.open_table(VIDX).map_err(|e| self.fail(e))?;
        let Some(vseq) = ix
            .remove((bucket, key, version_id))
            .map_err(|e| self.fail(e))?
            .map(|g| g.value())
        else {
            return Ok(None);
        };
        let mut v = txn.open_table(VERSIONS).map_err(|e| self.fail(e))?;
        v.remove((bucket, key, !vseq))
            .map_err(|e| self.fail(e))?
            .map(|g| ObjectRecord::decode(g.value()).map_err(corrupt))
            .transpose()
    }

    /// The newest entry of `VERSIONS` for a key.
    fn newest_stashed(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        let v = txn.open_table(VERSIONS).map_err(|e| self.fail(e))?;
        let mut it = v.range((bucket, key, 0)..).map_err(|e| self.fail(e))?;
        match it.next() {
            Some(item) => {
                let (k, val) = item.map_err(|e| self.fail(e))?;
                let (b, kk, _) = k.value();
                if b == bucket && kk == key {
                    Ok(Some(ObjectRecord::decode(val.value()).map_err(corrupt)?))
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    }

    /// After a removal: if no current object remains but the newest stashed
    /// version is an object (not a marker), it becomes current again.
    fn promote(&self, txn: &WriteTransaction, bucket: &str, key: &str) -> Result<(), MetaError> {
        if self.current_in(txn, bucket, key)?.is_some() {
            return Ok(());
        }
        if let Some(newest) = self.newest_stashed(txn, bucket, key)?
            && !newest.delete_marker
        {
            self.unstash(txn, bucket, key, &newest.version_id)?;
            let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
            t.insert((bucket, key), newest.encode().as_slice())
                .map_err(|e| self.fail(e))?;
        }
        Ok(())
    }

    /// Makes room for a new current version under `key`: the old current
    /// version is kept as noncurrent, unless the new version is the null
    /// version, which replaces any existing null version. Returns the files
    /// that became unreachable.
    fn displace(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
        new_version_id: &str,
    ) -> Result<Vec<String>, MetaError> {
        let mut garbage = Vec::new();
        if let Some(cur) = self.current_in(txn, bucket, key)? {
            let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
            t.remove((bucket, key)).map_err(|e| self.fail(e))?;
            drop(t);
            if new_version_id.is_empty() && cur.version_id.is_empty() {
                garbage.extend(cur.part_files());
            } else {
                self.stash(txn, bucket, key, &cur)?;
            }
        }
        if new_version_id.is_empty()
            && let Some(old) = self.unstash(txn, bucket, key, "")?
        {
            garbage.extend(old.part_files());
        }
        Ok(garbage)
    }

    /// Sets this site's salt in new versions' order (kept in the store, so
    /// every replica of the metadata orders alike).
    pub fn set_order_salt(&self, salt: u64) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut meta = txn.open_table(META).map_err(|e| self.fail(e))?;
            meta.insert("salt", salt).map_err(|e| self.fail(e))?;
            Ok(())
        })
    }

    /// The order of a new version of `key` written at `now_ms`.
    fn next_vseq_in(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<u64, MetaError> {
        let floor = self
            .current_in(txn, bucket, key)?
            .map_or(0, |c| c.vseq)
            .max(self.newest_stashed(txn, bucket, key)?.map_or(0, |n| n.vseq))
            .max(self.floors.get(bucket, key, now_ms));
        let salt = txn
            .open_table(META)
            .map_err(|e| self.fail(e))?
            .get("salt")
            .map_err(|e| self.fail(e))?
            .map_or(0, |g| g.value());
        Ok(crate::versions::next_vseq(floor, now_ms, salt))
    }

    /// Installs a version replicated from another site; see
    /// [`crate::versions::Versions::install_replica`].
    pub fn install_replica(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<Installed, MetaError> {
        self.write(|txn| self.install_replica_in(txn, bucket, key, rec))
    }

    fn install_replica_in(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<Installed, MetaError> {
        self.bucket_in(txn, bucket)?;
        let unused = |r: ObjectRecord| Installed {
            record: r,
            garbage: rec.part_files(),
        };
        let current = self.current_in(txn, bucket, key)?;
        let existing = match current.clone().filter(|c| c.version_id == rec.version_id) {
            Some(c) => Some(c),
            None => self.stashed_version(txn, bucket, key, &rec.version_id)?,
        };
        let mut garbage = Vec::new();
        if let Some(old) = existing {
            if !rec.version_id.is_empty() || old.vseq >= rec.vseq {
                // Not kept: the replica's own files are garbage.
                let out = unused(old);
                self.queue_gc(txn, &out.garbage, &[])?;
                return Ok(out);
            }
            if current.as_ref().is_some_and(|c| c.version_id.is_empty()) {
                let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
                t.remove((bucket, key)).map_err(|e| self.fail(e))?;
            } else {
                self.unstash(txn, bucket, key, "")?;
            }
            garbage.extend(old.part_files());
        }
        let current = self.current_in(txn, bucket, key)?;
        let newest = current
            .as_ref()
            .map_or(0, |c| c.vseq)
            .max(self.newest_stashed(txn, bucket, key)?.map_or(0, |n| n.vseq));
        if rec.vseq > newest {
            if let Some(cur) = current {
                let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
                t.remove((bucket, key)).map_err(|e| self.fail(e))?;
                drop(t);
                self.stash(txn, bucket, key, &cur)?;
            }
            if rec.delete_marker {
                self.stash(txn, bucket, key, rec)?;
            } else {
                let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
                t.insert((bucket, key), rec.encode().as_slice())
                    .map_err(|e| self.fail(e))?;
            }
        } else {
            self.stash(txn, bucket, key, rec)?;
            self.promote(txn, bucket, key)?;
        }
        let keep = rec.part_files();
        garbage.retain(|f| !keep.contains(f));
        self.queue_gc(txn, &garbage, &[])?;
        Ok(Installed {
            record: rec.clone(),
            garbage,
        })
    }

    /// A noncurrent version (or delete marker) by id.
    fn stashed_version(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        let ix = txn.open_table(VIDX).map_err(|e| self.fail(e))?;
        let Some(vseq) = ix
            .get((bucket, key, version_id))
            .map_err(|e| self.fail(e))?
            .map(|g| g.value())
        else {
            return Ok(None);
        };
        let v = txn.open_table(VERSIONS).map_err(|e| self.fail(e))?;
        v.get((bucket, key, !vseq))
            .map_err(|e| self.fail(e))?
            .map(|g| ObjectRecord::decode(g.value()).map_err(corrupt))
            .transpose()
    }

    /// Writes `rec` as the new current version of `key`, assigning its
    /// version id and order. Shared by PUT, COPY and multipart completion.
    fn install(
        &self,
        txn: &WriteTransaction,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        if *cond == PutCondition::Replica {
            return self.install_replica_in(txn, bucket, key, rec);
        }
        let b = self.bucket_in(txn, bucket)?;
        if *cond != PutCondition::Always {
            let current = self.current_in(txn, bucket, key)?;
            if !cond.holds(current.as_ref()) {
                return Err(MetaError::PreconditionFailed);
            }
        }
        let mut rec = rec.clone();
        rec.vseq = self.next_vseq_in(txn, bucket, key, rec.last_modified_ms)?;
        rec.version_id = match b.versioning {
            Versioning::Enabled => version_id_for(rec.vseq, key),
            _ => String::new(),
        };
        rec.delete_marker = false;
        let mut garbage = self.displace(txn, bucket, key, &rec.version_id)?;
        let keep = rec.part_files();
        garbage.retain(|f| !keep.contains(f));
        let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
        t.insert((bucket, key), rec.encode().as_slice())
            .map_err(|e| self.fail(e))?;
        drop(t);
        self.queue_gc(txn, &garbage, &[])?;
        Ok(Installed {
            record: rec,
            garbage,
        })
    }

    /// Creates or replaces an object (unconditionally).
    pub fn put_object(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<Installed, MetaError> {
        self.put_object_if(bucket, key, rec, &PutCondition::Always)
    }

    /// Writes a new version of an object if `cond` holds, checked in the same
    /// transaction. In an unversioned bucket (or for the null version of a
    /// suspended one) the version it replaces is queued for GC in the same
    /// commit; otherwise that version is kept as noncurrent.
    pub fn put_object_if(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        self.write(|txn| self.install(txn, bucket, key, rec, cond))
    }

    /// Deletes an object or one of its versions.
    pub fn delete_object(
        &self,
        bucket: &str,
        key: &str,
        req: &DeleteRequest,
    ) -> Result<Deleted, MetaError> {
        self.write(|txn| {
            let b = self.bucket_in(txn, bucket)?;
            let mut out = Deleted::default();
            match &req.version_id {
                None if b.versioning == Versioning::Unversioned => {
                    if let Some(cur) = self.current_in(txn, bucket, key)? {
                        let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
                        t.remove((bucket, key)).map_err(|e| self.fail(e))?;
                        out.garbage = cur.part_files();
                        out.existed = true;
                    }
                }
                None => {
                    let vseq = self.next_vseq_in(txn, bucket, key, req.now_ms)?;
                    let marker = ObjectRecord {
                        last_modified_ms: req.now_ms,
                        version_id: match b.versioning {
                            Versioning::Enabled => version_id_for(vseq, key),
                            _ => String::new(),
                        },
                        vseq,
                        delete_marker: true,
                        ..ObjectRecord::default()
                    };
                    out.garbage = self.displace(txn, bucket, key, &marker.version_id)?;
                    self.stash(txn, bucket, key, &marker)?;
                    out.version_id = Some(marker.version_label().to_string());
                    out.delete_marker = true;
                    out.existed = true;
                }
                Some(vid) => {
                    let current = self
                        .current_in(txn, bucket, key)?
                        .filter(|c| c.version_id == *vid);
                    let removed = if let Some(cur) = current {
                        if lock_blocks_delete(&cur, req.now_ms, req.bypass_governance) {
                            return Err(MetaError::ObjectLocked);
                        }
                        let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
                        t.remove((bucket, key)).map_err(|e| self.fail(e))?;
                        Some(cur)
                    } else {
                        let old = self.unstash(txn, bucket, key, vid)?;
                        if let Some(o) = &old
                            && lock_blocks_delete(o, req.now_ms, req.bypass_governance)
                        {
                            return Err(MetaError::ObjectLocked);
                        }
                        old
                    };
                    out.version_id = Some(if vid.is_empty() {
                        "null".into()
                    } else {
                        vid.clone()
                    });
                    if let Some(r) = removed {
                        out.delete_marker = r.delete_marker;
                        out.garbage = r.part_files();
                        out.existed = true;
                        self.promote(txn, bucket, key)?;
                        // (If this transaction does not commit, the floor
                        // is only higher than needed, briefly.)
                        self.floors.removed(bucket, key, r.vseq, req.now_ms);
                    }
                }
            }
            self.queue_gc(txn, &out.garbage, &[])?;
            Ok(out)
        })
    }

    /// Looks up a version: `None` for the latest (which may be a delete
    /// marker), `Some("")` for the null version.
    pub fn get_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
            let cur = t
                .get((bucket, key))
                .map_err(|e| self.fail(e))?
                .map(|g| ObjectRecord::decode(g.value()).map_err(corrupt))
                .transpose()?;
            let v = txn.open_table(VERSIONS).map_err(|e| self.fail(e))?;
            match version_id {
                None => {
                    if cur.is_some() {
                        return Ok(cur);
                    }
                    let mut it = v.range((bucket, key, 0)..).map_err(|e| self.fail(e))?;
                    if let Some(item) = it.next() {
                        let (k, val) = item.map_err(|e| self.fail(e))?;
                        let (b, kk, _) = k.value();
                        if b == bucket && kk == key {
                            let rec = ObjectRecord::decode(val.value()).map_err(corrupt)?;
                            return Ok(rec.delete_marker.then_some(rec));
                        }
                    }
                    Ok(None)
                }
                Some(vid) => {
                    if let Some(c) = cur
                        && c.version_id == vid
                    {
                        return Ok(Some(c));
                    }
                    let ix = txn.open_table(VIDX).map_err(|e| self.fail(e))?;
                    let Some(vseq) = ix
                        .get((bucket, key, vid))
                        .map_err(|e| self.fail(e))?
                        .map(|g| g.value())
                    else {
                        return Ok(None);
                    };
                    v.get((bucket, key, !vseq))
                        .map_err(|e| self.fail(e))?
                        .map(|g| ObjectRecord::decode(g.value()).map_err(corrupt))
                        .transpose()
                }
            }
        })
    }

    /// Changes a version's metadata in place (tags, retention, legal hold).
    /// `f` may refuse. Returns the updated record.
    pub fn update_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        f: impl Fn(&mut ObjectRecord) -> Result<(), MetaError>,
    ) -> Result<ObjectRecord, MetaError> {
        self.write(|txn| {
            self.require_bucket(txn, bucket)?;
            let cur = self.current_in(txn, bucket, key)?;
            match (cur, version_id) {
                (Some(mut c), None) => {
                    f(&mut c)?;
                    let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
                    t.insert((bucket, key), c.encode().as_slice())
                        .map_err(|e| self.fail(e))?;
                    Ok(c)
                }
                (Some(mut c), Some(vid)) if c.version_id == vid => {
                    f(&mut c)?;
                    let mut t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
                    t.insert((bucket, key), c.encode().as_slice())
                        .map_err(|e| self.fail(e))?;
                    Ok(c)
                }
                (_, Some(vid)) => {
                    let mut rec = self
                        .unstash(txn, bucket, key, vid)?
                        .ok_or(MetaError::NoSuchVersion)?;
                    f(&mut rec)?;
                    self.stash(txn, bucket, key, &rec)?;
                    Ok(rec)
                }
                (None, None) => match self.newest_stashed(txn, bucket, key)? {
                    Some(m) if m.delete_marker => {
                        let mut m = m;
                        f(&mut m)?;
                        Ok(m)
                    }
                    _ => Err(MetaError::NoSuchVersion),
                },
            }
        })
    }

    /// Changes a bucket's record (versioning, configurations). `f` may refuse.
    pub fn update_bucket(
        &self,
        name: &str,
        f: impl Fn(&mut BucketRecord) -> Result<(), MetaError>,
    ) -> Result<BucketRecord, MetaError> {
        self.write(|txn| {
            let mut b = self.bucket_in(txn, name)?;
            f(&mut b)?;
            let mut t = txn.open_table(BUCKETS).map_err(|e| self.fail(e))?;
            t.insert(name, b.encode().as_slice())
                .map_err(|e| self.fail(e))?;
            Ok(b)
        })
    }

    /// Lists all versions and delete markers (`ListObjectVersions`).
    pub fn list_versions(&self, bucket: &str, q: &VersionQuery) -> Result<VersionPage, MetaError> {
        self.read(|txn| {
            let buckets = txn.open_table(BUCKETS).map_err(|e| self.fail(e))?;
            if buckets.get(bucket).map_err(|e| self.fail(e))?.is_none() {
                return Err(MetaError::NoSuchBucket);
            }
            let mut page = VersionPage::default();
            if q.max_keys == 0 {
                return Ok(page);
            }
            let delim = q.delimiter.as_deref().filter(|d| !d.is_empty());
            let objects = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
            let versions = txn.open_table(VERSIONS).map_err(|e| self.fail(e))?;
            let start = match &q.key_marker {
                Some(m) if m.as_str() > q.prefix.as_str() => m.clone(),
                _ => q.prefix.clone(),
            };
            let mut oi = objects
                .range((bucket, start.as_str())..)
                .map_err(|e| self.fail(e))?;
            let mut vi = versions
                .range((bucket, start.as_str(), 0)..)
                .map_err(|e| self.fail(e))?;
            let in_scope = |b: &str, k: &str| b == bucket && k.starts_with(q.prefix.as_str());
            let mut next_o = || -> Result<Option<(String, ObjectRecord)>, MetaError> {
                match oi.next() {
                    Some(item) => {
                        let (k, v) = item.map_err(|e| self.fail(e))?;
                        let (b, key) = k.value();
                        if !in_scope(b, key) {
                            return Ok(None);
                        }
                        Ok(Some((
                            key.to_string(),
                            ObjectRecord::decode(v.value()).map_err(corrupt)?,
                        )))
                    }
                    None => Ok(None),
                }
            };
            let mut next_v = || -> Result<Option<(String, ObjectRecord)>, MetaError> {
                match vi.next() {
                    Some(item) => {
                        let (k, v) = item.map_err(|e| self.fail(e))?;
                        let (b, key, _) = k.value();
                        if !in_scope(b, key) {
                            return Ok(None);
                        }
                        Ok(Some((
                            key.to_string(),
                            ObjectRecord::decode(v.value()).map_err(corrupt)?,
                        )))
                    }
                    None => Ok(None),
                }
            };
            let mut o = next_o()?;
            let mut v = next_v()?;
            let marker_key = q.key_marker.as_deref().unwrap_or("");
            // "null" names the null version, stored with an empty id.
            let marker_vid = q
                .version_id_marker
                .as_deref()
                .filter(|_| q.key_marker.is_some())
                .map(|m| if m == "null" { "" } else { m });
            let mut passed_marker_version = false;
            let mut last_key: Option<String> = None;
            let mut last_prefix: Option<String> = None;
            loop {
                // Merge by key; a key's current object precedes its stashed versions.
                let take_o = match (&o, &v) {
                    (Some((ok, _)), Some((vk, _))) => ok <= vk,
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => break,
                };
                let (key, rec) = if take_o {
                    let item = o.take().expect("checked");
                    o = next_o()?;
                    item
                } else {
                    let item = v.take().expect("checked");
                    v = next_v()?;
                    item
                };
                let is_latest = last_key.as_deref() != Some(key.as_str());
                last_key = Some(key.clone());
                // Skip everything up to and including the markers.
                if q.key_marker.is_some() {
                    if key.as_str() < marker_key {
                        continue;
                    }
                    if key == marker_key {
                        match marker_vid {
                            None => continue,
                            Some(mv) => {
                                if !passed_marker_version {
                                    passed_marker_version = rec.version_id == mv;
                                    continue;
                                }
                            }
                        }
                    }
                }
                if let Some(d) = delim {
                    let rest = &key[q.prefix.len()..];
                    if let Some(i) = rest.find(d) {
                        let cp = format!("{}{}", q.prefix, &rest[..i + d.len()]);
                        if last_prefix.as_deref() == Some(cp.as_str())
                            || q.key_marker.as_deref() == Some(cp.as_str())
                        {
                            continue;
                        }
                        if page.entries.len() == q.max_keys {
                            page.is_truncated = true;
                            break;
                        }
                        last_prefix = Some(cp.clone());
                        page.entries.push(VersionEntry::Prefix(cp));
                        continue;
                    }
                }
                if page.entries.len() == q.max_keys {
                    page.is_truncated = true;
                    break;
                }
                page.entries
                    .push(VersionEntry::Version(key, rec, is_latest));
            }
            Ok(page)
        })
    }

    /// Lists objects in a bucket.
    pub fn list_objects(&self, bucket: &str, q: &ListQuery) -> Result<ListPage, MetaError> {
        self.read(|txn| {
            let buckets = txn.open_table(BUCKETS).map_err(|e| self.fail(e))?;
            if buckets.get(bucket).map_err(|e| self.fail(e))?.is_none() {
                return Err(MetaError::NoSuchBucket);
            }
            let t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
            let mut page = ListPage::default();
            if q.max_keys == 0 {
                return Ok(page);
            }
            let delim = q.delimiter.as_deref().filter(|d| !d.is_empty());

            // A start-after that is itself a common prefix means "skip that whole group".
            let mut skip: Option<String> = None;
            let mut lower: Bound<String> = Bound::Included(q.prefix.clone());
            if let Some(sa) = q.start_after.as_deref()
                && sa >= q.prefix.as_str()
            {
                lower = Bound::Excluded(sa.to_string());
                if let (Some(d), Some(rest)) = (delim, sa.strip_prefix(q.prefix.as_str()))
                    && rest.ends_with(d)
                    && rest.find(d) == Some(rest.len() - d.len())
                {
                    skip = Some(sa.to_string());
                }
            }

            'seek: loop {
                let range = match &lower {
                    Bound::Included(k) => t.range((bucket, k.as_str())..),
                    Bound::Excluded(k) => t.range((
                        Bound::Excluded((bucket, k.as_str())),
                        Bound::<(&str, &str)>::Unbounded,
                    )),
                    Bound::Unbounded => t.range((bucket, "")..),
                }
                .map_err(|e| self.fail(e))?;
                for item in range {
                    let (k, v) = item.map_err(|e| self.fail(e))?;
                    let (b, key) = k.value();
                    if b != bucket || !key.starts_with(q.prefix.as_str()) {
                        break 'seek;
                    }
                    if let Some(s) = &skip
                        && key.starts_with(s.as_str())
                    {
                        // Jump past the group; keys beyond the jump point that
                        // still share the prefix are caught by this check again.
                        lower = Bound::Excluded(format!("{s}{MAX_CHAR}"));
                        continue 'seek;
                    }
                    if page.entries.len() == q.max_keys {
                        page.is_truncated = true;
                        break 'seek;
                    }
                    if let Some(d) = delim {
                        let rest = &key[q.prefix.len()..];
                        if let Some(i) = rest.find(d) {
                            let cp = format!("{}{}", q.prefix, &rest[..i + d.len()]);
                            page.entries.push(ListEntry::Prefix(cp.clone()));
                            lower = Bound::Excluded(format!("{cp}{MAX_CHAR}"));
                            skip = Some(cp);
                            continue 'seek;
                        }
                    }
                    let rec = ObjectRecord::decode(v.value()).map_err(corrupt)?;
                    page.entries.push(ListEntry::Object(key.to_string(), rec));
                }
                break;
            }
            Ok(page)
        })
    }

    /// Applies IAM changes atomically: `Some` stores, `None` removes.
    pub fn iam_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut t = txn.open_table(IAM).map_err(|e| self.fail(e))?;
            for (k, v) in changes {
                match v {
                    Some(v) => {
                        t.insert(k.as_str(), v.as_str()).map_err(|e| self.fail(e))?;
                    }
                    None => {
                        t.remove(k.as_str()).map_err(|e| self.fail(e))?;
                    }
                }
            }
            Ok(())
        })
    }

    /// Appends events to the delivery outbox (one commit). Returns how many
    /// are pending after the append.
    pub fn events_enqueue(&self, events: &[String]) -> Result<u64, MetaError> {
        self.write(|txn| {
            let mut t = txn.open_table(EVENTS).map_err(|e| self.fail(e))?;
            let first = t
                .last()
                .map_err(|e| self.fail(e))?
                .map_or(0, |(k, _)| k.value() + 1);
            for (id, e) in (first..).zip(events) {
                t.insert(id, e.as_str()).map_err(|e| self.fail(e))?;
            }
            t.len().map_err(|e| self.fail(e))
        })
    }

    /// Up to `limit` oldest pending events.
    pub fn events_pending(&self, limit: usize) -> Result<Vec<(u64, String)>, MetaError> {
        self.events_pending_after(None, limit)
    }

    /// Like [`Self::events_pending`], starting after event id `after`.
    pub fn events_pending_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, String)>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(EVENTS).map_err(|e| self.fail(e))?;
            let mut out = Vec::new();
            let from = after.map_or(0, |a| a.saturating_add(1));
            if after == Some(u64::MAX) {
                return Ok(out);
            }
            for item in t.range(from..).map_err(|e| self.fail(e))?.take(limit) {
                let (k, v) = item.map_err(|e| self.fail(e))?;
                out.push((k.value(), v.value().to_string()));
            }
            Ok(out)
        })
    }

    /// Removes delivered events.
    pub fn events_done(&self, ids: &[u64]) -> Result<(), MetaError> {
        if ids.is_empty() {
            return Ok(());
        }
        self.write(|txn| {
            let mut t = txn.open_table(EVENTS).map_err(|e| self.fail(e))?;
            for id in ids {
                t.remove(*id).map_err(|e| self.fail(e))?;
            }
            Ok(())
        })
    }

    /// A system setting.
    pub fn sys_get(&self, name: &str) -> Result<Option<String>, MetaError> {
        self.read(|txn| {
            let t = match txn.open_table(SYS) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(self.fail(e)),
            };
            Ok(t.get(name)
                .map_err(|e| self.fail(e))?
                .map(|g| g.value().to_string()))
        })
    }

    /// Up to `limit` system settings named `prefix...`, after `after`.
    pub fn sys_scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>, MetaError> {
        self.read(|txn| {
            let t = match txn.open_table(SYS) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
                Err(e) => return Err(self.fail(e)),
            };
            let start = after.unwrap_or(prefix);
            let mut out = Vec::new();
            for item in t.range(start..).map_err(|e| self.fail(e))? {
                let (k, v) = item.map_err(|e| self.fail(e))?;
                let k = k.value();
                if Some(k) == after {
                    continue;
                }
                if !k.starts_with(prefix) || out.len() >= limit {
                    break;
                }
                out.push((k.to_string(), v.value().to_string()));
            }
            Ok(out)
        })
    }

    /// Sets (or with `None` removes) a system setting.
    pub fn sys_set(&self, name: &str, value: Option<&str>) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut t = txn.open_table(SYS).map_err(|e| self.fail(e))?;
            match value {
                Some(v) => {
                    t.insert(name, v).map_err(|e| self.fail(e))?;
                }
                None => {
                    t.remove(name).map_err(|e| self.fail(e))?;
                }
            }
            Ok(())
        })
    }

    /// Sets (`Some`) or removes (`None`) settings in one transaction.
    pub fn sys_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut t = txn.open_table(SYS).map_err(|e| self.fail(e))?;
            for (n, v) in changes {
                match v {
                    Some(v) => {
                        t.insert(n.as_str(), v.as_str()).map_err(|e| self.fail(e))?;
                    }
                    None => {
                        t.remove(n.as_str()).map_err(|e| self.fail(e))?;
                    }
                }
            }
            Ok(())
        })
    }

    /// Removes settings in one transaction.
    pub fn sys_remove(&self, names: &[String]) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut t = txn.open_table(SYS).map_err(|e| self.fail(e))?;
            for n in names {
                t.remove(n.as_str()).map_err(|e| self.fail(e))?;
            }
            Ok(())
        })
    }

    /// All IAM records.
    pub fn iam_all(&self) -> Result<Vec<(String, String)>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(IAM).map_err(|e| self.fail(e))?;
            let mut out = Vec::new();
            for item in t.iter().map_err(|e| self.fail(e))? {
                let (k, v) = item.map_err(|e| self.fail(e))?;
                out.push((k.value().to_string(), v.value().to_string()));
            }
            Ok(out)
        })
    }

    /// Data files queued for deletion.
    pub fn gc_pending(&self) -> Result<Vec<String>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(GC).map_err(|e| self.fail(e))?;
            let mut out = Vec::new();
            for item in t.iter().map_err(|e| self.fail(e))? {
                out.push(item.map_err(|e| self.fail(e))?.0.value().to_string());
            }
            Ok(out)
        })
    }

    /// Removes files from the GC queue (after they were deleted).
    pub fn gc_done(&self, files: &[String]) -> Result<(), MetaError> {
        if files.is_empty() {
            return Ok(());
        }
        self.write(|txn| {
            let mut t = txn.open_table(GC).map_err(|e| self.fail(e))?;
            for f in files {
                t.remove(f.as_str()).map_err(|e| self.fail(e))?;
            }
            Ok(())
        })
    }

    /// Every data file referenced by an object (for the startup orphan scan).
    pub fn referenced_files(&self) -> Result<BTreeSet<String>, MetaError> {
        self.read(|txn| {
            let mut out = BTreeSet::new();
            let t = txn.open_table(OBJECTS).map_err(|e| self.fail(e))?;
            for item in t.iter().map_err(|e| self.fail(e))? {
                let (_, v) = item.map_err(|e| self.fail(e))?;
                out.extend(
                    ObjectRecord::decode(v.value())
                        .map_err(corrupt)?
                        .part_files(),
                );
            }
            let v = txn.open_table(VERSIONS).map_err(|e| self.fail(e))?;
            for item in v.iter().map_err(|e| self.fail(e))? {
                let (_, val) = item.map_err(|e| self.fail(e))?;
                out.extend(
                    ObjectRecord::decode(val.value())
                        .map_err(corrupt)?
                        .part_files(),
                );
            }
            let u = txn.open_table(UPLOADS).map_err(|e| self.fail(e))?;
            for item in u.iter().map_err(|e| self.fail(e))? {
                let (_, v) = item.map_err(|e| self.fail(e))?;
                out.extend(
                    UploadRecord::decode(v.value())
                        .map_err(corrupt)?
                        .parts
                        .iter()
                        .map(ErasurePart::file_name),
                );
            }
            Ok(out)
        })
    }

    // --- multipart uploads ---------------------------------------------------

    fn load_upload(&self, txn: &WriteTransaction, id: &str) -> Result<UploadRecord, MetaError> {
        let t = txn.open_table(UPLOADS).map_err(|e| self.fail(e))?;
        let v = t
            .get(id)
            .map_err(|e| self.fail(e))?
            .ok_or(MetaError::NoSuchUpload)?;
        UploadRecord::decode(v.value()).map_err(corrupt)
    }

    /// Starts an upload.
    pub fn create_upload(&self, id: &str, rec: &UploadRecord) -> Result<(), MetaError> {
        self.write(|txn| {
            self.require_bucket(txn, &rec.bucket)?;
            let mut t = txn.open_table(UPLOADS).map_err(|e| self.fail(e))?;
            t.insert(id, rec.encode().as_slice())
                .map_err(|e| self.fail(e))?;
            Ok(())
        })
    }

    /// Looks up an upload.
    pub fn get_upload(&self, id: &str) -> Result<Option<UploadRecord>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(UPLOADS).map_err(|e| self.fail(e))?;
            let v = t.get(id).map_err(|e| self.fail(e))?;
            v.map(|g| UploadRecord::decode(g.value()).map_err(corrupt))
                .transpose()
        })
    }

    /// Records an uploaded part, replacing (and queueing for GC) any earlier
    /// part with the same number.
    pub fn put_upload_part(&self, id: &str, part: &ErasurePart) -> Result<(), MetaError> {
        self.write(|txn| {
            let mut up = self.load_upload(txn, id)?;
            let replaced: Vec<String> = up
                .parts
                .iter()
                .filter(|p| p.number == part.number)
                .map(ErasurePart::file_name)
                .collect();
            up.parts.retain(|p| p.number != part.number);
            up.parts.push(part.clone());
            up.parts.sort_by_key(|p| p.number);
            let mut t = txn.open_table(UPLOADS).map_err(|e| self.fail(e))?;
            t.insert(id, up.encode().as_slice())
                .map_err(|e| self.fail(e))?;
            drop(t);
            self.queue_gc(txn, &replaced, &[part.file_name()])
        })
    }

    /// Abandons an upload, queueing all its parts for GC.
    pub fn abort_upload(&self, id: &str) -> Result<UploadRecord, MetaError> {
        self.write(|txn| {
            let up = self.load_upload(txn, id)?;
            txn.open_table(UPLOADS)
                .map_err(|e| self.fail(e))?
                .remove(id)
                .map_err(|e| self.fail(e))?;
            let files: Vec<String> = up.parts.iter().map(ErasurePart::file_name).collect();
            self.queue_gc(txn, &files, &[])?;
            Ok(up)
        })
    }

    /// Completes an upload in one commit: installs `rec` (whose parts are a
    /// subset of the upload's) as the new version, removes the upload, and
    /// queues unused parts (and any replaced version's parts) for GC.
    pub fn complete_upload(
        &self,
        id: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        self.write(|txn| {
            let up = self.load_upload(txn, id)?;
            let installed = self.install(txn, &up.bucket, &up.key, rec, cond)?;
            txn.open_table(UPLOADS)
                .map_err(|e| self.fail(e))?
                .remove(id)
                .map_err(|e| self.fail(e))?;
            let used = rec.part_files();
            let unused: Vec<String> = up.parts.iter().map(ErasurePart::file_name).collect();
            self.queue_gc(txn, &unused, &used)?;
            Ok(installed)
        })
    }

    /// All uploads in a bucket, by upload id.
    pub fn list_uploads(&self, bucket: &str) -> Result<Vec<(String, UploadRecord)>, MetaError> {
        self.read(|txn| {
            let t = txn.open_table(UPLOADS).map_err(|e| self.fail(e))?;
            let mut out = Vec::new();
            for item in t.iter().map_err(|e| self.fail(e))? {
                let (k, v) = item.map_err(|e| self.fail(e))?;
                let up = UploadRecord::decode(v.value()).map_err(corrupt)?;
                if up.bucket == bucket {
                    out.push((k.value().to_string(), up));
                }
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Storage;
    use fs_sim::{FaultConfig, SimDisk, SimRng};

    fn obj(data: &str) -> ObjectRecord {
        ObjectRecord {
            size: data.len() as u64,
            etag: "e".into(),
            crc32c: 0,
            last_modified_ms: 0,
            content_type: String::new(),
            headers: vec![],
            user_meta: vec![],
            storage: Storage::Inline(data.as_bytes().to_vec()),
            ..ObjectRecord::default()
        }
    }

    fn store() -> MetaStore {
        let disk = SimDisk::new(SimRng::new(1), FaultConfig::CRASH_ONLY);
        MetaStore::open(&disk, "meta").expect("open")
    }

    fn names(p: &ListPage) -> Vec<&str> {
        p.entries.iter().map(ListEntry::name).collect()
    }

    #[test]
    fn bucket_lifecycle() {
        let s = store();
        let b = BucketRecord {
            created_ms: 1,
            location: String::new(),
            ..BucketRecord::default()
        };
        s.create_bucket("b", &b).expect("create");
        assert_eq!(s.create_bucket("b", &b), Err(MetaError::BucketExists));
        s.put_object("b", "k", &obj("v")).expect("put");
        assert_eq!(s.delete_bucket("b"), Err(MetaError::BucketNotEmpty));
        s.delete_object("b", "k", &DeleteRequest::default())
            .expect("delete");
        s.delete_bucket("b").expect("delete bucket");
        assert_eq!(s.delete_bucket("b"), Err(MetaError::NoSuchBucket));
        assert_eq!(
            s.put_object("b", "k", &obj("v")),
            Err(MetaError::NoSuchBucket)
        );
    }

    #[test]
    fn bucket_emptiness_ignores_neighbours() {
        let s = store();
        let b = BucketRecord {
            created_ms: 1,
            location: String::new(),
            ..BucketRecord::default()
        };
        s.create_bucket("a", &b).expect("create");
        s.create_bucket("ab", &b).expect("create");
        s.put_object("ab", "k", &obj("v")).expect("put");
        s.delete_bucket("a")
            .expect("a is empty even though ab is not");
    }

    #[test]
    fn listing() {
        let s = store();
        s.create_bucket(
            "b",
            &BucketRecord {
                created_ms: 1,
                location: String::new(),
                ..BucketRecord::default()
            },
        )
        .expect("create");
        for k in ["a/1", "a/2", "a/sub/3", "b/1", "c", "d/x/y"] {
            s.put_object("b", k, &obj(k)).expect("put");
        }
        let q = |prefix: &str, delim: Option<&str>, after: Option<&str>, max| ListQuery {
            prefix: prefix.into(),
            delimiter: delim.map(Into::into),
            start_after: after.map(Into::into),
            max_keys: max,
        };
        let all = s.list_objects("b", &q("", None, None, 100)).expect("list");
        assert_eq!(names(&all), ["a/1", "a/2", "a/sub/3", "b/1", "c", "d/x/y"]);
        let p = s
            .list_objects("b", &q("", Some("/"), None, 100))
            .expect("list");
        assert_eq!(names(&p), ["a/", "b/", "c", "d/"]);
        let p = s
            .list_objects("b", &q("a/", Some("/"), None, 100))
            .expect("list");
        assert_eq!(names(&p), ["a/1", "a/2", "a/sub/"]);
        // Pagination over common prefixes.
        let p1 = s
            .list_objects("b", &q("", Some("/"), None, 2))
            .expect("list");
        assert_eq!((names(&p1), p1.is_truncated), (vec!["a/", "b/"], true));
        let p2 = s
            .list_objects("b", &q("", Some("/"), Some("b/"), 2))
            .expect("list");
        assert_eq!((names(&p2), p2.is_truncated), (vec!["c", "d/"], false));
        let p = s
            .list_objects("b", &q("", None, Some("a/sub/3"), 2))
            .expect("list");
        assert_eq!((names(&p), p.is_truncated), (vec!["b/1", "c"], true));
        let p = s.list_objects("b", &q("", None, None, 6)).expect("list");
        assert!(!p.is_truncated, "exactly max_keys entries is not truncated");
        let p = s
            .list_objects("b", &q("zzz", None, None, 10))
            .expect("list");
        assert!(p.entries.is_empty());
        let p = s
            .list_objects("b", &q("", Some("/"), None, 0))
            .expect("list");
        assert!(p.entries.is_empty() && !p.is_truncated);
    }

    #[test]
    fn conditional_puts() {
        let s = store();
        s.create_bucket(
            "b",
            &BucketRecord {
                created_ms: 1,
                location: String::new(),
                ..BucketRecord::default()
            },
        )
        .expect("create");
        s.put_object_if("b", "k", &obj("1"), &PutCondition::IfAbsent)
            .expect("absent");
        assert_eq!(
            s.put_object_if("b", "k", &obj("2"), &PutCondition::IfAbsent),
            Err(MetaError::PreconditionFailed)
        );
        let bad = PutCondition::IfEtag("nope".into());
        assert_eq!(
            s.put_object_if("b", "k", &obj("2"), &bad),
            Err(MetaError::PreconditionFailed)
        );
        s.put_object_if("b", "k", &obj("2"), &PutCondition::IfEtag("e".into()))
            .expect("etag matches");
        assert_eq!(
            s.get_object("b", "k").expect("get").map(|r| r.storage),
            Some(obj("2").storage)
        );
    }

    #[test]
    fn replaced_files_are_queued_for_gc() {
        let s = store();
        s.create_bucket(
            "b",
            &BucketRecord {
                created_ms: 1,
                location: String::new(),
                ..BucketRecord::default()
            },
        )
        .expect("create");
        let part = |id: u8| ErasurePart {
            number: 1,
            id: [id; 16],
            size: 10,
            etag: "e".into(),
            crc32c: 0,
            checksum: None,
        };
        let with = |id: u8| {
            let mut o = obj("");
            o.size = 10;
            o.storage = crate::record::Storage::Erasure(crate::record::ErasureInfo {
                k: 1,
                m: 0,
                block_size: 16,
                distribution: vec![0],
                parts: vec![part(id)],
            });
            o
        };
        let (n1, n2) = (part(1).file_name(), part(2).file_name());
        s.put_object("b", "k", &with(1)).expect("put");
        assert_eq!(
            s.referenced_files()
                .expect("refs")
                .into_iter()
                .collect::<Vec<_>>(),
            std::slice::from_ref(&n1)
        );
        s.put_object("b", "k", &with(2)).expect("put");
        assert_eq!(s.gc_pending().expect("gc"), std::slice::from_ref(&n1));
        s.delete_object("b", "k", &DeleteRequest::default())
            .expect("delete");
        assert_eq!(s.gc_pending().expect("gc"), [n1.clone(), n2.clone()]);
        s.gc_done(&[n1, n2]).expect("gc done");
        assert!(s.gc_pending().expect("gc").is_empty());
        assert!(s.referenced_files().expect("refs").is_empty());
    }

    #[test]
    fn multipart_lifecycle() {
        let s = store();
        s.create_bucket("b", &BucketRecord::default())
            .expect("create");
        let part = |n: u32, id: u8| ErasurePart {
            number: n,
            id: [id; 16],
            size: 5,
            etag: format!("e{n}"),
            crc32c: 0,
            checksum: None,
        };
        let up = UploadRecord {
            checksum_algorithm: String::new(),
            checksum_type: String::new(),
            tags: vec![],
            sys: vec![],
            bucket: "b".into(),
            key: "k".into(),
            initiated_ms: 0,
            content_type: String::new(),
            headers: vec![],
            user_meta: vec![],
            k: 1,
            m: 0,
            block_size: 16,
            distribution: vec![0],
            parts: vec![],
        };
        s.create_upload("u1", &up).expect("create upload");
        s.put_upload_part("u1", &part(1, 1)).expect("part 1");
        s.put_upload_part("u1", &part(2, 2)).expect("part 2");
        s.put_upload_part("u1", &part(1, 3)).expect("part 1 again");
        assert_eq!(
            s.gc_pending().expect("gc"),
            [part(1, 1).file_name()],
            "replaced part is garbage"
        );
        assert_eq!(s.referenced_files().expect("refs").len(), 2);
        let mut rec = obj("");
        rec.size = 5;
        rec.storage = crate::record::Storage::Erasure(crate::record::ErasureInfo {
            k: 1,
            m: 0,
            block_size: 16,
            distribution: vec![0],
            parts: vec![part(1, 3)],
        });
        s.complete_upload("u1", &rec, &PutCondition::Always)
            .expect("complete");
        assert_eq!(s.get_upload("u1").expect("get"), None);
        let gc = s.gc_pending().expect("gc");
        assert!(
            gc.contains(&part(2, 2).file_name()),
            "unused part 2 is garbage: {gc:?}"
        );
        assert!(!gc.contains(&part(1, 3).file_name()), "used part is kept");
        assert_eq!(
            s.complete_upload("u1", &rec, &PutCondition::Always),
            Err(MetaError::NoSuchUpload)
        );
        assert_eq!(s.abort_upload("nope"), Err(MetaError::NoSuchUpload));
    }

    fn data(r: &ObjectRecord) -> &[u8] {
        match &r.storage {
            Storage::Inline(d) => d,
            Storage::Erasure(_) => &[],
        }
    }

    fn versions(s: &MetaStore, prefix: &str) -> Vec<(String, String, bool, bool)> {
        let page = s
            .list_versions(
                "b",
                &VersionQuery {
                    prefix: prefix.into(),
                    max_keys: 1000,
                    ..VersionQuery::default()
                },
            )
            .expect("list versions");
        page.entries
            .into_iter()
            .filter_map(|e| match e {
                VersionEntry::Version(k, r, latest) => Some((
                    k,
                    String::from_utf8_lossy(data(&r)).into_owned(),
                    r.delete_marker,
                    latest,
                )),
                VersionEntry::Prefix(_) => None,
            })
            .collect()
    }

    #[test]
    fn versioning_keeps_history_and_markers() {
        let s = store();
        s.create_bucket("b", &BucketRecord::default())
            .expect("create");
        let null = s.put_object("b", "k", &obj("v0")).expect("put").record;
        assert_eq!(null.version_label(), "null");
        s.update_bucket("b", |b| {
            b.versioning = Versioning::Enabled;
            Ok(())
        })
        .expect("enable");
        let v1 = s.put_object("b", "k", &obj("v1")).expect("put").record;
        let v2 = s.put_object("b", "k", &obj("v2")).expect("put").record;
        assert_ne!(v1.version_id, v2.version_id);
        assert_eq!(v1.version_id.len(), 32);
        assert_eq!(
            versions(&s, ""),
            [
                ("k".into(), "v2".into(), false, true),
                ("k".into(), "v1".into(), false, false),
                ("k".into(), "v0".into(), false, false),
            ]
        );
        // A delete adds a marker; the object disappears from plain listings.
        let d = s
            .delete_object("b", "k", &DeleteRequest::default())
            .expect("delete");
        assert!(d.delete_marker && d.garbage.is_empty());
        assert_eq!(s.get_object("b", "k").expect("get"), None);
        assert!(
            s.get_version("b", "k", None)
                .expect("latest")
                .expect("marker")
                .delete_marker
        );
        assert_eq!(
            data(
                &s.get_version("b", "k", Some(&v1.version_id))
                    .expect("get")
                    .expect("v1")
            ),
            b"v1"
        );
        assert_eq!(s.delete_bucket("b"), Err(MetaError::BucketNotEmpty));
        // Removing the marker restores v2 as current.
        let marker = d.version_id.expect("marker id");
        s.delete_object(
            "b",
            "k",
            &DeleteRequest {
                version_id: Some(marker),
                ..DeleteRequest::default()
            },
        )
        .expect("remove marker");
        assert_eq!(
            data(&s.get_object("b", "k").expect("get").expect("v2")),
            b"v2"
        );
        // Removing the current version promotes the previous one.
        let gone = s
            .delete_object(
                "b",
                "k",
                &DeleteRequest {
                    version_id: Some(v2.version_id.clone()),
                    ..DeleteRequest::default()
                },
            )
            .expect("remove v2");
        assert!(gone.existed);
        assert_eq!(
            data(&s.get_object("b", "k").expect("get").expect("v1")),
            b"v1"
        );
        // Suspended: new writes replace the null version only.
        s.update_bucket("b", |b| {
            b.versioning = Versioning::Suspended;
            Ok(())
        })
        .expect("suspend");
        s.put_object("b", "k", &obj("n1")).expect("put");
        s.put_object("b", "k", &obj("n2")).expect("put");
        assert_eq!(
            versions(&s, ""),
            [
                ("k".into(), "n2".into(), false, true),
                ("k".into(), "v1".into(), false, false),
            ]
        );
        for v in [None, Some("".to_string()), Some(v1.version_id.clone())] {
            let req = DeleteRequest {
                version_id: v,
                ..DeleteRequest::default()
            };
            s.delete_object("b", "k", &req).expect("delete");
        }
        // Left: only the null delete marker from the first delete... removed by Some("").
        assert!(versions(&s, "").is_empty(), "{:?}", versions(&s, ""));
        s.delete_bucket("b").expect("now empty");
    }

    #[test]
    fn object_lock_blocks_version_removal() {
        let s = store();
        s.create_bucket(
            "b",
            &BucketRecord {
                versioning: Versioning::Enabled,
                object_lock: true,
                ..BucketRecord::default()
            },
        )
        .expect("create");
        let mut o = obj("x");
        o.set_sys("lock-mode", Some("GOVERNANCE".into()));
        o.set_sys("lock-until", Some("1000".into()));
        let v = s.put_object("b", "k", &o).expect("put").record;
        let req = |now_ms, bypass_governance| DeleteRequest {
            version_id: Some(v.version_id.clone()),
            now_ms,
            bypass_governance,
        };
        assert_eq!(
            s.delete_object("b", "k", &req(10, false)),
            Err(MetaError::ObjectLocked)
        );
        assert!(
            s.delete_object("b", "k", &DeleteRequest::default()).is_ok(),
            "markers are allowed"
        );
        assert!(
            s.delete_object("b", "k", &req(10, true))
                .expect("bypass")
                .existed
        );
    }

    /// A crash or fsync error at any point while a store is being created
    /// leaves a disk on which the store can still be opened (created anew
    /// or recovered), and later found intact after power loss. Creating the
    /// file in place left, for crashes before redb's first header was
    /// durable, a file that was "not a redb database" forever.
    #[test]
    fn crash_or_fsync_error_during_creation_is_recoverable() {
        let bucket = BucketRecord {
            created_ms: 1,
            ..BucketRecord::default()
        };
        let mut faulted = 0;
        for n in 1..=60u64 {
            for (fsync_error, faults) in [
                (false, FaultConfig::CRASH_ONLY),
                (
                    false,
                    FaultConfig {
                        sector_persist: 0.0,
                        ns_persist: 1.0,
                        ..FaultConfig::CRASH_ONLY
                    },
                ),
                (true, FaultConfig::CRASH_ONLY),
            ] {
                let ctx = format!("n {n} fsync_error {fsync_error} {faults:?}");
                let disk = SimDisk::new(SimRng::new(n), faults);
                if fsync_error {
                    disk.schedule_fsync_error(n);
                } else {
                    disk.schedule_crash_after(n);
                }
                let s = match MetaStore::open(&disk, "meta") {
                    Ok(s) => s,
                    Err(_) => {
                        faulted += 1;
                        disk.crash_now();
                        disk.power_cycle();
                        MetaStore::open(&disk, "meta")
                            .unwrap_or_else(|e| panic!("{ctx}: reopen: {e}"))
                    }
                };
                // The scheduled fault may land here instead, after creation.
                let acked = s.create_bucket("b", &bucket).is_ok();
                disk.crash_now();
                drop(s);
                disk.power_cycle();
                let s = MetaStore::open_existing(&disk, "meta")
                    .unwrap_or_else(|e| panic!("{ctx}: after power loss: {e}"));
                if acked {
                    assert!(
                        s.get_bucket("b").expect("get").is_some(),
                        "{ctx}: acknowledged bucket lost"
                    );
                }
            }
        }
        assert!(faulted > 0, "no fault hit creation");
    }

    #[test]
    fn survives_power_cycles() {
        let disk = SimDisk::new(
            SimRng::new(9),
            FaultConfig {
                sector_persist: 0.0,
                ..FaultConfig::CRASH_ONLY
            },
        );
        {
            let s = MetaStore::open(&disk, "meta").expect("open");
            s.create_bucket(
                "b",
                &BucketRecord {
                    created_ms: 1,
                    location: String::new(),
                    ..BucketRecord::default()
                },
            )
            .expect("create");
            s.put_object("b", "k", &obj("durable")).expect("put");
        }
        disk.power_cycle();
        let s = MetaStore::open(&disk, "meta").expect("reopen");
        assert_eq!(
            s.get_object("b", "k").expect("get").map(|r| r.storage),
            Some(obj("durable").storage)
        );
    }
}
