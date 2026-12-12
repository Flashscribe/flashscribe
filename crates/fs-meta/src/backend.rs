//! redb `StorageBackend` over a [`fs_core_io::Disk`] file.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fs_core_io::{Disk, DiskFile, block_on};

/// A redb storage backend backed by one file on a [`Disk`].
///
/// redb's backend API is synchronous. The disk seam is async but every
/// implementation (`StdDisk`, `SimDisk`) completes on first poll, so each
/// call is driven with [`block_on`]. Do **not** wrap the disk in anything
/// that yields (such as `fs_sim::exec::YieldingDisk`).
///
/// The backend is **fail-stop**: after any I/O error, every later call fails
/// without touching the disk. Once an fsync has failed, earlier writes may be
/// silently lost (Linux "fsyncgate"). redb must then not write anything more,
/// in particular not the "clean shutdown" header it writes when dropped, which
/// would vouch for pages that never reached the disk. The database has to be
/// reopened, which runs redb's crash recovery from what is actually durable.
#[derive(Debug)]
pub struct DiskBackend<F> {
    file: F,
    /// Set by the first I/O error; shared, so the owner can tell after
    /// closing the database whether anything failed (even while closing).
    failed: Arc<AtomicBool>,
}

impl<F: DiskFile + std::fmt::Debug + 'static> DiskBackend<F> {
    /// Opens `name` on `disk`, creating it (and making the creation durable) if needed.
    pub fn open<D: Disk<File = F>>(disk: &D, name: &str) -> io::Result<Self> {
        Self::open_with(disk, name, true)
    }

    /// Opens `name` on `disk`; creates it only if `create`.
    ///
    /// Creating in place is not crash-safe: if power is lost (or an fsync
    /// fails) before redb's first header is durable, the file exists but is
    /// not a redb database and can never be opened. Create stores with
    /// [`create_atomically`] instead.
    pub fn open_with<D: Disk<File = F>>(disk: &D, name: &str, create: bool) -> io::Result<Self> {
        block_on(async {
            let file = if disk.list().await?.iter().any(|n| n == name) {
                disk.open(name).await?
            } else if !create {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{name} does not exist"),
                ));
            } else {
                let f = disk.create(name).await?;
                disk.sync_dir().await?;
                f
            };
            Ok(Self {
                file,
                failed: Arc::default(),
            })
        })
    }

    /// Rewrites the whole file with what it reads back, and fsyncs it.
    ///
    /// After an fsync error, Linux keeps the pages that failed to sync in
    /// the page cache, marked clean: reads return them, but they are not on
    /// the drive, and no later fsync will write them. That outlives the
    /// process that saw the error; only a reboot (or eviction) drops them.
    /// A process restarted in between would open a file whose contents
    /// differ from what is durable, and redb could then durably commit a
    /// tree that refers to such pages, which a power loss turns into a
    /// corrupt database. Rewriting the file makes the pages dirty again, so
    /// the fsync makes durable exactly what redb is about to read.
    ///
    /// What reads back is always a state redb's crash recovery handles: the
    /// durable state plus some of the writes made after the last successful
    /// fsync (the backend is fail-stop, so nothing was written after a
    /// failed one). A crash during the rewrite leaves a mix of the two,
    /// which is such a state too. Cost: one full write and fsync per open.
    pub fn make_durable_as_read(&self) -> io::Result<()> {
        const CHUNK: u64 = 1 << 20;
        let len = self.guard(self.file.len())?;
        if len == 0 {
            return Ok(());
        }
        // The length may be what failed to sync, too (a shrink, or an
        // extension whose tail is all zeros).
        self.guard(self.file.truncate(len))?;
        let mut off = 0;
        while off < len {
            let n = (len - off).min(CHUNK) as usize;
            let chunk = self.guard(fs_core_io::disk::read_exact_at(&self.file, off, n))?;
            self.guard(self.file.write_at(off, &chunk))?;
            off += n as u64;
        }
        self.guard(self.file.sync())
    }

    /// The flag set by this backend's first I/O error. A file whose fsync
    /// failed must not be reopened before a restart: what it shows is not
    /// what is durable (Linux keeps the failed pages cached as if written).
    pub fn failed_flag(&self) -> Arc<AtomicBool> {
        self.failed.clone()
    }

    fn guard<T>(&self, op: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
        if self.failed.load(Ordering::SeqCst) {
            return Err(io::Error::other(
                "metadata backend stopped after an earlier I/O error",
            ));
        }
        let r = block_on(op);
        if r.is_err() {
            self.failed.store(true, Ordering::SeqCst);
        }
        r
    }
}

impl<F: DiskFile + std::fmt::Debug + 'static> redb::StorageBackend for DiskBackend<F> {
    fn len(&self) -> Result<u64, redb::BackendError> {
        self.guard(self.file.len()).map_err(redb::BackendError::Io)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), redb::BackendError> {
        let data = self.guard(fs_core_io::disk::read_exact_at(
            &self.file,
            offset,
            out.len(),
        ))?;
        out.copy_from_slice(&data);
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), redb::BackendError> {
        self.guard(self.file.truncate(len))
            .map_err(redb::BackendError::Io)
    }

    fn sync_data(&self) -> Result<(), redb::BackendError> {
        self.guard(self.file.sync()).map_err(redb::BackendError::Io)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), redb::BackendError> {
        self.guard(self.file.write_at(offset, data))
            .map_err(redb::BackendError::Io)
    }
}

fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_else(|| "unknown panic".into())
}

/// Opens the redb database in file `name` (creating the file only if
/// `create`), verifying every committed page. A panic inside redb is
/// returned as an error.
///
/// An existing file is first made durable *as it reads back* (see
/// [`DiskBackend::make_durable_as_read`]), so redb never builds on pages
/// that only the page cache holds.
pub fn open_db<D>(disk: &D, name: &str, create: bool) -> Result<redb::Database, String>
where
    D: Disk,
    D::File: DiskFile + std::fmt::Debug + 'static,
{
    open_db_with_cache(disk, name, create, None)
}

/// [`open_db`] with redb's page cache limited to `cache_bytes` (redb's
/// default when `None`).
pub fn open_db_with_cache<D>(
    disk: &D,
    name: &str,
    create: bool,
    cache_bytes: Option<usize>,
) -> Result<redb::Database, String>
where
    D: Disk,
    D::File: DiskFile + std::fmt::Debug + 'static,
{
    open_db_flagged(disk, name, create, cache_bytes).map(|(db, _)| db)
}

/// [`open_db_with_cache`], also returning the backend's I/O failure flag
/// (see [`DiskBackend::failed_flag`]).
pub fn open_db_flagged<D>(
    disk: &D,
    name: &str,
    create: bool,
    cache_bytes: Option<usize>,
) -> Result<(redb::Database, Arc<AtomicBool>), String>
where
    D: Disk,
    D::File: DiskFile + std::fmt::Debug + 'static,
{
    let backend = DiskBackend::open_with(disk, name, create).map_err(|e| e.to_string())?;
    let failed = backend.failed_flag();
    backend.make_durable_as_read().map_err(|e| e.to_string())?;
    catch_unwind(AssertUnwindSafe(|| {
        let mut b = redb::Builder::new();
        if let Some(n) = cache_bytes {
            b.set_cache_size(n);
        }
        b.set_check_integrity_on_open(true)
            .create_with_backend(backend)
    }))
    .map_err(|p| format!("redb panicked while opening: {}", panic_message(&*p)))?
    .map(|db| (db, failed))
    .map_err(|e| e.to_string())
}

/// Closes `db`, returning any error instead of ignoring it as dropping does.
///
/// Closing writes and fsyncs (redb persists its allocator state). If that
/// fsync fails, the file's contents as *read back* include pages that are
/// not durable: Linux keeps them in the page cache, marked clean, after an
/// fsync error. Opening the file again in the same process (or in another
/// process before the cache is dropped) would trust those pages, and redb
/// could commit, durably, a tree that refers to them, which a power loss
/// then turns into "Primary is corrupted despite 2-phase commit". So a file
/// whose close failed must not be reopened in place.
pub fn close_db(db: redb::Database) -> Result<(), String> {
    catch_unwind(AssertUnwindSafe(|| db.close()))
        .map_err(|p| format!("redb panicked while closing: {}", panic_message(&*p)))?
        .map_err(|e| e.to_string())
}

/// Creates redb database `name` on `disk` atomically, unless it exists.
///
/// The database is built under the temporary name `{name}.new`, set up by
/// `init`, closed (all of it durable) and only then renamed into place. A
/// crash or I/O error at any point leaves either no `name` at all (and a
/// leftover temporary that the next attempt replaces) or a complete,
/// durable database. Creating in place could leave a `name` that is not a
/// redb database, which a single-replica store could never recover from.
pub fn create_atomically<D>(
    disk: &D,
    name: &str,
    init: impl FnOnce(&redb::Database) -> Result<(), String>,
) -> Result<(), String>
where
    D: Disk,
    D::File: DiskFile + std::fmt::Debug + 'static,
{
    let names = block_on(disk.list()).map_err(|e| e.to_string())?;
    if names.iter().any(|n| n == name) {
        return Ok(());
    }
    let tmp = format!("{name}.new");
    if names.contains(&tmp) {
        block_on(disk.remove(&tmp)).map_err(|e| e.to_string())?;
    }
    let db = open_db(disk, &tmp, true)?;
    let ready = init(&db);
    // Checked, not dropped: see `close_db`. On failure the temporary is
    // never renamed, so the unsynced contents are never trusted.
    let closed = close_db(db);
    ready?;
    closed?;
    block_on(async {
        disk.rename(&tmp, name).await?;
        disk.sync_dir().await
    })
    .map_err(|e| e.to_string())
}
