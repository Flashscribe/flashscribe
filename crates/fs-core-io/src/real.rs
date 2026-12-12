//! Production implementations backed by the operating system.
//!
//! The disk operations are synchronous system calls wrapped in `async fn`.
//! Every call goes through [`run_blocking`], which a host can route to its
//! executor's blocking facility via [`set_blocking_hook`]. The server installs
//! `tokio::task::block_in_place`, so a slow disk never starves the other
//! requests on the same runtime worker.
//!
//! `block_in_place` still blocks the calling task, so the shard calls of one
//! request would run one after another. The slow ones (fsyncs) can instead
//! be handed to a host thread pool via [`set_offload_hook`] (the server
//! installs `tokio::task::spawn_blocking`): they then return a future that
//! completes when the call does, and syncs on different drives overlap.

use std::collections::hash_map::RandomState;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::{Clock, Disk, DiskFile, Entropy, validate_name};

type BlockingHook = fn(&mut dyn FnMut());

static BLOCKING_HOOK: OnceLock<BlockingHook> = OnceLock::new();

/// Installs the function every blocking disk call runs inside (once per process).
pub fn set_blocking_hook(hook: BlockingHook) {
    let _ = BLOCKING_HOOK.set(hook);
}

/// Runs a blocking operation through the installed hook (or directly).
pub fn run_blocking<T>(f: impl FnOnce() -> T) -> T {
    match BLOCKING_HOOK.get() {
        None => f(),
        Some(hook) => {
            let mut f = Some(f);
            let mut out = None;
            hook(&mut || {
                if let Some(f) = f.take() {
                    out = Some(f());
                }
            });
            out.expect("blocking hook must run the operation exactly once")
        }
    }
}

type OffloadHook = fn(Box<dyn FnOnce() + Send>);

static OFFLOAD_HOOK: OnceLock<OffloadHook> = OnceLock::new();

/// Installs the function that runs offloaded calls on another thread (once
/// per process). It must run the job exactly once.
pub fn set_offload_hook(hook: OffloadHook) {
    let _ = OFFLOAD_HOOK.set(hook);
}

/// Runs a blocking call on the offload hook's threads and waits for it
/// without blocking the caller's task, so several can overlap. Without a
/// hook, it runs through [`run_blocking`]. A panic in `f` resumes in the
/// caller.
pub async fn offload<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    // `block_on` (synchronous callers such as redb's backend) cannot wait
    // for another thread: there the call runs in place.
    let hook = match OFFLOAD_HOOK.get() {
        Some(hook) if !crate::exec::in_block_on() => hook,
        _ => return run_blocking(f),
    };
    let slot: Arc<Mutex<Slot<T>>> = Arc::new(Mutex::new(Slot {
        value: None,
        waker: None,
    }));
    let filler = slot.clone();
    hook(Box::new(move || {
        let v = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let waker = {
            let mut s = filler.lock().unwrap_or_else(|e| e.into_inner());
            s.value = Some(v);
            s.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }));
    match (Done { slot }).await {
        Ok(v) => v,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

struct Slot<T> {
    value: Option<std::thread::Result<T>>,
    waker: Option<Waker>,
}

struct Done<T> {
    slot: Arc<Mutex<Slot<T>>>,
}

impl<T> Future for Done<T> {
    type Output = std::thread::Result<T>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut s = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        match s.value.take() {
            Some(v) => Poll::Ready(v),
            None => {
                s.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

/// The system clock.
#[derive(Debug)]
pub struct RealClock {
    start: Instant,
}

impl RealClock {
    /// Creates a clock whose monotonic epoch is "now".
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for RealClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for RealClock {
    fn now(&self) -> std::time::Duration {
        self.start.elapsed()
    }

    fn wall_unix_nanos(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }
}

/// Non-cryptographic randomness seeded from the OS hasher keys and the clock.
#[derive(Debug)]
pub struct OsEntropy {
    state: Mutex<u64>,
}

impl OsEntropy {
    /// Creates a randomly seeded source.
    pub fn new() -> Self {
        let mut h = RandomState::new().build_hasher();
        h.write_u128(RealClock::new().wall_unix_nanos());
        Self {
            state: Mutex::new(h.finish()),
        }
    }
}

impl Default for OsEntropy {
    fn default() -> Self {
        Self::new()
    }
}

impl Entropy for OsEntropy {
    fn next_u64(&self) -> u64 {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// A directory on a real filesystem standing in for one drive.
#[derive(Debug, Clone)]
pub struct StdDisk {
    root: PathBuf,
    dir_syncs: Arc<GroupSync>,
}

/// Group commit of a drive's directory fsyncs: callers that arrive while
/// one runs share the next one (a directory fsync makes durable every entry
/// created before it started), so concurrent writes need about two fsyncs
/// of the directory instead of one each.
#[derive(Debug, Default)]
struct GroupSync {
    state: Mutex<GroupState>,
}

#[derive(Debug, Default)]
struct GroupState {
    /// The last fsync started (fsyncs are numbered from 1).
    started: u64,
    /// The last fsync finished.
    done: u64,
    /// The last fsync that failed (0: none).
    failed: u64,
    /// The newest fsync a caller waits for.
    wanted: u64,
    running: bool,
    waiters: Vec<std::task::Waker>,
}

impl GroupSync {
    /// Runs `sync` so that one started after this call has finished.
    async fn run<F>(&self, sync: F) -> io::Result<()>
    where
        F: Fn() -> io::Result<()> + Clone + Send + 'static,
    {
        if crate::exec::in_block_on() {
            // No other task can run the shared fsync for us here.
            return sync();
        }
        let (target, lead) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let target = st.started + 1;
            st.wanted = st.wanted.max(target);
            let lead = !st.running;
            st.running = true;
            (target, lead)
        };
        if lead {
            loop {
                let n = {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.started += 1;
                    st.started
                };
                let res = offload(sync.clone()).await;
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.done = n;
                if res.is_err() {
                    st.failed = n;
                }
                for w in st.waiters.drain(..) {
                    w.wake();
                }
                if st.wanted <= n {
                    st.running = false;
                    break;
                }
            }
        }
        std::future::poll_fn(|cx| {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.done < target {
                st.waiters.push(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            // A failure of this fsync or a later one: the directory's
            // state is unknown.
            std::task::Poll::Ready(if st.failed >= target {
                Err(io::Error::other("directory fsync failed"))
            } else {
                Ok(())
            })
        })
        .await
    }
}

impl StdDisk {
    /// The drive's directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Uses `root` (created if missing) as the drive.
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        fs::create_dir_all(root.as_ref())?;
        Ok(Self {
            root: root.as_ref().to_path_buf(),
            dir_syncs: Arc::default(),
        })
    }

    fn path(&self, name: &str) -> io::Result<PathBuf> {
        validate_name(name)?;
        Ok(self.root.join(name))
    }
}

/// An open file on a [`StdDisk`].
#[derive(Debug)]
pub struct StdFile {
    file: Arc<File>,
    writeback: Arc<Writeback>,
}

/// Early writeback: a large file being written gets a background
/// `fdatasync` every [`WRITEBACK_EVERY`] bytes, so the disk starts on the
/// data while the rest still arrives instead of all of it waiting for the
/// final [`DiskFile::sync`]. An error from a background sync is kept and
/// returned by the next `sync`: the kernel reports a writeback error to
/// one sync per open file only, and that may have been the background one.
#[derive(Debug, Default)]
struct Writeback {
    unsynced: std::sync::atomic::AtomicU64,
    busy: std::sync::atomic::AtomicBool,
    failed: Mutex<Option<io::Error>>,
}

/// Bytes written to a file between background syncs. Shards of objects up
/// to about 2 MiB never reach it, so small writes keep a single sync.
const WRITEBACK_EVERY: u64 = 1 << 20;

impl StdFile {
    fn new(file: File) -> Self {
        Self {
            file: Arc::new(file),
            writeback: Arc::default(),
        }
    }

    fn wrote(&self, n: usize) {
        use std::sync::atomic::Ordering::{AcqRel, Relaxed};
        let wb = &self.writeback;
        if wb.unsynced.fetch_add(n as u64, Relaxed) + (n as u64) < WRITEBACK_EVERY {
            return;
        }
        let Some(hook) = OFFLOAD_HOOK.get() else {
            return;
        };
        if crate::exec::in_block_on() || wb.busy.swap(true, AcqRel) {
            return;
        }
        wb.unsynced.store(0, Relaxed);
        let (file, wb) = (self.file.clone(), self.writeback.clone());
        hook(Box::new(move || {
            if let Err(e) = file.sync_data() {
                let mut failed = wb.failed.lock().unwrap_or_else(|p| p.into_inner());
                failed.get_or_insert(e);
            }
            wb.busy.store(false, std::sync::atomic::Ordering::Release);
        }));
    }
}

impl Disk for StdDisk {
    type File = StdFile;

    async fn create(&self, name: &str) -> io::Result<StdFile> {
        let path = self.path(name)?;
        let file = run_blocking(|| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
        })?;
        Ok(StdFile::new(file))
    }

    async fn open(&self, name: &str) -> io::Result<StdFile> {
        let path = self.path(name)?;
        let file = run_blocking(|| OpenOptions::new().read(true).write(true).open(path))?;
        Ok(StdFile::new(file))
    }

    async fn remove(&self, name: &str) -> io::Result<()> {
        let path = self.path(name)?;
        run_blocking(|| fs::remove_file(path))
    }

    async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (from, to) = (self.path(from)?, self.path(to)?);
        run_blocking(|| fs::rename(from, to))
    }

    async fn list(&self) -> io::Result<Vec<String>> {
        run_blocking(|| self.list_sync())
    }

    async fn sync_dir(&self) -> io::Result<()> {
        let root = self.root.clone();
        self.dir_syncs.run(move || sync_dir_at(&root)).await
    }

    async fn space(&self) -> io::Result<Option<(u64, u64)>> {
        #[cfg(unix)]
        {
            let root = self.root.clone();
            let st = run_blocking(move || rustix::fs::statvfs(&root)).map_err(io::Error::from)?;
            Ok(Some((
                st.f_bavail.saturating_mul(st.f_frsize),
                st.f_blocks.saturating_mul(st.f_frsize),
            )))
        }
        #[cfg(not(unix))]
        {
            Ok(None)
        }
    }
}

impl StdDisk {
    fn list_sync(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && let Ok(name) = entry.file_name().into_string()
                && validate_name(&name).is_ok()
            {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }
}

fn sync_dir_at(root: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(root)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        // Windows has no directory fsync; NTFS metadata is journaled.
        let _ = root;
        Ok(())
    }
}

impl DiskFile for StdFile {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        run_blocking(|| {
            #[cfg(unix)]
            {
                std::os::unix::fs::FileExt::read_at(&*self.file, buf, offset)
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::FileExt::seek_read(&*self.file, buf, offset)
            }
        })
    }

    async fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        run_blocking(|| {
            #[cfg(unix)]
            {
                std::os::unix::fs::FileExt::write_all_at(&*self.file, data, offset)?;
                self.wrote(data.len());
                Ok(())
            }
            #[cfg(windows)]
            {
                let mut done = 0;
                while done < data.len() {
                    done += std::os::windows::fs::FileExt::seek_write(
                        &*self.file,
                        &data[done..],
                        offset + done as u64,
                    )?;
                }
                Ok(())
            }
        })
    }

    async fn len(&self) -> io::Result<u64> {
        run_blocking(|| Ok(self.file.metadata()?.len()))
    }

    async fn truncate(&self, len: u64) -> io::Result<()> {
        run_blocking(|| self.file.set_len(len))
    }

    async fn sync(&self) -> io::Result<()> {
        let (file, wb) = (self.file.clone(), self.writeback.clone());
        wb.unsynced.store(0, std::sync::atomic::Ordering::Relaxed);
        offload(move || {
            file.sync_all()?;
            let failed = wb.failed.lock().unwrap_or_else(|p| p.into_inner()).take();
            failed.map_or(Ok(()), Err)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{block_on, join_all};

    /// Drives a future that really waits (as the server's runtime does),
    /// parking until it is woken.
    fn wait<F: Future>(fut: F) -> F::Output {
        struct Unpark(std::thread::Thread);
        impl std::task::Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
            std::thread::park();
        }
    }

    #[test]
    fn offloaded_calls_overlap_and_return_their_results() {
        set_offload_hook(|job| {
            std::thread::spawn(job);
        });
        // Four calls that each wait for all four to have started: they only
        // finish if they run at the same time.
        let started = Arc::new(std::sync::Barrier::new(4));
        let calls = (0..4u32)
            .map(|i| {
                let started = started.clone();
                offload(move || {
                    started.wait();
                    i * 10
                })
            })
            .collect();
        assert_eq!(wait(join_all(calls)), vec![0, 10, 20, 30]);
        // A panic reaches the caller.
        let r = std::panic::catch_unwind(|| wait(offload(|| -> u32 { panic!("boom") })));
        assert!(r.is_err());
        // Inside block_on (synchronous callers), the call runs in place, so a
        // slow call cannot outlast block_on's polling.
        let slow = offload(|| {
            std::thread::sleep(std::time::Duration::from_millis(300));
            7
        });
        assert_eq!(block_on(slow), 7);
    }

    #[test]
    fn concurrent_dir_syncs_share_fsyncs() {
        set_offload_hook(|job| {
            std::thread::spawn(job);
        });
        let group = GroupSync::default();
        let runs = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sync = {
            let (runs, fail) = (runs.clone(), fail.clone());
            move || {
                runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(30));
                if fail.load(std::sync::atomic::Ordering::SeqCst) {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            }
        };
        // Sixteen callers: the first fsync, then one more for all who came
        // while it ran.
        let calls = (0..16).map(|_| group.run(sync.clone())).collect();
        let results = wait(join_all(calls));
        assert!(results.iter().all(Result::is_ok));
        let n = runs.load(std::sync::atomic::Ordering::SeqCst);
        assert!((1..=2).contains(&n), "{n} fsyncs");
        // A failed fsync fails every caller it covered.
        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let calls = (0..4).map(|_| group.run(sync.clone())).collect();
        assert!(wait(join_all(calls)).iter().all(Result::is_err));
        // Later callers get a new fsync, which succeeds.
        fail.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(wait(group.run(sync.clone())).is_ok());
    }

    #[test]
    fn early_writeback_keeps_data_and_reports_its_errors() {
        use std::sync::atomic::Ordering;
        set_offload_hook(|job| {
            std::thread::spawn(job);
        });
        let root = std::env::temp_dir().join(format!("fs-wb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("io");
        let disk = StdDisk::open(&root).expect("io");
        let f = wait(disk.create("big")).expect("io");
        // 3 MiB in 256 KiB writes passes the threshold more than once.
        let chunk: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        for i in 0..12u64 {
            wait(f.write_at(i * chunk.len() as u64, &chunk)).expect("io");
        }
        wait(f.sync()).expect("io");
        let mut back = vec![0; chunk.len()];
        wait(f.read_at(11 * chunk.len() as u64, &mut back)).expect("io");
        assert_eq!(back, chunk);
        // A background sync's error is handed to the next sync, once.
        while f.writeback.busy.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        *f.writeback.failed.lock().expect("lock") = Some(io::Error::other("lost write"));
        assert!(wait(f.sync()).is_err());
        wait(f.sync()).expect("io");
        fs::remove_dir_all(&root).expect("io");
    }
}
