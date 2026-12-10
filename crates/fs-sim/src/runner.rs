//! Runs a seeded test function over many seeds, in parallel.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// The outcome of one seed.
#[derive(Debug, Clone)]
pub struct SeedResult<T> {
    /// The seed that was run.
    pub seed: u64,
    /// `Ok` with workload statistics, or `Err` with the invariant violation (or panic).
    pub outcome: Result<T, String>,
}

/// Runs `f` for seeds `start..start + count` on `threads` threads.
///
/// Panics inside `f` are caught and reported as failures of that seed.
/// Results are returned sorted by seed, so the output is deterministic.
pub fn run_seeds<T, F>(start: u64, count: u64, threads: usize, f: F) -> Vec<SeedResult<T>>
where
    T: Send,
    F: Fn(u64) -> Result<T, String> + Sync,
{
    let next = AtomicU64::new(0);
    let results = Mutex::new(Vec::with_capacity(usize::try_from(count).unwrap_or(0)));
    let threads = threads.max(1);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= count {
                        break;
                    }
                    let seed = start.wrapping_add(i);
                    let outcome = catch_unwind(AssertUnwindSafe(|| f(seed))).unwrap_or_else(|p| {
                        let msg = p
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
                            .unwrap_or_else(|| "unknown panic".into());
                        Err(format!("panic: {msg}"))
                    });
                    results
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(SeedResult { seed, outcome });
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    results.sort_by_key(|r| r.seed);
    results
}

/// Default worker count: available parallelism.
pub fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}
