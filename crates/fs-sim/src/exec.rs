//! Deterministic execution of simulated futures.
//!
//! * [`block_on`] drives a single immediately-ready future (re-exported from
//!   `fs-core-io`).
//! * [`Executor`] runs many tasks concurrently on one thread. Every time a
//!   task awaits [`yield_now`] (which [`YieldingDisk`] does before each disk
//!   operation), the executor picks the next task to poll using the
//!   simulation RNG. The interleaving of concurrent requests is therefore a
//!   function of the seed, which makes races reproducible.

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub use fs_core_io::block_on;
use fs_core_io::{Disk, DiskFile, EntropyExt};

use crate::rng::SimRng;

thread_local! {
    static YIELDED: Cell<bool> = const { Cell::new(false) };
}

/// A future that returns `Pending` once, letting the executor switch tasks.
#[derive(Debug, Default)]
pub struct YieldNow {
    done: bool,
}

/// Yields to the deterministic scheduler.
pub fn yield_now() -> YieldNow {
    YieldNow::default()
}

impl Future for YieldNow {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.done {
            Poll::Ready(())
        } else {
            self.done = true;
            YIELDED.with(|y| y.set(true));
            Poll::Pending
        }
    }
}

type Task<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

/// A single-threaded, seeded scheduler for concurrent simulated tasks.
pub struct Executor<'a> {
    rng: SimRng,
    tasks: Vec<Option<Task<'a>>>,
    steps: u64,
}

impl std::fmt::Debug for Executor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Executor")
            .field("tasks", &self.tasks.len())
            .field("steps", &self.steps)
            .finish()
    }
}

impl<'a> Executor<'a> {
    /// Creates an executor whose scheduling decisions come from `rng`.
    pub fn new(rng: SimRng) -> Self {
        Self {
            rng,
            tasks: Vec::new(),
            steps: 0,
        }
    }

    /// Adds a task. Tasks may borrow anything that outlives the executor.
    pub fn spawn(&mut self, fut: impl Future<Output = ()> + 'a) {
        self.tasks.push(Some(Box::pin(fut)));
    }

    /// Runs all tasks to completion and returns the number of scheduling steps.
    ///
    /// # Panics
    /// If a task is pending without having yielded through [`yield_now`],
    /// i.e. it awaited something outside the simulation.
    pub fn run(&mut self) -> u64 {
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            let live: Vec<usize> = (0..self.tasks.len())
                .filter(|&i| self.tasks[i].is_some())
                .collect();
            if live.is_empty() {
                return self.steps;
            }
            let i = live[self.rng.gen_range(0, live.len() as u64) as usize];
            self.steps += 1;
            YIELDED.with(|y| y.set(false));
            let Some(task) = self.tasks[i].as_mut() else {
                continue;
            };
            if task.as_mut().poll(&mut cx).is_ready() {
                self.tasks[i] = None;
            } else if !YIELDED.with(Cell::get) {
                panic!(
                    "simulated task is pending without yielding: it awaited a non-simulated resource"
                );
            }
        }
    }
}

/// Wraps a disk so that every operation first yields to the [`Executor`].
#[derive(Debug, Clone)]
pub struct YieldingDisk<D>(pub D);

/// File handle of a [`YieldingDisk`].
#[derive(Debug)]
pub struct YieldingFile<F>(F);

impl<D: Disk> Disk for YieldingDisk<D> {
    type File = YieldingFile<D::File>;

    fn allow_parallel(&self) -> bool {
        self.0.allow_parallel()
    }

    async fn create(&self, name: &str) -> io::Result<Self::File> {
        yield_now().await;
        self.0.create(name).await.map(YieldingFile)
    }
    async fn open(&self, name: &str) -> io::Result<Self::File> {
        yield_now().await;
        self.0.open(name).await.map(YieldingFile)
    }
    async fn remove(&self, name: &str) -> io::Result<()> {
        yield_now().await;
        self.0.remove(name).await
    }
    async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        yield_now().await;
        self.0.rename(from, to).await
    }
    async fn list(&self) -> io::Result<Vec<String>> {
        yield_now().await;
        self.0.list().await
    }
    async fn sync_dir(&self) -> io::Result<()> {
        yield_now().await;
        self.0.sync_dir().await
    }
}

impl<F: DiskFile> DiskFile for YieldingFile<F> {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        yield_now().await;
        self.0.read_at(offset, buf).await
    }
    async fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        yield_now().await;
        self.0.write_at(offset, data).await
    }
    async fn len(&self) -> io::Result<u64> {
        yield_now().await;
        self.0.len().await
    }
    async fn truncate(&self, len: u64) -> io::Result<()> {
        yield_now().await;
        self.0.truncate(len).await
    }
    async fn sync(&self) -> io::Result<()> {
        yield_now().await;
        self.0.sync().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn interleaving(seed: u64) -> Vec<u32> {
        let log = RefCell::new(Vec::new());
        let mut ex = Executor::new(SimRng::new(seed));
        for t in 0..3u32 {
            let log = &log;
            ex.spawn(async move {
                for _ in 0..4 {
                    log.borrow_mut().push(t);
                    yield_now().await;
                }
            });
        }
        ex.run();
        drop(ex);
        log.into_inner()
    }

    #[test]
    fn interleavings_are_seeded() {
        assert_eq!(interleaving(5), interleaving(5));
        let distinct: std::collections::BTreeSet<_> = (0..20).map(interleaving).collect();
        assert!(
            distinct.len() > 5,
            "scheduler should explore different interleavings"
        );
        assert_eq!(interleaving(5).len(), 12);
    }
}
