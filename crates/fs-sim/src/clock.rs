//! Simulated time.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fs_core_io::Clock;

/// 2026-01-01T00:00:00Z, the wall-clock epoch of every simulation.
const WALL_EPOCH_NANOS: u128 = 1_767_225_600 * 1_000_000_000;

/// A clock that only moves when told to.
#[derive(Debug, Default)]
pub struct SimClock {
    nanos: AtomicU64,
}

impl SimClock {
    /// Creates a clock at t = 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Moves time forward.
    pub fn advance(&self, by: Duration) {
        let by = u64::try_from(by.as_nanos()).unwrap_or(u64::MAX);
        self.nanos.fetch_add(by, Ordering::SeqCst);
    }
}

impl Clock for SimClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.nanos.load(Ordering::SeqCst))
    }

    fn wall_unix_nanos(&self) -> u128 {
        WALL_EPOCH_NANOS + u128::from(self.nanos.load(Ordering::SeqCst))
    }
}
