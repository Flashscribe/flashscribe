//! Time sources.

use std::time::Duration;

/// A source of time.
///
/// `now` is monotonic and is what timeouts, leases and latency measurements
/// must use. `wall_unix_nanos` may jump (NTP, operators) and must only be used
/// for user-visible timestamps such as `Last-Modified`.
pub trait Clock: Send + Sync {
    /// Monotonic time since an arbitrary, fixed epoch.
    fn now(&self) -> Duration;

    /// Wall-clock time in nanoseconds since the UNIX epoch.
    fn wall_unix_nanos(&self) -> u128;
}
