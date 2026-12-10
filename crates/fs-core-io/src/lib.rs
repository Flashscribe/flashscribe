//! Flashscribe's seams to the outside world.
//!
//! Every interaction the storage engine has with the environment -- disks,
//! clocks and randomness (and, from M5, the network) -- goes through the traits
//! in this crate. Production code is generic over them; the `fs-sim` crate
//! provides deterministic, fault-injecting implementations so that whole
//! workloads can be replayed bit-for-bit from a single seed.
//!
//! Rule of thumb for contributors: **storage code must never call `std::fs`,
//! `std::time` or an OS RNG directly.** CI greps for this (see
//! `scripts/check-io-seams.sh`).

pub mod clock;
pub mod disk;
pub mod entropy;
pub mod exec;
pub mod real;

pub use clock::Clock;
pub use disk::{Disk, DiskFile, validate_name};
pub use entropy::{Entropy, EntropyExt};
pub use exec::{block_on, join_all, join2};
