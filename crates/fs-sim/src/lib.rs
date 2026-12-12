//! Deterministic simulation testing (DST) for Flashscribe.
//!
//! A simulation run is a pure function of its seed: the same seed always
//! produces the same sequence of disk operations, faults and results. When a
//! seed finds a bug, `fs-sim <workload> --seed N` replays it exactly.
//!
//! Components:
//! * [`SimRng`] / [`SimClock`] -- deterministic randomness and time.
//! * [`SimDisk`] -- an in-memory [`fs_core_io::Disk`] that models volatile vs
//!   durable state and injects power loss, torn sector writes, fsync failures
//!   and bit rot.
//! * [`runner`] -- runs many seeds in parallel and collects failures.
//! * [`workloads`] -- workloads with a reference model and invariant checks.
//! * [`subjects`] -- small storage engines used to validate the simulator
//!   itself (each has deliberately injectable bugs the simulator must catch).

pub mod clock;
pub mod disk;
pub mod exec;
pub mod linear;
pub mod rng;
pub mod runner;
pub mod subjects;
pub mod workloads;

pub use clock::SimClock;
pub use disk::{DiskStats, FaultConfig, SimDisk};
pub use exec::block_on;
pub use rng::SimRng;
