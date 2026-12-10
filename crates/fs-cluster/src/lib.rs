//! Flashscribe's distributed metadata layer.
//!
//! The key space is split into **ranges**, each replicated by its own Raft
//! group ([`fs_raft`]) on a few nodes. A [`Store`] is one node: it hosts
//! replicas of many ranges, routes requests, and runs the background work
//! that keeps the layout healthy. Everything is a deterministic state
//! machine with no I/O, so the simulator (`fs-sim cluster`) runs whole
//! clusters, with partitions, crashes, clock skew and the loss of nodes or
//! whole racks, and checks the results.
//!
//! * [`sm`]: a range's replicated state (keys, locks, sessions; the
//!   directory for range 0).
//! * [`store`]: a node (routing, splits, reports, reconciliation).
//! * [`planner`]: rack-aware replica placement.
//! * [`token`]: join tokens.

pub mod codec;
pub mod planner;
pub mod sm;
pub mod store;
pub mod token;
pub mod wire;

pub use sm::{Cmd, DirEntry, Directory, LockState, Out, RangeDesc, RangeId, RangeSm, Read, Target};
pub use store::{
    Engine, Envelope, MemEngine, Op, Reply, Request, Response, Store, StoreBugs, StoreConfig,
    StoreError, Wire, bootstrap, initial_ranges,
};
