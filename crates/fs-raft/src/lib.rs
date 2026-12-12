//! Raft for Flashscribe's distributed metadata.
//!
//! [`Raft`] is one node of one group, written as a deterministic state
//! machine: no threads, clocks, sockets or randomness of its own. The
//! caller feeds it ticks and messages and acts on what [`Raft::ready`]
//! returns. That is what lets the simulator (`fs-sim raft`) run whole
//! clusters in one thread, with partitions, message loss, reordering,
//! duplication, clock skew and crashes, and replay any failure exactly
//! from its seed.
//!
//! The plan named `openraft`; its async runtime cannot be stepped
//! deterministically by the simulator, so this follows the etcd/raft-rs
//! design (a pure state machine) instead.

mod raft;
mod storage;
mod types;

pub use raft::{Bugs, Config, Raft, Role, Status};
pub use storage::{MemStorage, Storage};
pub use types::{
    Body, Entry, HardState, Membership, Message, NodeId, Payload, RaftError, ReadState, Ready,
    Snapshot, SnapshotMeta,
};

#[cfg(test)]
mod tests;
