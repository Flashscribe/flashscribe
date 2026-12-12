//! Flashscribe's metadata store.
//!
//! Buckets, object records and the data-file GC queue live in a single redb
//! database. redb does its I/O through [`backend::DiskBackend`], an adapter
//! over the `fs-core-io` disk seam. The same database code therefore runs on
//! real drives and under the deterministic simulator, which crash-tests redb
//! itself as part of Flashscribe's durability suite.
//!
//! Every mutating call is one durable (two-phase) redb commit. When the call
//! returns `Ok`, the change survives power loss.

pub mod api;
pub mod backend;
pub mod cluster_engine;
pub mod codec;
pub mod kvmeta;
pub mod raft_store;
pub mod record;
pub mod replicated;
mod store;
pub mod versions;

pub use api::{Edit, MetaBackend};
pub use record::{
    BucketRecord, ErasureInfo, ErasurePart, ObjectRecord, RESTORE_UNTIL, Storage, TIER,
    TIER_GARBAGE, TIER_KEY, TIER_PARTS, UploadRecord, Versioning, encode_tier_parts,
    part_file_name,
};
pub use replicated::{MetaRecovery, ReplicatedMeta};
pub use store::{
    DeleteRequest, Deleted, Installed, ListEntry, ListPage, ListQuery, MetaError, MetaStore,
    PutCondition, VersionEntry, VersionPage, VersionQuery, lock_blocks_delete,
};
