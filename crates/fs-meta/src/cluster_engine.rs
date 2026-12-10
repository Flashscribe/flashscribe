//! Durable storage for a node's range replicas ([`fs_cluster::Engine`]).
//!
//! Every replica of the node lives in one redb file, `replicas.redb`,
//! under its key `(range, replica id)`: a table records which replica of
//! each range the node holds, another the destroyed ones (tombstones, never
//! to come back). Creating, replacing or destroying a replica is one
//! transaction. One file and one cache per node, whatever the number of
//! replicas.
//!
//! Earlier versions kept a file per replica (`r-<range>-<replica>`, hex)
//! and a marker file per tombstone (`t-...`): opening the engine moves
//! each into the shared file (in one transaction) and then removes it, so
//! an interrupted move is redone.

use std::collections::BTreeSet;
use std::sync::Arc;

use fs_cluster::{Engine, RangeId};
use fs_core_io::{Disk, DiskFile, block_on};
use fs_raft::{NodeId, Snapshot};
use redb::{ReadableDatabase, ReadableTable};

use crate::raft_store::{REPLICAS, RaftStore, TOMBS};

/// The shared database's file name.
const FILE: &str = "replicas.redb";

/// Range replicas in one redb file on one disk.
pub struct RedbEngine<D> {
    disk: D,
    db: Arc<redb::Database>,
    tombstones: BTreeSet<(RangeId, NodeId)>,
}

impl<D> std::fmt::Debug for RedbEngine<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbEngine")
            .field("tombstones", &self.tombstones.len())
            .finish_non_exhaustive()
    }
}

fn parse(name: &str, prefix: &str) -> Option<(RangeId, NodeId)> {
    let rest = name.strip_prefix(prefix)?;
    let (a, b) = rest.split_once('-')?;
    Some((
        u64::from_str_radix(a, 16).ok()?,
        u64::from_str_radix(b, 16).ok()?,
    ))
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl<D> RedbEngine<D>
where
    D: Disk,
    D::File: DiskFile + std::fmt::Debug + 'static,
{
    /// Opens the engine on `disk`, moving any per-replica files of an
    /// earlier version into the shared file.
    pub fn open(disk: D) -> Result<Self, String> {
        let db = Arc::new(RaftStore::open_database(&disk, FILE)?);
        let mut e = Self {
            disk,
            db,
            tombstones: BTreeSet::new(),
        };
        e.migrate()?;
        let read = e.db.begin_read().map_err(err)?;
        let t = read.open_table(TOMBS).map_err(err)?;
        for row in t.iter().map_err(err)? {
            let (k, _) = row.map_err(err)?;
            e.tombstones.insert(k.value());
        }
        drop(t);
        drop(read);
        Ok(e)
    }

    /// Moves per-replica files and tombstone markers (earlier versions)
    /// into the shared file, one transaction each, removing the file after.
    fn migrate(&mut self) -> Result<(), String> {
        let names = block_on(self.disk.list()).map_err(err)?;
        let tombs: Vec<(RangeId, NodeId)> = names.iter().filter_map(|n| parse(n, "t-")).collect();
        if !tombs.is_empty() {
            let w = self.db.begin_write().map_err(err)?;
            {
                let mut t = w.open_table(TOMBS).map_err(err)?;
                for k in &tombs {
                    t.insert(*k, 1).map_err(err)?;
                }
            }
            w.commit().map_err(err)?;
        }
        for n in &names {
            if n.ends_with(".new") {
                continue;
            }
            let Some((range, rid)) = parse(n, "r-") else {
                continue;
            };
            if !tombs.contains(&(range, rid)) {
                let content = RaftStore::read_old(&self.disk, n)?;
                let w = self.db.begin_write().map_err(err)?;
                RaftStore::delete(&w, (range, rid))?;
                RaftStore::put(&w, (range, rid), &content)?;
                w.open_table(REPLICAS)
                    .map_err(err)?
                    .insert(range, rid)
                    .map_err(err)?;
                w.commit().map_err(err)?;
            }
            block_on(self.disk.remove(n)).map_err(err)?;
        }
        for n in &names {
            if parse(n, "t-").is_some() || (n.starts_with("r-") && n.ends_with(".new")) {
                block_on(self.disk.remove(n)).map_err(err)?;
            }
        }
        if !names.is_empty() {
            block_on(self.disk.sync_dir()).map_err(err)?;
        }
        Ok(())
    }

    fn held(&self) -> Result<Vec<(RangeId, NodeId)>, String> {
        let read = self.db.begin_read().map_err(err)?;
        let t = read.open_table(REPLICAS).map_err(err)?;
        let mut out = Vec::new();
        for row in t.iter().map_err(err)? {
            let (k, v) = row.map_err(err)?;
            out.push((k.value(), v.value()));
        }
        Ok(out)
    }
}

impl<D> Engine for RedbEngine<D>
where
    D: Disk,
    D::File: DiskFile + std::fmt::Debug + 'static,
{
    type St = RaftStore;

    fn ranges(&self) -> Vec<(RangeId, NodeId)> {
        self.held()
            .unwrap_or_default()
            .into_iter()
            .filter(|k| !self.tombstones.contains(k))
            .collect()
    }

    fn open(
        &mut self,
        range: RangeId,
        rid: NodeId,
        initial: Snapshot,
    ) -> Result<RaftStore, String> {
        // Another replica of this range here is replaced (it is no longer
        // a member; the caller destroys it first when it must not return).
        if let Some((_, other)) = self
            .held()?
            .into_iter()
            .find(|(r, o)| *r == range && *o != rid)
        {
            let w = self.db.begin_write().map_err(err)?;
            RaftStore::delete(&w, (range, other))?;
            w.open_table(REPLICAS)
                .map_err(err)?
                .remove(range)
                .map_err(err)?;
            w.commit().map_err(err)?;
        }
        RaftStore::attach(self.db.clone(), (range, rid), initial, true)
    }

    fn close(&mut self, _range: RangeId, _rid: NodeId, st: RaftStore) {
        drop(st); // every change is already durable
    }

    fn destroy(&mut self, range: RangeId, rid: NodeId) -> Result<(), String> {
        let w = self.db.begin_write().map_err(err)?;
        w.open_table(TOMBS)
            .map_err(err)?
            .insert((range, rid), 1)
            .map_err(err)?;
        RaftStore::delete(&w, (range, rid))?;
        {
            let mut t = w.open_table(REPLICAS).map_err(err)?;
            let mine = t.get(range).map_err(err)?.is_some_and(|v| v.value() == rid);
            if mine {
                t.remove(range).map_err(err)?;
            }
        }
        w.commit().map_err(err)?;
        self.tombstones.insert((range, rid));
        Ok(())
    }

    fn tombstoned(&self, range: RangeId, rid: NodeId) -> bool {
        self.tombstones.contains(&(range, rid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_raft::{Membership, SnapshotMeta, Storage};
    use fs_sim::disk::{FaultConfig, SimDisk};
    use fs_sim::rng::SimRng;

    #[test]
    fn replicas_and_tombstones_survive_power_loss() {
        let disk = SimDisk::new(SimRng::new(1), FaultConfig::CRASH_ONLY);
        let snap = Snapshot {
            meta: SnapshotMeta {
                index: 5,
                term: 5,
                membership: Membership::voters([1 << 40 | 1]),
            },
            data: vec![1, 2, 3],
        };
        {
            let mut e = RedbEngine::open(disk.clone()).expect("open");
            let st = e.open(7, 1 << 40 | 1, snap.clone()).expect("replica");
            assert_eq!(st.snapshot_meta().index, 5);
            e.close(7, 1 << 40 | 1, st);
            let st = e.open(8, 1 << 40 | 2, snap.clone()).expect("replica");
            e.close(8, 1 << 40 | 2, st);
            e.destroy(8, 1 << 40 | 2).expect("destroy");
        }
        disk.power_cycle();
        let e = RedbEngine::open(disk).expect("reopen");
        assert_eq!(e.ranges(), vec![(7, 1 << 40 | 1)]);
        assert!(e.tombstoned(8, 1 << 40 | 2));
        assert!(!e.tombstoned(7, 1 << 40 | 1));
    }

    #[test]
    fn replicas_of_an_earlier_version_move_into_the_shared_file() {
        use fs_raft::{Entry, HardState, Payload};
        let disk = SimDisk::new(SimRng::new(3), FaultConfig::CRASH_ONLY);
        let snap = Snapshot {
            meta: SnapshotMeta {
                index: 5,
                term: 2,
                membership: Membership::voters([1 << 40 | 1]),
            },
            data: vec![9; 300],
        };
        let log: Vec<Entry> = (6..9)
            .map(|i| Entry {
                index: i,
                term: 2,
                payload: Payload::Command(vec![i as u8; 10]),
            })
            .collect();
        let hs = HardState {
            term: 2,
            vote: Some(1 << 40 | 1),
        };
        RaftStore::write_old(&disk, "r-7-10000000001", &(hs, snap.clone(), log.clone()))
            .expect("old replica");
        RaftStore::write_old(&disk, "r-8-10000000002", &(hs, snap.clone(), log.clone()))
            .expect("old replica");
        block_on(async {
            let f = disk.create("t-8-10000000002").await?;
            f.sync().await?;
            disk.sync_dir().await
        })
        .expect("old tombstone");
        let mut e = RedbEngine::open(disk.clone()).expect("open");
        assert_eq!(e.ranges(), vec![(7, 1 << 40 | 1)]);
        assert!(e.tombstoned(8, 1 << 40 | 2));
        let names = block_on(disk.list()).expect("list");
        assert_eq!(names, vec![FILE.to_string()], "old files removed");
        let st = e
            .open(7, 1 << 40 | 1, Snapshot::default())
            .expect("migrated");
        assert_eq!(st.hard_state(), hs);
        assert_eq!(st.snapshot().expect("snapshot"), snap);
        assert_eq!(st.entries(6, 8, 10).expect("entries"), log);
    }
}
