//! Durable Raft storage in redb, on a [`Disk`].
//!
//! A store holds one replica's log, hard state (term and vote) and latest
//! snapshot, under that replica's key `(range, replica id)` in a redb
//! database: its own file ([`RaftStore::open`]), or one file shared by all
//! of a node's replicas ([`RaftStore::attach`], used by
//! [`crate::cluster_engine::RedbEngine`]), so a node's memory and open
//! files do not grow with the replicas it holds. Every change is one redb
//! write transaction, committed durably before the call returns, so Raft
//! may send messages that depend on it right away. redb's commit protocol
//! makes each change atomic across power loss and torn writes, and the
//! fail-stop [`DiskBackend`](crate::backend::DiskBackend) stops all writing after an I/O error
//! ("fsyncgate"), so the node restarts from what is really durable.
//!
//! In memory: each log entry's term, and the most recent entries (what
//! replication and applying read); older entries are read from the file.
//! The snapshot's data (a whole range's state) is read from the file when
//! Raft needs it (sending it to a lagging follower).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use fs_core_io::{Disk, DiskFile, block_on};
use fs_raft::{Entry, HardState, Membership, Payload, Snapshot, SnapshotMeta, Storage};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};

/// `(range, replica, index)` -> entry.
const LOG: TableDefinition<(u64, u64, u64), &[u8]> = TableDefinition::new("replica_log");
/// `(range, replica, field)` -> value (fields below).
const STATE: TableDefinition<(u64, u64, u64), &[u8]> = TableDefinition::new("replica_state");
const HS: u64 = 0;
const SNAP_META: u64 = 1;
const SNAP_DATA: u64 = 2;
/// Which replica of each range a shared database holds: range -> replica.
pub(crate) const REPLICAS: TableDefinition<u64, u64> = TableDefinition::new("replicas");
/// Destroyed replicas `(range, replica)`, never to come back.
pub(crate) const TOMBS: TableDefinition<(u64, u64), u8> = TableDefinition::new("tombstones");
/// The tables of a store in a file of its own (before shared databases).
const OLD_LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_log");
const OLD_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("raft_state");
/// redb cache of a database (one per node with a shared database).
const CACHE_BYTES: usize = 16 << 20;
/// Recent log entries kept in memory per replica.
const RECENT: usize = 32;

/// Raft storage of one replica in a redb database. See the module docs.
pub struct RaftStore {
    db: Arc<redb::Database>,
    key: (u64, u64),
    hs: HardState,
    /// The latest snapshot's metadata (its data stays in the file).
    snap: SnapshotMeta,
    /// Terms of the entries after the snapshot.
    terms: Vec<u64>,
    /// The last entries (at most [`RECENT`]), for reads without the file.
    recent: std::collections::VecDeque<Entry>,
}

impl std::fmt::Debug for RaftStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftStore")
            .field("key", &self.key)
            .field("hs", &self.hs)
            .field("snapshot", &self.snap)
            .field("entries", &self.terms.len())
            .finish_non_exhaustive()
    }
}

fn put_u64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn u64(&mut self) -> Result<u64, String> {
        if self.0.len() < 8 {
            return Err("truncated record".into());
        }
        let (a, b) = self.0.split_at(8);
        self.0 = b;
        Ok(u64::from_le_bytes(a.try_into().map_err(|_| "bad record")?))
    }
    fn rest(&mut self) -> &[u8] {
        std::mem::take(&mut self.0)
    }
}

fn encode_membership(v: &mut Vec<u8>, m: &Membership) {
    put_u64(v, m.voters.len() as u64);
    for id in &m.voters {
        put_u64(v, *id);
    }
    put_u64(v, m.learners.len() as u64);
    for id in &m.learners {
        put_u64(v, *id);
    }
    put_u64(v, m.outgoing.len() as u64);
    for id in &m.outgoing {
        put_u64(v, *id);
    }
}

fn decode_membership(r: &mut Reader<'_>) -> Result<Membership, String> {
    let mut m = Membership::default();
    for _ in 0..r.u64()? {
        m.voters.insert(r.u64()?);
    }
    for _ in 0..r.u64()? {
        m.learners.insert(r.u64()?);
    }
    for _ in 0..r.u64()? {
        m.outgoing.insert(r.u64()?);
    }
    Ok(m)
}

fn encode_entry(e: &Entry) -> Vec<u8> {
    let mut v = Vec::new();
    put_u64(&mut v, e.term);
    match &e.payload {
        Payload::Noop => put_u64(&mut v, 0),
        Payload::Command(d) => {
            put_u64(&mut v, 1);
            v.extend_from_slice(d);
        }
        Payload::Membership(m) => {
            put_u64(&mut v, 2);
            encode_membership(&mut v, m);
        }
    }
    v
}

fn decode_entry(index: u64, b: &[u8]) -> Result<Entry, String> {
    let mut r = Reader(b);
    let term = r.u64()?;
    let payload = match r.u64()? {
        0 => Payload::Noop,
        1 => Payload::Command(r.rest().to_vec()),
        2 => Payload::Membership(decode_membership(&mut r)?),
        k => return Err(format!("unknown entry kind {k}")),
    };
    Ok(Entry {
        index,
        term,
        payload,
    })
}

fn encode_snapshot_meta(m: &SnapshotMeta) -> Vec<u8> {
    let mut v = Vec::new();
    put_u64(&mut v, m.index);
    put_u64(&mut v, m.term);
    encode_membership(&mut v, &m.membership);
    v
}

fn decode_snapshot_meta(b: &[u8]) -> Result<SnapshotMeta, String> {
    let mut r = Reader(b);
    Ok(SnapshotMeta {
        index: r.u64()?,
        term: r.u64()?,
        membership: decode_membership(&mut r)?,
    })
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn encode_hs(hs: HardState) -> Vec<u8> {
    let mut v = Vec::new();
    put_u64(&mut v, hs.term);
    put_u64(&mut v, hs.vote.unwrap_or(0));
    v
}

fn decode_hs(b: &[u8]) -> Result<HardState, String> {
    let mut r = Reader(b);
    let term = r.u64()?;
    let vote = r.u64()?;
    Ok(HardState {
        term,
        vote: (vote != 0).then_some(vote),
    })
}

/// A store's content: hard state, snapshot, log.
pub(crate) type Content = (HardState, Snapshot, Vec<Entry>);

impl RaftStore {
    /// Opens (recovering after a crash) or creates a store in a file of its
    /// own, `name`. A new store starts from `initial`: the group's initial
    /// membership as a snapshot at index 0 (or an empty one for a node that
    /// will be added to an existing group).
    pub fn open<D>(disk: &D, name: &str, initial: Snapshot) -> Result<Self, String>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        let db = Arc::new(Self::open_database(disk, name)?);
        Self::attach(db, (0, 0), initial, false)
    }

    /// Opens the database file `name`, creating it if missing. Creation is
    /// atomic: the file is built under a temporary name and renamed into
    /// place once durable (otherwise a crash, or an fsync error, before
    /// redb's first header is on disk would leave a file that can never be
    /// opened again).
    pub(crate) fn open_database<D>(disk: &D, name: &str) -> Result<redb::Database, String>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        let names = block_on(disk.list()).map_err(err)?;
        if !names.iter().any(|n| n == name) {
            let tmp = format!("{name}.new");
            if names.contains(&tmp) {
                block_on(disk.remove(&tmp)).map_err(err)?;
            }
            {
                let (fresh, failed) = Self::open_db_flagged(disk, &tmp, true)?;
                let w = fresh.begin_write().map_err(err)?;
                {
                    w.open_table(LOG).map_err(err)?;
                    w.open_table(STATE).map_err(err)?;
                    w.open_table(REPLICAS).map_err(err)?;
                    w.open_table(TOMBS).map_err(err)?;
                }
                w.commit().map_err(err)?;
                // Closing writes and syncs too, and redb ignores errors
                // then. If any fsync of the new file failed, its cached
                // pages may not be durable: reopening it now (in this
                // process, before a power cycle) would build on them, and
                // after the next power loss redb finds "primary is
                // corrupted despite 2-phase commit" (found by the Raft
                // simulation on disks when creation also wrote the initial
                // snapshot). Fail like any storage error instead; the
                // leftover temporary file is removed by the next attempt.
                drop(catch_unwind(AssertUnwindSafe(move || drop(fresh))));
                if failed.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(format!(
                        "I/O error while creating {name}; not reopened before a restart"
                    ));
                }
            }
            block_on(async {
                disk.rename(&tmp, name).await?;
                disk.sync_dir().await
            })
            .map_err(err)?;
        }
        Self::open_db(disk, name, false)
    }

    /// The store of replica `key` in `db`, created from `initial` if `db`
    /// has none (with `register`, recording in the same transaction that
    /// `db` holds this replica of its range).
    pub(crate) fn attach(
        db: Arc<redb::Database>,
        key: (u64, u64),
        initial: Snapshot,
        register: bool,
    ) -> Result<Self, String> {
        let (r, rid) = key;
        let (exists, registered) = {
            let read = db.begin_read().map_err(err)?;
            let t = read.open_table(STATE).map_err(err)?;
            let exists = t.get((r, rid, SNAP_META)).map_err(err)?.is_some();
            let registered = !register
                || read
                    .open_table(REPLICAS)
                    .map_err(err)?
                    .get(r)
                    .map_err(err)?
                    .is_some_and(|v| v.value() == rid);
            (exists, registered)
        };
        // Nothing written when reopening a replica (a node with thousands
        // starts without thousands of commits).
        if !exists || !registered {
            let w = db.begin_write().map_err(err)?;
            {
                if !exists {
                    let mut t = w.open_table(STATE).map_err(err)?;
                    t.insert(
                        (r, rid, SNAP_META),
                        encode_snapshot_meta(&initial.meta).as_slice(),
                    )
                    .map_err(err)?;
                    t.insert((r, rid, SNAP_DATA), initial.data.as_slice())
                        .map_err(err)?;
                }
                if !registered {
                    w.open_table(REPLICAS)
                        .map_err(err)?
                        .insert(r, rid)
                        .map_err(err)?;
                }
            }
            w.commit().map_err(err)?;
        }
        let mut s = Self {
            db,
            key,
            hs: HardState::default(),
            snap: initial.meta,
            terms: Vec::new(),
            recent: std::collections::VecDeque::new(),
        };
        let read = s.db.begin_read().map_err(err)?;
        {
            let t = read.open_table(STATE).map_err(err)?;
            if let Some(v) = t.get((r, rid, HS)).map_err(err)? {
                s.hs = decode_hs(v.value())?;
            }
            let m = t
                .get((r, rid, SNAP_META))
                .map_err(err)?
                .ok_or("raft store has no snapshot record")?;
            s.snap = decode_snapshot_meta(m.value())?;
        }
        let t = read.open_table(LOG).map_err(err)?;
        let first = s.snap.index + 1;
        for (expect, row) in
            (first..).zip(t.range((r, rid, first)..=(r, rid, u64::MAX)).map_err(err)?)
        {
            let (k, v) = row.map_err(err)?;
            let index = k.value().2;
            if index != expect {
                return Err(format!(
                    "raft log has a gap: expected {expect}, found {index}"
                ));
            }
            let e = decode_entry(index, v.value())?;
            s.terms.push(e.term);
            s.remember(e);
        }
        drop(t);
        drop(read);
        Ok(s)
    }

    /// Deletes every row of replica `key` (inside `w`).
    pub(crate) fn delete(w: &redb::WriteTransaction, key: (u64, u64)) -> Result<(), String> {
        let (r, rid) = key;
        w.open_table(LOG)
            .map_err(err)?
            .retain_in((r, rid, 0)..=(r, rid, u64::MAX), |_, _| false)
            .map_err(err)?;
        w.open_table(STATE)
            .map_err(err)?
            .retain_in((r, rid, 0)..=(r, rid, u64::MAX), |_, _| false)
            .map_err(err)?;
        Ok(())
    }

    /// Writes `content` as replica `key`'s whole store (inside `w`).
    pub(crate) fn put(
        w: &redb::WriteTransaction,
        key: (u64, u64),
        (hs, snap, log): &Content,
    ) -> Result<(), String> {
        let (r, rid) = key;
        let mut t = w.open_table(STATE).map_err(err)?;
        t.insert((r, rid, HS), encode_hs(*hs).as_slice())
            .map_err(err)?;
        t.insert(
            (r, rid, SNAP_META),
            encode_snapshot_meta(&snap.meta).as_slice(),
        )
        .map_err(err)?;
        t.insert((r, rid, SNAP_DATA), snap.data.as_slice())
            .map_err(err)?;
        let mut l = w.open_table(LOG).map_err(err)?;
        for e in log {
            l.insert((r, rid, e.index), encode_entry(e).as_slice())
                .map_err(err)?;
        }
        Ok(())
    }

    /// Reads a store kept in a file of its own by an earlier version (one
    /// replica per file), to move it into a shared database.
    pub(crate) fn read_old<D>(disk: &D, name: &str) -> Result<Content, String>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        let db = Self::open_db(disk, name, false)?;
        let read = db.begin_read().map_err(err)?;
        let t = read.open_table(OLD_STATE).map_err(err)?;
        let hs = match t.get("hs").map_err(err)? {
            Some(v) => decode_hs(v.value())?,
            None => HardState::default(),
        };
        let meta = decode_snapshot_meta(
            t.get("snap_meta")
                .map_err(err)?
                .ok_or("raft store has no snapshot record")?
                .value(),
        )?;
        let data = t
            .get("snap_data")
            .map_err(err)?
            .map(|d| d.value().to_vec())
            .unwrap_or_default();
        let l = read.open_table(OLD_LOG).map_err(err)?;
        let mut log = Vec::new();
        for row in l.range(meta.index + 1..).map_err(err)? {
            let (k, v) = row.map_err(err)?;
            log.push(decode_entry(k.value(), v.value())?);
        }
        Ok((hs, Snapshot { meta, data }, log))
    }

    /// Writes a store in the format of earlier versions (a file per
    /// replica), for migration tests.
    #[cfg(test)]
    pub(crate) fn write_old<D>(
        disk: &D,
        name: &str,
        (hs, snap, log): &Content,
    ) -> Result<(), String>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        let db = Self::open_db(disk, name, true)?;
        let w = db.begin_write().map_err(err)?;
        {
            let mut t = w.open_table(OLD_STATE).map_err(err)?;
            t.insert("hs", encode_hs(*hs).as_slice()).map_err(err)?;
            t.insert("snap_meta", encode_snapshot_meta(&snap.meta).as_slice())
                .map_err(err)?;
            t.insert("snap_data", snap.data.as_slice()).map_err(err)?;
            let mut l = w.open_table(OLD_LOG).map_err(err)?;
            for e in log {
                l.insert(e.index, encode_entry(e).as_slice()).map_err(err)?;
            }
        }
        w.commit().map_err(err)
    }

    fn open_db<D>(disk: &D, name: &str, create: bool) -> Result<redb::Database, String>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        Self::open_db_flagged(disk, name, create).map(|(db, _)| db)
    }

    /// [`Self::open_db`], with the backend's I/O failure flag.
    fn open_db_flagged<D>(
        disk: &D,
        name: &str,
        create: bool,
    ) -> Result<(redb::Database, Arc<std::sync::atomic::AtomicBool>), String>
    where
        D: Disk,
        D::File: DiskFile + std::fmt::Debug + 'static,
    {
        // Also makes an existing file durable as it reads back (see
        // `DiskBackend::make_durable_as_read`): a process restarted after an
        // fsync error, without a reboot, must not build on pages that only
        // the page cache holds.
        crate::backend::open_db_flagged(disk, name, create, Some(CACHE_BYTES))
    }

    fn write(
        &self,
        f: impl FnOnce(&redb::WriteTransaction) -> Result<(), String>,
    ) -> Result<(), String> {
        let w = self.db.begin_write().map_err(err)?;
        f(&w)?;
        w.commit().map_err(err)
    }

    fn pos(&self, index: u64) -> Option<usize> {
        index
            .checked_sub(self.snap.index + 1)
            .and_then(|i| usize::try_from(i).ok())
            .filter(|i| *i < self.terms.len())
    }

    /// Keeps `e` (the newest entry) among the recent ones.
    fn remember(&mut self, e: Entry) {
        self.recent.push_back(e);
        while self.recent.len() > RECENT {
            self.recent.pop_front();
        }
    }

    /// Drops recent entries at or below `index`, or (with `above`) above it.
    fn forget(&mut self, index: u64, above: bool) {
        self.recent.retain(|e| {
            if above {
                e.index <= index
            } else {
                e.index > index
            }
        });
    }

    fn put_snapshot(&self, w: &redb::WriteTransaction, snap: &Snapshot) -> Result<(), String> {
        let (r, rid) = self.key;
        let mut s = w.open_table(STATE).map_err(err)?;
        s.insert(
            (r, rid, SNAP_META),
            encode_snapshot_meta(&snap.meta).as_slice(),
        )
        .map_err(err)?;
        s.insert((r, rid, SNAP_DATA), snap.data.as_slice())
            .map_err(err)?;
        Ok(())
    }
}

impl Storage for RaftStore {
    fn hard_state(&self) -> HardState {
        self.hs
    }

    fn set_hard_state(&mut self, hs: HardState) -> Result<(), String> {
        let (r, rid) = self.key;
        let v = encode_hs(hs);
        self.write(|w| {
            w.open_table(STATE)
                .map_err(err)?
                .insert((r, rid, HS), v.as_slice())
                .map_err(err)?;
            Ok(())
        })?;
        self.hs = hs;
        Ok(())
    }

    fn snapshot_meta(&self) -> SnapshotMeta {
        self.snap.clone()
    }

    fn snapshot(&self) -> Result<Snapshot, String> {
        let (r, rid) = self.key;
        let read = self.db.begin_read().map_err(err)?;
        let t = read.open_table(STATE).map_err(err)?;
        let data = t
            .get((r, rid, SNAP_DATA))
            .map_err(err)?
            .map(|d| d.value().to_vec())
            .unwrap_or_default();
        Ok(Snapshot {
            meta: self.snap.clone(),
            data,
        })
    }

    fn last_index(&self) -> u64 {
        self.snap.index + self.terms.len() as u64
    }

    fn term(&self, index: u64) -> Option<u64> {
        if index == self.snap.index {
            return Some(self.snap.term);
        }
        self.pos(index).map(|p| self.terms[p])
    }

    fn entries(&self, lo: u64, hi: u64, max: usize) -> Result<Vec<Entry>, String> {
        if lo > hi {
            return Ok(Vec::new());
        }
        if self.pos(lo).is_none() || self.pos(hi).is_none() {
            return Err(format!("entries {lo}..={hi} not in the log"));
        }
        let hi = hi.min(lo.saturating_add(max.max(1) as u64 - 1));
        if self.recent.front().is_some_and(|e| e.index <= lo) {
            return Ok(self
                .recent
                .iter()
                .filter(|e| e.index >= lo && e.index <= hi)
                .cloned()
                .collect());
        }
        let (r, rid) = self.key;
        let read = self.db.begin_read().map_err(err)?;
        let t = read.open_table(LOG).map_err(err)?;
        let mut out = Vec::new();
        for row in t.range((r, rid, lo)..=(r, rid, hi)).map_err(err)? {
            let (k, v) = row.map_err(err)?;
            out.push(decode_entry(k.value().2, v.value())?);
        }
        if out.len() as u64 != hi - lo + 1 {
            return Err(format!("raft log is missing entries in {lo}..={hi}"));
        }
        Ok(out)
    }

    fn append(&mut self, entries: &[Entry]) -> Result<(), String> {
        let Some(first) = entries.first() else {
            return Ok(());
        };
        let last = self.last_index();
        if first.index <= self.snap.index || first.index > last + 1 {
            return Err(format!(
                "append at {} outside {}..={}",
                first.index,
                self.snap.index + 1,
                last + 1
            ));
        }
        let new_last = entries.last().map_or(0, |e| e.index);
        let (r, rid) = self.key;
        self.write(|w| {
            let mut t = w.open_table(LOG).map_err(err)?;
            // Drop the conflicting tail beyond what the new entries cover.
            for i in (new_last + 1)..=last {
                t.remove((r, rid, i)).map_err(err)?;
            }
            for e in entries {
                t.insert((r, rid, e.index), encode_entry(e).as_slice())
                    .map_err(err)?;
            }
            Ok(())
        })?;
        let keep = (first.index - self.snap.index - 1) as usize;
        self.terms.truncate(keep);
        self.terms.extend(entries.iter().map(|e| e.term));
        self.forget(first.index - 1, true);
        for e in entries {
            self.remember(e.clone());
        }
        Ok(())
    }

    fn install_snapshot(&mut self, snap: Snapshot) -> Result<(), String> {
        let (lo, hi) = (self.snap.index + 1, self.last_index());
        let (r, rid) = self.key;
        self.write(|w| {
            let mut t = w.open_table(LOG).map_err(err)?;
            for i in lo..=hi {
                t.remove((r, rid, i)).map_err(err)?;
            }
            drop(t);
            self.put_snapshot(w, &snap)
        })?;
        self.terms.clear();
        self.recent.clear();
        self.snap = snap.meta;
        Ok(())
    }

    fn compact(&mut self, snap: Snapshot) -> Result<(), String> {
        let Some(p) = self.pos(snap.meta.index) else {
            return Err(format!("compact at {} not in the log", snap.meta.index));
        };
        let lo = self.snap.index + 1;
        let (r, rid) = self.key;
        self.write(|w| {
            let mut t = w.open_table(LOG).map_err(err)?;
            for i in lo..=snap.meta.index {
                t.remove((r, rid, i)).map_err(err)?;
            }
            drop(t);
            self.put_snapshot(w, &snap)
        })?;
        self.terms.drain(..=p);
        self.forget(snap.meta.index, false);
        self.snap = snap.meta;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_core_io::EntropyExt;
    use fs_sim::disk::{FaultConfig, SimDisk};
    use fs_sim::rng::SimRng;
    use std::io;

    fn entry(index: u64, term: u64, d: &[u8]) -> Entry {
        Entry {
            index,
            term,
            payload: Payload::Command(d.to_vec()),
        }
    }

    fn initial() -> Snapshot {
        Snapshot {
            meta: SnapshotMeta {
                membership: Membership::voters([1, 2, 3]),
                ..SnapshotMeta::default()
            },
            data: Vec::new(),
        }
    }

    /// Whatever a call acknowledged survives power loss (torn writes and
    /// lost unsynced sectors included); a crash mid-call leaves either the
    /// old or the new state.
    /// A disk whose `n`-th fsync (counting every file's) fails, with the
    /// simulated disk's fsyncgate semantics: the failed writes stay visible
    /// until a power cycle but are not durable.
    #[derive(Clone)]
    struct NthSync {
        disk: SimDisk,
        count: Arc<std::sync::atomic::AtomicU64>,
        fail_at: u64,
    }
    struct NthSyncFile {
        file: fs_sim::disk::SimFile,
        of: NthSync,
    }
    const NO_FAULTS: FaultConfig = FaultConfig {
        fsync_fail: 0.0,
        sector_persist: 0.0,
        ns_persist: 0.0,
        bitrot: 0.0,
    };
    impl NthSync {
        fn wrap(&self, file: fs_sim::disk::SimFile) -> NthSyncFile {
            NthSyncFile {
                file,
                of: self.clone(),
            }
        }
    }
    impl Disk for NthSync {
        type File = NthSyncFile;
        async fn create(&self, name: &str) -> io::Result<NthSyncFile> {
            Ok(self.wrap(self.disk.create(name).await?))
        }
        async fn open(&self, name: &str) -> io::Result<NthSyncFile> {
            Ok(self.wrap(self.disk.open(name).await?))
        }
        async fn remove(&self, name: &str) -> io::Result<()> {
            self.disk.remove(name).await
        }
        async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.disk.rename(from, to).await
        }
        async fn list(&self) -> io::Result<Vec<String>> {
            self.disk.list().await
        }
        async fn sync_dir(&self) -> io::Result<()> {
            self.disk.sync_dir().await
        }
    }
    impl std::fmt::Debug for NthSyncFile {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "NthSyncFile")
        }
    }
    impl DiskFile for NthSyncFile {
        async fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.file.read_at(offset, buf).await
        }
        async fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.file.write_at(offset, data).await
        }
        async fn len(&self) -> io::Result<u64> {
            self.file.len().await
        }
        async fn truncate(&self, len: u64) -> io::Result<()> {
            self.file.truncate(len).await
        }
        async fn sync(&self) -> io::Result<()> {
            let n = self
                .of
                .count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if n == self.of.fail_at {
                self.of.disk.set_faults(FaultConfig {
                    fsync_fail: 1.0,
                    ..NO_FAULTS
                });
                let r = self.file.sync().await;
                self.of.disk.set_faults(NO_FAULTS);
                return r;
            }
            self.file.sync().await
        }
    }

    /// Whichever fsync fails while a store is created and first used (the
    /// creation's own, one redb makes while closing the new file, or a
    /// later one), the store reopens after a power loss: it never builds on
    /// pages that a failed fsync left cached but not durable. (Found by the
    /// Raft simulation on disks: closing the newly created file can sync,
    /// that error was swallowed, and the file was reopened in the same
    /// process; after the next power loss redb found "primary is corrupted
    /// despite 2-phase commit".)
    #[test]
    fn a_failed_fsync_while_creating_never_corrupts_the_store() {
        for fail_at in 1..=40u64 {
            let disk = SimDisk::new(SimRng::new(fail_at), NO_FAULTS);
            let flaky = NthSync {
                disk: disk.clone(),
                count: Arc::default(),
                fail_at,
            };
            if let Ok(mut st) = RaftStore::open(&flaky, "raft", initial()) {
                let _ = st.set_hard_state(HardState {
                    term: 2,
                    vote: Some(1),
                });
                let _ = st.append(&[entry(1, 2, b"a"), entry(2, 2, b"b")]);
                let _ = st.append(&[entry(3, 2, b"c")]);
            }
            disk.power_cycle();
            if let Err(e) = RaftStore::open(&disk, "raft", initial()) {
                assert!(
                    !e.contains("corrupted"),
                    "fsync {fail_at} failing: reopening after a power loss: {e}"
                );
            }
        }
    }

    #[test]
    fn acknowledged_changes_survive_power_loss() {
        for seed in 0..300u64 {
            let rng = SimRng::new(seed);
            let faults = if seed % 2 == 0 {
                FaultConfig::CRASH_ONLY
            } else {
                FaultConfig::swarm(&rng)
            };
            let disk = SimDisk::new(rng.fork(), faults);
            // What was acknowledged; and, if the last call failed, what it
            // would have made (a crash mid-call may leave either).
            let mut model = MemModel::default();
            let mut maybe: Option<MemModel> = None;
            for round in 0..6 {
                // Opening writes too, so it can fail (fail-stop) like any call.
                let mut opened = None;
                for _ in 0..20 {
                    match RaftStore::open(&disk, "raft", initial()) {
                        Ok(s) => {
                            opened = Some(s);
                            break;
                        }
                        Err(_) => disk.power_cycle(),
                    }
                }
                let Some(mut st) = opened else {
                    panic!("seed {seed} round {round}: cannot open after 20 power cycles");
                };
                match maybe.take() {
                    Some(alt) if alt.matches(&st) => model = alt,
                    _ => model.check(&st, seed, round),
                }
                disk.schedule_crash_after(rng.gen_range(1, 60));
                for _ in 0..20 {
                    let mut next = model.clone();
                    let r = match rng.gen_range(0, 4) {
                        0 => {
                            next.hs = HardState {
                                term: model.hs.term + 1,
                                vote: Some(rng.gen_range(1, 4)),
                            };
                            st.set_hard_state(next.hs)
                        }
                        1 | 2 => {
                            // Append, sometimes overwriting a tail.
                            let last = st.last_index();
                            let lo = st.snapshot_meta().index + 1;
                            let from = if last >= lo && rng.gen_bool(0.3) {
                                rng.gen_range(lo, last + 1)
                            } else {
                                last + 1
                            };
                            let term = model.hs.term.max(1);
                            let es: Vec<Entry> = (0..rng.gen_range(1, 4))
                                .map(|i| entry(from + i, term, &[round as u8, i as u8]))
                                .collect();
                            next.log.retain(|e| e.index < from);
                            next.log.extend(es.iter().cloned());
                            st.append(&es)
                        }
                        _ => {
                            let applied = model.log.len() as u64 / 2;
                            match model
                                .log
                                .iter()
                                .find(|e| e.index == model.snap.index + applied)
                            {
                                Some(e) if applied > 0 => {
                                    let snap = Snapshot {
                                        meta: SnapshotMeta {
                                            index: e.index,
                                            term: e.term,
                                            membership: Membership::voters([1, 2, 3]),
                                        },
                                        data: vec![7; 10],
                                    };
                                    let idx = e.index;
                                    next.log.retain(|e| e.index > idx);
                                    next.snap = snap.meta.clone();
                                    st.compact(snap)
                                }
                                _ => Ok(()),
                            }
                        }
                    };
                    match r {
                        Ok(()) => model = next,
                        Err(_) => {
                            maybe = Some(next); // fail-stop: restart from disk
                            break;
                        }
                    }
                }
                drop(st);
                disk.power_cycle();
            }
        }
    }

    /// A process that fail-stops on an fsync error and is restarted before
    /// the machine reboots reopens a file whose page cache still holds the
    /// pages that failed to sync (Linux keeps them, marked clean). Whatever
    /// it acknowledges from then on must survive a later power loss.
    #[test]
    fn restart_after_fsync_error_without_reboot_never_corrupts() {
        let mut hit = 0;
        for seed in 0..400u64 {
            let rng = SimRng::new(seed);
            let faults = FaultConfig {
                fsync_fail: 0.0,
                ..FaultConfig::swarm(&rng)
            };
            let disk = SimDisk::new(rng.fork(), faults);
            let ctx = format!("seed {seed} {faults:?}");
            let mut st = RaftStore::open(&disk, "raft", initial()).expect("create");
            let mut term = 1;
            let mut next = 1;
            for _ in 0..rng.gen_range(0, 8) {
                st.append(&[entry(next, 1, &[next as u8; 300])])
                    .expect("append");
                next += 1;
            }
            for restart in 0..rng.gen_range(1, 3) {
                // An fsync error in one of the next commits: fail-stop.
                disk.schedule_fsync_error(rng.gen_range(1, 6));
                for _ in 0..8 {
                    let r = if rng.gen_bool(0.3) {
                        term += 1;
                        st.set_hard_state(HardState {
                            term,
                            vote: Some(1),
                        })
                    } else if rng.gen_bool(0.2) && next > 2 {
                        let i = next - 1;
                        st.compact(Snapshot {
                            meta: SnapshotMeta {
                                index: i,
                                term: 1,
                                membership: Membership::voters([1, 2, 3]),
                            },
                            data: vec![restart as u8; 100],
                        })
                    } else {
                        let r = st.append(&[entry(next, 1, &[next as u8; 300])]);
                        next += 1;
                        r
                    };
                    if r.is_err() {
                        hit += 1;
                        break;
                    }
                }
                drop(st);
                // Process restart, no reboot: the page cache is kept.
                st = RaftStore::open(&disk, "raft", initial())
                    .unwrap_or_else(|e| panic!("{ctx}: restart {restart}: {e}"));
                term = st.hard_state().term;
                next = st.last_index() + 1;
            }
            // What the restarted process read and then acknowledged must
            // survive power loss. One append only: further commits could
            // happen to rewrite (copy-on-write) every page in question.
            let seen = st.hard_state();
            st.append(&[entry(next, 1, b"last")])
                .unwrap_or_else(|e| panic!("{ctx}: append after restart: {e}"));
            disk.crash_now();
            drop(st);
            disk.power_cycle();
            let st = RaftStore::open(&disk, "raft", initial())
                .unwrap_or_else(|e| panic!("{ctx}: after power loss: {e}"));
            assert_eq!(st.last_index(), next, "{ctx}: log");
            assert_eq!(st.hard_state(), seen, "{ctx}: hard state");
        }
        assert!(hit > 0, "no scheduled fsync error hit a commit");
    }

    #[derive(Default, Clone)]
    struct MemModel {
        hs: HardState,
        snap: SnapshotMeta,
        log: Vec<Entry>,
    }

    impl MemModel {
        fn matches(&self, st: &RaftStore) -> bool {
            let last = st.last_index();
            st.hard_state() == self.hs
                && st.snapshot_meta().index == self.snap.index
                && last == self.log.last().map_or(self.snap.index, |e| e.index)
                && (last <= self.snap.index
                    || st
                        .entries(self.snap.index + 1, last, usize::MAX)
                        .ok()
                        .as_ref()
                        == Some(&self.log))
        }

        fn check(&self, st: &RaftStore, seed: u64, round: u32) {
            let ctx = format!("seed {seed} round {round}");
            assert_eq!(st.hard_state(), self.hs, "{ctx}: hard state");
            assert_eq!(st.snapshot_meta().index, self.snap.index, "{ctx}: snapshot");
            let last = st.last_index();
            let want_last = self.log.last().map_or(self.snap.index, |e| e.index);
            assert_eq!(last, want_last, "{ctx}: last index");
            if last > self.snap.index {
                let got = st
                    .entries(self.snap.index + 1, last, usize::MAX)
                    .expect("entries");
                assert_eq!(got, self.log, "{ctx}: log");
            }
        }
    }
}
