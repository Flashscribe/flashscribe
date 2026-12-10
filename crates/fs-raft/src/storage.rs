//! The storage a node writes through. Every call that changes state must be
//! durable when it returns: Raft sends messages that depend on it right
//! after.

use crate::types::{Entry, HardState, Snapshot, SnapshotMeta};

/// Durable storage for one node of one group.
///
/// The log holds entries `snapshot.index + 1 ..= last_index()`.
pub trait Storage {
    /// Term and vote.
    fn hard_state(&self) -> HardState;
    /// Persists term and vote.
    fn set_hard_state(&mut self, hs: HardState) -> Result<(), String>;
    /// The latest snapshot's metadata (index 0 when there is none).
    fn snapshot_meta(&self) -> SnapshotMeta;
    /// The latest snapshot.
    fn snapshot(&self) -> Result<Snapshot, String>;
    /// Index of the last entry (the snapshot's index if the log is empty).
    fn last_index(&self) -> u64;
    /// Term of the entry at `index`; the snapshot's term at its index;
    /// `None` below the snapshot or past the end.
    fn term(&self, index: u64) -> Option<u64>;
    /// Entries `lo ..= hi`, at most `max` of them. `lo` must be above the
    /// snapshot.
    fn entries(&self, lo: u64, hi: u64, max: usize) -> Result<Vec<Entry>, String>;
    /// Appends `entries` (consecutive), first discarding every entry at or
    /// after `entries[0].index`, which is at most `last_index() + 1`.
    fn append(&mut self, entries: &[Entry]) -> Result<(), String>;
    /// Replaces the whole log with this snapshot.
    fn install_snapshot(&mut self, snap: Snapshot) -> Result<(), String>;
    /// Discards entries up to the snapshot's index, which is in the log.
    fn compact(&mut self, snap: Snapshot) -> Result<(), String>;
}

/// Storage in memory. "Durable" means it survives dropping the [`crate::Raft`]
/// that uses it, which is how the simulator models a crash with perfectly
/// durable storage.
#[derive(Debug, Clone, Default)]
pub struct MemStorage {
    hs: HardState,
    snap: Snapshot,
    log: Vec<Entry>,
}

impl MemStorage {
    /// Storage for a member of a new group whose initial membership is in
    /// the (empty) snapshot at index 0.
    pub fn new(snapshot: Snapshot) -> Self {
        Self {
            hs: HardState::default(),
            snap: snapshot,
            log: Vec::new(),
        }
    }

    fn pos(&self, index: u64) -> Option<usize> {
        index
            .checked_sub(self.snap.meta.index + 1)
            .and_then(|i| usize::try_from(i).ok())
            .filter(|i| *i < self.log.len())
    }
}

impl Storage for MemStorage {
    fn hard_state(&self) -> HardState {
        self.hs
    }
    fn set_hard_state(&mut self, hs: HardState) -> Result<(), String> {
        self.hs = hs;
        Ok(())
    }
    fn snapshot_meta(&self) -> SnapshotMeta {
        self.snap.meta.clone()
    }
    fn snapshot(&self) -> Result<Snapshot, String> {
        Ok(self.snap.clone())
    }
    fn last_index(&self) -> u64 {
        self.snap.meta.index + self.log.len() as u64
    }
    fn term(&self, index: u64) -> Option<u64> {
        if index == self.snap.meta.index {
            return Some(self.snap.meta.term);
        }
        self.pos(index).map(|p| self.log[p].term)
    }
    fn entries(&self, lo: u64, hi: u64, max: usize) -> Result<Vec<Entry>, String> {
        if lo > hi {
            return Ok(Vec::new());
        }
        let (Some(a), Some(b)) = (self.pos(lo), self.pos(hi)) else {
            return Err(format!("entries {lo}..={hi} not in the log"));
        };
        Ok(self.log[a..=b].iter().take(max).cloned().collect())
    }
    fn append(&mut self, entries: &[Entry]) -> Result<(), String> {
        let Some(first) = entries.first() else {
            return Ok(());
        };
        if first.index <= self.snap.meta.index || first.index > self.last_index() + 1 {
            return Err(format!(
                "append at {} outside {}..={}",
                first.index,
                self.snap.meta.index + 1,
                self.last_index() + 1
            ));
        }
        let keep = (first.index - self.snap.meta.index - 1) as usize;
        self.log.truncate(keep);
        self.log.extend_from_slice(entries);
        Ok(())
    }
    fn install_snapshot(&mut self, snap: Snapshot) -> Result<(), String> {
        self.log.clear();
        self.snap = snap;
        Ok(())
    }
    fn compact(&mut self, snap: Snapshot) -> Result<(), String> {
        let Some(p) = self.pos(snap.meta.index) else {
            return Err(format!("compact at {} not in the log", snap.meta.index));
        };
        self.log.drain(..=p);
        self.snap = snap;
        Ok(())
    }
}
