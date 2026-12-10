//! Metadata replicated across drives.
//!
//! [`ReplicatedMeta`] keeps one [`MetaStore`] per replica drive (normally 3)
//! and keeps their histories identical:
//!
//! * **Writes** run on every in-sync replica, in the same order (one writer at
//!   a time), and are acknowledged once a majority of all replicas committed
//!   them with the same result. A replica that fails, or disagrees with the
//!   leader, leaves the in-sync set and receives no further writes. Its
//!   history can therefore only fall behind, never diverge.
//! * Each replica records its position as `(term, seq)`: `seq` counts
//!   committed mutations, and `term` is bumped by every recovery, which then
//!   writes it to all in-sync replicas. Within a term there is one writer, so
//!   an equal `(term, seq)` means an identical history. Comparing positions by
//!   term first means a replica that missed a recovery (it was unreadable)
//!   and carries an older, divergent tail can never be chosen over the newer
//!   history, even with an equal or higher `seq`. This is Raft's term
//!   argument; the simulator found the divergence before terms existed.
//! * **Recovery** opens every reachable replica. It refuses to serve unless
//!   enough are readable that every acknowledged write is guaranteed present
//!   (an acknowledged write is on a majority, so `R - majority + 1` readable
//!   replicas must include one that has it). It takes the highest `seq` as
//!   leader, and rebuilds stale or unreadable replicas by atomically copying
//!   the leader's file.
//! * **Reads** go to the leader (the first in-sync replica), which has
//!   applied every acknowledged write.
//! * **Drive health is shared** with the data path (the `health` flags). A
//!   drive that failed an fsync (or any I/O) in this process is not trusted
//!   for namespace operations: after a failed directory fsync, Linux may have
//!   silently dropped earlier unsynced entries, so a later "successful"
//!   create/rename/fsync sequence may still not be durable. Replicas are
//!   therefore never rebuilt onto an unhealthy drive, and a replica failure
//!   marks its drive unhealthy. (The simulator found a rebuild that reported
//!   success but reverted after restart.)

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};

use fs_core_io::{Disk, DiskFile, block_on};

use crate::store::MetaStore;
use crate::{
    BucketRecord, DeleteRequest, Deleted, ErasurePart, Installed, ListPage, ListQuery, MetaError,
    ObjectRecord, PutCondition, UploadRecord, VersionPage, VersionQuery,
};

/// What recovery found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetaRecovery {
    /// Replicas configured.
    pub replicas: usize,
    /// Replicas that could be opened.
    pub opened: usize,
    /// Replicas rebuilt from the leader (stale or unreadable).
    pub rebuilt: usize,
    /// The recovered mutation sequence number.
    pub seq: u64,
    /// The new replication term.
    pub term: u64,
}

/// Metadata replicated on several drives. See the module docs.
pub struct ReplicatedMeta<D: Disk> {
    disks: Vec<D>,
    health: Arc<Vec<AtomicBool>>,
    /// Replica `i`'s flag in `health`.
    at: Vec<usize>,
    name: String,
    slots: RwLock<Vec<Option<Arc<MetaStore>>>>,
    writer: Mutex<Group>,
    changed: Condvar,
    stats: GroupStats,
    quorum: usize,
    poisoned: AtomicBool,
}

impl<D: Disk> std::fmt::Debug for ReplicatedMeta<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplicatedMeta")
            .field("replicas", &self.disks.len())
            .field(
                "in_sync",
                &self
                    .slots
                    .read()
                    .map(|s| s.iter().flatten().count())
                    .unwrap_or(0),
            )
            .field("quorum", &self.quorum)
            .finish()
    }
}

/// Group commit: concurrent mutations write into one open transaction per
/// replica and become durable together with one commit (two fsyncs) per
/// replica, instead of one commit each.
#[derive(Default)]
struct Group {
    /// The batch accepting mutations, if any.
    open: Option<Arc<Batch>>,
    /// A batch is being committed (outside the lock).
    committing: bool,
}

#[derive(Default)]
struct Batch {
    outcome: Mutex<Option<Outcome>>,
    members: std::sync::atomic::AtomicU64,
}

/// Group-commit counters.
#[derive(Debug, Default)]
pub struct GroupStats {
    /// Batches committed.
    pub batches: std::sync::atomic::AtomicU64,
    /// Mutations committed in batches.
    pub batched: std::sync::atomic::AtomicU64,
    /// Batches discarded because a member failed logically.
    pub retried: std::sync::atomic::AtomicU64,
    /// Mutations run alone after a logical failure in a batch.
    pub alone: std::sync::atomic::AtomicU64,
}

#[derive(Clone)]
enum Outcome {
    /// Durable on a quorum: the members' results stand.
    Committed,
    /// Not durable: every member fails with this.
    Failed(MetaError),
    /// Discarded before commit (a member hit a logical error): the members
    /// run again.
    Retry,
}

/// A replica and its `(term, seq)` position.
type Positioned = (Arc<MetaStore>, (u64, u64));

fn is_failure(e: &MetaError) -> bool {
    matches!(
        e,
        MetaError::Storage(_) | MetaError::Poisoned | MetaError::Corrupt(_)
    )
}

impl<D> ReplicatedMeta<D>
where
    D: Disk,
    D::File: DiskFile + std::fmt::Debug + 'static,
{
    /// Opens (recovering) the replicas, one per disk, in file `name`.
    pub fn open(disks: Vec<D>, name: &str) -> Result<(Self, MetaRecovery), MetaError> {
        let health = Arc::new((0..disks.len()).map(|_| AtomicBool::new(true)).collect());
        Self::open_with_health(disks, name, health)
    }

    /// Like [`Self::open`], sharing drive-health flags with the caller:
    /// `health[i]` is cleared when disk `i` fails, and unhealthy disks get no
    /// rebuilds.
    pub fn open_with_health(
        disks: Vec<D>,
        name: &str,
        health: Arc<Vec<AtomicBool>>,
    ) -> Result<(Self, MetaRecovery), MetaError> {
        let at = (0..disks.len()).collect();
        Self::open_with_health_at(disks, name, health, at)
    }

    /// Like [`Self::open_with_health`], with replica `i`'s health flag at
    /// `health[at[i]]` (metadata drives that are not the first ones).
    pub fn open_with_health_at(
        disks: Vec<D>,
        name: &str,
        health: Arc<Vec<AtomicBool>>,
        at: Vec<usize>,
    ) -> Result<(Self, MetaRecovery), MetaError> {
        let r = disks.len();
        if at.len() != r {
            return Err(MetaError::Storage(
                "metadata drive map does not match".into(),
            ));
        }
        let flag = |i: usize| at.get(i).and_then(|j| health.get(*j));
        let healthy = |i: usize| flag(i).is_some_and(|h| h.load(Ordering::SeqCst));
        let mark_failed = |i: usize| {
            if let Some(h) = flag(i) {
                h.store(false, Ordering::SeqCst);
            }
        };
        if r == 0 {
            return Err(MetaError::Storage("no metadata replicas configured".into()));
        }
        let quorum = r / 2 + 1;
        let min_readable = r - quorum + 1;
        // A brand-new set (no replica exists anywhere, every drive reachable)
        // is created. Otherwise only existing replicas are opened: a blank
        // replica on a replaced drive must never count towards the readable
        // threshold. It is rebuilt from the leader below. (Found by the
        // simulator: a replaced drive's fresh database let recovery proceed
        // with too few real replicas, losing an acknowledged write.)
        let present: Vec<Option<bool>> = disks
            .iter()
            .map(|d| block_on(d.list()).ok().map(|l| l.iter().any(|n| n == name)))
            .collect();
        let fresh = present.iter().all(|p| *p == Some(false));
        // Opening verifies every page of a replica, so open them in parallel
        // on disks that allow it (never under the simulator, whose runs must
        // be a pure function of the seed).
        let open_one = |d: &D, p: &Option<bool>| -> Option<Positioned> {
            let m = match p {
                Some(true) => MetaStore::open_existing(d, name),
                Some(false) if fresh => MetaStore::open(d, name),
                _ => return None,
            };
            m.and_then(|m| m.position().map(|pos| (Arc::new(m), pos)))
                .ok()
        };
        let mut slots: Vec<Option<Positioned>> = if disks.iter().all(Disk::allow_parallel) {
            std::thread::scope(|scope| {
                let handles: Vec<_> = disks
                    .iter()
                    .zip(&present)
                    .map(|(d, p)| scope.spawn(move || open_one(d, p)))
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().ok().flatten())
                    .collect()
            })
        } else {
            disks
                .iter()
                .zip(&present)
                .map(|(d, p)| open_one(d, p))
                .collect()
        };
        let opened = slots.iter().filter(|s| s.is_some()).count();
        if opened < min_readable {
            return Err(MetaError::Storage(format!(
                "only {opened} of {r} metadata replicas are readable; at least {min_readable} are needed to guarantee no acknowledged write is lost"
            )));
        }
        let best = slots
            .iter()
            .flatten()
            .map(|(_, p)| *p)
            .max()
            .unwrap_or((0, 0));
        let leader = slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|(_, p)| *p == best))
            .unwrap_or(0);
        let mut rebuilt = 0;
        for i in 0..r {
            if i == leader || slots[i].as_ref().is_some_and(|(_, p)| *p == best) {
                continue;
            }
            slots[i] = None; // close the stale replica before overwriting its file
            if !healthy(i) {
                continue;
            }
            let restored = copy_file(&disks[leader], &disks[i], name).is_ok()
                && MetaStore::open(&disks[i], name).is_ok_and(|m| {
                    let ok = m.position() == Ok(best);
                    if ok {
                        slots[i] = Some((Arc::new(m), best));
                    }
                    ok
                });
            if restored {
                rebuilt += 1;
            } else {
                mark_failed(i);
            }
        }
        let meta = Self {
            disks,
            health: health.clone(),
            at: at.clone(),
            name: name.to_string(),
            slots: RwLock::new(slots.into_iter().map(|s| s.map(|(m, _)| m)).collect()),
            writer: Mutex::new(Group::default()),
            changed: Condvar::new(),
            stats: GroupStats::default(),
            quorum,
            poisoned: AtomicBool::new(false),
        };
        // Start a new term on every in-sync replica (needs a write quorum).
        let term = best.0 + 1;
        meta.mutate(|m| m.set_term(term))?;
        let seq = best.1 + 1;
        Ok((
            meta,
            MetaRecovery {
                replicas: r,
                opened,
                rebuilt,
                seq,
                term,
            },
        ))
    }

    /// Opens a single, unreplicated store (one drive).
    pub fn single(disk: D, name: &str) -> Result<Self, MetaError> {
        Self::open(vec![disk], name).map(|(m, _)| m)
    }

    fn live(&self) -> Vec<(usize, Arc<MetaStore>)> {
        let slots = self.slots.read().unwrap_or_else(|e| e.into_inner());
        slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.clone().map(|m| (i, m)))
            .collect()
    }

    fn drop_replica(&self, i: usize) {
        let mut slots = self.slots.write().unwrap_or_else(|e| e.into_inner());
        slots[i] = None;
        if let Some(h) = self.flag(i) {
            h.store(false, Ordering::SeqCst);
        }
    }

    fn slot(&self, i: usize) -> Option<Arc<MetaStore>> {
        self.slots
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(i)
            .cloned()
            .flatten()
    }

    fn flag(&self, i: usize) -> Option<&AtomicBool> {
        self.at.get(i).and_then(|j| self.health.get(*j))
    }

    fn healthy(&self, i: usize) -> bool {
        self.flag(i).is_some_and(|h| h.load(Ordering::SeqCst))
    }

    /// Replicas currently in sync.
    pub fn in_sync(&self) -> usize {
        self.live().len()
    }

    /// Indices (into the replica disks) of the replicas currently in sync.
    pub fn in_sync_indices(&self) -> Vec<usize> {
        self.live().into_iter().map(|(i, _)| i).collect()
    }

    /// Configured replicas.
    pub fn replicas(&self) -> usize {
        self.disks.len()
    }

    /// Whether writes are impossible (quorum lost).
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }

    /// Applies a mutation to all in-sync replicas.
    ///
    /// Concurrent mutations are group-committed: each writes into the open
    /// batch transaction of every replica (in arrival order, the same on
    /// every replica), and the batch is committed durably once, with the
    /// replicas committing in parallel where the disks allow. A caller
    /// returns only after its batch is durable on a quorum.
    ///
    /// A mutation can fail logically after writing part of its changes (the
    /// transaction used to roll them back), and redb cannot roll back part
    /// of a transaction. So when a mutation fails logically inside a batch,
    /// the whole batch is discarded, the other members run again in a new
    /// one, and the failing mutation runs again alone, in its own
    /// transaction, which gives the authoritative result.
    pub fn mutate<T: PartialEq>(
        &self,
        op: impl Fn(&MetaStore) -> Result<T, MetaError>,
    ) -> Result<T, MetaError> {
        // The whole mutation blocks (the group lock, waiting for the batch to
        // commit), not just its disk calls: run it where blocking is allowed.
        // Otherwise each waiting caller holds an executor worker, so no more
        // callers than workers can share a batch.
        fs_core_io::real::run_blocking(|| self.mutate_now(&op))
    }

    fn mutate_now<T: PartialEq>(
        &self,
        op: &impl Fn(&MetaStore) -> Result<T, MetaError>,
    ) -> Result<T, MetaError> {
        let mut g = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let mut solo = false;
        let mut retries = 0;
        'run: loop {
            if self.is_poisoned() {
                return Err(MetaError::Poisoned);
            }
            if solo {
                // Alone: hold the group lock so no batch opens meanwhile.
                let held = self.idle(g);
                let r = self.apply_alone(&op);
                drop(held);
                self.changed.notify_all();
                return r;
            }
            if g.open.is_none() {
                for (i, m) in self.live() {
                    if let Err(e) = m.begin_batch()
                        && is_failure(&e)
                    {
                        self.drop_replica(i);
                    }
                }
                g.open = Some(Arc::new(Batch::default()));
            }
            let batch = g.open.clone().unwrap_or_default();
            batch.members.fetch_add(1, Ordering::Relaxed);
            let mut leader: Option<Result<T, MetaError>> = None;
            let mut agree = 0;
            for (i, m) in self.live() {
                let r = op(&m);
                if matches!(&r, Err(e) if is_failure(e)) {
                    m.abort_batch();
                    self.drop_replica(i);
                    continue;
                }
                match &leader {
                    None => {
                        leader = Some(r);
                        agree += 1;
                    }
                    Some(l) if *l == r => agree += 1,
                    Some(_) => {
                        m.abort_batch();
                        self.drop_replica(i);
                    }
                }
            }
            match leader {
                Some(Err(_)) => {
                    // A logical failure: discard the batch; run again alone.
                    self.stats.retried.fetch_add(1, Ordering::Relaxed);
                    self.stats.alone.fetch_add(1, Ordering::Relaxed);
                    self.end_batch(&mut g, &batch, Outcome::Retry);
                    solo = true;
                    continue 'run;
                }
                Some(Ok(v)) if agree >= self.quorum => {
                    // Wait for the batch to become durable (committing it
                    // ourselves if nobody else is).
                    loop {
                        let outcome = batch
                            .outcome
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        match outcome {
                            Some(Outcome::Committed) => return Ok(v),
                            Some(Outcome::Failed(e)) => return Err(e),
                            Some(Outcome::Retry) => {
                                // Discarded by another member's failure; after
                                // a few, run alone (no starvation).
                                retries += 1;
                                solo = retries >= 3;
                                continue 'run;
                            }
                            None => {}
                        }
                        let mine = g.open.as_ref().is_some_and(|b| Arc::ptr_eq(b, &batch));
                        if mine && !g.committing {
                            g.open = None;
                            g.committing = true;
                            drop(g);
                            let outcome = self.commit_all();
                            if matches!(outcome, Outcome::Committed) {
                                self.stats.batches.fetch_add(1, Ordering::Relaxed);
                                self.stats.batched.fetch_add(
                                    batch.members.load(Ordering::Relaxed),
                                    Ordering::Relaxed,
                                );
                            }
                            g = self.writer.lock().unwrap_or_else(|e| e.into_inner());
                            *batch.outcome.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(outcome);
                            g.committing = false;
                            self.changed.notify_all();
                        } else {
                            g = self.changed.wait(g).unwrap_or_else(|e| e.into_inner());
                        }
                    }
                }
                _ => {
                    let e = self.quorum_lost(agree);
                    self.end_batch(&mut g, &batch, Outcome::Failed(e.clone()));
                    return Err(e);
                }
            }
        }
    }

    /// Group-commit counters.
    pub fn group_stats(&self) -> &GroupStats {
        &self.stats
    }

    fn quorum_lost(&self, agree: usize) -> MetaError {
        self.poisoned.store(true, Ordering::SeqCst);
        MetaError::Storage(format!(
            "metadata write quorum lost: {agree} of {} replicas committed, {} needed",
            self.disks.len(),
            self.quorum
        ))
    }

    /// Discards the open batch on every replica and tells its members.
    fn end_batch(&self, g: &mut MutexGuard<'_, Group>, batch: &Arc<Batch>, outcome: Outcome) {
        for (_, m) in self.live() {
            m.abort_batch();
        }
        *batch.outcome.lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
        if g.open.as_ref().is_some_and(|b| Arc::ptr_eq(b, batch)) {
            g.open = None;
        }
        self.changed.notify_all();
    }

    /// Waits until no batch is open or committing (for work that needs the
    /// replicas to itself).
    fn idle<'a>(&self, mut g: MutexGuard<'a, Group>) -> MutexGuard<'a, Group> {
        while g.open.is_some() || g.committing {
            g = self.changed.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        g
    }

    /// Commits the batch on every live replica (in parallel where the disks
    /// allow it).
    fn commit_all(&self) -> Outcome {
        let live = self.live();
        let parallel = self.disks.first().is_some_and(|d| d.allow_parallel());
        let results: Vec<(usize, Result<(), MetaError>)> = if parallel && live.len() > 1 {
            std::thread::scope(|s| {
                let handles: Vec<_> = live
                    .iter()
                    .map(|(i, m)| (*i, s.spawn(move || m.commit_batch())))
                    .collect();
                handles
                    .into_iter()
                    .map(|(i, h)| {
                        (
                            i,
                            h.join().unwrap_or_else(|_| {
                                Err(MetaError::Storage("commit thread panicked".into()))
                            }),
                        )
                    })
                    .collect()
            })
        } else {
            live.iter().map(|(i, m)| (*i, m.commit_batch())).collect()
        };
        let mut committed = 0;
        for (i, r) in results {
            match r {
                Ok(()) => committed += 1,
                Err(_) => self.drop_replica(i),
            }
        }
        if committed >= self.quorum {
            Outcome::Committed
        } else {
            Outcome::Failed(self.quorum_lost(committed))
        }
    }

    /// One mutation in its own transaction on every replica (no batch open).
    fn apply_alone<T: PartialEq>(
        &self,
        op: &impl Fn(&MetaStore) -> Result<T, MetaError>,
    ) -> Result<T, MetaError> {
        let mut leader: Option<Result<T, MetaError>> = None;
        let mut agree = 0;
        for (i, m) in self.live() {
            let r = op(&m);
            if matches!(&r, Err(e) if is_failure(e)) {
                self.drop_replica(i);
                continue;
            }
            match &leader {
                None => {
                    leader = Some(r);
                    agree += 1;
                }
                Some(l) if *l == r => agree += 1,
                Some(_) => self.drop_replica(i), // diverged: never trust it again without a rebuild
            }
        }
        match leader {
            Some(r) if agree >= self.quorum => r,
            _ => Err(self.quorum_lost(agree)),
        }
    }

    /// Runs a read on the leader, falling over to the next replica on failure.
    pub fn query<T>(
        &self,
        op: impl Fn(&MetaStore) -> Result<T, MetaError>,
    ) -> Result<T, MetaError> {
        let mut last = MetaError::Poisoned;
        for (i, m) in self.live() {
            match op(&m) {
                Err(e) if is_failure(&e) => {
                    self.drop_replica(i);
                    last = e;
                }
                r => return r,
            }
        }
        Err(last)
    }

    /// Rebuilds out-of-sync replicas whose drives are reachable, while no
    /// writes run. Returns how many were restored.
    pub fn heal(&self) -> usize {
        let _w = self.idle(self.writer.lock().unwrap_or_else(|e| e.into_inner()));
        let live = self.live();
        let Some((leader_idx, leader)) = live.first().cloned() else {
            return 0;
        };
        let Ok(pos) = leader.position() else { return 0 };
        let mut restored = 0;
        for i in 0..self.disks.len() {
            if live.iter().any(|(j, _)| *j == i) || !self.healthy(i) {
                continue;
            }
            if copy_file(&self.disks[leader_idx], &self.disks[i], &self.name).is_ok()
                && let Ok(m) = MetaStore::open(&self.disks[i], &self.name)
                && m.position() == Ok(pos)
            {
                let mut slots = self.slots.write().unwrap_or_else(|e| e.into_inner());
                slots[i] = Some(Arc::new(m));
                restored += 1;
                continue;
            }
            if let Some(h) = self.flag(i) {
                h.store(false, Ordering::SeqCst);
            }
        }
        if self.live().len() >= self.quorum {
            self.poisoned.store(false, Ordering::SeqCst);
        }
        restored
    }

    /// Re-verifies every in-sync replica against bit rot that happened while
    /// running (open already verifies at startup). One replica at a time is
    /// taken out of service under the writer lock, closed, and reopened with
    /// a full integrity check; the others keep serving. A corrupt replica is
    /// rebuilt from another. Returns `(verified, rebuilt)`.
    pub fn scrub(&self) -> (usize, usize) {
        let (mut verified, mut rebuilt) = (0, 0);
        let indices: Vec<usize> = self.in_sync_indices();
        for i in indices {
            let _w = self.idle(self.writer.lock().unwrap_or_else(|e| e.into_inner()));
            let others: Vec<usize> = self
                .in_sync_indices()
                .into_iter()
                .filter(|&j| j != i)
                .collect();
            // Never take a replica out if the rest would not form a quorum.
            if others.len() < self.quorum || !self.in_sync_indices().contains(&i) {
                continue;
            }
            let leader_idx = others[0];
            let Some(pos) = self.slot(leader_idx).and_then(|m| m.position().ok()) else {
                continue;
            };
            let Some(taken) = self.slots.write().unwrap_or_else(|e| e.into_inner())[i].take()
            else {
                continue;
            };
            // Wait for readers still holding this replica, so it is never
            // open twice; give up (put it back) if they linger.
            let mut taken = taken;
            let mut spins = 0;
            while Arc::strong_count(&taken) > 1 && spins < 100_000 {
                std::thread::yield_now();
                spins += 1;
            }
            match Arc::try_unwrap(taken) {
                // Closing may write (and fail). A file whose fsync failed
                // shows cached pages that never became durable: reopening
                // it would verify them and build on them (found by the
                // simulator: a replica truncated below its own layout
                // after the next power loss). Out of service until a
                // restart, like any drive with a failed fsync.
                Ok(m) => {
                    if !m.close() {
                        self.drop_replica(i);
                        continue;
                    }
                }
                Err(back) => {
                    taken = back;
                    self.slots.write().unwrap_or_else(|e| e.into_inner())[i] = Some(taken);
                    continue;
                }
            }
            let mut restored = MetaStore::open_existing(&self.disks[i], &self.name)
                .ok()
                .filter(|m| m.position() == Ok(pos));
            if restored.is_some() {
                verified += 1;
            } else if self.healthy(i) {
                restored = copy_file(&self.disks[leader_idx], &self.disks[i], &self.name)
                    .ok()
                    .and_then(|()| MetaStore::open(&self.disks[i], &self.name).ok())
                    .filter(|m| m.position() == Ok(pos));
                if restored.is_some() {
                    rebuilt += 1;
                }
            }
            match restored {
                Some(m) => {
                    self.slots.write().unwrap_or_else(|e| e.into_inner())[i] = Some(Arc::new(m))
                }
                None => self.drop_replica(i),
            }
        }
        (verified, rebuilt)
    }

    // --- the MetaStore API, replicated -------------------------------------

    /// See [`MetaStore::create_bucket`].
    pub fn create_bucket(&self, name: &str, rec: &BucketRecord) -> Result<(), MetaError> {
        self.mutate(|m| m.create_bucket(name, rec))
    }
    /// See [`MetaStore::delete_bucket`].
    pub fn delete_bucket(&self, name: &str) -> Result<(), MetaError> {
        self.mutate(|m| m.delete_bucket(name))
    }
    /// See [`MetaStore::get_bucket`].
    pub fn get_bucket(&self, name: &str) -> Result<Option<BucketRecord>, MetaError> {
        self.query(|m| m.get_bucket(name))
    }
    /// See [`MetaStore::list_buckets`].
    pub fn list_buckets(&self) -> Result<Vec<(String, BucketRecord)>, MetaError> {
        self.query(MetaStore::list_buckets)
    }
    /// See [`MetaStore::get_object`].
    pub fn get_object(&self, bucket: &str, key: &str) -> Result<Option<ObjectRecord>, MetaError> {
        self.query(|m| m.get_object(bucket, key))
    }
    /// See [`MetaStore::put_object_if`].
    pub fn put_object_if(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        self.mutate(|m| m.put_object_if(bucket, key, rec, cond))
    }
    /// See [`MetaStore::install_replica`].
    pub fn install_replica(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<Installed, MetaError> {
        self.mutate(|m| m.install_replica(bucket, key, rec))
    }
    /// See [`MetaStore::set_order_salt`].
    pub fn set_order_salt(&self, salt: u64) -> Result<(), MetaError> {
        self.mutate(|m| m.set_order_salt(salt))
    }
    /// See [`MetaStore::delete_object`].
    pub fn delete_object(
        &self,
        bucket: &str,
        key: &str,
        req: &DeleteRequest,
    ) -> Result<Deleted, MetaError> {
        self.mutate(|m| m.delete_object(bucket, key, req))
    }
    /// See [`MetaStore::get_version`].
    pub fn get_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        self.query(|m| m.get_version(bucket, key, version_id))
    }
    /// See [`MetaStore::update_version`].
    pub fn update_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        f: impl Fn(&mut ObjectRecord) -> Result<(), MetaError>,
    ) -> Result<ObjectRecord, MetaError> {
        self.mutate(|m| m.update_version(bucket, key, version_id, &f))
    }
    /// See [`MetaStore::update_bucket`].
    pub fn update_bucket(
        &self,
        name: &str,
        f: impl Fn(&mut BucketRecord) -> Result<(), MetaError>,
    ) -> Result<BucketRecord, MetaError> {
        self.mutate(|m| m.update_bucket(name, &f))
    }
    /// See [`MetaStore::list_versions`].
    pub fn list_versions(&self, bucket: &str, q: &VersionQuery) -> Result<VersionPage, MetaError> {
        self.query(|m| m.list_versions(bucket, q))
    }
    /// See [`MetaStore::list_objects`].
    pub fn list_objects(&self, bucket: &str, q: &ListQuery) -> Result<ListPage, MetaError> {
        self.query(|m| m.list_objects(bucket, q))
    }
    /// See [`MetaStore::iam_apply`].
    pub fn iam_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        self.mutate(|m| m.iam_apply(changes))
    }
    /// See [`MetaStore::events_enqueue`].
    pub fn events_enqueue(&self, events: &[String]) -> Result<u64, MetaError> {
        self.mutate(|m| m.events_enqueue(events))
    }
    /// See [`MetaStore::events_pending`].
    pub fn events_pending(&self, limit: usize) -> Result<Vec<(u64, String)>, MetaError> {
        self.query(|m| m.events_pending(limit))
    }
    /// See [`MetaStore::events_pending_after`].
    pub fn events_pending_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, String)>, MetaError> {
        self.query(|m| m.events_pending_after(after, limit))
    }
    /// See [`MetaStore::events_done`].
    pub fn events_done(&self, ids: &[u64]) -> Result<(), MetaError> {
        self.mutate(|m| m.events_done(ids))
    }
    /// See [`MetaStore::sys_get`].
    pub fn sys_get(&self, name: &str) -> Result<Option<String>, MetaError> {
        self.query(|m| m.sys_get(name))
    }
    /// See [`MetaStore::sys_set`].
    pub fn sys_set(&self, name: &str, value: Option<&str>) -> Result<(), MetaError> {
        self.mutate(|m| m.sys_set(name, value))
    }
    /// See [`MetaStore::sys_remove`].
    pub fn sys_remove(&self, names: &[String]) -> Result<(), MetaError> {
        self.mutate(|m| m.sys_remove(names))
    }
    /// See [`MetaStore::sys_apply`].
    pub fn sys_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        self.mutate(|m| m.sys_apply(changes))
    }
    /// See [`MetaStore::sys_scan`].
    pub fn sys_scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>, MetaError> {
        self.query(|m| m.sys_scan(prefix, after, limit))
    }
    /// See [`MetaStore::iam_all`].
    pub fn iam_all(&self) -> Result<Vec<(String, String)>, MetaError> {
        self.query(MetaStore::iam_all)
    }
    /// See [`MetaStore::gc_pending`].
    pub fn gc_pending(&self) -> Result<Vec<String>, MetaError> {
        self.query(MetaStore::gc_pending)
    }
    /// See [`MetaStore::gc_done`].
    pub fn gc_done(&self, files: &[String]) -> Result<(), MetaError> {
        self.mutate(|m| m.gc_done(files))
    }
    /// See [`MetaStore::create_upload`].
    pub fn create_upload(&self, id: &str, rec: &UploadRecord) -> Result<(), MetaError> {
        self.mutate(|m| m.create_upload(id, rec))
    }
    /// See [`MetaStore::get_upload`].
    pub fn get_upload(&self, id: &str) -> Result<Option<UploadRecord>, MetaError> {
        self.query(|m| m.get_upload(id))
    }
    /// See [`MetaStore::put_upload_part`].
    pub fn put_upload_part(&self, id: &str, part: &ErasurePart) -> Result<(), MetaError> {
        self.mutate(|m| m.put_upload_part(id, part))
    }
    /// See [`MetaStore::abort_upload`].
    pub fn abort_upload(&self, id: &str) -> Result<UploadRecord, MetaError> {
        self.mutate(|m| m.abort_upload(id))
    }
    /// See [`MetaStore::complete_upload`].
    pub fn complete_upload(
        &self,
        id: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        self.mutate(|m| m.complete_upload(id, rec, cond))
    }
    /// See [`MetaStore::list_uploads`].
    pub fn list_uploads(&self, bucket: &str) -> Result<Vec<(String, UploadRecord)>, MetaError> {
        self.query(|m| m.list_uploads(bucket))
    }
    /// See [`MetaStore::referenced_files`].
    pub fn referenced_files(&self) -> Result<std::collections::BTreeSet<String>, MetaError> {
        self.query(MetaStore::referenced_files)
    }
}

/// Atomically replaces `name` on `dst` with a copy of it from `src`.
fn copy_file<D: Disk>(src: &D, dst: &D, name: &str) -> io::Result<()> {
    block_on(async {
        let from = src.open(name).await?;
        let len = from.len().await?;
        let tmp = format!("{name}.rebuild");
        // Never reuse a leftover temp file: its directory entry may not be
        // durable even though it is visible.
        if dst.list().await?.contains(&tmp) {
            dst.remove(&tmp).await?;
            dst.sync_dir().await?;
        }
        let to = dst.create(&tmp).await?;
        let mut off = 0u64;
        while off < len {
            let n = (len - off).min(1 << 20) as usize;
            let chunk = fs_core_io::disk::read_exact_at(&from, off, n).await?;
            to.write_at(off, &chunk).await?;
            off += n as u64;
        }
        to.sync().await?;
        dst.rename(&tmp, name).await?;
        dst.sync_dir().await
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Storage;
    use fs_sim::{FaultConfig, SimDisk, SimRng};

    fn obj(v: &str) -> ObjectRecord {
        ObjectRecord {
            size: v.len() as u64,
            etag: "e".into(),
            crc32c: 0,
            last_modified_ms: 0,
            content_type: String::new(),
            headers: vec![],
            user_meta: vec![],
            storage: Storage::Inline(v.as_bytes().to_vec()),
            ..ObjectRecord::default()
        }
    }

    fn disks(n: u64) -> Vec<SimDisk> {
        (0..n)
            .map(|i| SimDisk::new(SimRng::new(i), FaultConfig::CRASH_ONLY))
            .collect()
    }

    #[test]
    fn writes_reach_all_replicas_and_survive_loss_of_one() {
        let d = disks(3);
        {
            let (m, rec) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
            assert_eq!((rec.opened, rec.rebuilt), (3, 0));
            m.create_bucket("b", &BucketRecord::default())
                .expect("bucket");
            m.put_object_if("b", "k", &obj("v1"), &PutCondition::Always)
                .expect("put");
        }
        d[1].kill();
        for x in &d {
            x.power_cycle();
        }
        let (m, rec) = ReplicatedMeta::open(d.clone(), "meta").expect("open with one dead drive");
        assert_eq!(rec.opened, 2);
        assert_eq!(
            m.get_object("b", "k").expect("get").map(|r| r.storage),
            Some(obj("v1").storage)
        );
        // Writes still reach a quorum (2 of 3).
        m.put_object_if("b", "k", &obj("v2"), &PutCondition::Always)
            .expect("put with 2 of 3");
        assert_eq!(m.in_sync(), 2);
    }

    #[test]
    fn stale_replica_is_rebuilt_from_leader() {
        let d = disks(3);
        {
            let (m, _) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
            m.create_bucket("b", &BucketRecord::default())
                .expect("bucket");
        }
        // Drive 2 misses a write (simulate: write with it detached).
        {
            let (m, _) = ReplicatedMeta::open(d[..2].to_vec(), "meta").expect("open two");
            m.put_object_if("b", "k", &obj("new"), &PutCondition::Always)
                .expect("put");
        }
        let (m, rec) = ReplicatedMeta::open(d.clone(), "meta").expect("reopen all");
        assert_eq!(rec.rebuilt, 1, "{rec:?}");
        assert_eq!(m.in_sync(), 3);
        // The rebuilt replica serves the latest state on its own.
        let only = MetaStore::open(&d[2], "meta").expect("open replica 2");
        drop(m);
        assert_eq!(
            only.get_object("b", "k").expect("get").map(|r| r.storage),
            Some(obj("new").storage)
        );
    }

    #[test]
    fn refuses_to_open_without_enough_replicas() {
        let d = disks(3);
        drop(ReplicatedMeta::open(d.clone(), "meta").expect("open"));
        d[0].kill();
        d[1].kill();
        let err = ReplicatedMeta::open(d.clone(), "meta").expect_err("must refuse");
        assert!(matches!(err, MetaError::Storage(m) if m.contains("needed")));
    }

    #[test]
    fn losing_quorum_stops_writes_and_restart_restores() {
        let d = disks(3);
        let (m, _) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
        m.create_bucket("b", &BucketRecord::default())
            .expect("bucket");
        d[1].crash_now();
        d[2].crash_now();
        assert!(
            m.put_object_if("b", "k", &obj("x"), &PutCondition::Always)
                .is_err()
        );
        assert!(m.is_poisoned());
        // The drives come back, but they failed in this process: a runtime
        // heal must not trust them (their earlier namespace changes may not
        // be durable).
        d[1].power_cycle();
        d[2].power_cycle();
        assert_eq!(m.heal(), 0);
        assert!(m.is_poisoned());
        drop(m);
        // A restart re-establishes trust and rebuilds them.
        let (m, rec) = ReplicatedMeta::open(d.clone(), "meta").expect("reopen");
        assert_eq!(m.in_sync(), 3, "{rec:?}");
        m.put_object_if("b", "k", &obj("y"), &PutCondition::Always)
            .expect("writes again");
    }

    #[test]
    fn runtime_heal_restores_a_healthy_lagging_replica() {
        let d = disks(3);
        {
            let (m, _) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
            m.create_bucket("b", &BucketRecord::default())
                .expect("bucket");
        }
        // Replica 2's file disappears (e.g. removed by an operator) while its drive is healthy.
        fs_core_io::block_on(d[2].remove("meta")).expect("remove");
        let (m, rec) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
        assert_eq!(rec.rebuilt, 1, "rebuilt at open: {rec:?}");
        assert_eq!(m.in_sync(), 3);
    }

    #[test]
    fn blank_replacement_replicas_do_not_count() {
        let mut d = disks(3);
        {
            let (m, _) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
            m.create_bucket("b", &BucketRecord::default())
                .expect("bucket");
        }
        // Two drives replaced by blank ones: only one real replica remains,
        // which cannot prove it has every acknowledged write.
        d[0] = SimDisk::new(SimRng::new(50), FaultConfig::CRASH_ONLY);
        d[1] = SimDisk::new(SimRng::new(51), FaultConfig::CRASH_ONLY);
        assert!(ReplicatedMeta::open(d.clone(), "meta").is_err());
        // One blank replacement is fine: rebuilt from the two real replicas.
        let mut d = disks(3);
        drop(ReplicatedMeta::open(d.clone(), "meta").expect("open"));
        d[0] = SimDisk::new(SimRng::new(52), FaultConfig::CRASH_ONLY);
        let (_, rec) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
        assert_eq!((rec.opened, rec.rebuilt), (2, 1));
    }

    /// A replica that missed a recovery must lose to the newer term even
    /// with an equal sequence number (it carries a divergent, unacked tail).
    #[test]
    fn older_term_never_wins() {
        let d = disks(3);
        {
            let (m, _) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
            m.create_bucket("b", &BucketRecord::default())
                .expect("bucket");
        }
        // Replica 0 alone takes an unacknowledged write in the old term.
        {
            let only = MetaStore::open_existing(&d[0], "meta").expect("open 0");
            only.put_object_if("b", "x", &obj("unacked"), &PutCondition::Always)
                .expect("put");
        }
        // Recovery without replica 0 (unreadable): replicas 1 and 2 form a new term
        // and acknowledge a write, reaching the same seq as replica 0.
        {
            let (m, rec) = ReplicatedMeta::open(d[1..].to_vec(), "meta").expect("open 1,2");
            assert!(rec.term >= 2);
            m.put_object_if("b", "y", &obj("acked"), &PutCondition::Always)
                .expect("put");
        }
        // Everyone back: the newer term wins, replica 0 is rebuilt.
        let (m, rec) = ReplicatedMeta::open(d.clone(), "meta").expect("open all");
        assert_eq!(
            m.get_object("b", "y").expect("get").map(|r| r.storage),
            Some(obj("acked").storage),
            "{rec:?}"
        );
        assert_eq!(m.get_object("b", "x").expect("get"), None);
        assert_eq!(rec.rebuilt, 1);
    }

    #[test]
    fn scrub_rebuilds_a_replica_corrupted_at_runtime() {
        let d = disks(3);
        let (m, _) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
        m.create_bucket("b", &BucketRecord::default())
            .expect("bucket");
        m.put_object_if("b", "k", &obj("v"), &PutCondition::Always)
            .expect("put");
        // Flip a byte in every page of replica 1's file while it is in use.
        fs_core_io::block_on(async {
            let f = d[1].open("meta").await?;
            let len = f.len().await?;
            let mut off = 0;
            while off + 200 < len {
                let mut b = [0u8; 1];
                f.read_at(off + 150, &mut b).await?;
                f.write_at(off + 150, &[b[0] ^ 0xFF]).await?;
                off += 4096;
            }
            f.sync().await
        })
        .expect("corrupt");
        let (verified, rebuilt) = m.scrub();
        assert_eq!(
            (verified, rebuilt),
            (2, 1),
            "two clean replicas verified, the corrupt one rebuilt"
        );
        assert_eq!(m.in_sync(), 3);
        assert_eq!(
            m.get_object("b", "k").expect("get").map(|r| r.storage),
            Some(obj("v").storage)
        );
    }

    /// Scrub closes each replica and reopens it. If the close fails (an
    /// fsync error), the replica must not be reopened in place: the file
    /// reads back pages that never became durable, so it would pass the
    /// integrity check and rejoin, and be found corrupt after a power loss.
    #[test]
    fn scrub_never_reopens_a_replica_whose_close_failed() {
        for nth_sync in 1..=3 {
            let d = disks(3);
            let (m, _) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
            m.create_bucket("b", &BucketRecord::default())
                .expect("bucket");
            for i in 0..20 {
                m.put_object_if("b", &format!("k{i}"), &obj("v"), &PutCondition::Always)
                    .expect("put");
            }
            d[1].schedule_fsync_error(nth_sync);
            let (verified, rebuilt) = m.scrub();
            assert_eq!(
                (verified, rebuilt, m.in_sync()),
                (1, 0, 2),
                "sync {nth_sync}: replica 1 failed to close and is out; replica 2 \
                 stays in service, since without it there would be no quorum"
            );
            // Power loss on every drive.
            for disk in &d {
                disk.crash_now();
            }
            drop(m);
            for disk in &d {
                disk.power_cycle();
            }
            MetaStore::open_existing(&d[1], "meta")
                .unwrap_or_else(|e| panic!("sync {nth_sync}: replica 1 after power loss: {e}"));
            let (m, _) = ReplicatedMeta::open(d.clone(), "meta").expect("reopen");
            assert!(m.get_object("b", "k19").expect("get").is_some());
        }
    }

    #[test]
    fn logical_errors_are_not_replica_failures() {
        let (m, _) = ReplicatedMeta::open(disks(3), "meta").expect("open");
        assert_eq!(m.delete_bucket("nope"), Err(MetaError::NoSuchBucket));
        assert_eq!(m.in_sync(), 3);
    }

    /// Group commit under real concurrency, crashing at a random disk
    /// operation: every acknowledged write survives the power loss, racing
    /// `If-None-Match` puts have exactly one winner per key, and a put that
    /// failed its condition inside a batch leaves no trace.
    #[test]
    fn group_commit_is_durable_and_atomic_under_concurrency() {
        use crate::PutCondition;
        use fs_core_io::EntropyExt;
        use std::collections::BTreeMap;
        let tagged = |tag: &str| ObjectRecord {
            etag: tag.into(),
            ..obj(tag)
        };
        let (mut batches, mut batched, mut retried) = (0, 0, 0);
        for seed in 0..40u64 {
            let rng = SimRng::new(seed);
            let d: Vec<SimDisk> = (0..3)
                .map(|i| SimDisk::new(SimRng::new(seed * 10 + i), FaultConfig::CRASH_ONLY))
                .collect();
            let (meta, _) = ReplicatedMeta::open(d.clone(), "meta").expect("open");
            meta.create_bucket("b", &crate::BucketRecord::default())
                .expect("bucket");
            // Crash somewhere in the middle of the run on some seeds.
            if seed % 2 == 1 {
                let n = rng.gen_range(50, 2_000);
                for disk in &d {
                    disk.schedule_crash_after(n);
                }
            }
            let acked = Mutex::new(Vec::<(String, String)>::new());
            let winners = Mutex::new(BTreeMap::<String, Vec<String>>::new());
            std::thread::scope(|s| {
                for t in 0..8 {
                    let (meta, acked, winners, tagged) = (&meta, &acked, &winners, &tagged);
                    s.spawn(move || {
                        for i in 0..30 {
                            let own = format!("t{t}/{i}");
                            if meta
                                .put_object_if("b", &own, &tagged(&own), &PutCondition::Always)
                                .is_ok()
                            {
                                acked.lock().expect("lock").push((own.clone(), own));
                            }
                            let shared = format!("shared/{}", i % 5);
                            let tag = format!("{t}-{i}");
                            let r = meta.put_object_if(
                                "b",
                                &shared,
                                &tagged(&tag),
                                &PutCondition::IfAbsent,
                            );
                            if r.is_ok() {
                                winners
                                    .lock()
                                    .expect("lock")
                                    .entry(shared)
                                    .or_default()
                                    .push(tag);
                            }
                        }
                    });
                }
            });
            let st = meta.group_stats();
            batches += st.batches.load(Ordering::Relaxed);
            batched += st.batched.load(Ordering::Relaxed);
            retried += st.retried.load(Ordering::Relaxed);
            let winners = winners.into_inner().expect("lock");
            for (key, w) in &winners {
                assert_eq!(w.len(), 1, "seed {seed}: {key} won by {w:?}");
            }
            drop(meta);
            for disk in &d {
                disk.power_cycle();
            }
            let (meta, _) = ReplicatedMeta::open(d.clone(), "meta").expect("reopen");
            for (key, etag) in acked.into_inner().expect("lock") {
                let got = meta.get_object("b", &key).expect("get").map(|r| r.etag);
                assert_eq!(
                    got.as_deref(),
                    Some(etag.as_str()),
                    "seed {seed}: acknowledged {key} lost"
                );
            }
            for (key, w) in &winners {
                let got = meta.get_object("b", key).expect("get").map(|r| r.etag);
                assert_eq!(got.as_deref(), Some(w[0].as_str()), "seed {seed}: {key}");
            }
        }
        // The test is only meaningful if batching happened.
        assert!(
            batched > batches,
            "batches of more than one: {batched} in {batches}"
        );
        assert!(retried > 0, "logical failures inside batches");
        eprintln!(
            "group commit: {batched} mutations in {batches} batches, {retried} batches retried"
        );
    }
}
