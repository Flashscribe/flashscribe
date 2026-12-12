//! The Raft node. See the crate docs.

use std::collections::{BTreeMap, VecDeque};

use crate::storage::Storage;
use crate::types::{
    Body, Entry, HardState, Membership, Message, NodeId, Payload, RaftError, ReadState, Ready,
    Snapshot, SnapshotMeta,
};

/// Tuning. Times are in ticks; the caller decides how long a tick is.
#[derive(Debug, Clone)]
pub struct Config {
    /// This node.
    pub id: NodeId,
    /// Minimum election timeout; each wait is random in `[e, 2e)`.
    pub election_ticks: u32,
    /// Heartbeat interval (well below `election_ticks`).
    pub heartbeat_ticks: u32,
    /// Most entries per `Append`.
    pub max_append: usize,
    /// Seed for election jitter.
    pub seed: u64,
    /// Deliberate bugs, for checking that the simulator catches them.
    #[doc(hidden)]
    pub bugs: Bugs,
}

/// Deliberate protocol bugs (simulation only). Each must make the
/// simulator report a violation; if it does not, the checker is blind.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Bugs {
    /// The vote is not persisted, so a restarted node can vote twice in a
    /// term (two leaders in one term).
    pub forget_vote: bool,
    /// Entries from earlier terms are committed by counting replicas
    /// (Figure 8 of the Raft paper: a committed entry can be overwritten).
    pub commit_old_terms: bool,
}

impl Config {
    /// Defaults for node `id`: elections after 10-20 ticks, heartbeats
    /// every 2.
    pub fn new(id: NodeId) -> Self {
        Self {
            id,
            election_ticks: 10,
            heartbeat_ticks: 2,
            max_append: 64,
            seed: id,
            bugs: Bugs::default(),
        }
    }
}

/// A node's role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Follows a leader (or waits for one).
    Follower,
    /// Asking whether it could win, without disturbing anyone.
    PreCandidate,
    /// Campaigning in a new term.
    Candidate,
    /// Leads its term.
    Leader,
}

/// The leader's view of one follower.
#[derive(Debug, Clone, Copy)]
struct Progress {
    /// Highest index known to match.
    matched: u64,
    /// Next index to send.
    next: u64,
    /// Heard from since the last quorum check.
    active: bool,
    /// Highest read sequence number acknowledged.
    read_ack: u64,
}

#[derive(Debug, Clone, Copy)]
struct PendingRead {
    ctx: u64,
    index: u64,
    seq: u64,
}

/// A summary of a node's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// This node.
    pub id: NodeId,
    /// Role.
    pub role: Role,
    /// Current term.
    pub term: u64,
    /// Known leader.
    pub leader: Option<NodeId>,
    /// Commit index.
    pub commit: u64,
    /// Index handed to the caller for applying.
    pub applied: u64,
    /// Last log index.
    pub last_index: u64,
    /// Current membership (from the latest configuration in the log).
    pub membership: Membership,
}

/// One node of one Raft group: a deterministic state machine.
///
/// Drive it with [`Raft::tick`], [`Raft::step`] and the propose/read calls,
/// then take [`Raft::ready`] and act on it: apply the snapshot and
/// committed entries, send the messages, serve the reads. Storage writes
/// happen synchronously inside the calls, so everything in `Ready` is
/// already durable.
///
/// Implemented from the Raft paper and Ongaro's dissertation: pre-vote,
/// check-quorum with leader leases on votes (a node that hears from a
/// leader ignores vote requests for an election timeout), ReadIndex reads,
/// snapshots, and single-server membership changes (a configuration takes
/// effect when appended; one at a time; only after the leader committed
/// an entry of its term).
#[derive(Debug)]
pub struct Raft<S: Storage> {
    pub(crate) cfg: Config,
    storage: S,
    term: u64,
    vote: Option<NodeId>,
    leader: Option<NodeId>,
    role: Role,
    commit: u64,
    applied: u64,
    /// Configuration entries above the snapshot, ascending.
    configs: Vec<(u64, Membership)>,
    membership: Membership,
    election_elapsed: u32,
    heartbeat_elapsed: u32,
    timeout: u32,
    rng: u64,
    progress: BTreeMap<NodeId, Progress>,
    votes: BTreeMap<NodeId, bool>,
    pending_conf: u64,
    reads: VecDeque<PendingRead>,
    read_seq: u64,
    out: Ready,
}

fn splitmix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl<S: Storage> Raft<S> {
    /// Starts (or restarts) a node from what `storage` holds. `applied` is
    /// how far the caller's state machine already is (0 if it keeps no
    /// state of its own: it then receives the snapshot and every entry
    /// again).
    pub fn new(cfg: Config, storage: S, applied: u64) -> Result<Self, RaftError> {
        let hs = storage.hard_state();
        let snap = storage.snapshot_meta();
        let last = storage.last_index();
        let mut configs = Vec::new();
        let mut lo = snap.index + 1;
        while lo <= last {
            let batch = storage
                .entries(lo, last, 1024)
                .map_err(RaftError::Storage)?;
            if batch.is_empty() {
                return Err(RaftError::Storage(format!("no entries from {lo}")));
            }
            lo += batch.len() as u64;
            for e in batch {
                if let Payload::Membership(m) = e.payload {
                    configs.push((e.index, m));
                }
            }
        }
        let membership = configs
            .last()
            .map_or_else(|| snap.membership.clone(), |(_, m)| m.clone());
        let mut r = Self {
            rng: cfg.seed ^ 0xA076_1D64_78BD_642F,
            cfg,
            storage,
            term: hs.term,
            vote: hs.vote,
            leader: None,
            role: Role::Follower,
            commit: snap.index.max(applied.min(last)),
            applied: applied.min(last),
            configs,
            membership,
            election_elapsed: 0,
            heartbeat_elapsed: 0,
            timeout: 0,
            progress: BTreeMap::new(),
            votes: BTreeMap::new(),
            pending_conf: 0,
            reads: VecDeque::new(),
            read_seq: 0,
            out: Ready::default(),
        };
        if r.applied < snap.index {
            r.out.snapshot = Some(r.storage.snapshot().map_err(RaftError::Storage)?);
            r.applied = snap.index;
        }
        // The term never lags the log: a group started from a snapshot at
        // term T (a split child, a bootstrapped range) must elect its first
        // leader above T. Otherwise that leader writes entries of a lower
        // term after the snapshot, and a replica holding only the snapshot
        // looks more up to date than the ones holding those entries, wins
        // an election and overwrites them (the simulator found this).
        if r.term < snap.term {
            r.term = snap.term;
            r.vote = None;
            r.persist()?;
        }
        r.reset_timeout();
        Ok(r)
    }

    /// A summary of the node's state.
    pub fn status(&self) -> Status {
        Status {
            id: self.cfg.id,
            role: self.role,
            term: self.term,
            leader: self.leader,
            commit: self.commit,
            applied: self.applied,
            last_index: self.storage.last_index(),
            membership: self.membership.clone(),
        }
    }

    /// Whether this node leads and has committed an entry of its term (so
    /// reads and membership changes are possible).
    pub fn leader_ready(&self) -> bool {
        self.role == Role::Leader && self.storage.term(self.commit) == Some(self.term)
    }

    /// On the leader: how far `id`'s log is known to match.
    pub fn matched(&self, id: NodeId) -> Option<u64> {
        if id == self.cfg.id {
            return Some(self.storage.last_index());
        }
        self.progress.get(&id).map(|p| p.matched)
    }

    /// Gives the storage back (a crash: the caller restarts from it).
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// The storage (for inspection).
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// This node's id.
    pub fn id(&self) -> NodeId {
        self.cfg.id
    }

    /// Takes what the caller must act on.
    pub fn ready(&mut self) -> Result<Ready, RaftError> {
        if self.applied < self.commit {
            let mut lo = self.applied + 1;
            while lo <= self.commit {
                let batch = self
                    .storage
                    .entries(lo, self.commit, 1024)
                    .map_err(RaftError::Storage)?;
                if batch.is_empty() {
                    return Err(RaftError::Storage(format!("no entries from {lo}")));
                }
                lo += batch.len() as u64;
                self.out.committed.extend(batch);
            }
            self.applied = self.commit;
        }
        Ok(std::mem::take(&mut self.out))
    }

    // ---- timers ----------------------------------------------------------

    fn reset_timeout(&mut self) {
        let e = u64::from(self.cfg.election_ticks.max(1));
        self.timeout = (e + splitmix(&mut self.rng) % e) as u32;
        self.election_elapsed = 0;
        self.heartbeat_elapsed = 0;
    }

    /// Whether this node may campaign: it is a voter of its latest
    /// configuration, or one that leaves it out is not known to be
    /// committed yet. In the second case its log may be the only one with
    /// that configuration, which the old voters need to elect anyone
    /// (they will not vote for a shorter log): it campaigns under the new
    /// configuration, commits it as leader, then steps down.
    fn promotable(&self) -> bool {
        self.membership.is_voter(self.cfg.id)
            || (self.configs.last().is_some_and(|(i, _)| *i > self.commit)
                && self.membership_at(self.commit).is_voter(self.cfg.id))
    }

    /// Postpones this follower's next election timeout by `ticks`: a node
    /// starting hundreds of replicas spreads their first elections out
    /// instead of having all of them (on every node) time out together and
    /// split their votes.
    pub fn delay_election(&mut self, ticks: u32) {
        if self.role == Role::Follower {
            self.timeout = self.timeout.saturating_add(ticks);
        }
    }

    /// After a quiet period with no ticks (an idle, fully replicated
    /// group): a leader counts every member as recently heard from (a fresh
    /// check-quorum window) and heartbeats at the next tick. A follower's
    /// election clock simply resumes where it stopped.
    pub fn wake(&mut self) {
        if self.role == Role::Leader {
            self.election_elapsed = 0;
            for p in self.progress.values_mut() {
                p.active = true;
            }
            self.heartbeat_elapsed = self.cfg.heartbeat_ticks;
        }
    }

    /// Advances time by one tick.
    pub fn tick(&mut self) -> Result<(), RaftError> {
        self.election_elapsed = self.election_elapsed.saturating_add(1);
        if self.role == Role::Leader {
            self.heartbeat_elapsed += 1;
            if self.election_elapsed >= self.cfg.election_ticks {
                self.election_elapsed = 0;
                if !self.check_quorum() {
                    let term = self.term;
                    return self.become_follower(term, None);
                }
            }
            if self.heartbeat_elapsed >= self.cfg.heartbeat_ticks {
                self.heartbeat_elapsed = 0;
                self.broadcast_heartbeat();
            }
            return Ok(());
        }
        if self.election_elapsed >= self.timeout && self.promotable() {
            self.become_pre_candidate()?;
        }
        Ok(())
    }

    /// Whether a quorum of voters was heard from since the last check.
    fn check_quorum(&mut self) -> bool {
        let id = self.cfg.id;
        let ok = self
            .membership
            .has_quorum(|v| v == id || self.progress.get(&v).is_some_and(|p| p.active));
        for p in self.progress.values_mut() {
            p.active = false;
        }
        ok
    }

    // ---- role changes ------------------------------------------------------

    fn persist(&mut self) -> Result<(), RaftError> {
        self.storage
            .set_hard_state(HardState {
                term: self.term,
                vote: if self.cfg.bugs.forget_vote {
                    None
                } else {
                    self.vote
                },
            })
            .map_err(RaftError::Storage)
    }

    fn become_follower(&mut self, term: u64, leader: Option<NodeId>) -> Result<(), RaftError> {
        if term > self.term {
            self.term = term;
            self.vote = None;
            self.persist()?;
        }
        self.role = Role::Follower;
        self.leader = leader;
        self.votes.clear();
        self.progress.clear();
        self.out
            .dropped_reads
            .extend(self.reads.drain(..).map(|r| r.ctx));
        self.reset_timeout();
        Ok(())
    }

    fn last_term(&self) -> u64 {
        self.storage
            .term(self.storage.last_index())
            .unwrap_or_default()
    }

    fn become_pre_candidate(&mut self) -> Result<(), RaftError> {
        self.role = Role::PreCandidate;
        self.leader = None;
        self.votes.clear();
        self.votes.insert(self.cfg.id, true);
        self.reset_timeout();
        if self.won() {
            return self.become_candidate();
        }
        let (last_index, last_term) = (self.storage.last_index(), self.last_term());
        for to in self.others() {
            self.send(
                to,
                self.term + 1,
                Body::PreVote {
                    last_index,
                    last_term,
                },
            );
        }
        Ok(())
    }

    fn become_candidate(&mut self) -> Result<(), RaftError> {
        self.role = Role::Candidate;
        self.term += 1;
        self.vote = Some(self.cfg.id);
        self.persist()?;
        self.leader = None;
        self.votes.clear();
        self.votes.insert(self.cfg.id, true);
        self.reset_timeout();
        if self.won() {
            return self.become_leader();
        }
        let (last_index, last_term) = (self.storage.last_index(), self.last_term());
        for to in self.others() {
            self.send(
                to,
                self.term,
                Body::Vote {
                    last_index,
                    last_term,
                },
            );
        }
        Ok(())
    }

    fn won(&self) -> bool {
        self.membership
            .has_quorum(|v| self.votes.get(&v) == Some(&true))
    }

    fn lost(&self) -> bool {
        self.membership
            .quorum_impossible(|v| self.votes.get(&v) == Some(&false))
    }

    fn become_leader(&mut self) -> Result<(), RaftError> {
        self.role = Role::Leader;
        self.leader = Some(self.cfg.id);
        self.votes.clear();
        self.reads.clear();
        self.reset_timeout();
        let last = self.storage.last_index();
        self.progress.clear();
        for id in self.others_and_learners() {
            self.progress.insert(
                id,
                Progress {
                    matched: 0,
                    next: last + 1,
                    active: false,
                    read_ack: 0,
                },
            );
        }
        // No membership change until everything before this term commits.
        self.pending_conf = last;
        self.append_local(vec![Payload::Noop])?;
        self.broadcast_append();
        Ok(())
    }

    // ---- helpers -----------------------------------------------------------

    fn others(&self) -> Vec<NodeId> {
        let id = self.cfg.id;
        self.membership
            .all_voters()
            .into_iter()
            .filter(|v| *v != id)
            .collect()
    }

    fn others_and_learners(&self) -> Vec<NodeId> {
        let id = self.cfg.id;
        self.membership.members().filter(|v| *v != id).collect()
    }

    fn send(&mut self, to: NodeId, term: u64, body: Body) {
        self.out.messages.push(Message {
            from: self.cfg.id,
            to,
            term,
            body,
        });
    }

    /// The membership in force at `index` (after applying it).
    pub fn membership_at(&self, index: u64) -> Membership {
        self.configs
            .iter()
            .rev()
            .find(|(i, _)| *i <= index)
            .map_or_else(
                || self.storage.snapshot_meta().membership,
                |(_, m)| m.clone(),
            )
    }

    /// Recomputes the membership after the log changed.
    fn refresh_membership(&mut self) {
        let m = self.membership_at(self.storage.last_index());
        if m != self.membership {
            self.membership = m;
            if self.role == Role::Leader {
                let last = self.storage.last_index();
                let members: Vec<NodeId> = self.others_and_learners();
                self.progress.retain(|id, _| members.contains(id));
                for id in members {
                    self.progress.entry(id).or_insert(Progress {
                        matched: 0,
                        next: last,
                        active: true,
                        read_ack: 0,
                    });
                }
            }
        }
    }

    /// Appends entries of the current term to the local log.
    fn append_local(&mut self, payloads: Vec<Payload>) -> Result<u64, RaftError> {
        let mut index = self.storage.last_index();
        let mut entries = Vec::with_capacity(payloads.len());
        for payload in payloads {
            index += 1;
            if let Payload::Membership(m) = &payload {
                self.configs.push((index, m.clone()));
            }
            entries.push(Entry {
                index,
                term: self.term,
                payload,
            });
        }
        self.storage.append(&entries).map_err(RaftError::Storage)?;
        self.refresh_membership();
        self.maybe_commit()?;
        Ok(index)
    }

    // ---- leader: replication -----------------------------------------------

    fn broadcast_append(&mut self) {
        for id in self.others_and_learners() {
            self.send_append(id);
        }
    }

    fn send_append(&mut self, to: NodeId) {
        let Some(pr) = self.progress.get(&to).copied() else {
            return;
        };
        let snap = self.storage.snapshot_meta();
        let last = self.storage.last_index();
        let prev_index = pr.next - 1;
        let prev_term = match self.storage.term(prev_index) {
            Some(t) if pr.next > snap.index => t,
            _ => {
                // Behind the compacted log: send the snapshot.
                if let Ok(s) = self.storage.snapshot() {
                    let index = s.meta.index;
                    self.send(to, self.term, Body::Snapshot(s));
                    if let Some(p) = self.progress.get_mut(&to) {
                        p.next = index + 1;
                    }
                }
                return;
            }
        };
        let entries = if pr.next <= last {
            self.storage
                .entries(pr.next, last, self.cfg.max_append)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if let (Some(e), Some(p)) = (entries.last(), self.progress.get_mut(&to)) {
            p.next = e.index + 1; // optimistic; a rejection resets it
        }
        let commit = self.commit;
        self.send(
            to,
            self.term,
            Body::Append {
                prev_index,
                prev_term,
                entries,
                commit,
            },
        );
    }

    fn broadcast_heartbeat(&mut self) {
        for id in self.others_and_learners() {
            let matched = self.progress.get(&id).map_or(0, |p| p.matched);
            let commit = self.commit.min(matched);
            let read_seq = self.read_seq;
            self.send(id, self.term, Body::Heartbeat { commit, read_seq });
        }
    }

    /// Advances the commit index to what a quorum has, if it is of this term.
    fn maybe_commit(&mut self) -> Result<(), RaftError> {
        if self.role != Role::Leader {
            return Ok(());
        }
        let id = self.cfg.id;
        let last = self.storage.last_index();
        if self.membership.all_voters().is_empty() {
            return Ok(());
        }
        let q = self.membership.quorum_index(|v| {
            if v == id {
                last
            } else {
                self.progress.get(&v).map_or(0, |p| p.matched)
            }
        });
        if q > self.commit
            && (self.storage.term(q) == Some(self.term) || self.cfg.bugs.commit_old_terms)
        {
            self.commit = q;
            self.broadcast_append();
        }
        let config_committed = self.configs.last().is_none_or(|(i, _)| *i <= self.commit);
        // A committed joint configuration is followed by the new one alone.
        if self.membership.is_joint()
            && config_committed
            && self.storage.term(self.commit) == Some(self.term)
        {
            let mut next = self.membership.clone();
            next.outgoing.clear();
            let index = self.append_local(vec![Payload::Membership(next)])?;
            self.pending_conf = index;
            self.broadcast_append();
            return Ok(());
        }
        // A leader that removed itself steps down once that commits.
        if !self.promotable() && config_committed {
            let term = self.term;
            self.become_follower(term, None)?;
        }
        Ok(())
    }

    // ---- client calls --------------------------------------------------------

    /// Proposes a command. Returns its `(index, term)`: it took effect if
    /// and only if an entry with that index *and* term is later applied.
    pub fn propose(&mut self, data: Vec<u8>) -> Result<(u64, u64), RaftError> {
        if self.role != Role::Leader {
            return Err(RaftError::NotLeader(self.leader));
        }
        let index = self.append_local(vec![Payload::Command(data)])?;
        self.broadcast_append();
        Ok((index, self.term))
    }

    /// Proposes a new membership: at most one voter added or removed
    /// (moving a node between learner and voter counts as one).
    pub fn propose_membership(&mut self, m: Membership) -> Result<(u64, u64), RaftError> {
        if self.role != Role::Leader {
            return Err(RaftError::NotLeader(self.leader));
        }
        if self.storage.term(self.commit) != Some(self.term) {
            return Err(RaftError::NotReady);
        }
        if self.pending_conf > self.commit || self.membership.is_joint() {
            return Err(RaftError::ChangeInProgress);
        }
        if m.is_joint() {
            return Err(RaftError::InvalidChange(
                "propose the new voters; joint configurations are managed by Raft".into(),
            ));
        }
        if m.voters.is_empty() {
            return Err(RaftError::InvalidChange("no voters".into()));
        }
        if m.voters.iter().any(|v| m.learners.contains(v) || *v == 0) || m.learners.contains(&0) {
            return Err(RaftError::InvalidChange(
                "a node is both voter and learner, or id 0".into(),
            ));
        }
        // One voter changed: a simple change. More: go through a joint
        // configuration of old and new voters.
        let changed = m
            .voters
            .symmetric_difference(&self.membership.voters)
            .count();
        let mut m = m;
        if changed > 1 {
            m.outgoing = self.membership.voters.clone();
        }
        let index = self.append_local(vec![Payload::Membership(m)])?;
        self.pending_conf = index;
        self.broadcast_append();
        Ok((index, self.term))
    }

    /// Starts a linearizable read. When the leader has confirmed (with a
    /// quorum) that it still leads, a [`ReadState`] with this `ctx` comes
    /// out of [`Raft::ready`]: serve the read once that index is applied.
    pub fn read_index(&mut self, ctx: u64) -> Result<(), RaftError> {
        if self.role != Role::Leader {
            return Err(RaftError::NotLeader(self.leader));
        }
        if self.storage.term(self.commit) != Some(self.term) {
            return Err(RaftError::NotReady);
        }
        self.read_seq += 1;
        self.reads.push_back(PendingRead {
            ctx,
            index: self.commit,
            seq: self.read_seq,
        });
        self.resolve_reads();
        if !self.reads.is_empty() {
            self.broadcast_heartbeat();
        }
        Ok(())
    }

    fn resolve_reads(&mut self) {
        let id = self.cfg.id;
        while let Some(r) = self.reads.front().copied() {
            let confirmed = self.membership.has_quorum(|v| {
                v == id || self.progress.get(&v).is_some_and(|p| p.read_ack >= r.seq)
            });
            if !confirmed {
                break;
            }
            self.reads.pop_front();
            self.out.reads.push(ReadState {
                ctx: r.ctx,
                index: r.index,
            });
        }
    }

    /// Compacts the log up to `index` (at most what was applied), with
    /// `data` the state machine's state at exactly that index.
    pub fn compact(&mut self, index: u64, data: Vec<u8>) -> Result<(), RaftError> {
        let snap_index = self.storage.snapshot_meta().index;
        if index <= snap_index || index > self.applied {
            return Ok(());
        }
        let Some(term) = self.storage.term(index) else {
            return Ok(());
        };
        let meta = SnapshotMeta {
            index,
            term,
            membership: self.membership_at(index),
        };
        self.storage
            .compact(Snapshot { meta, data })
            .map_err(RaftError::Storage)?;
        self.configs.retain(|(i, _)| *i > index);
        Ok(())
    }

    // ---- messages ------------------------------------------------------------

    /// Handles a message from another node of the group.
    pub fn step(&mut self, m: Message) -> Result<(), RaftError> {
        if m.to != self.cfg.id {
            return Ok(());
        }
        if m.term > self.term {
            // Leader lease: while it hears from a leader, a node ignores
            // candidates (keeps a partitioned or removed node from
            // disrupting a healthy group).
            if matches!(m.body, Body::PreVote { .. } | Body::Vote { .. })
                && self.leader.is_some()
                && self.election_elapsed < self.cfg.election_ticks
            {
                return Ok(());
            }
            match m.body {
                Body::PreVote { .. } | Body::PreVoteResp { granted: true } => {}
                Body::Append { .. } | Body::Heartbeat { .. } | Body::Snapshot(_) => {
                    self.become_follower(m.term, Some(m.from))?;
                }
                _ => self.become_follower(m.term, None)?,
            }
        } else if m.term < self.term {
            match m.body {
                Body::Append { .. } | Body::Heartbeat { .. } | Body::Snapshot(_) => {
                    // Tell a stale leader about the newer term.
                    self.send(
                        m.from,
                        self.term,
                        Body::AppendResp {
                            reject: true,
                            index: 0,
                            hint: 0,
                        },
                    );
                }
                Body::PreVote { .. } => {
                    self.send(m.from, self.term, Body::PreVoteResp { granted: false });
                }
                _ => {}
            }
            return Ok(());
        }

        match m.body {
            Body::PreVote {
                last_index,
                last_term,
            } => self.handle_vote(m.from, m.term, true, last_index, last_term),
            Body::Vote {
                last_index,
                last_term,
            } => self.handle_vote(m.from, m.term, false, last_index, last_term),
            Body::PreVoteResp { granted } => {
                // A grant names the term it was asked for; one from an
                // earlier round must not count in this one.
                let current = !granted || m.term == self.term + 1;
                if self.role == Role::PreCandidate && current && self.membership.is_voter(m.from) {
                    self.votes.insert(m.from, granted);
                    if self.won() {
                        return self.become_candidate();
                    }
                    if self.lost() {
                        let term = self.term;
                        return self.become_follower(term, None);
                    }
                }
                Ok(())
            }
            Body::VoteResp { granted } => {
                if self.role == Role::Candidate && self.membership.is_voter(m.from) {
                    self.votes.insert(m.from, granted);
                    if self.won() {
                        return self.become_leader();
                    }
                    if self.lost() {
                        let term = self.term;
                        return self.become_follower(term, None);
                    }
                }
                Ok(())
            }
            Body::Append {
                prev_index,
                prev_term,
                entries,
                commit,
            } => {
                self.follow(m.term, m.from)?;
                self.handle_append(m.from, prev_index, prev_term, entries, commit)
            }
            Body::Heartbeat { commit, read_seq } => {
                self.follow(m.term, m.from)?;
                let c = commit.min(self.storage.last_index());
                if c > self.commit {
                    self.commit = c;
                }
                self.send(m.from, self.term, Body::HeartbeatResp { read_seq });
                Ok(())
            }
            Body::Snapshot(s) => {
                self.follow(m.term, m.from)?;
                self.handle_snapshot(m.from, s)
            }
            Body::AppendResp {
                reject,
                index,
                hint,
            } => {
                self.handle_append_resp(m.from, reject, index, hint);
                self.maybe_commit()
            }
            Body::HeartbeatResp { read_seq } => {
                if self.role == Role::Leader
                    && let Some(p) = self.progress.get_mut(&m.from)
                {
                    p.active = true;
                    p.read_ack = p.read_ack.max(read_seq);
                    let lagging = p.matched < self.storage.last_index();
                    self.resolve_reads();
                    if lagging {
                        self.send_append(m.from);
                    }
                }
                Ok(())
            }
        }
    }

    /// Accepts `from` as this term's leader.
    fn follow(&mut self, term: u64, from: NodeId) -> Result<(), RaftError> {
        if self.role != Role::Follower {
            self.become_follower(term, Some(from))?;
        }
        self.leader = Some(from);
        self.election_elapsed = 0;
        Ok(())
    }

    fn handle_vote(
        &mut self,
        from: NodeId,
        term: u64,
        pre: bool,
        last_index: u64,
        last_term: u64,
    ) -> Result<(), RaftError> {
        let can_vote = self.vote == Some(from)
            || (self.vote.is_none() && self.leader.is_none())
            || (pre && term > self.term);
        let my_last_term = self.last_term();
        let up_to_date = last_term > my_last_term
            || (last_term == my_last_term && last_index >= self.storage.last_index());
        let granted = can_vote && up_to_date;
        if granted && !pre {
            self.vote = Some(from);
            self.persist()?;
            self.election_elapsed = 0;
        }
        let body = if pre {
            Body::PreVoteResp { granted }
        } else {
            Body::VoteResp { granted }
        };
        let reply_term = if granted { term } else { self.term };
        self.send(from, reply_term, body);
        Ok(())
    }

    fn handle_append(
        &mut self,
        from: NodeId,
        prev_index: u64,
        prev_term: u64,
        entries: Vec<Entry>,
        commit: u64,
    ) -> Result<(), RaftError> {
        if prev_index < self.commit {
            // Already committed here; skip ahead.
            let index = self.commit;
            self.send(
                from,
                self.term,
                Body::AppendResp {
                    reject: false,
                    index,
                    hint: 0,
                },
            );
            return Ok(());
        }
        if self.storage.term(prev_index) != Some(prev_term) {
            // Find the highest index that could match: ours up to
            // prev_index, skipping entries of later terms than prev_term.
            let snap = self.storage.snapshot_meta().index;
            let mut hint = prev_index.min(self.storage.last_index());
            while hint > snap && self.storage.term(hint).is_some_and(|t| t > prev_term) {
                hint -= 1;
            }
            self.send(
                from,
                self.term,
                Body::AppendResp {
                    reject: true,
                    index: prev_index,
                    hint,
                },
            );
            return Ok(());
        }
        let last_new = prev_index + entries.len() as u64;
        if let Some(pos) = entries
            .iter()
            .position(|e| self.storage.term(e.index) != Some(e.term))
        {
            let first = entries[pos].index;
            if first <= self.commit {
                return Err(RaftError::Safety(format!(
                    "leader {from} would overwrite committed entry {first}"
                )));
            }
            self.configs.retain(|(i, _)| *i < first);
            for e in &entries[pos..] {
                if let Payload::Membership(m) = &e.payload {
                    self.configs.push((e.index, m.clone()));
                }
            }
            self.storage
                .append(&entries[pos..])
                .map_err(RaftError::Storage)?;
            self.refresh_membership();
        }
        let c = commit.min(last_new);
        if c > self.commit {
            self.commit = c;
        }
        self.send(
            from,
            self.term,
            Body::AppendResp {
                reject: false,
                index: last_new,
                hint: 0,
            },
        );
        Ok(())
    }

    fn handle_snapshot(&mut self, from: NodeId, s: Snapshot) -> Result<(), RaftError> {
        let si = s.meta.index;
        if si <= self.commit {
        } else if self.storage.term(si) == Some(s.meta.term) {
            // We have the snapshot's last entry: just commit up to it.
            self.commit = si;
        } else {
            self.configs.clear();
            self.storage
                .install_snapshot(s.clone())
                .map_err(RaftError::Storage)?;
            self.membership = s.meta.membership.clone();
            self.commit = si;
            self.applied = si;
            self.out.snapshot = Some(s);
        }
        let index = self.commit;
        self.send(
            from,
            self.term,
            Body::AppendResp {
                reject: false,
                index,
                hint: 0,
            },
        );
        Ok(())
    }

    fn handle_append_resp(&mut self, from: NodeId, reject: bool, index: u64, hint: u64) {
        if self.role != Role::Leader {
            return;
        }
        let last = self.storage.last_index();
        let Some(p) = self.progress.get_mut(&from) else {
            return;
        };
        p.active = true;
        if reject {
            if index <= p.matched {
                return; // stale
            }
            let next = (p.matched + 1).max(index.min(hint + 1));
            if next < p.next {
                p.next = next;
                self.send_append(from);
            }
            return;
        }
        if index > p.matched {
            p.matched = index;
        }
        p.next = p.next.max(p.matched + 1);
        if p.next <= last {
            self.send_append(from);
        }
    }
}
