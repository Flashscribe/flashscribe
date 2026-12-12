//! The replicated state machine of one range.
//!
//! A range holds the keys in `[start, end)`. Every replica applies the same
//! commands in the same order, so everything here is deterministic. Key
//! bounds are checked when a command is *applied*: a write that reaches a
//! range after it split away that key has no effect anywhere and answers
//! `WrongRange`, so routing never needs to be exact.
//!
//! Range 0 is the directory: descriptors of every range (written by each
//! range's leader), placement targets (written by the planner), the node
//! table and the cluster secret. It holds no user keys.

use std::collections::{BTreeMap, BTreeSet};

use fs_raft::NodeId;

use crate::codec::{Dec, DecResult, Enc};

/// A range id. Range 0 is the directory; range 1 is the first user range.
pub type RangeId = u64;

/// Where a range starts and ends.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RangeDesc {
    /// Id.
    pub id: RangeId,
    /// First key (inclusive).
    pub start: Vec<u8>,
    /// End (exclusive); `None`: unbounded.
    pub end: Option<Vec<u8>>,
    /// Bumped by every split.
    pub generation: u64,
}

impl RangeDesc {
    /// Whether `key` belongs here.
    pub fn contains(&self, key: &[u8]) -> bool {
        key >= self.start.as_slice() && self.end.as_deref().is_none_or(|e| key < e)
    }

    /// Encodes the descriptor.
    pub fn encode(&self, e: &mut Enc) {
        e.u64(self.id)
            .bytes(&self.start)
            .opt(self.end.as_deref())
            .u64(self.generation);
    }

    /// Decodes a descriptor.
    pub fn decode(d: &mut Dec<'_>) -> DecResult<Self> {
        Ok(Self {
            id: d.u64()?,
            start: d.bytes()?,
            end: d.opt()?,
            generation: d.u64()?,
        })
    }
}

/// A directory entry: what a range's leader last reported about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirEntry {
    /// Bounds.
    pub desc: RangeDesc,
    /// Voting replicas.
    pub voters: BTreeSet<NodeId>,
    /// Non-voting replicas.
    pub learners: BTreeSet<NodeId>,
    /// The reporting leader.
    pub leader: Option<NodeId>,
    /// Orders reports of the same generation (the range's commit index).
    pub version: u64,
}

impl DirEntry {
    /// Encodes the entry.
    pub fn encode(&self, e: &mut Enc) {
        self.desc.encode(e);
        e.set(&self.voters)
            .set(&self.learners)
            .u64(self.leader.unwrap_or(0))
            .u64(self.version);
    }

    /// Decodes an entry.
    pub fn decode(d: &mut Dec<'_>) -> DecResult<Self> {
        Ok(Self {
            desc: RangeDesc::decode(d)?,
            voters: d.set()?,
            learners: d.set()?,
            leader: Some(d.u64()?).filter(|l| *l != 0),
            version: d.u64()?,
        })
    }

    fn newer_than(&self, other: &Self) -> bool {
        (self.desc.generation, self.version) > (other.desc.generation, other.version)
    }
}

/// Where the planner wants a range's replicas.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    /// Voters.
    pub voters: BTreeSet<NodeId>,
    /// Learners.
    pub learners: BTreeSet<NodeId>,
}

/// A lock held in a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockState {
    /// Holder.
    pub owner: u64,
    /// Expiry, in the range's lease clock.
    pub expires: u64,
    /// Fencing token: a per-lock counter, bumped by every grant to a new
    /// holder (renewals keep it). It lives in the lock's state, which moves
    /// with the lock when its range splits, so tokens only ever grow; a
    /// resource that rejects tokens lower than the highest it saw is never
    /// written by a stale holder.
    pub token: u64,
}

/// A state-changing command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    /// Set a key.
    Put {
        /// Key.
        key: Vec<u8>,
        /// Value.
        value: Vec<u8>,
    },
    /// Remove a key.
    Delete {
        /// Key.
        key: Vec<u8>,
    },
    /// Set (or remove, with `value: None`) a key if its value is `expect`
    /// (`None`: absent).
    Cas {
        /// Key.
        key: Vec<u8>,
        /// Required current value.
        expect: Option<Vec<u8>>,
        /// New value.
        value: Option<Vec<u8>>,
    },
    /// Split this range at `at`; the upper part becomes a new range whose
    /// id is derived from this range's id and the command's log index
    /// (unique, and the same on every replica).
    Split {
        /// First key of the child.
        at: Vec<u8>,
    },
    /// Directory: record a range report (applied only if newer).
    Report(DirEntry),
    /// Directory: set the placement target of a range.
    SetTarget {
        /// Range.
        range: RangeId,
        /// Target.
        target: Target,
    },
    /// Directory: register a node (only if not registered yet; its address
    /// is updated either way).
    Register {
        /// Node.
        node: NodeId,
        /// Its failure domain (rack, zone).
        rack: String,
        /// Where it listens for other nodes.
        addr: String,
    },
    /// Take or renew a lease lock.
    Lock {
        /// Lock name (a key of this range).
        name: Vec<u8>,
        /// Requester.
        owner: u64,
        /// Lease length.
        ttl: u64,
        /// The proposing leader's clock.
        now: u64,
    },
    /// Release a lock held by `owner`.
    Unlock {
        /// Lock name.
        name: Vec<u8>,
        /// Holder.
        owner: u64,
    },
    /// Directory: record a range's key count (for merge planning).
    Size {
        /// Range.
        range: RangeId,
        /// Keys it holds.
        keys: u64,
    },
    /// Directory: ask for `range` to be merged into its left neighbour.
    Merge {
        /// The right-hand range (it is absorbed).
        range: RangeId,
    },
    /// Freeze this range for a merge: from now on it refuses every command
    /// and read touching its keys, so its state is final. Never undone.
    Freeze,
    /// Absorb the frozen range to the right: `state` is its final state.
    /// Applies only if this range ends where it starts, is not frozen, and
    /// never absorbed it before.
    Absorb {
        /// This range (routing only; adjacency decides).
        left: RangeId,
        /// The right range's encoded, frozen state.
        state: Vec<u8>,
    },
}

/// A read, served by the leader after confirming its leadership
/// (linearizable), or from any replica when marked stale-ok.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// One key.
    Get {
        /// Key.
        key: Vec<u8>,
    },
    /// Keys in `[start, end)`, at most `limit`, within this range.
    Scan {
        /// First key.
        start: Vec<u8>,
        /// End (exclusive), `None`: unbounded.
        end: Option<Vec<u8>>,
        /// Most rows.
        limit: usize,
    },
    /// Directory: the entry of the range holding `key`.
    Locate {
        /// Key.
        key: Vec<u8>,
    },
    /// Directory: everything (planner, admin).
    Directory,
}

/// A result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// A write took effect.
    Done,
    /// A key's value.
    Value(Option<Vec<u8>>),
    /// Whether a compare-and-set applied.
    Swapped(bool),
    /// Scan rows, and where to continue (the next range's start) if the
    /// requested interval extends past this range.
    Rows(Vec<(Vec<u8>, Vec<u8>)>, Option<Vec<u8>>),
    /// A directory entry.
    Located(Option<DirEntry>),
    /// The whole directory.
    Directory(Box<Directory>),
    /// A lock request's outcome.
    Lock {
        /// Whether the caller holds the lock now.
        granted: bool,
        /// The current state.
        state: LockState,
    },
    /// The key is not in this range (any more).
    WrongRange(RangeDesc),
    /// A command not valid here (e.g. a directory command on a user range).
    Invalid(String),
}

/// The directory's contents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Directory {
    /// Range reports, by range.
    pub ranges: BTreeMap<RangeId, DirEntry>,
    /// Placement targets, by range.
    pub targets: BTreeMap<RangeId, Target>,
    /// Registered nodes and their racks.
    pub nodes: BTreeMap<NodeId, String>,
    /// Secret for join tokens.
    pub secret: Vec<u8>,
    /// The cluster's name (in join tokens).
    pub cluster: String,
    /// Where each node listens for other nodes (`https://host:port`).
    pub addrs: BTreeMap<NodeId, String>,
    /// Key counts reported by range leaders (merge planning).
    pub sizes: BTreeMap<RangeId, u64>,
    /// Ranges asked to merge into their left neighbour.
    pub merging: BTreeSet<RangeId>,
    /// Ranges absorbed by a merge: gone for good (their replicas are
    /// garbage, their ids never come back).
    pub absorbed: BTreeSet<RangeId>,
}

/// The state of one range.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSm {
    /// Bounds.
    pub desc: RangeDesc,
    /// Keys and values.
    pub data: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Locks, by name.
    pub locks: BTreeMap<Vec<u8>, LockState>,
    /// The lease clock: the highest `now` any leader stamped. Never goes
    /// backwards, so lease expiry is monotonic across leader changes.
    pub clock: u64,
    /// Per client: last op id and its result (exactly-once commands).
    pub sessions: BTreeMap<u64, (u64, Out, u64)>,
    /// Directory contents (range 0 only).
    pub dir: Directory,
    /// The highest replica incarnation in any configuration this range (or
    /// an ancestor) applied: new replica ids go above it, so they only
    /// grow within a range's lineage.
    pub max_incarnation: u64,
    /// Frozen for a merge into the left neighbour: refuses everything.
    pub frozen: bool,
    /// Ranges this one (or an ancestor) absorbed: each is absorbed once.
    pub absorbed: BTreeSet<RangeId>,
}

/// Client sessions kept per range.
pub const MAX_SESSIONS: usize = 10_000;

/// What applying a command produced besides its result.
#[derive(Debug)]
pub enum Effect {
    /// Nothing else.
    None,
    /// The range split; here is the child's initial state.
    Split(Box<RangeSm>),
}

impl RangeSm {
    /// A fresh range.
    pub fn new(desc: RangeDesc) -> Self {
        Self {
            desc,
            ..Self::default()
        }
    }

    fn is_directory(&self) -> bool {
        self.desc.id == 0
    }

    /// Applies a command at log `index`, once per `(client, op_id)`.
    pub fn apply(&mut self, index: u64, session: Option<(u64, u64)>, cmd: &Cmd) -> (Out, Effect) {
        if let Some((client, op)) = session {
            match self.sessions.get(&client) {
                Some((last, out, _)) if *last == op => return (out.clone(), Effect::None),
                Some((last, _, _)) if *last > op => {
                    return (Out::Invalid("superseded".into()), Effect::None);
                }
                _ => {}
            }
        }
        let (out, effect) = self.apply_cmd(index, cmd);
        // A command that missed this range had no effect: not recorded, so
        // its retry runs wherever the key lives by then (after a merge,
        // possibly in a range that inherits this one's sessions).
        if let Some((client, op)) = session.filter(|_| !matches!(out, Out::WrongRange(_))) {
            self.sessions.insert(client, (op, out.clone(), index));
            // Bounded: evict the session used longest ago (by log index, so
            // every replica evicts the same one). A client retrying after
            // that many other clients came and went is not deduplicated.
            if self.sessions.len() > MAX_SESSIONS
                && let Some(oldest) = self
                    .sessions
                    .iter()
                    .min_by_key(|(_, (_, _, at))| *at)
                    .map(|(c, _)| *c)
            {
                self.sessions.remove(&oldest);
            }
        }
        (out, effect)
    }

    fn check_key(&self, key: &[u8]) -> Option<Out> {
        if self.is_directory() {
            return Some(Out::Invalid("user key sent to the directory".into()));
        }
        (self.frozen || !self.desc.contains(key)).then(|| Out::WrongRange(self.desc.clone()))
    }

    /// Takes in `right`, the frozen range that starts where this one ends.
    fn absorb(&mut self, index: u64, right: RangeSm) -> Out {
        if self.is_directory()
            || self.frozen
            || right.desc.id == 0
            || !right.frozen
            || self.absorbed.contains(&right.desc.id)
            || self.desc.end.as_deref() != Some(right.desc.start.as_slice())
        {
            return Out::Invalid("not mergeable".into());
        }
        self.desc.end = right.desc.end.clone();
        self.desc.generation = self.desc.generation.max(right.desc.generation) + 1;
        self.data.extend(right.data);
        self.locks.extend(right.locks);
        self.clock = self.clock.max(right.clock);
        self.max_incarnation = self.max_incarnation.max(right.max_incarnation);
        // Exactly-once across the merge: per client the latest op wins (an
        // op ran in one range only); imported sessions count as fresh.
        for (c, (op, out, _)) in right.sessions {
            if self.sessions.get(&c).is_none_or(|(mine, _, _)| *mine < op) {
                self.sessions.insert(c, (op, out, index));
            }
        }
        while self.sessions.len() > MAX_SESSIONS {
            let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|(c, (_, _, at))| (*at, **c))
                .map(|(c, _)| *c)
            else {
                break;
            };
            self.sessions.remove(&oldest);
        }
        self.absorbed.insert(right.desc.id);
        self.absorbed.extend(right.absorbed);
        Out::Done
    }

    fn apply_cmd(&mut self, index: u64, cmd: &Cmd) -> (Out, Effect) {
        match cmd {
            Cmd::Put { key, value } => {
                if let Some(o) = self.check_key(key) {
                    return (o, Effect::None);
                }
                self.data.insert(key.clone(), value.clone());
                (Out::Done, Effect::None)
            }
            Cmd::Delete { key } => {
                if let Some(o) = self.check_key(key) {
                    return (o, Effect::None);
                }
                self.data.remove(key);
                (Out::Done, Effect::None)
            }
            Cmd::Cas { key, expect, value } => {
                if let Some(o) = self.check_key(key) {
                    return (o, Effect::None);
                }
                if self.data.get(key) != expect.as_ref() {
                    return (Out::Swapped(false), Effect::None);
                }
                match value {
                    Some(v) => self.data.insert(key.clone(), v.clone()),
                    None => self.data.remove(key),
                };
                (Out::Swapped(true), Effect::None)
            }
            Cmd::Split { at } => {
                let child = child_id(self.desc.id, index);
                if self.is_directory()
                    || self.frozen
                    || !self.desc.contains(at)
                    || at.as_slice() == self.desc.start.as_slice()
                {
                    return (Out::Invalid("bad split".into()), Effect::None);
                }
                let mut right = RangeSm::new(RangeDesc {
                    id: child,
                    start: at.clone(),
                    end: self.desc.end.clone(),
                    generation: self.desc.generation + 1,
                });
                right.data = self.data.split_off(at);
                right.locks = self.locks.split_off(at);
                right.clock = self.clock;
                right.sessions = self.sessions.clone();
                right.max_incarnation = self.max_incarnation;
                right.absorbed = self.absorbed.clone();
                self.desc.end = Some(at.clone());
                self.desc.generation += 1;
                (Out::Done, Effect::Split(Box::new(right)))
            }
            Cmd::Report(entry) => {
                if !self.is_directory() {
                    return (Out::Invalid("not the directory".into()), Effect::None);
                }
                let id = entry.desc.id;
                if id != 0
                    && (self.dir.absorbed.contains(&id)
                        || covered_by_newer(self.dir.ranges.values(), entry))
                {
                    return (Out::Done, Effect::None); // a late report of an absorbed range
                }
                if self
                    .dir
                    .ranges
                    .get(&id)
                    .is_none_or(|old| entry.newer_than(old))
                {
                    self.dir.ranges.insert(id, entry.clone());
                    // Every entry the ranges now cover with newer
                    // generations: those that `entry` covers alone, and
                    // those it covers together with others (a range that
                    // absorbed its neighbour and split again before the
                    // directory heard of the merge).
                    let gone: Vec<RangeId> = self
                        .dir
                        .ranges
                        .values()
                        .filter(|e| e.desc.id != 0 && covered_by_newer(self.dir.ranges.values(), e))
                        .map(|e| e.desc.id)
                        .collect();
                    for g in gone {
                        self.dir.ranges.remove(&g);
                        self.dir.targets.remove(&g);
                        self.dir.sizes.remove(&g);
                        self.dir.merging.remove(&g);
                        self.dir.absorbed.insert(g);
                    }
                }
                (Out::Done, Effect::None)
            }
            Cmd::SetTarget { range, target } => {
                if !self.is_directory() {
                    return (Out::Invalid("not the directory".into()), Effect::None);
                }
                self.dir.targets.insert(*range, target.clone());
                (Out::Done, Effect::None)
            }
            Cmd::Register { node, rack, addr } => {
                if !self.is_directory() {
                    return (Out::Invalid("not the directory".into()), Effect::None);
                }
                let fresh = !self.dir.nodes.contains_key(node);
                if fresh {
                    self.dir.nodes.insert(*node, rack.clone());
                }
                if !addr.is_empty() {
                    self.dir.addrs.insert(*node, addr.clone());
                }
                (Out::Swapped(fresh), Effect::None)
            }
            Cmd::Lock {
                name,
                owner,
                ttl,
                now,
            } => {
                if let Some(o) = self.check_key(name) {
                    return (o, Effect::None);
                }
                self.clock = self.clock.max(*now);
                let now = self.clock;
                let held = self.locks.get(name).copied();
                let free = held.is_none_or(|l| l.expires <= now || l.owner == *owner);
                if free {
                    let token = match held {
                        Some(l) if l.owner == *owner && l.expires > now => l.token,
                        Some(l) => l.token + 1,
                        None => 1,
                    };
                    let state = LockState {
                        owner: *owner,
                        expires: now + ttl,
                        token,
                    };
                    self.locks.insert(name.clone(), state);
                    (
                        Out::Lock {
                            granted: true,
                            state,
                        },
                        Effect::None,
                    )
                } else {
                    let state = held.unwrap_or(LockState {
                        owner: 0,
                        expires: 0,
                        token: 0,
                    });
                    (
                        Out::Lock {
                            granted: false,
                            state,
                        },
                        Effect::None,
                    )
                }
            }
            Cmd::Size { range, keys } => {
                if !self.is_directory() {
                    return (Out::Invalid("not the directory".into()), Effect::None);
                }
                if self.dir.ranges.contains_key(range) {
                    self.dir.sizes.insert(*range, *keys);
                }
                (Out::Done, Effect::None)
            }
            Cmd::Merge { range } => {
                if !self.is_directory() {
                    return (Out::Invalid("not the directory".into()), Effect::None);
                }
                let fresh = self.dir.ranges.contains_key(range) && self.dir.merging.insert(*range);
                (Out::Swapped(fresh), Effect::None)
            }
            Cmd::Freeze => {
                if self.is_directory() {
                    return (
                        Out::Invalid("the directory cannot merge".into()),
                        Effect::None,
                    );
                }
                self.frozen = true;
                (Out::Done, Effect::None)
            }
            Cmd::Absorb { state, .. } => match RangeSm::decode(state) {
                Ok(right) => (self.absorb(index, right), Effect::None),
                Err(e) => (Out::Invalid(format!("bad merge state: {e}")), Effect::None),
            },
            Cmd::Unlock { name, owner } => {
                if let Some(o) = self.check_key(name) {
                    return (o, Effect::None);
                }
                if let Some(l) = self.locks.get_mut(name).filter(|l| l.owner == *owner) {
                    // Released, but the token counter stays.
                    l.owner = 0;
                    l.expires = 0;
                    (Out::Swapped(true), Effect::None)
                } else {
                    (Out::Swapped(false), Effect::None)
                }
            }
        }
    }

    /// Evaluates a read against the current state.
    pub fn read(&self, r: &Read) -> Out {
        match r {
            Read::Get { key } => match self.check_key(key) {
                Some(o) => o,
                None => Out::Value(self.data.get(key).cloned()),
            },
            Read::Scan { start, end, limit } => {
                if let Some(o) = self.check_key(start) {
                    return o;
                }
                let stop = match (end, &self.desc.end) {
                    (Some(a), Some(b)) => Some(a.min(b).clone()),
                    (Some(a), None) => Some(a.clone()),
                    (None, b) => b.clone(),
                };
                let rows: Vec<(Vec<u8>, Vec<u8>)> = self
                    .data
                    .range(start.clone()..)
                    .take_while(|(k, _)| stop.as_ref().is_none_or(|s| *k < s))
                    .take(*limit)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                // Continue in the next range if the interval goes on past
                // this one and the limit was not reached here.
                let next = match (&self.desc.end, end) {
                    (Some(e), None) if rows.len() < *limit => Some(e.clone()),
                    (Some(e), Some(want)) if rows.len() < *limit && e < want => Some(e.clone()),
                    _ => None,
                };
                Out::Rows(rows, next)
            }
            Read::Locate { key } => {
                if !self.is_directory() {
                    return Out::Invalid("not the directory".into());
                }
                Out::Located(
                    self.dir
                        .ranges
                        .values()
                        .filter(|e| e.desc.id != 0 && e.desc.contains(key))
                        .max_by_key(|e| e.desc.generation)
                        .cloned(),
                )
            }
            Read::Directory => {
                if !self.is_directory() {
                    return Out::Invalid("not the directory".into());
                }
                Out::Directory(Box::new(self.dir.clone()))
            }
        }
    }

    /// Serializes the state (a Raft snapshot).
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::default();
        e.u64(2);
        self.desc.encode(&mut e);
        e.u64(self.clock);
        e.u64(self.data.len() as u64);
        for (k, v) in &self.data {
            e.bytes(k).bytes(v);
        }
        e.u64(self.locks.len() as u64);
        for (k, l) in &self.locks {
            e.bytes(k).u64(l.owner).u64(l.expires).u64(l.token);
        }
        e.u64(self.sessions.len() as u64);
        for (c, (op, out, at)) in &self.sessions {
            e.u64(*c).u64(*op).u64(*at);
            encode_out(&mut e, out);
        }
        e.u64(self.dir.ranges.len() as u64);
        for d in self.dir.ranges.values() {
            d.encode(&mut e);
        }
        e.u64(self.dir.targets.len() as u64);
        for (r, t) in &self.dir.targets {
            e.u64(*r).set(&t.voters).set(&t.learners);
        }
        e.u64(self.dir.nodes.len() as u64);
        for (n, rack) in &self.dir.nodes {
            e.u64(*n).bytes(rack.as_bytes());
        }
        e.bytes(&self.dir.secret);
        e.bytes(self.dir.cluster.as_bytes());
        e.u64(self.max_incarnation);
        e.u64(self.dir.addrs.len() as u64);
        for (n, a) in &self.dir.addrs {
            e.u64(*n).bytes(a.as_bytes());
        }
        // Version 2: merges.
        e.u64(u64::from(self.frozen));
        e.set(&self.absorbed);
        e.u64(self.dir.sizes.len() as u64);
        for (r, k) in &self.dir.sizes {
            e.u64(*r).u64(*k);
        }
        e.set(&self.dir.merging);
        e.set(&self.dir.absorbed);
        e.0
    }

    /// Restores a state from [`RangeSm::encode`].
    pub fn decode(b: &[u8]) -> DecResult<Self> {
        Self::decode_as(b, true).map(|(s, _)| s)
    }

    /// The state without its keys and values (skipped, not allocated), and
    /// how many keys it has: what an evicted replica keeps in memory.
    pub fn decode_summary(b: &[u8]) -> DecResult<(Self, u64)> {
        Self::decode_as(b, false)
    }

    fn decode_as(b: &[u8], entries: bool) -> DecResult<(Self, u64)> {
        let mut d = Dec(b);
        let version = d.u64()?;
        if version != 1 && version != 2 {
            return Err("unknown range snapshot version".into());
        }
        let mut s = Self::new(RangeDesc::decode(&mut d)?);
        s.clock = d.u64()?;
        let keys = d.u64()?;
        for _ in 0..keys {
            if entries {
                let (k, v) = (d.bytes()?, d.bytes()?);
                s.data.insert(k, v);
            } else {
                d.skip()?;
                d.skip()?;
            }
        }
        for _ in 0..d.u64()? {
            let k = d.bytes()?;
            let l = LockState {
                owner: d.u64()?,
                expires: d.u64()?,
                token: d.u64()?,
            };
            s.locks.insert(k, l);
        }
        for _ in 0..d.u64()? {
            let (c, op, at) = (d.u64()?, d.u64()?, d.u64()?);
            let out = decode_out(&mut d)?;
            s.sessions.insert(c, (op, out, at));
        }
        for _ in 0..d.u64()? {
            let e = DirEntry::decode(&mut d)?;
            s.dir.ranges.insert(e.desc.id, e);
        }
        for _ in 0..d.u64()? {
            let r = d.u64()?;
            let t = Target {
                voters: d.set()?,
                learners: d.set()?,
            };
            s.dir.targets.insert(r, t);
        }
        for _ in 0..d.u64()? {
            let n = d.u64()?;
            let rack = String::from_utf8(d.bytes()?).map_err(|_| "bad rack name")?;
            s.dir.nodes.insert(n, rack);
        }
        s.dir.secret = d.bytes()?;
        s.dir.cluster = String::from_utf8(d.bytes()?).map_err(|_| "bad cluster name")?;
        s.max_incarnation = d.u64()?;
        for _ in 0..d.u64()? {
            let n = d.u64()?;
            let a = String::from_utf8(d.bytes()?).map_err(|_| "bad address")?;
            s.dir.addrs.insert(n, a);
        }
        if version >= 2 {
            s.frozen = d.u64()? != 0;
            s.absorbed = d.set()?;
            for _ in 0..d.u64()? {
                let (r, k) = (d.u64()?, d.u64()?);
                s.dir.sizes.insert(r, k);
            }
            s.dir.merging = d.set()?;
            s.dir.absorbed = d.set()?;
        }
        Ok((s, keys))
    }
}

/// Session results are only those of writes.
fn encode_out(e: &mut Enc, o: &Out) {
    match o {
        Out::Done => e.u64(0),
        Out::Swapped(b) => e.u64(1).u64(u64::from(*b)),
        Out::Lock { granted, state } => e
            .u64(2)
            .u64(u64::from(*granted))
            .u64(state.owner)
            .u64(state.expires)
            .u64(state.token),
        Out::WrongRange(d) => {
            e.u64(3);
            d.encode(e);
            e
        }
        Out::Invalid(m) => e.u64(4).bytes(m.as_bytes()),
        // Reads are never recorded in sessions.
        Out::Value(_) | Out::Rows(..) | Out::Located(_) | Out::Directory(_) => {
            e.u64(4).bytes(b"read")
        }
    };
}

fn decode_out(d: &mut Dec<'_>) -> DecResult<Out> {
    Ok(match d.u64()? {
        0 => Out::Done,
        1 => Out::Swapped(d.u64()? != 0),
        2 => Out::Lock {
            granted: d.u64()? != 0,
            state: LockState {
                owner: d.u64()?,
                expires: d.u64()?,
                token: d.u64()?,
            },
        },
        3 => Out::WrongRange(RangeDesc::decode(d)?),
        _ => Out::Invalid(String::from_utf8_lossy(&d.bytes()?).into_owned()),
    })
}

/// Whether ranges among `entries` with higher generations than `small`
/// together span all of its keys, so `small` is gone (absorbed, its keys
/// owned by newer ranges). The generation of the range owning a key only
/// grows: a split bumps both halves, absorbing goes above both ranges. So
/// a key in a range of higher generation has left `small` for good, and a
/// merged range that split again before the directory heard of the merge
/// still retires the range it absorbed.
pub fn covered_by_newer<'a>(
    entries: impl IntoIterator<Item = &'a DirEntry>,
    small: &DirEntry,
) -> bool {
    if small.desc.id == 0 {
        return false;
    }
    let mut newer: Vec<&RangeDesc> = entries
        .into_iter()
        .map(|e| &e.desc)
        .filter(|d| {
            d.id != 0
                && d.id != small.desc.id
                && d.generation > small.desc.generation
                && d.end
                    .as_deref()
                    .is_none_or(|e| e > small.desc.start.as_slice())
                && small
                    .desc
                    .end
                    .as_deref()
                    .is_none_or(|e| d.start.as_slice() < e)
        })
        .collect();
    newer.sort_by(|a, b| a.start.cmp(&b.start));
    // Sweep from the start of `small`: each step must begin at or before
    // the point reached so far, with no gap.
    let mut at: &[u8] = &small.desc.start;
    for d in newer {
        if d.start.as_slice() > at {
            return false;
        }
        match d.end.as_deref() {
            None => return true,
            Some(e) if e > at => at = e,
            Some(_) => {}
        }
        if small.desc.end.as_deref().is_some_and(|end| at >= end) {
            return true;
        }
    }
    false
}

/// The id of the range split off `parent` by the command at `index`.
pub fn child_id(parent: RangeId, index: u64) -> RangeId {
    let mut x = parent ^ index.rotate_left(32) ^ 0x9E37_79B9_7F4A_7C15;
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (x ^ (x >> 31)) >> 8 | 2
}

/// Encodes a command with its session for the Raft log.
pub fn encode_cmd(session: Option<(u64, u64)>, cmd: &Cmd) -> Vec<u8> {
    let mut e = Enc::default();
    match session {
        Some((c, o)) => e.u64(1).u64(c).u64(o),
        None => e.u64(0),
    };
    match cmd {
        Cmd::Put { key, value } => e.u64(0).bytes(key).bytes(value),
        Cmd::Delete { key } => e.u64(1).bytes(key),
        Cmd::Cas { key, expect, value } => e
            .u64(2)
            .bytes(key)
            .opt(expect.as_deref())
            .opt(value.as_deref()),
        Cmd::Split { at } => e.u64(3).bytes(at),
        Cmd::Report(d) => {
            e.u64(4);
            d.encode(&mut e);
            &mut e
        }
        Cmd::SetTarget { range, target } => e
            .u64(5)
            .u64(*range)
            .set(&target.voters)
            .set(&target.learners),
        Cmd::Register { node, rack, addr } => e
            .u64(6)
            .u64(*node)
            .bytes(rack.as_bytes())
            .bytes(addr.as_bytes()),
        Cmd::Lock {
            name,
            owner,
            ttl,
            now,
        } => e.u64(7).bytes(name).u64(*owner).u64(*ttl).u64(*now),
        Cmd::Unlock { name, owner } => e.u64(8).bytes(name).u64(*owner),
        Cmd::Size { range, keys } => e.u64(9).u64(*range).u64(*keys),
        Cmd::Merge { range } => e.u64(10).u64(*range),
        Cmd::Freeze => e.u64(11),
        Cmd::Absorb { left, state } => e.u64(12).u64(*left).bytes(state),
    };
    e.0
}

/// Decodes [`encode_cmd`].
pub fn decode_cmd(b: &[u8]) -> DecResult<(Option<(u64, u64)>, Cmd)> {
    let mut d = Dec(b);
    let session = match d.u64()? {
        0 => None,
        _ => Some((d.u64()?, d.u64()?)),
    };
    let cmd = match d.u64()? {
        0 => Cmd::Put {
            key: d.bytes()?,
            value: d.bytes()?,
        },
        1 => Cmd::Delete { key: d.bytes()? },
        2 => Cmd::Cas {
            key: d.bytes()?,
            expect: d.opt()?,
            value: d.opt()?,
        },
        3 => Cmd::Split { at: d.bytes()? },
        4 => Cmd::Report(DirEntry::decode(&mut d)?),
        5 => Cmd::SetTarget {
            range: d.u64()?,
            target: Target {
                voters: d.set()?,
                learners: d.set()?,
            },
        },
        6 => Cmd::Register {
            node: d.u64()?,
            rack: String::from_utf8(d.bytes()?).map_err(|_| "bad rack name")?,
            addr: String::from_utf8(d.bytes()?).map_err(|_| "bad address")?,
        },
        7 => Cmd::Lock {
            name: d.bytes()?,
            owner: d.u64()?,
            ttl: d.u64()?,
            now: d.u64()?,
        },
        8 => Cmd::Unlock {
            name: d.bytes()?,
            owner: d.u64()?,
        },
        9 => Cmd::Size {
            range: d.u64()?,
            keys: d.u64()?,
        },
        10 => Cmd::Merge { range: d.u64()? },
        11 => Cmd::Freeze,
        12 => Cmd::Absorb {
            left: d.u64()?,
            state: d.bytes()?,
        },
        k => return Err(format!("unknown command {k}")),
    };
    Ok((session, cmd))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    #[test]
    fn split_moves_the_upper_keys_and_rejects_them_after() {
        let mut sm = RangeSm::new(RangeDesc {
            id: 1,
            ..RangeDesc::default()
        });
        for (i, key) in ["a", "c", "e", "g"].iter().enumerate() {
            sm.apply(
                i as u64 + 1,
                None,
                &Cmd::Put {
                    key: k(key),
                    value: k("v"),
                },
            );
        }
        let (out, eff) = sm.apply(9, None, &Cmd::Split { at: k("d") });
        assert_eq!(out, Out::Done);
        let Effect::Split(right) = eff else {
            panic!("no split")
        };
        assert_eq!(
            sm.data.keys().cloned().collect::<Vec<_>>(),
            vec![k("a"), k("c")]
        );
        assert_eq!(
            right.data.keys().cloned().collect::<Vec<_>>(),
            vec![k("e"), k("g")]
        );
        assert_eq!(right.desc.start, k("d"));
        assert_eq!(right.desc.id, child_id(1, 9));
        assert!(matches!(
            sm.apply(
                10,
                None,
                &Cmd::Put {
                    key: k("e"),
                    value: k("x")
                }
            )
            .0,
            Out::WrongRange(_)
        ));
        // Scans report where to continue.
        let Out::Rows(rows, next) = sm.read(&Read::Scan {
            start: k("a"),
            end: None,
            limit: 10,
        }) else {
            panic!()
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(next, Some(k("d")));
        // Snapshots round-trip.
        assert_eq!(RangeSm::decode(&right.encode()).as_ref(), Ok(&*right));
    }

    fn put(sm: &mut RangeSm, i: u64, session: Option<(u64, u64)>, key: &str) -> Out {
        sm.apply(
            i,
            session,
            &Cmd::Put {
                key: k(key),
                value: k("v"),
            },
        )
        .0
    }

    #[test]
    fn merges_absorb_once_with_sessions_locks_and_clock() {
        let mut left = RangeSm::new(RangeDesc {
            id: 1,
            start: Vec::new(),
            end: Some(k("m")),
            generation: 4,
        });
        let mut right = RangeSm::new(RangeDesc {
            id: 77,
            start: k("m"),
            end: None,
            generation: 6,
        });
        put(&mut left, 1, Some((7, 5)), "a");
        put(&mut right, 1, Some((7, 6)), "n");
        put(&mut right, 2, Some((8, 2)), "p");
        for (sm, name, owner, now) in [(&mut left, "b", 1, 10), (&mut right, "q", 2, 50)] {
            sm.apply(
                9,
                None,
                &Cmd::Lock {
                    name: k(name),
                    owner,
                    ttl: 100,
                    now,
                },
            );
        }
        // An unfrozen range is never absorbed.
        let not_frozen = Cmd::Absorb {
            left: 1,
            state: right.encode(),
        };
        assert!(matches!(
            left.apply(10, None, &not_frozen).0,
            Out::Invalid(_)
        ));
        // Frozen: refuses writes, reads and locks; a duplicate still gets
        // its first answer.
        assert_eq!(right.apply(3, None, &Cmd::Freeze).0, Out::Done);
        assert!(matches!(
            put(&mut right, 4, Some((9, 1)), "o"),
            Out::WrongRange(_)
        ));
        assert!(
            !right.sessions.contains_key(&9),
            "a missed command is not recorded"
        );
        assert_eq!(put(&mut right, 5, Some((7, 6)), "n"), Out::Done);
        assert!(matches!(
            right.read(&Read::Get { key: k("n") }),
            Out::WrongRange(_)
        ));
        let frozen = right.encode();
        let absorb = Cmd::Absorb {
            left: 1,
            state: frozen.clone(),
        };
        assert_eq!(left.apply(11, None, &absorb).0, Out::Done);
        assert_eq!(left.desc.end, None);
        assert!(left.desc.generation > 6);
        assert_eq!(left.data.len(), 3);
        assert_eq!(
            left.sessions.get(&7).map(|s| s.0),
            Some(6),
            "the latest op wins"
        );
        assert_eq!(left.sessions.get(&8).map(|s| s.0), Some(2));
        assert_eq!(left.locks.get(&k("q")).map(|l| l.token), Some(1));
        assert_eq!(left.clock, 50, "the lease clock never goes back");
        // A retry of a write that ran in the right range is deduplicated.
        assert_eq!(put(&mut left, 12, Some((7, 6)), "n"), Out::Done);
        assert_eq!(left.data.len(), 3);
        // Absorbed once, even if a split brings the boundary back.
        assert!(matches!(left.apply(13, None, &absorb).0, Out::Invalid(_)));
        let (_, eff) = left.apply(14, None, &Cmd::Split { at: k("m") });
        let Effect::Split(child) = eff else {
            panic!("no split")
        };
        assert!(child.absorbed.contains(&77));
        assert_eq!(left.desc.end, Some(k("m")));
        assert!(matches!(left.apply(15, None, &absorb).0, Out::Invalid(_)));
        // Snapshots keep the merge state (and old snapshots still decode).
        assert_eq!(RangeSm::decode(&left.encode()).as_ref(), Ok(&left));
        let mut v1 = left.encode();
        v1[0] = 1;
        assert!(RangeSm::decode(&v1).is_ok());
    }

    #[test]
    fn the_directory_drops_absorbed_ranges_for_good() {
        let mut dir = RangeSm::new(RangeDesc::default());
        let entry = |id, start: &str, end: Option<&str>, generation| DirEntry {
            desc: RangeDesc {
                id,
                start: k(start),
                end: end.map(k),
                generation,
            },
            voters: [1].into(),
            ..DirEntry::default()
        };
        let report = |dir: &mut RangeSm, e: DirEntry| dir.apply(1, None, &Cmd::Report(e)).0;
        report(&mut dir, entry(0, "", None, 0));
        report(&mut dir, entry(1, "", Some("m"), 4));
        report(&mut dir, entry(77, "m", None, 6));
        dir.apply(2, None, &Cmd::Merge { range: 77 });
        dir.apply(3, None, &Cmd::Size { range: 77, keys: 2 });
        assert!(dir.dir.merging.contains(&77));
        // The absorbing range reports its new bounds.
        report(&mut dir, entry(1, "", None, 7));
        assert!(!dir.dir.ranges.contains_key(&77));
        assert!(dir.dir.absorbed.contains(&77));
        assert!(dir.dir.merging.is_empty() && !dir.dir.sizes.contains_key(&77));
        assert!(dir.dir.ranges.contains_key(&0), "the directory stays");
        // A late report of the absorbed range does not bring it back.
        report(&mut dir, entry(77, "m", None, 6));
        assert!(!dir.dir.ranges.contains_key(&77));
        let Out::Located(Some(e)) = dir.read(&Read::Locate { key: k("q") }) else {
            panic!("located")
        };
        assert_eq!(e.desc.id, 1);
        // A split child of the merged range is a new range, not absorbed.
        report(&mut dir, entry(1, "", Some("m"), 8));
        report(&mut dir, entry(90, "m", None, 8));
        assert!(dir.dir.ranges.contains_key(&90));
    }

    #[test]
    fn a_merge_split_again_before_its_report_still_retires_the_absorbed_range() {
        // Seed 183000098: range 1 [a, k) absorbed 77 [k, ∞) and split at q
        // before the directory saw the merged range [a, ∞). Neither half
        // spans 77 alone; together they do, so 77 is gone.
        let mut dir = RangeSm::new(RangeDesc::default());
        let entry = |id, start: &str, end: Option<&str>, generation| DirEntry {
            desc: RangeDesc {
                id,
                start: k(start),
                end: end.map(k),
                generation,
            },
            voters: [1].into(),
            ..DirEntry::default()
        };
        let report = |dir: &mut RangeSm, e: DirEntry| dir.apply(1, None, &Cmd::Report(e)).0;
        report(&mut dir, entry(0, "", None, 0));
        report(&mut dir, entry(1, "a", Some("k"), 4));
        report(&mut dir, entry(77, "k", None, 2));
        dir.apply(2, None, &Cmd::Merge { range: 77 });
        // The left half first: it covers only part of 77.
        report(&mut dir, entry(1, "a", Some("q"), 6));
        assert!(dir.dir.ranges.contains_key(&77) && dir.dir.merging.contains(&77));
        // Then the right half: together they cover it.
        report(&mut dir, entry(90, "q", None, 6));
        assert!(!dir.dir.ranges.contains_key(&77));
        assert!(dir.dir.absorbed.contains(&77) && dir.dir.merging.is_empty());
        // A late report of 77 does not bring it back.
        report(&mut dir, entry(77, "k", None, 2));
        assert!(!dir.dir.ranges.contains_key(&77));
        assert!(dir.dir.ranges.contains_key(&1) && dir.dir.ranges.contains_key(&90));
    }

    #[test]
    fn coverage_needs_newer_ranges_without_gaps() {
        let e = |id, start: &str, end: Option<&str>, generation| DirEntry {
            desc: RangeDesc {
                id,
                start: k(start),
                end: end.map(k),
                generation,
            },
            ..DirEntry::default()
        };
        let small = e(9, "c", Some("m"), 3);
        // One range spanning it, or several back to back.
        assert!(covered_by_newer(&[e(1, "a", None, 4)], &small));
        assert!(covered_by_newer(
            &[e(1, "a", Some("f"), 4), e(2, "f", Some("m"), 5)],
            &small
        ));
        // A gap, a range that is not newer, or one that stops short.
        assert!(!covered_by_newer(
            &[e(1, "a", Some("f"), 4), e(2, "g", None, 5)],
            &small
        ));
        assert!(!covered_by_newer(
            &[e(1, "a", Some("f"), 4), e(2, "f", None, 3)],
            &small
        ));
        assert!(!covered_by_newer(&[e(1, "a", Some("l"), 4)], &small));
        assert!(!covered_by_newer(&[e(1, "d", None, 4)], &small));
        // Itself and the directory never count.
        assert!(!covered_by_newer(
            &[e(9, "a", None, 4), e(0, "", None, 9)],
            &small
        ));
        // An unbounded range needs an unbounded cover.
        let tail = e(9, "c", None, 3);
        assert!(!covered_by_newer(&[e(1, "a", Some("z"), 4)], &tail));
        assert!(covered_by_newer(
            &[e(1, "a", Some("z"), 4), e(2, "z", None, 4)],
            &tail
        ));
    }

    #[test]
    fn locks_are_exclusive_until_expiry_and_tokens_increase() {
        let mut sm = RangeSm::new(RangeDesc {
            id: 1,
            ..RangeDesc::default()
        });
        let lock = |sm: &mut RangeSm, i, owner, now| {
            let (o, _) = sm.apply(
                i,
                None,
                &Cmd::Lock {
                    name: k("L"),
                    owner,
                    ttl: 10,
                    now,
                },
            );
            match o {
                Out::Lock { granted, state } => (granted, state.token),
                o => panic!("{o:?}"),
            }
        };
        assert_eq!(lock(&mut sm, 1, 100, 0), (true, 1));
        assert_eq!(lock(&mut sm, 2, 200, 5), (false, 1)); // held
        assert_eq!(lock(&mut sm, 3, 100, 6), (true, 1)); // renewal keeps the token
        // An older clock cannot make time go backwards.
        assert_eq!(lock(&mut sm, 4, 200, 1), (false, 1));
        assert_eq!(lock(&mut sm, 5, 200, 16), (true, 2)); // expired: next token
    }

    #[test]
    fn sessions_are_bounded() {
        let mut sm = RangeSm::new(RangeDesc {
            id: 1,
            ..RangeDesc::default()
        });
        for c in 0..(MAX_SESSIONS as u64 + 10) {
            sm.apply(
                c + 1,
                Some((c, 1)),
                &Cmd::Put {
                    key: k("a"),
                    value: k("v"),
                },
            );
        }
        assert_eq!(sm.sessions.len(), MAX_SESSIONS);
        assert!(!sm.sessions.contains_key(&0), "the oldest went first");
        assert_eq!(
            RangeSm::decode(&sm.encode()).map(|x| x.sessions.len()),
            Ok(MAX_SESSIONS)
        );
    }

    #[test]
    fn commands_round_trip_and_run_once() {
        let c = Cmd::Cas {
            key: k("a"),
            expect: None,
            value: Some(k("1")),
        };
        let b = encode_cmd(Some((3, 4)), &c);
        assert_eq!(decode_cmd(&b), Ok((Some((3, 4)), c.clone())));
        let mut sm = RangeSm::new(RangeDesc {
            id: 1,
            ..RangeDesc::default()
        });
        assert_eq!(sm.apply(1, Some((3, 4)), &c).0, Out::Swapped(true));
        // A duplicate returns the first result instead of failing the CAS.
        assert_eq!(sm.apply(2, Some((3, 4)), &c).0, Out::Swapped(true));
    }
}
