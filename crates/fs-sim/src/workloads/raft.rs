//! The Raft workload: a whole cluster in one thread, under faults.
//!
//! Nodes run [`fs_raft::Raft`] with a small key-value state machine
//! (registers with write, read and compare-and-set). Everything happens on
//! one simulated timeline driven by a seeded event queue:
//!
//! * **Network:** every message has its own latency (occasionally very long,
//!   so messages arrive badly out of order), and is sometimes dropped or
//!   duplicated. Partitions: majority/minority splits, an isolated leader,
//!   one-way cuts, and "bridge" partitions where one node sees both sides.
//! * **Clocks:** each node ticks at its own rate, which drifts (0.5x to 2x
//!   the nominal rate), and processes pause (a stalled VM: no ticks, and
//!   messages queue until it resumes).
//! * **Crashes:** a node loses everything but its Raft storage, then
//!   restarts (its state machine is rebuilt from the snapshot and log).
//! * **Membership changes** (add a learner, promote, remove a voter, the
//!   leader included) and **log compaction** with snapshots.
//!
//! Clients send operations to whichever node they believe leads, follow
//! redirects, and give up after a timeout (the outcome is then unknown).
//!
//! Checked:
//! * **Election safety:** at most one leader per term.
//! * **State-machine safety:** every node applies the same entry at each
//!   index, and has the same state after applying the same prefix.
//! * **Linearizability** of the client history ([`crate::linear`]).
//! * **Liveness after healing:** once faults stop, the cluster elects a
//!   leader and serves a write and a read, and every node converges.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};

use fs_core_io::{Entropy, EntropyExt};
use fs_meta::raft_store::RaftStore;
use fs_raft::{
    Bugs, Config, Entry, HardState, MemStorage, Membership, Message, NodeId, Payload, Raft,
    RaftError, Role, Snapshot, SnapshotMeta, Storage,
};

use crate::disk::{FaultConfig, SimDisk};

use crate::linear::{self, Event, Op, Ret};
use crate::rng::SimRng;

/// Workload parameters.
#[derive(Debug, Clone)]
pub struct RaftParams {
    /// Initial voters (3 or 5 are typical).
    pub voters: u64,
    /// Simulated duration of the faulty phase, in milliseconds.
    pub duration_ms: u64,
    /// Concurrent clients.
    pub clients: u64,
    /// Registers.
    pub keys: u64,
    /// Membership changes on.
    pub membership: bool,
    /// Deliberate bugs, which the checker must catch.
    pub bugs: Vec<String>,
    /// Raft storage in redb on a faulty simulated disk per node (power
    /// loss, torn writes, fsync EIO) instead of in memory.
    pub disk: bool,
}

impl Default for RaftParams {
    fn default() -> Self {
        Self {
            voters: 5,
            duration_ms: 20_000,
            clients: 4,
            keys: 4,
            membership: true,
            bugs: Vec::new(),
            disk: false,
        }
    }
}

/// Bugs this workload can inject (plus those in [`fs_raft::Bugs`]).
pub const BUGS: &[&str] = &["stale-read", "early-ack", "forget-vote", "commit-old-terms"];

/// What a run did.
#[derive(Debug, Clone, Default)]
pub struct RaftOutcome {
    /// Operations that completed (acknowledged), by kind.
    pub writes: u64,
    /// Reads that returned a value.
    pub reads: u64,
    /// Compare-and-sets that completed.
    pub cas: u64,
    /// Operations whose outcome stayed unknown.
    pub unknown: u64,
    /// Leaders elected.
    pub elections: u64,
    /// Highest term reached.
    pub max_term: u64,
    /// Crashes.
    pub crashes: u64,
    /// Partitions started.
    pub partitions: u64,
    /// Membership changes committed.
    pub conf_changes: u64,
    /// Of which joint configurations (several voters swapped at once).
    pub joint_changes: u64,
    /// Snapshots installed from a leader.
    pub snapshots_installed: u64,
    /// Messages delivered.
    pub delivered: u64,
    /// Messages dropped.
    pub dropped: u64,
    /// Nodes stopped by a storage error (disk mode).
    pub storage_failures: u64,
    /// Nodes whose storage was found corrupt on restart (disk mode): they
    /// stay down, like a dead disk.
    pub disks_lost: u64,
}

const NOMINAL_TICK_MS: u64 = 10;
const CLIENT_TIMEOUT_MS: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reply {
    Ok(Ret),
    /// Definitely not executed; try elsewhere.
    Redirect(Option<NodeId>),
}

#[derive(Debug, Clone)]
enum Ev {
    Raft(Message),
    Request {
        client: u64,
        op_id: u64,
        node: NodeId,
        key: u64,
        op: Op,
    },
    Reply {
        client: u64,
        op_id: u64,
        reply: Reply,
    },
    Tick(NodeId, u64),
    ClientStart(u64),
    ClientTimeout(u64, u64),
    Fault,
    Crash(NodeId, u64),
    Reconnect(NodeId),
    Restart(NodeId),
    Resume(NodeId),
}

/// The replicated state machine: registers plus client sessions, so a
/// command delivered twice (a duplicated or retried request) runs once
/// (Ongaro's dissertation, section 6.3).
#[derive(Debug, Default, Clone)]
struct Kv {
    data: BTreeMap<u64, u64>,
    /// Per client: the last op id applied and its result.
    sessions: BTreeMap<u64, (u64, Ret)>,
}

fn ret_code(r: Ret) -> (u64, u64) {
    match r {
        Ret::Done => (0, 0),
        Ret::Value(None) => (1, 0),
        Ret::Value(Some(v)) => (2, v),
        Ret::Swapped(false) => (3, 0),
        Ret::Swapped(true) => (4, 0),
    }
}

fn ret_decode(c: u64, v: u64) -> Ret {
    match c {
        0 => Ret::Done,
        1 => Ret::Value(None),
        2 => Ret::Value(Some(v)),
        3 => Ret::Swapped(false),
        _ => Ret::Swapped(true),
    }
}

impl Kv {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        let mut put = |x: u64| v.extend_from_slice(&x.to_le_bytes());
        put(self.data.len() as u64);
        for (k, x) in &self.data {
            put(*k);
            put(*x);
        }
        put(self.sessions.len() as u64);
        for (c, (op, r)) in &self.sessions {
            let (code, val) = ret_code(*r);
            put(*c);
            put(*op);
            put(code);
            put(val);
        }
        v
    }
    fn decode(b: &[u8]) -> Self {
        let mut words = b
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap_or_default()));
        let mut next = || words.next().unwrap_or_default();
        let mut kv = Self::default();
        for _ in 0..next() {
            let (k, x) = (next(), next());
            kv.data.insert(k, x);
        }
        for _ in 0..next() {
            let (c, op, code, val) = (next(), next(), next(), next());
            kv.sessions.insert(c, (op, ret_decode(code, val)));
        }
        kv
    }
    fn digest(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.encode() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        h
    }
    /// Applies a client's command once; a repeat returns the first result.
    fn apply_once(&mut self, client: u64, op_id: u64, key: u64, op: Op) -> Option<Ret> {
        match self.sessions.get(&client) {
            Some((last, r)) if *last == op_id => return Some(*r),
            Some((last, _)) if *last > op_id => return None, // superseded
            _ => {}
        }
        let r = self.apply(key, op);
        self.sessions.insert(client, (op_id, r));
        Some(r)
    }
    fn apply(&mut self, key: u64, op: Op) -> Ret {
        match op {
            Op::Write(v) => {
                self.data.insert(key, v);
                Ret::Done
            }
            Op::Read => Ret::Value(self.data.get(&key).copied()),
            Op::Delete => {
                self.data.remove(&key);
                Ret::Done
            }
            Op::Cas { expect, new } => {
                if self.data.get(&key) == Some(&expect) {
                    self.data.insert(key, new);
                    Ret::Swapped(true)
                } else {
                    Ret::Swapped(false)
                }
            }
        }
    }
}

fn encode_cmd(client: u64, op_id: u64, key: u64, op: Op) -> Vec<u8> {
    let (kind, a, b) = match op {
        Op::Write(v) => (0u8, v, 0),
        Op::Read => (1, 0, 0),
        Op::Cas { expect, new } => (2, expect, new),
        Op::Delete => (3, 0, 0),
    };
    let mut v = vec![kind];
    for x in [client, op_id, key, a, b] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

fn decode_cmd(d: &[u8]) -> Option<(u64, u64, u64, Op)> {
    if d.len() != 41 {
        return None;
    }
    let n = |i: usize| u64::from_le_bytes(d[1 + i * 8..9 + i * 8].try_into().unwrap_or_default());
    let op = match d[0] {
        0 => Op::Write(n(3)),
        1 => Op::Read,
        2 => Op::Cas {
            expect: n(3),
            new: n(4),
        },
        _ => return None,
    };
    Some((n(0), n(1), n(2), op))
}

/// A node's Raft storage: in memory, or redb on its simulated disk.
#[derive(Debug)]
enum NodeStore {
    Mem(MemStorage),
    Disk(Box<RaftStore>),
}

macro_rules! store {
    ($self:ident, $s:ident => $e:expr) => {
        match $self {
            NodeStore::Mem($s) => $e,
            NodeStore::Disk($s) => $e,
        }
    };
}

impl Storage for NodeStore {
    fn hard_state(&self) -> HardState {
        store!(self, s => s.hard_state())
    }
    fn set_hard_state(&mut self, hs: HardState) -> Result<(), String> {
        store!(self, s => s.set_hard_state(hs))
    }
    fn snapshot_meta(&self) -> SnapshotMeta {
        store!(self, s => s.snapshot_meta())
    }
    fn snapshot(&self) -> Result<Snapshot, String> {
        store!(self, s => s.snapshot())
    }
    fn last_index(&self) -> u64 {
        store!(self, s => s.last_index())
    }
    fn term(&self, index: u64) -> Option<u64> {
        store!(self, s => s.term(index))
    }
    fn entries(&self, lo: u64, hi: u64, max: usize) -> Result<Vec<Entry>, String> {
        store!(self, s => s.entries(lo, hi, max))
    }
    fn append(&mut self, entries: &[Entry]) -> Result<(), String> {
        store!(self, s => s.append(entries))
    }
    fn install_snapshot(&mut self, snap: Snapshot) -> Result<(), String> {
        store!(self, s => s.install_snapshot(snap))
    }
    fn compact(&mut self, snap: Snapshot) -> Result<(), String> {
        store!(self, s => s.compact(snap))
    }
}

#[derive(Debug)]
struct Node {
    raft: Option<Raft<NodeStore>>,
    /// Durable storage while crashed (memory mode).
    disk: Option<NodeStore>,
    /// The node's simulated disk (disk mode).
    dev: Option<SimDisk>,
    /// The group's initial state, for a node's first start.
    initial: Snapshot,
    /// Why the storage last failed to open (disk mode).
    open_error: Option<String>,
    /// Storage found corrupt: the node stays down for good (it must not
    /// rejoin with wiped storage under its old identity, which could make
    /// it vote twice or forget acknowledged entries).
    lost: bool,
    kv: Kv,
    applied: u64,
    /// Proposals awaiting apply: index -> (term, client, op id).
    props: BTreeMap<u64, (u64, u64, u64)>,
    /// Reads awaiting confirmation: ctx -> (client, op id, key).
    reads: HashMap<u64, (u64, u64, u64)>,
    /// Confirmed reads awaiting apply: (index, client, op id, key).
    ready_reads: Vec<(u64, u64, u64, u64)>,
    /// Tick period in microseconds (clock rate).
    tick_us: u64,
    /// Ticks are generations: a crash or pause invalidates queued ticks.
    epoch: u64,
    paused: bool,
    /// Messages that arrived while paused.
    inbox: Vec<Ev>,
}

#[derive(Debug, Clone, Copy)]
struct Client {
    op_id: u64,
    node: NodeId,
    key: u64,
    op: Op,
    call: u64,
    busy: bool,
    attempts: u32,
    retries: u32,
}

struct Sim<'a> {
    p: &'a RaftParams,
    rng: SimRng,
    net_rng: SimRng,
    fault_rng: SimRng,
    now_us: u64,
    seq: u64,
    queue: BinaryHeap<Reverse<(u64, u64)>>,
    events: HashMap<u64, Ev>,
    nodes: BTreeMap<NodeId, Node>,
    /// Directed links that drop everything.
    cut: BTreeSet<(NodeId, NodeId)>,
    clients: Vec<Client>,
    history: Vec<Event>,
    open: HashMap<(u64, u64), usize>,
    clock: u64,
    next_value: u64,
    next_ctx: u64,
    leaders: BTreeMap<u64, NodeId>,
    applied_at: HashMap<u64, (u64, Vec<u8>)>,
    state_at: HashMap<u64, u64>,
    faults_on: bool,
    /// Fast churn: faults every few milliseconds, quick crash-restarts,
    /// leaders killed right after election, voters right after voting.
    storm: bool,
    /// Most entries per append message (small values replicate old-term
    /// entries on their own, which some protocol bugs need).
    max_append: usize,
    /// After healing: each client's operation that must succeed.
    must_succeed: Vec<Option<u64>>,
    out: RaftOutcome,
    bugs: Bugs,
    stale_read: bool,
    early_ack: bool,
}

fn initial_snapshot(voters: u64) -> Snapshot {
    Snapshot {
        meta: SnapshotMeta {
            membership: Membership::voters(1..=voters),
            ..SnapshotMeta::default()
        },
        data: Vec::new(),
    }
}

impl<'a> Sim<'a> {
    fn new(seed: u64, p: &'a RaftParams) -> Self {
        let rng = SimRng::new(seed);
        let net_rng = rng.fork();
        let fault_rng = rng.fork();
        let has = |b: &str| p.bugs.iter().any(|x| x == b);
        let mut s = Self {
            p,
            rng,
            net_rng,
            fault_rng,
            now_us: 0,
            seq: 0,
            queue: BinaryHeap::new(),
            events: HashMap::new(),
            nodes: BTreeMap::new(),
            cut: BTreeSet::new(),
            clients: Vec::new(),
            history: Vec::new(),
            open: HashMap::new(),
            clock: 0,
            next_value: 1,
            next_ctx: 1,
            leaders: BTreeMap::new(),
            applied_at: HashMap::new(),
            state_at: HashMap::new(),
            faults_on: true,
            storm: false,
            max_append: 16,
            must_succeed: vec![None; p.clients as usize],
            out: RaftOutcome::default(),
            bugs: Bugs {
                forget_vote: has("forget-vote"),
                commit_old_terms: has("commit-old-terms"),
            },
            stale_read: has("stale-read"),
            early_ack: has("early-ack"),
        };
        // Spare ids for membership changes: up to two beyond the voters.
        let total = p.voters + if p.membership { 2 } else { 0 };
        for id in 1..=total {
            let snap = if id <= p.voters {
                initial_snapshot(p.voters)
            } else {
                Snapshot::default()
            };
            let tick_us = s.random_tick();
            let dev = p.disk.then(|| {
                let mut f = FaultConfig::swarm(&s.fault_rng);
                f.fsync_fail = f.fsync_fail.min(0.002);
                SimDisk::new(s.fault_rng.fork(), f)
            });
            s.nodes.insert(
                id,
                Node {
                    raft: None,
                    disk: (!p.disk).then(|| NodeStore::Mem(MemStorage::new(snap.clone()))),
                    dev,
                    initial: snap,
                    open_error: None,
                    lost: false,
                    kv: Kv::default(),
                    applied: 0,
                    props: BTreeMap::new(),
                    reads: HashMap::new(),
                    ready_reads: Vec::new(),
                    tick_us,
                    epoch: 0,
                    paused: false,
                    inbox: Vec::new(),
                },
            );
        }
        for id in 1..=total {
            s.start(id).ok();
        }
        for c in 0..p.clients {
            s.clients.push(Client {
                op_id: 0,
                node: 1 + c % p.voters,
                key: 0,
                op: Op::Read,
                call: 0,
                busy: false,
                attempts: 0,
                retries: 0,
            });
            let d = s.rng.gen_range(0, 50_000);
            s.at(d, Ev::ClientStart(c));
        }
        s.storm = s.fault_rng.gen_bool(0.5);
        s.max_append = [1, 2, 16][s.fault_rng.gen_range(0, 3) as usize];
        let d = s.fault_interval();
        s.at(d, Ev::Fault);
        s
    }

    fn fault_interval(&self) -> u64 {
        if self.storm {
            self.fault_rng.gen_range(2_000, 60_000)
        } else {
            self.fault_rng.gen_range(100_000, 1_500_000)
        }
    }

    fn restart_delay(&self) -> u64 {
        if self.fault_rng.gen_bool(0.5) {
            self.fault_rng.gen_range(1_000, 40_000)
        } else {
            self.fault_rng.gen_range(40_000, 2_000_000)
        }
    }

    fn random_tick(&self) -> u64 {
        // 0.5x to 2x the nominal rate.
        self.fault_rng
            .gen_range(NOMINAL_TICK_MS * 500, NOMINAL_TICK_MS * 2_000)
    }

    fn at(&mut self, delay_us: u64, ev: Ev) {
        self.seq += 1;
        self.queue.push(Reverse((self.now_us + delay_us, self.seq)));
        self.events.insert(self.seq, ev);
    }

    fn start(&mut self, id: NodeId) -> Result<(), String> {
        let bugs = self.bugs;
        let max_append = self.max_append;
        let seed = self.rng.next_u64();
        let n = self.nodes.get_mut(&id).ok_or("no node")?;
        if n.raft.is_some() || n.lost {
            return Ok(());
        }
        let disk = match (&n.dev, n.disk.take()) {
            (Some(dev), _) => match RaftStore::open(dev, "raft", n.initial.clone()) {
                Ok(st) => NodeStore::Disk(Box::new(st)),
                Err(e) if e.contains("corrupted") => {
                    // Detected corruption: a dead disk. The node stays down.
                    n.open_error = Some(e);
                    n.lost = true;
                    self.out.disks_lost += 1;
                    return Ok(());
                }
                Err(e) => {
                    n.open_error = Some(e);
                    // Fail-stop while opening: power-cycle and try again.
                    dev.power_cycle();
                    self.out.storage_failures += 1;
                    self.at(5_000, Ev::Restart(id));
                    return Ok(());
                }
            },
            (None, Some(d)) => d,
            (None, None) => return Ok(()),
        };
        let mut cfg = Config::new(id);
        cfg.seed = seed;
        cfg.bugs = bugs;
        cfg.max_append = max_append;
        n.raft = Some(Raft::new(cfg, disk, 0).map_err(|e| e.to_string())?);
        n.kv = Kv::default();
        n.applied = 0;
        n.props.clear();
        n.reads.clear();
        n.ready_reads.clear();
        n.epoch += 1;
        n.paused = false;
        n.inbox.clear();
        let (g, t) = (n.epoch, n.tick_us);
        self.at(t, Ev::Tick(id, g));
        self.drain(id)
    }

    fn crash(&mut self, id: NodeId) {
        let Some(n) = self.nodes.get_mut(&id) else {
            return;
        };
        if let Some(r) = n.raft.take() {
            let st = r.into_storage();
            match &n.dev {
                // Power loss: unsynced writes may be lost or torn.
                Some(dev) => dev.power_cycle(),
                None => n.disk = Some(st),
            }
            n.epoch += 1;
            n.inbox.clear();
            n.paused = false;
            self.out.crashes += 1;
        }
    }

    /// A storage error makes the node fail-stop (it restarts from what its
    /// disk holds); anything else is a failure of the run.
    fn failed(&mut self, id: NodeId, e: RaftError) -> Result<(), String> {
        match e {
            RaftError::Storage(_) if self.p.disk => {
                self.out.storage_failures += 1;
                self.crash(id);
                let d = self.fault_rng.gen_range(1_000, 50_000);
                self.at(d, Ev::Restart(id));
                Ok(())
            }
            e => Err(format!("node {id}: {e}")),
        }
    }

    fn live(&self, id: NodeId) -> bool {
        self.nodes.get(&id).is_some_and(|n| n.raft.is_some())
    }

    fn send_net(&mut self, from: Option<NodeId>, to: Option<NodeId>, ev: Ev) {
        if let (Some(a), Some(b)) = (from, to)
            && self.cut.contains(&(a, b))
        {
            self.out.dropped += 1;
            return;
        }
        if self.faults_on && self.net_rng.gen_bool(0.03) {
            self.out.dropped += 1;
            return;
        }
        let mut lat = self.net_rng.gen_range(200, 8_000);
        if self.faults_on && self.net_rng.gen_bool(0.02) {
            lat += self.net_rng.gen_range(50_000, 400_000); // badly delayed
        }
        if self.faults_on && self.net_rng.gen_bool(0.02) {
            let again = self.net_rng.gen_range(200, 100_000);
            self.at(again, ev.clone()); // duplicated
        }
        self.at(lat, ev);
    }

    /// Takes the node's `Ready` and acts on it.
    fn drain(&mut self, id: NodeId) -> Result<(), String> {
        let all_ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        let Some(n) = self.nodes.get_mut(&id) else {
            return Ok(());
        };
        let Some(r) = n.raft.as_mut() else {
            return Ok(());
        };
        let rd = match r.ready() {
            Ok(rd) => rd,
            Err(e) => return self.failed(id, e),
        };
        let st = r.status();
        // Election safety.
        if st.role == Role::Leader {
            match self.leaders.get(&st.term) {
                Some(l) if *l != id => {
                    return Err(format!(
                        "election safety: nodes {l} and {id} both lead term {}",
                        st.term
                    ));
                }
                Some(_) => {}
                None => {
                    self.leaders.insert(st.term, id);
                    self.out.elections += 1;
                    self.out.max_term = self.out.max_term.max(st.term);
                    if self.storm && self.faults_on {
                        let roll = self.fault_rng.gen_range(0, 10);
                        let d = self.fault_rng.gen_range(0, 30_000);
                        let e = n.epoch;
                        if roll < 3 {
                            // Dies right after winning.
                            self.seq += 1;
                            self.queue.push(Reverse((self.now_us + d, self.seq)));
                            self.events.insert(self.seq, Ev::Crash(id, e));
                        } else if roll < 5 {
                            // Wins, then is cut off: what it appends now
                            // reaches nobody.
                            for o in all_ids.iter().copied() {
                                if o != id {
                                    self.cut.insert((id, o));
                                    self.cut.insert((o, id));
                                }
                            }
                            let back = self.fault_rng.gen_range(10_000, 200_000);
                            self.seq += 1;
                            self.queue.push(Reverse((self.now_us + back, self.seq)));
                            self.events.insert(self.seq, Ev::Reconnect(id));
                        }
                    }
                }
            }
        }
        let mut replies = Vec::new();
        if let Some(s) = rd.snapshot {
            n.kv = Kv::decode(&s.data);
            n.applied = s.meta.index;
            if s.meta.index > 0 {
                self.out.snapshots_installed += 1;
            }
            // Proposals at or below the snapshot have unknown outcome here.
            n.props.retain(|i, _| *i > s.meta.index);
            check_state(&mut self.state_at, id, n.applied, n.kv.digest())?;
        }
        for e in rd.committed {
            if e.index != n.applied + 1 {
                return Err(format!("node {id} applied {} after {}", e.index, n.applied));
            }
            let fp = match &e.payload {
                Payload::Command(d) => d.clone(),
                Payload::Noop => b"noop".to_vec(),
                Payload::Membership(m) => format!("{m:?}").into_bytes(),
            };
            match self.applied_at.get(&e.index) {
                Some((t, d)) if *t != e.term || *d != fp => {
                    return Err(format!(
                        "state-machine safety: node {id} applied term {} at index {}, another node applied term {t}",
                        e.term, e.index
                    ));
                }
                Some(_) => {}
                None => {
                    if let Payload::Membership(m) = &e.payload {
                        self.out.conf_changes += 1;
                        if m.is_joint() {
                            self.out.joint_changes += 1;
                        }
                    }
                    self.applied_at.insert(e.index, (e.term, fp));
                }
            }
            n.applied = e.index;
            let result = match &e.payload {
                Payload::Command(d) => decode_cmd(d)
                    .and_then(|(c, o, k, op)| n.kv.apply_once(c, o, k, op).map(|r| (c, o, r))),
                _ => None,
            };
            if let Some((term, c, o)) = n.props.remove(&e.index) {
                match result {
                    Some((rc, ro, ret)) if term == e.term && rc == c && ro == o => {
                        replies.push((c, o, Reply::Ok(ret)));
                    }
                    _ => replies.push((c, o, Reply::Redirect(None))),
                }
            }
            check_state(&mut self.state_at, id, n.applied, n.kv.digest())?;
        }
        for ctx in rd.dropped_reads {
            if let Some((c, o, _)) = n.reads.remove(&ctx) {
                replies.push((c, o, Reply::Redirect(None)));
            }
        }
        for rs in rd.reads {
            if let Some((c, o, k)) = n.reads.remove(&rs.ctx) {
                n.ready_reads.push((rs.index, c, o, k));
            }
        }
        let applied = n.applied;
        let mut keep = Vec::new();
        for (idx, c, o, k) in std::mem::take(&mut n.ready_reads) {
            if idx <= applied {
                replies.push((c, o, Reply::Ok(Ret::Value(n.kv.data.get(&k).copied()))));
            } else {
                keep.push((idx, c, o, k));
            }
        }
        n.ready_reads = keep;
        if self.storm
            && self.faults_on
            && rd
                .messages
                .iter()
                .any(|m| matches!(m.body, fs_raft::Body::VoteResp { granted: true }))
            && self.fault_rng.gen_bool(0.2)
        {
            let d = self.fault_rng.gen_range(0, 5_000);
            let e = self.nodes.get(&id).map_or(0, |n| n.epoch);
            self.at(d, Ev::Crash(id, e));
        }
        for m in rd.messages {
            let (from, to) = (m.from, m.to);
            self.send_net(Some(from), Some(to), Ev::Raft(m));
        }
        for (c, o, reply) in replies {
            self.send_net(
                Some(id),
                None,
                Ev::Reply {
                    client: c,
                    op_id: o,
                    reply,
                },
            );
        }
        Ok(())
    }

    fn handle_request(
        &mut self,
        id: NodeId,
        client: u64,
        op_id: u64,
        key: u64,
        op: Op,
    ) -> Result<(), String> {
        let ctx = self.next_ctx;
        let stale = self.stale_read;
        let early = self.early_ack;
        let Some(n) = self.nodes.get_mut(&id) else {
            return Ok(());
        };
        let Some(r) = n.raft.as_mut() else {
            return Ok(());
        };
        let mut reply = None;
        if op == Op::Read {
            if stale {
                reply = Some(Reply::Ok(Ret::Value(n.kv.data.get(&key).copied())));
            } else {
                match r.read_index(ctx) {
                    Ok(()) => {
                        n.reads.insert(ctx, (client, op_id, key));
                        self.next_ctx += 1;
                    }
                    Err(RaftError::NotLeader(l)) => reply = Some(Reply::Redirect(l)),
                    Err(RaftError::NotReady) => reply = Some(Reply::Redirect(Some(id))),
                    Err(e) => return self.failed(id, e),
                }
            }
        } else {
            match r.propose(encode_cmd(client, op_id, key, op)) {
                Ok((index, term)) => {
                    n.props.insert(index, (term, client, op_id));
                    if early {
                        // Bug: acknowledge before commit (and pretend a
                        // compare-and-set worked).
                        n.props.remove(&index);
                        let ret = match op {
                            Op::Write(_) => Ret::Done,
                            _ => Ret::Swapped(true),
                        };
                        reply = Some(Reply::Ok(ret));
                    }
                }
                Err(RaftError::NotLeader(l)) => reply = Some(Reply::Redirect(l)),
                Err(e) => return self.failed(id, e),
            }
        }
        if let Some(reply) = reply {
            self.send_net(
                Some(id),
                None,
                Ev::Reply {
                    client,
                    op_id,
                    reply,
                },
            );
        }
        self.drain(id)
    }

    fn client_start(&mut self, c: u64) {
        let id = self.clients[c as usize].op_id.max(c << 32) + 1;
        let key = self.rng.gen_range(0, self.p.keys);
        let op = match self.rng.gen_range(0, 10) {
            0..=3 => {
                self.next_value += 1;
                Op::Write(self.next_value)
            }
            4..=7 => Op::Read,
            _ => {
                self.next_value += 1;
                Op::Cas {
                    expect: self.rng.gen_range(1, self.next_value.max(2)),
                    new: self.next_value,
                }
            }
        };
        self.clock += 1;
        let cl = &mut self.clients[c as usize];
        cl.op_id = id;
        cl.key = key;
        cl.op = op;
        cl.call = self.clock;
        cl.busy = true;
        cl.attempts = 0;
        cl.retries = 0;
        self.open.insert((c, id), self.history.len());
        self.history.push(Event {
            key,
            op,
            call: self.clock,
            ret: None,
        });
        self.at(CLIENT_TIMEOUT_MS * 1000, Ev::ClientTimeout(c, id));
        self.client_send(c);
    }

    fn client_send(&mut self, c: u64) {
        let cl = self.clients[c as usize];
        self.send_net(
            None,
            None,
            Ev::Request {
                client: c,
                op_id: cl.op_id,
                node: cl.node,
                key: cl.key,
                op: cl.op,
            },
        );
    }

    fn client_reply(&mut self, c: u64, op_id: u64, reply: Reply) {
        let cl = self.clients[c as usize];
        if !cl.busy || cl.op_id != op_id {
            return; // late or duplicated
        }
        match reply {
            Reply::Ok(ret) => {
                self.clock += 1;
                if let Some(i) = self.open.remove(&(c, op_id)) {
                    self.history[i].ret = Some((self.clock, ret));
                    match self.history[i].op {
                        Op::Write(_) | Op::Delete => self.out.writes += 1,
                        Op::Read => self.out.reads += 1,
                        Op::Cas { .. } => self.out.cas += 1,
                    }
                }
                self.clients[c as usize].busy = false;
                let think = self.rng.gen_range(0, 20_000);
                self.at(think, Ev::ClientStart(c));
            }
            Reply::Redirect(hint) => {
                let total = self.nodes.len() as u64;
                let cl = &mut self.clients[c as usize];
                cl.attempts += 1;
                cl.node = match hint {
                    Some(h) if h != cl.node => h,
                    _ => 1 + self.rng.gen_range(0, total),
                };
                let backoff = 2_000 * u64::from(cl.attempts.min(10));
                // Re-send after a short backoff (a redirect is a definite
                // "not executed", so the same operation may be retried).
                self.seq += 1;
                let when = self.now_us + backoff;
                self.queue.push(Reverse((when, self.seq)));
                let cl = self.clients[c as usize];
                self.events.insert(
                    self.seq,
                    Ev::Request {
                        client: c,
                        op_id: cl.op_id,
                        node: cl.node,
                        key: cl.key,
                        op: cl.op,
                    },
                );
            }
        }
    }

    fn fault(&mut self) -> Result<(), String> {
        if !self.faults_on {
            return Ok(());
        }
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        let leader = self.current_leader();
        match self.fault_rng.gen_range(0, 12) {
            0 | 1 => {
                // Random split.
                self.cut.clear();
                let side: BTreeSet<NodeId> = ids
                    .iter()
                    .copied()
                    .filter(|_| self.fault_rng.gen_bool(0.5))
                    .collect();
                for a in &ids {
                    for b in &ids {
                        if side.contains(a) != side.contains(b) {
                            self.cut.insert((*a, *b));
                        }
                    }
                }
                self.out.partitions += 1;
            }
            2 => {
                // Isolate the leader.
                if let Some(l) = leader {
                    self.cut.clear();
                    for b in &ids {
                        if *b != l {
                            self.cut.insert((l, *b));
                            self.cut.insert((*b, l));
                        }
                    }
                    self.out.partitions += 1;
                }
            }
            3 => {
                // One-way cut: a hears nothing from b.
                let a = ids[self.fault_rng.gen_range(0, ids.len() as u64) as usize];
                let b = ids[self.fault_rng.gen_range(0, ids.len() as u64) as usize];
                if a != b {
                    self.cut.insert((b, a));
                    self.out.partitions += 1;
                }
            }
            4 => {
                // Bridge: two halves that only `mid` connects.
                self.cut.clear();
                let mid = ids[self.fault_rng.gen_range(0, ids.len() as u64) as usize];
                let left: BTreeSet<NodeId> = ids
                    .iter()
                    .copied()
                    .filter(|i| *i != mid && self.fault_rng.gen_bool(0.5))
                    .collect();
                for a in &ids {
                    for b in &ids {
                        if *a != mid && *b != mid && left.contains(a) != left.contains(b) {
                            self.cut.insert((*a, *b));
                        }
                    }
                }
                self.out.partitions += 1;
            }
            5 | 6 => self.cut.clear(),
            7 => {
                // Crash a node (often the leader); restart it later.
                let victim = if self.fault_rng.gen_bool(0.5) {
                    leader
                } else {
                    None
                }
                .unwrap_or_else(|| ids[self.fault_rng.gen_range(0, ids.len() as u64) as usize]);
                if self.live(victim) {
                    self.crash(victim);
                    let d = self.restart_delay();
                    self.at(d, Ev::Restart(victim));
                }
            }
            8 => {
                // Pause a process (a stalled VM).
                let v = ids[self.fault_rng.gen_range(0, ids.len() as u64) as usize];
                if let Some(n) = self.nodes.get_mut(&v)
                    && n.raft.is_some()
                    && !n.paused
                {
                    n.paused = true;
                    n.epoch += 1;
                    let d = self.fault_rng.gen_range(50_000, 1_500_000);
                    self.at(d, Ev::Resume(v));
                }
            }
            9 => {
                // Clock drift.
                let v = ids[self.fault_rng.gen_range(0, ids.len() as u64) as usize];
                let t = self.random_tick();
                if let Some(n) = self.nodes.get_mut(&v) {
                    n.tick_us = t;
                }
            }
            10 => {
                // Compact a node's log at what it has applied.
                let v = ids[self.fault_rng.gen_range(0, ids.len() as u64) as usize];
                if let Some(n) = self.nodes.get_mut(&v)
                    && let Some(r) = n.raft.as_mut()
                {
                    let data = n.kv.encode();
                    if let Err(e) = r.compact(n.applied, data) {
                        self.failed(v, e)?;
                    }
                }
            }
            _ => self.change_membership()?,
        }
        let d = self.fault_interval();
        self.at(d, Ev::Fault);
        Ok(())
    }

    fn describe(&self) -> String {
        let mut out = String::new();
        for (id, n) in &self.nodes {
            match &n.raft {
                Some(r) => {
                    let st = r.status();
                    out.push_str(&format!(
                        "  node {id}: {:?} term {} leader {:?} commit {} applied {} last {} voters {:?} learners {:?} props {} reads {}+{}\n",
                        st.role,
                        st.term,
                        st.leader,
                        st.commit,
                        n.applied,
                        st.last_index,
                        st.membership.voters,
                        st.membership.learners,
                        n.props.len(),
                        n.reads.len(),
                        n.ready_reads.len()
                    ));
                }
                None => out.push_str(&format!(
                    "  node {id}: down (last open error: {:?})\n",
                    n.open_error
                )),
            }
        }
        out
    }

    fn current_leader(&self) -> Option<NodeId> {
        self.nodes
            .iter()
            .filter_map(|(id, n)| n.raft.as_ref().map(|r| (*id, r.status())))
            .filter(|(_, s)| s.role == Role::Leader)
            .max_by_key(|(_, s)| s.term)
            .map(|(id, _)| id)
    }

    fn change_membership(&mut self) -> Result<(), String> {
        if !self.p.membership {
            return Ok(());
        }
        let Some(l) = self.current_leader() else {
            return Ok(());
        };
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        let Some(r) = self.nodes.get_mut(&l).and_then(|n| n.raft.as_mut()) else {
            return Ok(());
        };
        let m = r.status().membership;
        let mut next = m.clone();
        if m.learners.len() >= 2 && m.voters.len() >= 3 && self.fault_rng.gen_bool(0.5) {
            // Swap two voters for the two learners in one change (a joint
            // configuration).
            let v: Vec<NodeId> = m.voters.iter().copied().collect();
            let a = v[self.fault_rng.gen_range(0, v.len() as u64) as usize];
            let b = v[self.fault_rng.gen_range(0, v.len() as u64) as usize];
            next.voters.remove(&a);
            next.voters.remove(&b);
            next.voters.extend(m.learners.iter().copied());
            next.learners.clear();
        } else if m.learners.len() == 1
            && m.voters.len() as u64 >= self.p.voters
            && self.fault_rng.gen_bool(0.5)
        {
            // Wait for a second learner, to swap two at once.
            if let Some(spare) = ids.iter().copied().find(|i| !m.contains(*i)) {
                next.learners.insert(spare);
            }
        } else if let Some(learner) = m.learners.iter().next().copied() {
            next.learners.remove(&learner);
            next.voters.insert(learner);
        } else if m.voters.len() as u64 > self.p.voters.max(3) - 1 && self.fault_rng.gen_bool(0.5) {
            let v: Vec<NodeId> = m.voters.iter().copied().collect();
            let gone = v[self.fault_rng.gen_range(0, v.len() as u64) as usize];
            next.voters.remove(&gone);
        } else if let Some(spare) = ids.iter().copied().find(|i| !m.contains(*i)) {
            next.learners.insert(spare);
        } else {
            return Ok(());
        }
        match r.propose_membership(next) {
            Ok(_)
            | Err(RaftError::NotReady | RaftError::ChangeInProgress | RaftError::NotLeader(_)) => {}
            Err(e) => return self.failed(l, e),
        }
        self.drain(l)
    }

    fn step_event(&mut self, ev: Ev) -> Result<(), String> {
        // A paused node queues everything addressed to it.
        let target = match &ev {
            Ev::Raft(m) => Some(m.to),
            Ev::Request { node, .. } => Some(*node),
            _ => None,
        };
        if let Some(t) = target
            && let Some(n) = self.nodes.get_mut(&t)
            && n.paused
        {
            n.inbox.push(ev);
            return Ok(());
        }
        match ev {
            Ev::Raft(m) => {
                let to = m.to;
                let Some(r) = self.nodes.get_mut(&to).and_then(|n| n.raft.as_mut()) else {
                    return Ok(());
                };
                self.out.delivered += 1;
                if let Err(e) = r.step(m) {
                    return self.failed(to, e);
                }
                self.drain(to)?;
            }
            Ev::Request {
                client,
                op_id,
                node,
                key,
                op,
            } => {
                let cl = self.clients[client as usize];
                if !cl.busy || cl.op_id != op_id {
                    return Ok(());
                }
                if self.live(node) {
                    self.handle_request(node, client, op_id, key, op)?;
                } else {
                    // Connection refused.
                    self.client_reply(client, op_id, Reply::Redirect(None));
                }
            }
            Ev::Reply {
                client,
                op_id,
                reply,
            } => self.client_reply(client, op_id, reply),
            Ev::Tick(id, g) => {
                let Some(n) = self.nodes.get_mut(&id) else {
                    return Ok(());
                };
                if n.epoch != g || n.paused {
                    return Ok(());
                }
                let Some(r) = n.raft.as_mut() else {
                    return Ok(());
                };
                if let Err(e) = r.tick() {
                    return self.failed(id, e);
                }
                let t = n.tick_us;
                self.at(t, Ev::Tick(id, g));
                self.drain(id)?;
            }
            Ev::ClientStart(c) => {
                if self.faults_on {
                    self.client_start(c);
                } else if self.must_succeed[c as usize].is_none() {
                    self.client_start(c);
                    self.must_succeed[c as usize] = Some(self.clients[c as usize].op_id);
                }
            }
            Ev::ClientTimeout(c, op_id) => {
                let cl = &mut self.clients[c as usize];
                if cl.busy && cl.op_id == op_id {
                    if self.must_succeed[c as usize] == Some(op_id) && cl.retries < 3 {
                        // A real client retries; the session makes the
                        // retry exactly-once.
                        cl.retries += 1;
                        cl.node = 1 + self.rng.gen_range(0, self.nodes.len() as u64);
                        self.at(CLIENT_TIMEOUT_MS * 1000, Ev::ClientTimeout(c, op_id));
                        self.client_send(c);
                        return Ok(());
                    }
                    if self.must_succeed[c as usize] == Some(op_id) {
                        let cl = *cl;
                        return Err(format!(
                            "liveness: client {c}'s operation after healing timed out ({:?}, last sent to node {} after {} redirects)\n{}",
                            cl.op,
                            cl.node,
                            cl.attempts,
                            self.describe()
                        ));
                    }
                    cl.busy = false;
                    self.open.remove(&(c, op_id));
                    self.out.unknown += 1;
                    let think = self.rng.gen_range(0, 20_000);
                    self.at(think, Ev::ClientStart(c));
                }
            }
            Ev::Fault => self.fault()?,
            Ev::Restart(id) => self.start(id)?,
            Ev::Reconnect(id) => {
                self.cut.retain(|(a, b)| *a != id && *b != id);
            }
            Ev::Crash(id, epoch) => {
                if self.faults_on && self.nodes.get(&id).is_some_and(|n| n.epoch == epoch) {
                    self.crash(id);
                    let d = self.fault_rng.gen_range(1_000, 30_000);
                    self.at(d, Ev::Restart(id));
                }
            }
            Ev::Resume(id) => {
                let Some(n) = self.nodes.get_mut(&id) else {
                    return Ok(());
                };
                if !n.paused {
                    return Ok(());
                }
                n.paused = false;
                n.epoch += 1;
                let (g, t) = (n.epoch, n.tick_us);
                let inbox = std::mem::take(&mut n.inbox);
                self.at(t, Ev::Tick(id, g));
                for ev in inbox {
                    self.step_event(ev)?;
                }
            }
        }
        Ok(())
    }

    fn run_until(&mut self, end_us: u64) -> Result<(), String> {
        while let Some(Reverse((t, seq))) = self.queue.peek().copied() {
            if t > end_us {
                break;
            }
            self.queue.pop();
            self.now_us = t;
            if let Some(ev) = self.events.remove(&seq) {
                self.step_event(ev)?;
            }
        }
        self.now_us = end_us;
        Ok(())
    }

    /// Stops faults, restarts and heals everything.
    fn heal(&mut self) -> Result<(), String> {
        self.faults_on = false;
        self.cut.clear();
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for id in ids {
            let paused = self.nodes.get(&id).is_some_and(|n| n.paused);
            if paused {
                self.step_event(Ev::Resume(id))?;
            }
            if let Some(n) = self.nodes.get_mut(&id) {
                n.tick_us = NOMINAL_TICK_MS * 1000;
                if let Some(dev) = &n.dev {
                    dev.set_faults(FaultConfig {
                        fsync_fail: 0.0,
                        ..FaultConfig::CRASH_ONLY
                    });
                }
            }
            if !self.live(id) {
                self.start(id)?;
            }
        }
        Ok(())
    }
}

fn check_state(
    state_at: &mut HashMap<u64, u64>,
    id: NodeId,
    index: u64,
    digest: u64,
) -> Result<(), String> {
    match state_at.get(&index) {
        Some(d) if *d != digest => Err(format!(
            "state-machine safety: node {id} has a different state after applying index {index}"
        )),
        Some(_) => Ok(()),
        None => {
            state_at.insert(index, digest);
            Ok(())
        }
    }
}

/// Runs one seed.
pub fn run(seed: u64, p: &RaftParams) -> Result<RaftOutcome, String> {
    for b in &p.bugs {
        if !BUGS.contains(&b.as_str()) {
            return Err(format!("unknown bug {b}"));
        }
    }
    let mut s = Sim::new(seed, p);
    s.run_until(p.duration_ms * 1000)?;

    // Liveness: heal, then the cluster must converge and serve.
    s.heal()?;
    s.run_until(s.now_us + 3_000_000)?;
    let Some(l) = s.current_leader() else {
        return Err("liveness: no leader 3 s after healing".into());
    };
    // Clients whose last operation was cut short start one now.
    for c in 0..p.clients {
        if !s.clients[c as usize].busy && s.must_succeed[c as usize].is_none() {
            s.at(0, Ev::ClientStart(c));
        }
    }
    s.run_until(s.now_us + 3 * CLIENT_TIMEOUT_MS * 1000)?;
    for (c, op) in s.must_succeed.iter().enumerate() {
        if op.is_none() || s.clients[c].busy {
            return Err(format!(
                "liveness: client {c} completed no operation after healing"
            ));
        }
    }
    // Every node that is a member converges to the leader's state.
    let target = s
        .nodes
        .get(&l)
        .and_then(|n| n.raft.as_ref())
        .map(|r| r.status());
    if let Some(t) = target {
        for id in t.membership.members() {
            let Some(n) = s.nodes.get(&id) else { continue };
            if n.lost {
                continue; // a dead disk; the cluster itself must still be live
            }
            if n.applied < t.commit {
                return Err(format!(
                    "liveness: node {id} applied {} of {} after healing\n{}",
                    n.applied,
                    t.commit,
                    s.describe()
                ));
            }
        }
    }
    linear::check(&s.history)?;
    s.out.unknown += s.open.len() as u64;
    Ok(s.out)
}
