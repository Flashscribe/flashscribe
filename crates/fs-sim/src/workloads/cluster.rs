//! The cluster workload: distributed metadata ([`fs_cluster`]) under faults.
//!
//! Nodes sit in racks and run [`fs_cluster::Store`]: many Raft ranges per
//! node, splits, a directory, rack-aware placement, and leaders moving
//! replicas toward the planner's targets. On one seeded timeline:
//!
//! * **Transient faults:** message loss, duplication and delay; partitions;
//!   crashes and restarts; process pauses; clock drift.
//! * **Permanent loss** (per seed): none, one node, or a whole rack, gone
//!   for good with its storage, at a random moment.
//! * **A node joins** with a join token while all this goes on.
//!
//! Clients write, read and compare-and-set registers, LIST the whole key
//! space (across ranges, following splits), and take lease locks.
//!
//! Checked:
//! * Election safety and state-machine safety, per range.
//! * Linearizability of every key, with each LIST counted as a read of
//!   every key at some instant between its call and return ("strongly
//!   consistent LIST").
//! * Locks: two owners' grants never overlap in the lease clock, and
//!   fencing tokens only grow.
//! * After the faults stop (lost nodes stay lost): every client operation
//!   succeeds again, and every range is fully replicated on live nodes,
//!   spread over distinct racks where the racks allow.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};

use fs_cluster::{
    Cmd, Envelope, MemEngine, Op, Out, Read, Reply, Request, Store, StoreConfig, Wire, bootstrap,
    initial_ranges, token,
};
use fs_cluster::{Engine, RangeId, StoreError};
use fs_core_io::{Entropy, EntropyExt};
use fs_meta::cluster_engine::RedbEngine;
use fs_meta::raft_store::RaftStore;
use fs_raft::{Entry, HardState, MemStorage, NodeId, Snapshot, SnapshotMeta, Storage};

use crate::disk::{FaultConfig, SimDisk};

use crate::linear::{self, Event, Op as LOp, Ret};
use crate::rng::SimRng;

/// Workload parameters.
#[derive(Debug, Clone)]
pub struct ClusterParams {
    /// Racks.
    pub racks: u64,
    /// Voters per user range (the directory has 5).
    pub replicas: usize,
    /// Keep every range's state in memory (no eviction).
    pub no_evict: bool,
    /// Keep every range ticking (no quiet ranges).
    pub no_quiesce: bool,
    /// Nodes per rack at the start.
    pub per_rack: u64,
    /// Simulated duration of the faulty phase, in milliseconds.
    pub duration_ms: u64,
    /// Concurrent clients.
    pub clients: u64,
    /// Registers.
    pub keys: u64,
    /// Permanent loss: "none", "node", "two" (two nodes at once), "rack",
    /// or "random" (per seed: none, node or rack).
    pub loss: String,
    /// Replica storage in redb on a faulty simulated disk per node (power
    /// loss, torn writes, fsync EIO), instead of in memory.
    pub disk: bool,
    /// Deliberate bugs, which the checker must catch.
    pub bugs: Vec<String>,
}

/// Bugs this workload can inject.
pub const BUGS: &[&str] = &[
    "follower-reads",
    "reuse-replica-ids",
    "merge-skip-freeze",
    "evict-stale",
    "quiet-deaf",
];

impl Default for ClusterParams {
    fn default() -> Self {
        Self {
            racks: 3,
            per_rack: 2,
            replicas: 3,
            no_evict: false,
            no_quiesce: false,
            duration_ms: 20_000,
            clients: 4,
            keys: 48,
            loss: "random".into(),
            disk: false,
            bugs: Vec::new(),
        }
    }
}

/// What a run did.
#[derive(Debug, Clone, Default)]
pub struct ClusterOutcome {
    /// Acknowledged writes and compare-and-sets.
    pub writes: u64,
    /// Reads.
    pub reads: u64,
    /// Complete LISTs (each over every range).
    pub lists: u64,
    /// Lock grants.
    pub lock_grants: u64,
    /// Operations with unknown outcome.
    pub unknown: u64,
    /// Ranges at the end.
    pub ranges: u64,
    /// Nodes lost for good.
    pub nodes_lost: u64,
    /// Whether a whole rack was lost.
    pub rack_lost: u64,
    /// Nodes that joined.
    pub joined: u64,
    /// Crashes (transient).
    pub crashes: u64,
    /// Partitions.
    pub partitions: u64,
    /// Messages delivered.
    pub delivered: u64,
    /// Nodes stopped by a storage error (disk mode).
    pub storage_failures: u64,
    /// Ranges absorbed by merges.
    pub merged: u64,
    /// Longest time a range stayed frozen before the directory showed it
    /// absorbed (its keys answer nothing meanwhile), in milliseconds.
    pub max_freeze_ms: u64,
    /// Restarts and losses announced beforehand.
    pub announced: u64,
    /// Most replicas evicted from memory at once (on one node).
    pub evicted: u64,
    /// Most quiet leaders at once (on one node).
    pub quiet: u64,
    /// Most quiet followers at once (on one node).
    pub quiet_followers: u64,
}

const TICK_MS: u64 = 10;
const CLIENT_TIMEOUT_MS: u64 = 1_500;
const CLIENT_BASE: u64 = 1_000_000;
const LOCK_TTL: u64 = 300;
const LOCKS: u64 = 3;

#[derive(Debug, Clone)]
enum Ev {
    Deliver(Envelope),
    Tick(NodeId, u64),
    ClientStart(u64),
    ClientTimeout(u64, u64),
    ClientResend(u64, u64),
    Fault,
    Restart(NodeId),
    Resume(NodeId),
    Loss,
    Join,
}

/// A node's engine: memory, or redb on its simulated disk.
#[derive(Debug)]
enum SimEngine {
    Mem(MemEngine),
    Disk(Box<RedbEngine<SimDisk>>),
}

/// A replica's storage under [`SimEngine`].
#[derive(Debug)]
enum SimSt {
    Mem(MemStorage),
    Disk(Box<RaftStore>),
}

macro_rules! st {
    ($self:ident, $s:ident => $e:expr) => {
        match $self {
            SimSt::Mem($s) => $e,
            SimSt::Disk($s) => $e,
        }
    };
}

impl Storage for SimSt {
    fn hard_state(&self) -> HardState {
        st!(self, s => s.hard_state())
    }
    fn set_hard_state(&mut self, hs: HardState) -> Result<(), String> {
        st!(self, s => s.set_hard_state(hs))
    }
    fn snapshot_meta(&self) -> SnapshotMeta {
        st!(self, s => s.snapshot_meta())
    }
    fn snapshot(&self) -> Result<Snapshot, String> {
        st!(self, s => s.snapshot())
    }
    fn last_index(&self) -> u64 {
        st!(self, s => s.last_index())
    }
    fn term(&self, index: u64) -> Option<u64> {
        st!(self, s => s.term(index))
    }
    fn entries(&self, lo: u64, hi: u64, max: usize) -> Result<Vec<Entry>, String> {
        st!(self, s => s.entries(lo, hi, max))
    }
    fn append(&mut self, entries: &[Entry]) -> Result<(), String> {
        st!(self, s => s.append(entries))
    }
    fn install_snapshot(&mut self, snap: Snapshot) -> Result<(), String> {
        st!(self, s => s.install_snapshot(snap))
    }
    fn compact(&mut self, snap: Snapshot) -> Result<(), String> {
        st!(self, s => s.compact(snap))
    }
}

impl Engine for SimEngine {
    type St = SimSt;
    fn ranges(&self) -> Vec<(RangeId, NodeId)> {
        match self {
            Self::Mem(e) => e.ranges(),
            Self::Disk(e) => e.ranges(),
        }
    }
    fn open(&mut self, range: RangeId, rid: NodeId, initial: Snapshot) -> Result<SimSt, String> {
        match self {
            Self::Mem(e) => e.open(range, rid, initial).map(SimSt::Mem),
            Self::Disk(e) => e
                .open(range, rid, initial)
                .map(|s| SimSt::Disk(Box::new(s))),
        }
    }
    fn close(&mut self, range: RangeId, rid: NodeId, st: SimSt) {
        match (self, st) {
            (Self::Mem(e), SimSt::Mem(s)) => e.close(range, rid, s),
            (Self::Disk(e), SimSt::Disk(s)) => e.close(range, rid, *s),
            _ => {}
        }
    }
    fn destroy(&mut self, range: RangeId, rid: NodeId) -> Result<(), String> {
        match self {
            Self::Mem(e) => e.destroy(range, rid),
            Self::Disk(e) => e.destroy(range, rid),
        }
    }
    fn tombstoned(&self, range: RangeId, rid: NodeId) -> bool {
        match self {
            Self::Mem(e) => e.tombstoned(range, rid),
            Self::Disk(e) => e.tombstoned(range, rid),
        }
    }
}

#[derive(Debug)]
struct Node {
    store: Option<Store<SimEngine>>,
    engine: Option<SimEngine>,
    /// The node's simulated disk (disk mode).
    dev: Option<SimDisk>,
    cfg: StoreConfig,
    rack: String,
    tick_us: u64,
    clock_offset_ms: u64,
    epoch: u64,
    paused: bool,
    inbox: Vec<Envelope>,
    lost: bool,
}

#[derive(Debug, Clone)]
enum Task {
    Put(u64, u64),
    Delete(u64),
    Get(u64),
    Cas(u64, u64, u64),
    List {
        from: Vec<u8>,
        rows: BTreeMap<Vec<u8>, Vec<u8>>,
    },
    Lock(u64),
    Join,
}

#[derive(Debug)]
struct Client {
    op_id: u64,
    node: NodeId,
    task: Option<Task>,
    hist: Option<usize>,
    call: u64,
    attempts: u32,
    retries: u32,
    must_succeed: bool,
    final_done: bool,
    /// The joining node's client: retries until registered, then stops.
    joiner: bool,
}

fn key(i: u64) -> Vec<u8> {
    format!("k{i:03}").into_bytes()
}

fn lock_name(i: u64) -> Vec<u8> {
    format!("lock{i}").into_bytes()
}

fn val(v: u64) -> Vec<u8> {
    v.to_string().into_bytes()
}

fn parse(v: &[u8]) -> Option<u64> {
    std::str::from_utf8(v).ok()?.parse().ok()
}

struct Sim<'a> {
    p: &'a ClusterParams,
    rng: SimRng,
    net: SimRng,
    faults: SimRng,
    now_us: u64,
    seq: u64,
    queue: BinaryHeap<Reverse<(u64, u64)>>,
    events: HashMap<u64, Ev>,
    nodes: BTreeMap<NodeId, Node>,
    cut: BTreeSet<(u64, u64)>,
    clients: Vec<Client>,
    history: Vec<Event>,
    clock: u64,
    next_value: u64,
    faults_on: bool,
    /// After healing and settling: each client runs operations that must
    /// succeed.
    final_phase: bool,
    leaders: BTreeMap<(u64, u64), NodeId>,
    applied: HashMap<(u64, u64), (u64, u64)>,
    grants: BTreeMap<u64, Vec<(u64, u64, u64)>>, // lock -> (token, owner, expires)
    secret: Vec<u8>,
    joiner: Option<NodeId>,
    trace: BTreeMap<u64, Vec<String>>,
    /// Ranges seen frozen and not yet absorbed: since when (µs).
    frozen_since: BTreeMap<u64, u64>,
    next_sample_us: u64,
    out: ClusterOutcome,
}

impl<'a> Sim<'a> {
    fn new(seed: u64, p: &'a ClusterParams) -> Result<Self, String> {
        let rng = SimRng::new(seed);
        let net = rng.fork();
        let faults = rng.fork();
        let mut s = Self {
            p,
            rng,
            net,
            faults,
            now_us: 0,
            seq: 0,
            queue: BinaryHeap::new(),
            events: HashMap::new(),
            nodes: BTreeMap::new(),
            cut: BTreeSet::new(),
            clients: Vec::new(),
            history: Vec::new(),
            clock: 0,
            next_value: 1,
            faults_on: true,
            final_phase: false,
            leaders: BTreeMap::new(),
            applied: HashMap::new(),
            grants: BTreeMap::new(),
            secret: b"sim-cluster-secret".to_vec(),
            joiner: None,
            trace: BTreeMap::new(),
            frozen_since: BTreeMap::new(),
            next_sample_us: 0,
            out: ClusterOutcome::default(),
        };
        let mut members = Vec::new();
        for r in 0..p.racks {
            for i in 0..p.per_rack {
                members.push((1 + r * p.per_rack + i, format!("rack{r}")));
            }
        }
        let init = initial_ranges(&members, &BTreeMap::new(), "sim", &s.secret, p.replicas, 5);
        for (id, rack) in &members {
            let (mut engine, dev) = s.new_engine()?;
            bootstrap(&mut engine, *id, init.get(id).cloned().unwrap_or_default())
                .map_err(|e| e.to_string())?;
            s.add_node(*id, rack, engine, dev);
        }
        // One more node joins later, in a random rack.
        let jid = members.len() as u64 + 1;
        let jrack = format!("rack{}", s.faults.gen_range(0, p.racks));
        let (engine, dev) = s.new_engine()?;
        s.add_node(jid, &jrack, engine, dev);
        s.joiner = Some(jid);
        s.arm_faults();
        for (id, _) in &members {
            s.start(*id)?;
        }
        for c in 0..p.clients {
            s.clients.push(Client {
                op_id: 0,
                node: 1 + c % members.len() as u64,
                task: None,
                hist: None,
                call: 0,
                attempts: 0,
                retries: 0,
                must_succeed: false,
                final_done: false,
                joiner: false,
            });
            let d = s.rng.gen_range(500_000, 1_000_000);
            s.at(d, Ev::ClientStart(c));
        }
        let d = s.faults.gen_range(1_000_000, 3_000_000);
        s.at(d, Ev::Fault);
        let d = s.faults.gen_range(2_000_000, p.duration_ms * 1000 / 2);
        s.at(d, Ev::Join);
        let d = s.faults.gen_range(3_000_000, p.duration_ms * 1000 * 3 / 4);
        s.at(d, Ev::Loss);
        Ok(s)
    }

    fn new_engine(&self) -> Result<(SimEngine, Option<SimDisk>), String> {
        if !self.p.disk {
            return Ok((SimEngine::Mem(MemEngine::default()), None));
        }
        // Created without faults (bootstrap writes before any node runs);
        // `arm_faults` turns them on.
        let dev = SimDisk::new(self.faults.fork(), FaultConfig::CRASH_ONLY);
        let e = RedbEngine::open(dev.clone())?;
        Ok((SimEngine::Disk(Box::new(e)), Some(dev)))
    }

    fn arm_faults(&self) {
        for n in self.nodes.values() {
            if let Some(dev) = &n.dev {
                let mut f = FaultConfig::swarm(&self.faults);
                f.fsync_fail = f.fsync_fail.min(0.002);
                dev.set_faults(f);
            }
        }
    }

    fn add_node(&mut self, id: NodeId, rack: &str, engine: SimEngine, dev: Option<SimDisk>) {
        let mut cfg = StoreConfig::new(id, rack);
        cfg.split_keys = 8;
        // Merge adjacent ranges holding at most 4 keys together: the
        // workload deletes more than it writes after its first 40%.
        cfg.merge_keys = 4;
        // "Gone for good" after 60 s: longer than any partition of the
        // faulty phase, so only truly lost nodes reach it.
        cfg.gone_ticks = 6_000;
        let has = |b: &str| self.p.bugs.iter().any(|x| x == b);
        cfg.bugs.follower_reads = has("follower-reads");
        cfg.bugs.reuse_replica_ids = has("reuse-replica-ids");
        cfg.bugs.merge_skip_freeze = has("merge-skip-freeze");
        cfg.bugs.evict_stale = has("evict-stale");
        cfg.bugs.quiet_deaf = has("quiet-deaf");
        cfg.replicas = self.p.replicas;
        // Evict range state from memory as soon as a range is briefly idle
        // (a 1-byte budget), so reloading from snapshots runs all the time.
        if !self.p.no_quiesce {
            cfg.quiesce_ticks = self.faults.gen_range(10, 60);
        }
        if !self.p.no_evict {
            cfg.cache_bytes = 1;
            cfg.idle_ticks = self.faults.gen_range(5, 60);
        }
        cfg.peers = (1..=self.p.racks * self.p.per_rack).collect();
        cfg.seed = self.rng.next_u64();
        let tick_us = self.random_tick();
        let clock_offset_ms = self.faults.gen_range(0, 1_000_000);
        self.nodes.insert(
            id,
            Node {
                store: None,
                engine: Some(engine),
                dev,
                cfg,
                rack: rack.into(),
                tick_us,
                clock_offset_ms,
                epoch: 0,
                paused: false,
                inbox: Vec::new(),
                lost: false,
            },
        );
    }

    fn random_tick(&self) -> u64 {
        self.faults.gen_range(TICK_MS * 700, TICK_MS * 1_500)
    }

    fn at(&mut self, delay_us: u64, ev: Ev) {
        self.seq += 1;
        self.queue.push(Reverse((self.now_us + delay_us, self.seq)));
        self.events.insert(self.seq, ev);
    }

    fn start(&mut self, id: NodeId) -> Result<(), String> {
        let Some(n) = self.nodes.get_mut(&id) else {
            return Ok(());
        };
        if n.store.is_some() || n.lost {
            return Ok(());
        }
        let engine = match (n.engine.take(), &n.dev) {
            (Some(e), _) => e,
            // After a power loss: reopen what the disk holds.
            (None, Some(dev)) => match RedbEngine::open(dev.clone()) {
                Ok(e) => SimEngine::Disk(Box::new(e)),
                Err(e) if e.contains("corrupted") => {
                    // Detected corruption: a dead disk; the node stays down.
                    self.lose(id);
                    return Ok(());
                }
                Err(_) => {
                    dev.power_cycle();
                    self.out.storage_failures += 1;
                    self.at(5_000, Ev::Restart(id));
                    return Ok(());
                }
            },
            (None, None) => return Ok(()),
        };
        // A fresh seed per start, as the server draws one from the OS: the
        // node's internal client (its session in the directory) is new
        // after a restart, while its op counter starts over. Reusing the
        // seed made a restarted node's internal requests look like old
        // retries ("superseded") until its counter caught up.
        let mut cfg = n.cfg.clone();
        cfg.seed ^= self
            .now_us
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left(17);
        let mut st = match Store::new(cfg, engine) {
            Ok(st) => st,
            Err(StoreError::Storage(m)) if m.contains("corrupted") => {
                self.lose(id);
                return Ok(());
            }
            Err(StoreError::Storage(_)) if n.dev.is_some() => {
                // Fail-stop while starting: power-cycle and retry.
                if let Some(dev) = &n.dev {
                    dev.power_cycle();
                }
                self.out.storage_failures += 1;
                self.at(5_000, Ev::Restart(id));
                return Ok(());
            }
            Err(e) => return Err(format!("node {id}: {e}")),
        };
        st.record_applied(true);
        n.store = Some(st);
        n.epoch += 1;
        n.paused = false;
        n.inbox.clear();
        let (e, t) = (n.epoch, n.tick_us);
        self.at(t, Ev::Tick(id, e));
        self.flush(id)
    }

    fn crash(&mut self, id: NodeId) {
        if let Some(n) = self.nodes.get_mut(&id)
            && let Some(st) = n.store.take()
        {
            let engine = st.shutdown();
            match &n.dev {
                // Power loss: unsynced writes may be lost or torn.
                Some(dev) => {
                    drop(engine);
                    dev.power_cycle();
                }
                None => n.engine = Some(engine),
            }
            n.epoch += 1;
            n.paused = false;
            n.inbox.clear();
            self.out.crashes += 1;
        }
    }

    /// A storage error stops the node (it restarts from its disk); anything
    /// else fails the run.
    fn failed(&mut self, id: NodeId, e: StoreError) -> Result<(), String> {
        match e {
            StoreError::Storage(_) if self.p.disk => {
                self.out.storage_failures += 1;
                self.crash(id);
                let d = self.faults.gen_range(1_000, 50_000);
                self.at(d, Ev::Restart(id));
                Ok(())
            }
            e => Err(format!("node {id}: {e}")),
        }
    }

    /// Sometimes a node announces its restart first (a planned restart,
    /// an upgrade); a node lost for good may have announced one too, and
    /// must still be replaced once the announcement runs out.
    fn maybe_announce(&mut self, id: NodeId) {
        if self.faults.gen_range(0, 2) == 0 {
            return;
        }
        let ticks = self.faults.gen_range(100, 1_000);
        let envs = self
            .nodes
            .get(&id)
            .and_then(|n| n.store.as_ref())
            .map(|st| st.leaving(ticks))
            .unwrap_or_default();
        if !envs.is_empty() {
            self.out.announced += 1;
        }
        for env in envs {
            self.send(env);
        }
    }

    fn lose(&mut self, id: NodeId) {
        self.maybe_announce(id);
        if let Some(n) = self.nodes.get_mut(&id) {
            n.store = None;
            n.engine = None;
            n.lost = true;
            n.epoch += 1;
            n.inbox.clear();
            self.out.nodes_lost += 1;
        }
    }

    fn live_ids(&self) -> Vec<NodeId> {
        self.nodes
            .iter()
            .filter(|(_, n)| n.store.is_some())
            .map(|(id, _)| *id)
            .collect()
    }

    fn send(&mut self, env: Envelope) {
        if self.cut.contains(&(env.from, env.to)) {
            return;
        }
        if self.faults_on && self.net.gen_bool(0.02) {
            return;
        }
        let mut lat = self.net.gen_range(300, 6_000);
        if self.faults_on && self.net.gen_bool(0.01) {
            lat += self.net.gen_range(50_000, 300_000);
        }
        if self.faults_on && self.net.gen_bool(0.01) {
            let d = self.net.gen_range(300, 50_000);
            self.at(d, Ev::Deliver(env.clone()));
        }
        self.at(lat, Ev::Deliver(env));
    }

    /// Collects a node's output and checks what it applied.
    fn flush(&mut self, id: NodeId) -> Result<(), String> {
        let Some(st) = self.nodes.get_mut(&id).and_then(|n| n.store.as_mut()) else {
            return Ok(());
        };
        let out = st.take_output();
        let applied = st.take_applied();
        for (range, e) in st.take_events() {
            self.trace
                .entry(range)
                .or_default()
                .push(format!("t={}ms node {id}: {e}", self.now_us / 1000));
        }
        let states = st.replica_states();
        for (range, status, _, _) in states {
            if status.role == fs_raft::Role::Leader {
                match self.leaders.get(&(range, status.term)) {
                    Some(l) if *l != id => {
                        return Err(format!(
                            "election safety: range {range} term {} led by nodes {l} and {id}",
                            status.term
                        ));
                    }
                    Some(_) => {}
                    None => {
                        self.leaders.insert((range, status.term), id);
                    }
                }
            }
        }
        for (range, index, term, fp) in applied {
            self.trace.entry(range).or_default().push(format!(
                "t={}ms node {id}: applied {index} term {term}",
                self.now_us / 1000
            ));
            match self.applied.get(&(range, index)) {
                Some(x) if *x != (term, fp) => {
                    let t = self.trace.get(&range).cloned().unwrap_or_default();
                    let t: Vec<&String> = t
                        .iter()
                        .filter(|l| {
                            !l.contains("applied") || l.contains(&format!("applied {index} "))
                        })
                        .collect();
                    return Err(format!(
                        "state-machine safety: range {range} index {index} applied differently on node {id} (term {term} vs {})\n{}",
                        x.0,
                        t.iter()
                            .map(|l| format!("    {l}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    ));
                }
                Some(_) => {}
                None => {
                    self.applied.insert((range, index), (term, fp));
                }
            }
        }
        for env in out {
            self.send(env);
        }
        Ok(())
    }

    // ---- clients ---------------------------------------------------------

    fn client_start(&mut self, c: u64) {
        let cl = &self.clients[c as usize];
        if cl.task.is_some() {
            return;
        }
        let k = self.rng.gen_range(0, self.p.keys);
        // Writes outnumber deletes in the first half (ranges grow and
        // split), deletes win in the second (ranges shrink and merge).
        let shrink = !self.final_phase && self.now_us > self.p.duration_ms * 400;
        let puts = if shrink { 0 } else { 5 };
        let task = match self.rng.gen_range(0, 20) {
            r @ 0..=6 if r <= puts => {
                self.next_value += 1;
                Task::Put(k, self.next_value)
            }
            0..=6 => Task::Delete(k),
            7..=12 => Task::Get(k),
            13..=15 => {
                self.next_value += 1;
                Task::Cas(k, self.rng.gen_range(1, self.next_value), self.next_value)
            }
            16 | 17 => Task::List {
                from: Vec::new(),
                rows: BTreeMap::new(),
            },
            _ => Task::Lock(self.rng.gen_range(0, LOCKS)),
        };
        self.clock += 1;
        let call = self.clock;
        let hist = match &task {
            Task::Put(k, v) => Some((*k, LOp::Write(*v))),
            Task::Delete(k) => Some((*k, LOp::Delete)),
            Task::Get(k) => Some((*k, LOp::Read)),
            Task::Cas(k, e, n) => Some((
                *k,
                LOp::Cas {
                    expect: *e,
                    new: *n,
                },
            )),
            _ => None,
        };
        let hist = hist.map(|(key, op)| {
            self.history.push(Event {
                key,
                op,
                call,
                ret: None,
            });
            self.history.len() - 1
        });
        let must = self.final_phase;
        let cl = &mut self.clients[c as usize];
        cl.op_id += 1;
        cl.task = Some(task);
        cl.hist = hist;
        cl.call = call;
        cl.attempts = 0;
        cl.retries = 0;
        cl.must_succeed = must;
        let op_id = cl.op_id;
        self.at(CLIENT_TIMEOUT_MS * 1000, Ev::ClientTimeout(c, op_id));
        self.client_send(c);
    }

    fn client_send(&mut self, c: u64) {
        let cl = &self.clients[c as usize];
        let Some(task) = &cl.task else { return };
        let op = match task {
            Task::Put(k, v) => Op::Write(Cmd::Put {
                key: key(*k),
                value: val(*v),
            }),
            Task::Delete(k) => Op::Write(Cmd::Delete { key: key(*k) }),
            Task::Get(k) => Op::Read(Read::Get { key: key(*k) }),
            Task::Cas(k, e, n) => Op::Write(Cmd::Cas {
                key: key(*k),
                expect: Some(val(*e)),
                value: Some(val(*n)),
            }),
            Task::List { from, .. } => Op::Read(Read::Scan {
                start: from.clone(),
                end: None,
                limit: 1000,
            }),
            Task::Lock(l) => Op::Write(Cmd::Lock {
                name: lock_name(*l),
                owner: CLIENT_BASE + c,
                ttl: LOCK_TTL,
                now: 0,
            }),
            Task::Join => Op::Join {
                token: token::issue("sim", &self.secret, u64::MAX, c),
                node: self.joiner.unwrap_or(0),
                rack: self
                    .joiner
                    .and_then(|j| self.nodes.get(&j))
                    .map(|n| n.rack.clone())
                    .unwrap_or_default(),
                addr: String::new(),
                now_ms: 0,
            },
        };
        let env = Envelope {
            from: CLIENT_BASE + c,
            to: cl.node,
            body: Wire::Request(Request {
                client: CLIENT_BASE + c,
                op_id: cl.op_id,
                op,
            }),
        };
        self.send(env);
    }

    fn pick(&self, choices: impl IntoIterator<Item = NodeId>) -> NodeId {
        let v: Vec<NodeId> = choices.into_iter().collect();
        if v.is_empty() {
            let all: Vec<NodeId> = self.nodes.keys().copied().collect();
            return all[self.rng.gen_range(0, all.len() as u64) as usize];
        }
        v[self.rng.gen_range(0, v.len() as u64) as usize]
    }

    fn finish(&mut self, c: u64, ret: Option<Ret>) {
        self.clock += 1;
        let cl = &mut self.clients[c as usize];
        if cl.must_succeed {
            cl.final_done = true;
        }
        if let (Some(i), Some(r)) = (cl.hist, ret) {
            self.history[i].ret = Some((self.clock, r));
        }
        cl.task = None;
        cl.hist = None;
        if cl.joiner {
            return; // registered: this client is done
        }
        let think = self.rng.gen_range(0, 30_000);
        self.at(think, Ev::ClientStart(c));
    }

    fn client_reply(&mut self, c: u64, op_id: u64, reply: Reply) -> Result<(), String> {
        let cl = &self.clients[c as usize];
        if cl.op_id != op_id || cl.task.is_none() {
            return Ok(());
        }
        let task = cl.task.clone();
        match (reply, task) {
            (Reply::Ok(out), Some(task)) => match (task, out) {
                (Task::Put(..) | Task::Delete(_), Out::Done) => {
                    self.out.writes += 1;
                    self.finish(c, Some(Ret::Done));
                }
                (Task::Cas(..), Out::Swapped(b)) => {
                    self.out.writes += 1;
                    self.finish(c, Some(Ret::Swapped(b)));
                }
                (Task::Get(_), Out::Value(v)) => {
                    self.out.reads += 1;
                    self.finish(c, Some(Ret::Value(v.as_deref().and_then(parse))));
                }
                (Task::List { mut rows, .. }, Out::Rows(page, next)) => {
                    rows.extend(page);
                    match next {
                        Some(from) => {
                            // Continue in the next range (a new request).
                            let cl = &mut self.clients[c as usize];
                            cl.task = Some(Task::List { from, rows });
                            cl.op_id += 1;
                            let id = cl.op_id;
                            self.at(CLIENT_TIMEOUT_MS * 1000, Ev::ClientTimeout(c, id));
                            self.client_send(c);
                        }
                        None => {
                            // Each key was read at some instant in the
                            // LIST's interval.
                            self.clock += 1;
                            let (call, ret) = (self.clients[c as usize].call, self.clock);
                            for k in 0..self.p.keys {
                                let v = rows.get(&key(k)).and_then(|v| parse(v));
                                self.history.push(Event {
                                    key: k,
                                    op: LOp::Read,
                                    call,
                                    ret: Some((ret, Ret::Value(v))),
                                });
                            }
                            self.out.lists += 1;
                            self.finish(c, None);
                        }
                    }
                }
                (Task::Lock(l), Out::Lock { granted, state }) => {
                    if granted {
                        self.out.lock_grants += 1;
                        self.grants.entry(l).or_default().push((
                            state.token,
                            state.owner,
                            state.expires,
                        ));
                    }
                    self.finish(c, None);
                }
                (Task::Join, Out::Swapped(_)) => {
                    self.out.joined += 1;
                    self.finish(c, None);
                }
                (_, Out::Invalid(m)) => return Err(format!("client {c}: invalid: {m}")),
                (t, o) => return Err(format!("client {c}: unexpected {o:?} for {t:?}")),
            },
            (Reply::NotLeader { leader, voters, .. }, _) => {
                let n = leader.unwrap_or_else(|| self.pick(voters));
                self.redirect(c, n);
            }
            (Reply::Route(Some(e)), _) => {
                let n = e.leader.unwrap_or_else(|| self.pick(e.voters.clone()));
                self.redirect(c, n);
            }
            (Reply::Route(None) | Reply::Retry(_), _) => {
                let n = self.pick(self.live_ids());
                self.redirect(c, n);
            }
            (Reply::Refused(m), _) => return Err(format!("client {c}: refused: {m}")),
            (Reply::Ok(_), None) => {}
        }
        Ok(())
    }

    fn redirect(&mut self, c: u64, node: NodeId) {
        let cl = &mut self.clients[c as usize];
        cl.node = node;
        cl.attempts += 1;
        let backoff = 3_000 * u64::from(cl.attempts.min(10));
        let id = cl.op_id;
        self.at(backoff, Ev::ClientResend(c, id));
    }

    // ---- faults ----------------------------------------------------------

    fn fault(&mut self) -> Result<(), String> {
        if !self.faults_on {
            return Ok(());
        }
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        let any = |s: &Self| ids[s.faults.gen_range(0, ids.len() as u64) as usize];
        match self.faults.gen_range(0, 10) {
            0 | 1 => {
                self.cut.clear();
                let side: BTreeSet<NodeId> = ids
                    .iter()
                    .copied()
                    .filter(|_| self.faults.gen_bool(0.5))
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
                let a = any(self);
                let b = any(self);
                if a != b {
                    self.cut.insert((a, b));
                    self.out.partitions += 1;
                }
            }
            3 | 4 => self.cut.clear(),
            5 | 6 => {
                let v = any(self);
                if self.nodes.get(&v).is_some_and(|n| n.store.is_some()) {
                    self.maybe_announce(v);
                    self.crash(v);
                    let d = self.faults.gen_range(20_000, 1_500_000);
                    self.at(d, Ev::Restart(v));
                }
            }
            7 => {
                let v = any(self);
                if let Some(n) = self.nodes.get_mut(&v)
                    && n.store.is_some()
                    && !n.paused
                {
                    n.paused = true;
                    n.epoch += 1;
                    let d = self.faults.gen_range(50_000, 1_000_000);
                    self.at(d, Ev::Resume(v));
                }
            }
            _ => {
                let v = any(self);
                let t = self.random_tick();
                if let Some(n) = self.nodes.get_mut(&v) {
                    n.tick_us = t;
                }
            }
        }
        let d = self.faults.gen_range(200_000, 1_500_000);
        self.at(d, Ev::Fault);
        Ok(())
    }

    fn loss(&mut self) {
        let kind = match self.p.loss.as_str() {
            "random" => ["none", "node", "rack"][self.faults.gen_range(0, 3) as usize],
            "late" => "none",
            k => k,
        };
        // Three replicas survive the loss of a rack only over three or more
        // racks: with fewer, lose a node instead.
        let kind = if kind == "rack" && self.p.racks < 3 {
            "node"
        } else {
            kind
        };
        match kind {
            "node" | "two" => {
                for _ in 0..if kind == "two" { 2 } else { 1 } {
                    let ids: Vec<NodeId> = self
                        .nodes
                        .iter()
                        .filter(|(_, n)| n.store.is_some() || n.engine.is_some())
                        .map(|(id, _)| *id)
                        .collect();
                    if !ids.is_empty() {
                        let v = ids[self.faults.gen_range(0, ids.len() as u64) as usize];
                        self.lose(v);
                    }
                }
            }
            "rack" => {
                let rack = format!("rack{}", self.faults.gen_range(0, self.p.racks));
                let ids: Vec<NodeId> = self
                    .nodes
                    .iter()
                    .filter(|(_, n)| n.rack == rack)
                    .map(|(id, _)| *id)
                    .collect();
                for v in ids {
                    self.lose(v);
                }
                self.out.rack_lost += 1;
            }
            _ => {}
        }
    }

    // ---- loop ------------------------------------------------------------

    fn step(&mut self, ev: Ev) -> Result<(), String> {
        match ev {
            Ev::Deliver(env) => {
                if env.to >= CLIENT_BASE {
                    let c = env.to - CLIENT_BASE;
                    if let Wire::Response(r) = env.body {
                        self.client_reply(c, r.op_id, r.reply)?;
                    }
                    return Ok(());
                }
                let to = env.to;
                let Some(n) = self.nodes.get_mut(&to) else {
                    return Ok(());
                };
                if n.paused {
                    n.inbox.push(env);
                    return Ok(());
                }
                let Some(st) = n.store.as_mut() else {
                    // Down: a client hears "connection refused".
                    if let Wire::Request(r) = env.body
                        && env.from >= CLIENT_BASE
                    {
                        self.client_reply(
                            env.from - CLIENT_BASE,
                            r.op_id,
                            Reply::Retry("down".into()),
                        )?;
                    }
                    return Ok(());
                };
                self.out.delivered += 1;
                if let Err(e) = st.receive(env) {
                    return self.failed(to, e);
                }
                self.flush(to)?;
            }
            Ev::Tick(id, epoch) => {
                let now = self.now_us;
                let Some(n) = self.nodes.get_mut(&id) else {
                    return Ok(());
                };
                if n.epoch != epoch || n.paused {
                    return Ok(());
                }
                let wall = n.clock_offset_ms + now / 1000 * TICK_MS * 1000 / n.tick_us.max(1);
                let t = n.tick_us;
                let Some(st) = n.store.as_mut() else {
                    return Ok(());
                };
                if let Err(e) = st.tick(wall) {
                    return self.failed(id, e);
                }
                self.at(t, Ev::Tick(id, epoch));
                self.flush(id)?;
            }
            Ev::ClientStart(c) => {
                let cl = &self.clients[c as usize];
                let go = if self.final_phase {
                    !cl.final_done
                } else {
                    self.faults_on
                };
                if go {
                    self.client_start(c);
                }
            }
            Ev::ClientResend(c, op_id) => {
                if self.clients[c as usize].op_id == op_id {
                    self.client_send(c);
                }
            }
            Ev::ClientTimeout(c, op_id) => {
                let cl = &mut self.clients[c as usize];
                if cl.op_id != op_id || cl.task.is_none() {
                    return Ok(());
                }
                if cl.joiner {
                    // Keep asking (registration is idempotent).
                    cl.op_id += 1;
                    let id = cl.op_id;
                    let n = self.pick(self.live_ids());
                    self.clients[c as usize].node = n;
                    self.at(CLIENT_TIMEOUT_MS * 1000, Ev::ClientTimeout(c, id));
                    self.client_send(c);
                    return Ok(());
                }
                if cl.must_succeed {
                    if cl.retries < 4 {
                        cl.retries += 1;
                        let ids = self.live_ids();
                        let n = self.pick(ids);
                        let cl = &mut self.clients[c as usize];
                        cl.node = n;
                        self.at(CLIENT_TIMEOUT_MS * 1000, Ev::ClientTimeout(c, op_id));
                        self.client_send(c);
                        return Ok(());
                    }
                    let task = cl.task.clone();
                    return Err(format!(
                        "liveness: client {c}'s {task:?} did not complete after healing\n{}",
                        self.describe()
                    ));
                }
                self.out.unknown += 1;
                cl.task = None;
                cl.hist = None;
                let think = self.rng.gen_range(0, 30_000);
                self.at(think, Ev::ClientStart(c));
            }
            Ev::Fault => self.fault()?,
            Ev::Restart(id) => self.start(id)?,
            Ev::Resume(id) => {
                let Some(n) = self.nodes.get_mut(&id) else {
                    return Ok(());
                };
                if !n.paused {
                    return Ok(());
                }
                n.paused = false;
                n.epoch += 1;
                let (e, t) = (n.epoch, n.tick_us);
                let inbox = std::mem::take(&mut n.inbox);
                self.at(t, Ev::Tick(id, e));
                for env in inbox {
                    self.step(Ev::Deliver(env))?;
                }
            }
            Ev::Loss => self.loss(),
            Ev::Join => {
                if let Some(j) = self.joiner {
                    if self.nodes.get(&j).is_some_and(|n| n.lost) {
                        return Ok(());
                    }
                    self.start(j)?;
                    // A dedicated client asks to register the node.
                    let c = self.clients.len() as u64;
                    let node = self.pick(self.live_ids());
                    self.clients.push(Client {
                        op_id: 1,
                        node,
                        task: Some(Task::Join),
                        hist: None,
                        call: 0,
                        attempts: 0,
                        retries: 0,
                        must_succeed: false,
                        final_done: true,
                        joiner: true,
                    });
                    self.client_send(c);
                    self.at(CLIENT_TIMEOUT_MS * 1000, Ev::ClientTimeout(c, 1));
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
            if t >= self.next_sample_us {
                self.next_sample_us = t + 50_000;
                self.sample_freezes();
                for n in self.nodes.values() {
                    if let Some(st) = &n.store {
                        self.out.evicted = self.out.evicted.max(st.memory().1 as u64);
                        let (l, f) = st.quiet_ranges();
                        self.out.quiet = self.out.quiet.max(l as u64);
                        self.out.quiet_followers = self.out.quiet_followers.max(f as u64);
                    }
                }
            }
            if let Some(ev) = self.events.remove(&seq) {
                self.step(ev)?;
            }
        }
        self.now_us = end_us;
        Ok(())
    }

    /// Tracks how long merges keep ranges frozen.
    fn sample_freezes(&mut self) {
        let mut absorbed = BTreeSet::new();
        let mut frozen = BTreeSet::new();
        for n in self.nodes.values() {
            let Some(st) = n.store.as_ref() else { continue };
            if let Some(d) = st.directory() {
                absorbed.extend(d.absorbed.iter().copied());
            }
            for (r, ..) in st.replica_states() {
                if st.range_state(r).is_some_and(|sm| sm.frozen) {
                    frozen.insert(r);
                }
            }
        }
        let now = self.now_us;
        for r in frozen {
            if !absorbed.contains(&r) {
                self.frozen_since.entry(r).or_insert(now);
            }
        }
        let done: Vec<u64> = self
            .frozen_since
            .keys()
            .copied()
            .filter(|r| absorbed.contains(r))
            .collect();
        for r in done {
            if let Some(t) = self.frozen_since.remove(&r) {
                let ms = (now - t) / 1000;
                self.out.max_freeze_ms = self.out.max_freeze_ms.max(ms);
                if std::env::var("FS_SIM_FREEZE_MS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .is_some_and(|lim| ms > lim)
                {
                    eprintln!("== range {r} frozen {ms} ms from t={}ms", t / 1000);
                    if let Some(other) = std::env::var("FS_SIM_TRACE_RANGE")
                        .ok()
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        eprintln!("-- range {other}");
                        for l in self.trace.get(&other).into_iter().flatten() {
                            eprintln!("{l}");
                        }
                    }
                    for l in self.trace.get(&r).into_iter().flatten() {
                        if !l.contains(": applied ") {
                            eprintln!("{l}");
                        }
                    }
                }
            }
        }
    }

    fn heal(&mut self) -> Result<(), String> {
        self.faults_on = false;
        self.cut.clear();
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for id in ids {
            if self.nodes.get(&id).is_some_and(|n| n.paused) {
                self.step(Ev::Resume(id))?;
            }
            if let Some(n) = self.nodes.get_mut(&id) {
                n.tick_us = TICK_MS * 1000;
                if let Some(dev) = &n.dev {
                    dev.set_faults(FaultConfig {
                        fsync_fail: 0.0,
                        ..FaultConfig::CRASH_ONLY
                    });
                }
            }
            let joined = Some(id) != self.joiner || self.out.joined > 0;
            if joined {
                self.start(id)?;
            }
        }
        Ok(())
    }

    fn describe(&self) -> String {
        let mut s = String::new();
        for (id, n) in &self.nodes {
            match &n.store {
                None => s.push_str(&format!(
                    "  node {id} ({}): {}\n",
                    n.rack,
                    if n.lost { "lost" } else { "down" }
                )),
                Some(st) => {
                    let rs: Vec<String> = st
                        .replica_states()
                        .iter()
                        .map(|(r, status, applied, init)| {
                            let m = &status.membership;
                            let ids = |s: &BTreeSet<u64>| {
                                s.iter()
                                    .map(|r| format!("{}.{}", r >> 40, r & 0xff_ffff_ffff))
                                    .collect::<Vec<_>>()
                                    .join(",")
                            };
                            format!(
                                "{r}:{}{}t{}a{}[{}{}{}]",
                                match status.role {
                                    fs_raft::Role::Leader => "L",
                                    fs_raft::Role::Follower => "F",
                                    fs_raft::Role::PreCandidate => "P",
                                    fs_raft::Role::Candidate => "C",
                                },
                                if *init { "" } else { "?" },
                                status.term,
                                applied,
                                ids(&m.voters),
                                if m.learners.is_empty() {
                                    String::new()
                                } else {
                                    format!(" L:{}", ids(&m.learners))
                                },
                                if m.outgoing.is_empty() {
                                    String::new()
                                } else {
                                    format!(" O:{}", ids(&m.outgoing))
                                },
                            )
                        })
                        .collect();
                    s.push_str(&format!("  node {id} ({}): {}\n", n.rack, rs.join(" ")));
                }
            }
        }
        s
    }

    /// After healing: every range fully replicated on live nodes, over
    /// distinct racks where possible, and the directory agrees.
    fn check_layout(&self) -> Result<(), String> {
        let live: BTreeMap<NodeId, &str> = self
            .nodes
            .iter()
            .filter(|(_, n)| n.store.is_some())
            .map(|(id, n)| (*id, n.rack.as_str()))
            .collect();
        let racks: BTreeSet<&str> = live.values().copied().collect();
        // The directory leader's view.
        let dir = self
            .nodes
            .values()
            .filter_map(|n| n.store.as_ref())
            .find(|st| {
                st.replica_states()
                    .iter()
                    .any(|(r, s, _, _)| *r == 0 && s.role == fs_raft::Role::Leader)
            })
            .and_then(|st| st.directory().cloned())
            .ok_or_else(|| format!("layout: no directory leader\n{}", self.describe()))?;
        for (id, e) in &dir.ranges {
            let want = fs_cluster::planner::voter_count(
                if *id == 0 { 5 } else { self.p.replicas },
                live.len(),
            );
            let dead: Vec<&NodeId> = e.voters.iter().filter(|v| !live.contains_key(v)).collect();
            if !dead.is_empty() || e.voters.len() != want {
                if std::env::var_os("FS_SIM_DUMP_DIR").is_some() {
                    for e in dir.ranges.values() {
                        eprintln!(
                            "dir: {} gen {} [{:?}, {:?}) v{} voters {:?} leader {:?}",
                            e.desc.id,
                            e.desc.generation,
                            e.desc.start,
                            e.desc.end,
                            e.version,
                            e.voters,
                            e.leader
                        );
                    }
                    eprintln!("dir merging {:?} absorbed {:?}", dir.merging, dir.absorbed);
                }
                return Err(format!(
                    "layout: range {id} has voters {:?} (want {want} live; lost/down {dead:?}); target {:?}; reported by {:?} at version {}\n{}",
                    e.voters,
                    dir.targets.get(id),
                    e.leader,
                    e.version,
                    self.describe()
                ));
            }
            let used: BTreeSet<&str> = e
                .voters
                .iter()
                .filter_map(|v| live.get(v).copied())
                .collect();
            if used.len() < want.min(racks.len()) {
                return Err(format!(
                    "layout: range {id} voters {:?} span racks {used:?}, {} available; target {:?}\n{}",
                    e.voters,
                    racks.len(),
                    dir.targets.get(id),
                    self.describe()
                ));
            }
        }
        Ok(())
    }

    /// Voters spread evenly within each rack: no live node holds more than
    /// two voters more than another node of its rack. (Across racks, rack
    /// sizes decide: a node alone in its rack holds a voter of every range.)
    fn check_balance(&self) -> Result<(), String> {
        let live: BTreeMap<NodeId, &str> = self
            .nodes
            .iter()
            .filter(|(_, n)| n.store.is_some())
            .map(|(id, n)| (*id, n.rack.as_str()))
            .collect();
        let Some(dir) = self
            .nodes
            .values()
            .filter_map(|n| n.store.as_ref())
            .find(|st| {
                st.replica_states()
                    .iter()
                    .any(|(r, s, _, _)| *r == 0 && s.role == fs_raft::Role::Leader)
            })
            .and_then(|st| st.directory().cloned())
        else {
            return Ok(()); // check_layout reports this
        };
        let mut load: BTreeMap<NodeId, usize> = live.keys().map(|n| (*n, 0)).collect();
        for (id, e) in &dir.ranges {
            if *id == 0 {
                continue; // the directory is not rebalanced
            }
            for v in &e.voters {
                if let Some(l) = load.get_mut(v) {
                    *l += 1;
                }
            }
        }
        let racks: BTreeSet<&str> = live.values().copied().collect();
        for rack in racks {
            let in_rack: Vec<usize> = load
                .iter()
                .filter(|(n, _)| live.get(n) == Some(&rack))
                .map(|(_, l)| *l)
                .collect();
            let (lo, hi) = (
                in_rack.iter().copied().min().unwrap_or(0),
                in_rack.iter().copied().max().unwrap_or(0),
            );
            if hi > lo + 2 {
                return Err(format!(
                    "balance: rack {rack} unbalanced; user-range voters per live node {load:?}\n{}",
                    self.describe()
                ));
            }
        }
        Ok(())
    }

    /// Merges finish, and absorbed ranges leave no replica behind.
    fn check_leaders(&self) -> Result<(), String> {
        let Some(dir) = self
            .nodes
            .values()
            .filter_map(|n| n.store.as_ref())
            .find(|st| {
                st.replica_states()
                    .iter()
                    .any(|(r, s, _, _)| *r == 0 && s.role == fs_raft::Role::Leader)
            })
            .and_then(|st| st.directory().cloned())
        else {
            return Err(format!(
                "liveness: no directory leader after settling\n{}",
                self.describe()
            ));
        };
        for id in dir.ranges.keys() {
            let led = self
                .nodes
                .values()
                .filter_map(|n| n.store.as_ref())
                .any(|st| {
                    st.replica_states()
                        .iter()
                        .any(|(r, s, _, _)| r == id && s.role == fs_raft::Role::Leader)
                });
            if !led {
                return Err(format!(
                    "liveness: range {id} has no leader after settling\n{}",
                    self.describe()
                ));
            }
        }
        Ok(())
    }

    fn check_merges(&self) -> Result<(), String> {
        let Some(dir) = self
            .nodes
            .values()
            .filter_map(|n| n.store.as_ref())
            .find(|st| {
                st.replica_states()
                    .iter()
                    .any(|(r, s, _, _)| *r == 0 && s.role == fs_raft::Role::Leader)
            })
            .and_then(|st| st.directory().cloned())
        else {
            return Ok(()); // check_layout reports this
        };
        if let Some(r) = dir.merging.iter().next() {
            return Err(format!(
                "merges: range {r} still waiting to be absorbed\n{}",
                self.describe()
            ));
        }
        for (id, n) in &self.nodes {
            let Some(st) = &n.store else { continue };
            for (r, ..) in st.replica_states() {
                if dir.absorbed.contains(&r) {
                    return Err(format!(
                        "merges: node {id} still holds a replica of absorbed range {r}\n{}",
                        self.describe()
                    ));
                }
                if st.range_state(r).is_some_and(|sm| sm.frozen) {
                    return Err(format!(
                        "merges: node {id} holds frozen range {r} that was never absorbed\n{}",
                        self.describe()
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_locks(&self) -> Result<(), String> {
        for (lock, grants) in &self.grants {
            // Per token, the latest expiry seen (renewals extend it).
            let mut by_token: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
            for (token, owner, expires) in grants {
                let e = by_token.entry(*token).or_insert((*owner, *expires));
                if e.0 != *owner {
                    return Err(format!(
                        "locks: lock {lock} token {token} granted to {} and {owner}",
                        e.0
                    ));
                }
                e.1 = e.1.max(*expires);
            }
            let v: Vec<(&u64, &(u64, u64))> = by_token.iter().collect();
            for w in v.windows(2) {
                let (t1, (o1, x1)) = w[0];
                let (t2, (o2, x2)) = w[1];
                // The later grant happened at its expiry minus the TTL (the
                // lease clock); the earlier lease must have ended by then.
                if o1 != o2 && *x1 > x2.saturating_sub(LOCK_TTL) {
                    return Err(format!(
                        "locks: lock {lock}: owner {o1} (token {t1}) held it until {x1}, \
                         but owner {o2} got token {t2} at {}",
                        x2.saturating_sub(LOCK_TTL)
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Runs one seed. With `FS_SIM_TRACE_RANGE=<id>`, a failure also prints
/// that range's replica lifecycle (creations, snapshots, destructions).
pub fn run(seed: u64, p: &ClusterParams) -> Result<ClusterOutcome, String> {
    let mut s = Sim::new(seed, p)?;
    let r = run_sim(&mut s, p);
    if r.is_err()
        && let Some(range) = std::env::var("FS_SIM_TRACE_RANGE")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
    {
        for l in s.trace.get(&range).into_iter().flatten() {
            if !l.contains(": applied ") {
                eprintln!("{l}");
            }
        }
    }
    r
}

fn run_sim(s: &mut Sim<'_>, p: &ClusterParams) -> Result<ClusterOutcome, String> {
    s.run_until(p.duration_ms * 1000)?;
    s.heal()?;
    if p.loss == "late" {
        // Once things are quiet, lose for good the node leading the most
        // ranges: quiet ranges must notice by themselves.
        s.run_until(s.now_us + 15_000_000)?;
        let mut best: Option<(usize, NodeId)> = None;
        for (id, n) in &s.nodes {
            let Some(st) = &n.store else { continue };
            let led = st
                .replica_states()
                .iter()
                .filter(|(r, s, _, _)| *r != 0 && s.role == fs_raft::Role::Leader)
                .count();
            if best.is_none_or(|(b, _)| led > b) {
                best = Some((led, *id));
            }
        }
        if let Some((_, v)) = best {
            s.lose(v);
        }
    }
    // Time for failure detection (a lost node counts as gone after 60 s of
    // the current directory leader not hearing from it, so a late leader
    // change restarts that wait), re-replication and reports. Disk faults
    // cause more restarts, hence more leader changes.
    let settle = if p.disk { 140_000_000 } else { 70_000_000 };
    s.run_until(s.now_us + settle)?;
    // Without any traffic, every range must have found a leader on a live
    // node (a quiet range whose leader died must wake by itself).
    s.check_leaders()?;
    // Every client must now complete an operation.
    s.final_phase = true;
    for c in 0..p.clients {
        if s.clients[c as usize].task.is_none() {
            s.at(0, Ev::ClientStart(c));
        }
    }
    s.run_until(s.now_us + 10_000_000)?;
    for c in 0..p.clients {
        let cl = &s.clients[c as usize];
        if !cl.final_done {
            return Err(format!(
                "liveness: client {c} completed nothing after healing ({:?})\n{}",
                cl.task,
                s.describe()
            ));
        }
    }
    s.check_layout()?;
    s.check_merges()?;
    s.check_balance()?;
    linear::check(&s.history)?;
    s.check_locks()?;
    s.out.ranges = s
        .nodes
        .values()
        .filter_map(|n| n.store.as_ref())
        .filter_map(|st| st.directory())
        .map(|d| d.ranges.len() as u64)
        .max()
        .unwrap_or(0);
    s.out.merged = s
        .nodes
        .values()
        .filter_map(|n| n.store.as_ref())
        .filter_map(|st| st.directory())
        .map(|d| d.absorbed.len() as u64)
        .max()
        .unwrap_or(0);
    Ok(s.out.clone())
}
