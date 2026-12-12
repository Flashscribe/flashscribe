//! One node: hosts a replica of many ranges and routes requests to them.
//!
//! Like the Raft core, a [`Store`] does no I/O of its own: the caller feeds
//! it ticks and envelopes and sends what [`Store::take_output`] returns.
//! Persistence goes through an [`Engine`] (memory in the simulator, redb
//! files in a server).
//!
//! Background work, all done by range leaders on their own range:
//! * **report** the range (bounds, replicas, leader) to the directory;
//! * **reconcile** the replicas toward the planner's target, one safe
//!   step at a time;
//! * **split** when the range holds too many keys.
//!
//! and by the directory's leader: **plan** targets for every range.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use fs_raft::{
    Body, Config, HardState, Membership, Message, NodeId, Payload, Raft, RaftError, Snapshot,
    SnapshotMeta, Storage,
};

/// Bits of a replica id below the node id.
const INCARNATION_BITS: u32 = 40;

/// The node a replica id belongs to.
///
/// Raft ids are *replica* ids: the node in the high bits and an
/// incarnation below. A node added back to a range gets a new, higher
/// replica id, and destroyed replica ids are never used again, so a
/// replica that lost its log can never answer as a voter that acknowledged
/// entries (a lagging node still using an old configuration would count
/// it). A destroyed replica is just a failed one, which Raft tolerates.
pub fn node_of(replica: NodeId) -> NodeId {
    replica >> INCARNATION_BITS
}

/// A replica id for `node`, incarnation `n`.
pub fn replica_id(node: NodeId, n: u64) -> NodeId {
    node << INCARNATION_BITS | (n & ((1 << INCARNATION_BITS) - 1))
}

fn nodes_of(s: &BTreeSet<NodeId>) -> BTreeSet<NodeId> {
    s.iter().map(|r| node_of(*r)).collect()
}

use crate::planner::{self, NodeInfo};
use crate::sm::{Cmd, DirEntry, Directory, Effect, Out, RangeDesc, RangeId, RangeSm, Read, Target};
use crate::token;

/// Where every split child and bootstrap range starts its log: an
/// uninitialized replica (created from a message, with an empty log)
/// cannot accept entries after it, so it is sent a snapshot first and never
/// ends up with entries but no initial state.
pub const INIT_INDEX: u64 = 5;

/// Persistence of a node's range replicas (one per range).
pub trait Engine {
    /// Raft storage of one replica.
    type St: Storage;
    /// Replicas with storage here (at startup): `(range, replica id)`.
    fn ranges(&self) -> Vec<(RangeId, NodeId)>;
    /// Opens replica `rid`'s storage, creating it from `initial` if
    /// missing (replacing another replica of the range, if any).
    fn open(&mut self, range: RangeId, rid: NodeId, initial: Snapshot) -> Result<Self::St, String>;
    /// Hands a replica's storage back (shutdown).
    fn close(&mut self, range: RangeId, rid: NodeId, st: Self::St);
    /// Deletes a replica's storage and tombstones its id for good.
    fn destroy(&mut self, range: RangeId, rid: NodeId) -> Result<(), String>;
    /// Whether a replica id was destroyed here.
    fn tombstoned(&self, range: RangeId, rid: NodeId) -> bool;
}

/// An in-memory engine (simulation, tests). Survives the [`Store`] using
/// it, which is how the simulator models a crash with durable storage.
#[derive(Debug, Default)]
pub struct MemEngine {
    stores: BTreeMap<RangeId, (NodeId, fs_raft::MemStorage)>,
    tombstones: BTreeSet<(RangeId, NodeId)>,
}

impl Engine for MemEngine {
    type St = fs_raft::MemStorage;
    fn ranges(&self) -> Vec<(RangeId, NodeId)> {
        self.stores.iter().map(|(r, (rid, _))| (*r, *rid)).collect()
    }
    fn open(&mut self, range: RangeId, rid: NodeId, initial: Snapshot) -> Result<Self::St, String> {
        match self.stores.remove(&range) {
            Some((have, st)) if have == rid => Ok(st),
            _ => Ok(fs_raft::MemStorage::new(initial)),
        }
    }
    fn close(&mut self, range: RangeId, rid: NodeId, st: Self::St) {
        self.stores.insert(range, (rid, st));
    }
    fn destroy(&mut self, range: RangeId, rid: NodeId) -> Result<(), String> {
        if self
            .stores
            .get(&range)
            .is_some_and(|(have, _)| *have == rid)
        {
            self.stores.remove(&range);
        }
        self.tombstones.insert((range, rid));
        Ok(())
    }
    fn tombstoned(&self, range: RangeId, rid: NodeId) -> bool {
        self.tombstones.contains(&(range, rid))
    }
}

/// Why a [`Store`] call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Storage failed: the node must stop and restart from what its disk
    /// holds (fail-stop).
    Storage(String),
    /// A protocol invariant was violated, or stored data is corrupt: never
    /// expected.
    Fatal(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(m) => write!(f, "storage: {m}"),
            Self::Fatal(m) => write!(f, "fatal: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Engine (storage) errors.
impl From<String> for StoreError {
    fn from(m: String) -> Self {
        Self::Storage(m)
    }
}

fn raft_err(range: RangeId, e: RaftError) -> StoreError {
    match e {
        RaftError::Safety(m) => StoreError::Fatal(format!("range {range}: {m}")),
        e => StoreError::Storage(format!("range {range}: {e}")),
    }
}

/// Tuning, in ticks.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// This node.
    pub node: NodeId,
    /// Its failure domain.
    pub rack: String,
    /// Voters per user range.
    pub replicas: usize,
    /// Voters of the directory (every other node is a learner).
    pub dir_replicas: usize,
    /// Split a range when it holds this many keys.
    pub split_keys: usize,
    /// Merge two adjacent ranges when together they hold at most this many
    /// keys (0: never merge). Below `split_keys`, so a merged range does
    /// not split again at once.
    pub merge_keys: usize,
    /// Node heartbeat interval.
    pub heartbeat_ticks: u64,
    /// Range report / reconcile interval.
    pub reconcile_ticks: u64,
    /// Planning interval.
    pub plan_ticks: u64,
    /// A node unheard of for this long is dead (for placement): its voters
    /// are replaced where that keeps every rack within its cap.
    pub dead_ticks: u64,
    /// A node unheard of for this long is gone for good: its voters are
    /// replaced even if that concentrates voters in fewer racks. Long, so a
    /// partition that only makes a rack look dead cannot do that.
    pub gone_ticks: u64,
    /// Raft election timeout (minimum).
    pub election_ticks: u32,
    /// Raft heartbeat interval.
    pub raft_heartbeat_ticks: u32,
    /// Seed for election jitter.
    pub seed: u64,
    /// Compact a replica's log once this many entries are applied past
    /// its snapshot.
    pub compact_entries: u64,
    /// Bytes of range state kept in memory (0: no limit). Above it, idle
    /// replicas' state machines are dropped from memory (their state is
    /// their on-disk snapshot) and reloaded when needed.
    pub cache_bytes: usize,
    /// A replica unused for this long may be evicted.
    pub idle_ticks: u64,
    /// An idle, fully replicated range goes quiet after this long: no
    /// ticks, no heartbeats (0: never). See [`Wire::Quiesce`].
    pub quiesce_ticks: u64,
    /// Nodes to contact before this node has a directory (a joining node).
    pub peers: Vec<NodeId>,
    /// Deliberate bugs, for checking that the simulator catches them.
    #[doc(hidden)]
    pub bugs: StoreBugs,
}

/// Deliberate bugs (simulation only).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default)]
pub struct StoreBugs {
    /// Serve reads from any replica's local state, without confirming
    /// leadership (stale reads).
    pub follower_reads: bool,
    /// Re-add a node to a range under its first replica id, and let
    /// destroyed ids come back: a replica that lost its log answers as a
    /// voter that acknowledged entries.
    pub reuse_replica_ids: bool,
    /// Merge without freezing the right range first: it keeps taking
    /// writes after its state was shipped to the left one (lost writes).
    pub merge_skip_freeze: bool,
    /// Evict a replica's state without first taking a snapshot at what it
    /// applied, and reload whatever snapshot is there (lost writes).
    pub evict_stale: bool,
    /// Quiet followers stay quiet when their leader's node falls silent (a
    /// dead leader leaves the range without one).
    pub quiet_deaf: bool,
}

impl StoreConfig {
    /// Defaults for node `node` in `rack`.
    pub fn new(node: NodeId, rack: &str) -> Self {
        Self {
            node,
            rack: rack.into(),
            replicas: 3,
            dir_replicas: 5,
            split_keys: 64,
            merge_keys: 16,
            heartbeat_ticks: 5,
            reconcile_ticks: 10,
            plan_ticks: 20,
            dead_ticks: 100,
            gone_ticks: 30_000,
            election_ticks: 10,
            raft_heartbeat_ticks: 2,
            seed: node,
            compact_entries: 64,
            cache_bytes: 0,
            idle_ticks: 200,
            quiesce_ticks: 0,
            peers: Vec::new(),
            bugs: StoreBugs::default(),
        }
    }
}

/// What travels between nodes (and clients).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wire {
    /// A Raft message of one range.
    Raft {
        /// Range.
        range: RangeId,
        /// Message.
        msg: Message,
    },
    /// "I am alive" (placement liveness); answered with an echo, so the
    /// sender learns the recipient is alive even if the recipient does not
    /// know the sender (e.g. it holds a stale directory).
    Heartbeat {
        /// This is the answer to a heartbeat.
        echo: bool,
    },
    /// A request.
    Request(Request),
    /// Its answer.
    Response(Response),
    /// "I am restarting, back within `ticks`": until then the planner keeps
    /// this node's replicas where they are (a planned restart, such as an
    /// upgrade, need not wait out the dead interval or cause moves).
    Leaving {
        /// How long to wait for the node.
        ticks: u64,
    },
    /// From a range's leader to its members' nodes: the range is idle and
    /// every member has its whole log, so it stops ticking (no heartbeats,
    /// no election clocks). A member that has the leader's log (`last`, in
    /// `term`) goes quiet too; any message for the range wakes it, and so
    /// does losing sight of the leader's node. Followers never go quiet on
    /// silence alone: a leader that stepped down is silent too.
    Quiesce {
        /// The range.
        range: RangeId,
        /// The leader's term.
        term: u64,
        /// The leader's last index (= its commit index).
        last: u64,
    },
}

/// An addressed [`Wire`] message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Sender (node or client address).
    pub from: u64,
    /// Recipient.
    pub to: u64,
    /// Contents.
    pub body: Wire,
}

/// A client operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// A command (exactly once per `(client, op_id)`).
    Write(Cmd),
    /// A linearizable read.
    Read(Read),
    /// A node asks to join with a token.
    Join {
        /// The token.
        token: String,
        /// The new node's id.
        node: NodeId,
        /// Its failure domain.
        rack: String,
        /// Where it listens for other nodes.
        addr: String,
        /// The caller's clock (Unix ms) for expiry.
        now_ms: u64,
    },
}

/// A request. Clients number their operations; a retry reuses the number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Client id (for exactly-once sessions).
    pub client: u64,
    /// Operation number, increasing per client.
    pub op_id: u64,
    /// What to do.
    pub op: Op,
}

/// The answer to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Echoed.
    pub client: u64,
    /// Echoed.
    pub op_id: u64,
    /// Outcome.
    pub reply: Reply,
}

/// Outcomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Done (for a write: it took effect, exactly once).
    Ok(Out),
    /// Ask the range's leader (definitely not executed here).
    NotLeader {
        /// Range.
        range: RangeId,
        /// Leader, if known.
        leader: Option<NodeId>,
        /// Voters, to try otherwise.
        voters: BTreeSet<NodeId>,
    },
    /// This node has no replica for that key; here is where it lives, as
    /// far as this node knows (not executed).
    Route(Option<DirEntry>),
    /// Not executed; try again later (e.g. leadership just changed).
    Retry(String),
    /// Refused (e.g. a bad join token).
    Refused(String),
}

type Addr = (u64, u64, u64); // (reply-to, client, op id)

struct Replica<St: Storage> {
    /// This replica's Raft id.
    rid: NodeId,
    raft: Raft<St>,
    sm: RangeSm,
    /// Has state (from a snapshot or the initial state). A replica created
    /// from a message has none until a snapshot arrives.
    initialized: bool,
    /// Has applied a configuration that includes it. A new replica catches
    /// up from an older snapshot and replays configurations from before it
    /// was added; only a configuration after one that included it means it
    /// was removed.
    member: bool,
    /// When it was created (ticks), to collect empty replicas that never
    /// receive a snapshot.
    born: u64,
    applied: u64,
    /// Evicted: `sm` keeps only bounds and flags; its keys, locks and
    /// sessions are in the on-disk snapshot at `cold_at`. The key count.
    cold: Option<u64>,
    /// The snapshot index an evicted replica's state is at. Entries applied
    /// since were all no-ops or configuration changes (they do not touch
    /// the keys, and `sm` keeps the replica-id floor they raise): applying
    /// a command loads the state first.
    cold_at: u64,
    /// Estimated bytes of `sm` while in memory.
    bytes: usize,
    /// Times its state was loaded back from its snapshot.
    loads: u64,
    /// Reads while evicted: since when, and how many (see `drain_replica`).
    cold_reads: (u64, u32),
    /// Role, term and leader last traced.
    seen_role: Option<(fs_raft::Role, u64, Option<NodeId>)>,
    /// Last tick a request, read or entry touched it.
    used: u64,
    /// Not ticking (see [`Wire::Quiesce`]).
    quiet: bool,
    /// Last tick a Raft message other than a heartbeat answer arrived.
    heard: u64,
    props: BTreeMap<u64, (u64, Addr, Option<Vec<u8>>)>,
    reads: HashMap<u64, (Addr, Read)>,
    ready_reads: Vec<(u64, Addr, Read)>,
}

/// Something applied, for checkers (the simulator) to compare across
/// replicas: `(range, index, term, fingerprint)`.
pub type Applied = (RangeId, u64, u64, u64);

/// One node. See the module docs.
pub struct Store<E: Engine> {
    cfg: StoreConfig,
    /// Whether this node may start merges (off while some node of the
    /// cluster runs a version that cannot apply them).
    merges_allowed: bool,
    /// Whether ranges may go quiet (off while some node of the cluster runs
    /// a version that cannot decode [`Wire::Quiesce`]).
    quiesce_allowed: bool,
    engine: E,
    replicas: BTreeMap<RangeId, Replica<E::St>>,
    ticks: u64,
    now_ms: u64,
    seen: BTreeMap<NodeId, u64>,
    leader_since: BTreeMap<RangeId, u64>,
    out: Vec<Envelope>,
    next_ctx: u64,
    next_internal: u64,
    rng: u64,
    record: bool,
    /// Records range events (merges, splits, plans, replica lifecycle) for
    /// [`Store::take_events`] without recording applied entries.
    trace: bool,
    applied_log: Vec<Applied>,
    events: Vec<(RangeId, String)>,
    /// Merges whose final state this node ships: the absorbing (left)
    /// range's leader as its replicas last named it, and the attempts so
    /// far (the directory's view of that leader can be stale for seconds
    /// after a failover, while the frozen range answers nothing).
    absorb_to: BTreeMap<RangeId, (Option<NodeId>, u64)>,
    /// Nodes that announced a restart: back by this tick.
    expected: BTreeMap<NodeId, u64>,
    /// In [`Store::new`]: replicas loaded from disk start evicted.
    starting: bool,
    /// The session id of this node's own requests (reports, planner
    /// targets, merges), new at every start: ranges drop a command whose
    /// operation number is not above the last one of its session, and the
    /// numbers restart at 1 with the process, so a fixed id made a
    /// restarted node's reports look like old duplicates (found by the
    /// simulator: a range's new voters never reached the directory).
    internal_client: u64,
}

impl<E: Engine> std::fmt::Debug for Store<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("node", &self.cfg.node)
            .field("ranges", &self.replicas.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

fn splitmix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn fingerprint(p: &Payload) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: &[u8]| {
        for x in b {
            h ^= u64::from(*x);
            h = h.wrapping_mul(0x100_0000_01b3);
        }
    };
    match p {
        Payload::Noop => eat(b"noop"),
        Payload::Command(d) => eat(d),
        Payload::Membership(m) => eat(format!("{m:?}").as_bytes()),
    }
    h
}

/// The initial ranges of a new cluster: the directory (range 0) and one
/// user range (range 1) holding every key. Returns each node's initial
/// storage contents, to [`bootstrap`] into its engine.
pub fn initial_ranges(
    nodes: &[(NodeId, String)],
    addrs: &BTreeMap<NodeId, String>,
    cluster: &str,
    secret: &[u8],
    replicas: usize,
    dir_replicas: usize,
) -> BTreeMap<NodeId, Vec<(RangeId, Snapshot)>> {
    let infos: Vec<NodeInfo> = nodes
        .iter()
        .map(|(id, rack)| NodeInfo {
            id: *id,
            rack: rack.clone(),
            alive: true,
        })
        .collect();
    let mut load = BTreeMap::new();
    let dir_voters = planner::place(&infos, &BTreeSet::new(), dir_replicas, &mut load);
    let user_voters = planner::place(&infos, &BTreeSet::new(), replicas, &mut load);
    let all: BTreeSet<NodeId> = nodes.iter().map(|(id, _)| *id).collect();
    let rids = |s: &BTreeSet<NodeId>| s.iter().map(|n| replica_id(*n, 1)).collect();
    let dir_m = Membership {
        voters: rids(&dir_voters),
        learners: rids(&all.difference(&dir_voters).copied().collect()),
        outgoing: BTreeSet::new(),
    };
    let user_m = Membership {
        voters: rids(&user_voters),
        ..Membership::default()
    };
    let d0 = RangeDesc {
        id: 0,
        ..RangeDesc::default()
    };
    let d1 = RangeDesc {
        id: 1,
        ..RangeDesc::default()
    };
    let mut dir = RangeSm::new(d0.clone());
    dir.dir = Directory {
        nodes: nodes.iter().cloned().collect(),
        secret: secret.to_vec(),
        cluster: cluster.into(),
        addrs: addrs.clone(),
        ..Directory::default()
    };
    for (desc, m) in [(&d0, &dir_m), (&d1, &user_m)] {
        dir.dir.ranges.insert(
            desc.id,
            DirEntry {
                desc: desc.clone(),
                voters: nodes_of(&m.voters),
                learners: nodes_of(&m.learners),
                leader: None,
                version: 0,
            },
        );
    }
    let snap = |m: &Membership, sm: &RangeSm| Snapshot {
        meta: SnapshotMeta {
            index: INIT_INDEX,
            term: INIT_INDEX,
            membership: m.clone(),
        },
        data: sm.encode(),
    };
    dir.max_incarnation = 1;
    let mut user = RangeSm::new(d1);
    user.max_incarnation = 1;
    let s0 = snap(&dir_m, &dir);
    let s1 = snap(&user_m, &user);
    let mut out = BTreeMap::new();
    for (id, _) in nodes {
        let mut v = vec![(0, s0.clone())];
        if user_voters.contains(id) {
            v.push((1, s1.clone()));
        }
        out.insert(*id, v);
    }
    out
}

/// Writes node `node`'s initial ranges into its engine.
pub fn bootstrap<E: Engine>(
    engine: &mut E,
    node: NodeId,
    ranges: Vec<(RangeId, Snapshot)>,
) -> Result<(), StoreError> {
    let rid = replica_id(node, 1);
    for (id, snap) in ranges {
        let st = engine.open(id, rid, snap)?;
        engine.close(id, rid, st);
    }
    Ok(())
}

impl<E: Engine> Store<E> {
    /// Starts a node on what `engine` holds.
    pub fn new(cfg: StoreConfig, engine: E) -> Result<Self, StoreError> {
        let replicas = BTreeMap::new();
        let rng = cfg.seed ^ 0x5EED;
        let mut s = Self {
            cfg,
            merges_allowed: true,
            quiesce_allowed: true,
            engine,
            replicas,
            ticks: 0,
            now_ms: 0,
            seen: BTreeMap::new(),
            leader_since: BTreeMap::new(),
            out: Vec::new(),
            next_ctx: 1,
            next_internal: 1,
            rng,
            record: false,
            trace: false,
            applied_log: Vec::new(),
            events: Vec::new(),
            absorb_to: BTreeMap::new(),
            expected: BTreeMap::new(),
            starting: true,
            internal_client: 0,
        };
        s.internal_client = (1 << 62) | (splitmix(&mut s.rng) >> 2);
        // One replica at a time, each drained (its snapshot applied, and
        // with a memory budget evicted again) before the next is opened:
        // at startup Raft hands over every replica's whole snapshot.
        let held = s.engine.ranges();
        // First elections spread over about half a tick per replica.
        let spread = (held.len() as u64 / 2).max(1);
        for (id, rid) in held {
            let st = s.engine.open(id, rid, Snapshot::default())?;
            let mut raft = Raft::new(raft_config(&s.cfg, rid, splitmix(&mut s.rng)), st, 0)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            raft.delay_election((splitmix(&mut s.rng) % spread) as u32);
            s.replicas.insert(id, new_replica(rid, raft));
            s.drain(id)?;
        }
        s.starting = false;
        Ok(s)
    }

    /// Records every applied entry (for checkers); see [`Store::take_applied`].
    pub fn record_applied(&mut self, on: bool) {
        self.record = on;
    }

    /// Keeps the range state in memory within `cache_bytes`: evicts the
    /// least recently used idle replicas (never the directory, a frozen
    /// range, or one with requests in flight).
    fn evict_idle(&mut self) -> Result<(), StoreError> {
        if self.cfg.cache_bytes == 0 {
            return Ok(());
        }
        let mut total: usize = self.replicas.values().map(|r| r.bytes).sum();
        if total <= self.cfg.cache_bytes {
            return Ok(());
        }
        let now = self.ticks;
        let idle = self.cfg.idle_ticks;
        // Idle replicas first (least recently used first). Recently used
        // ones (a scan touches every range in turn; writes keep a working
        // set) only above twice the budget: evicting a range right after
        // using it makes the next use load it again, which costs far more
        // than the memory it frees while the working set is that small.
        let mut lru: Vec<(bool, u64, RangeId)> = self
            .replicas
            .iter()
            .filter(|(id, r)| {
                **id != 0
                    && r.initialized
                    && r.cold.is_none()
                    && !r.sm.frozen
                    && r.props.is_empty()
                    && r.reads.is_empty()
                    && r.ready_reads.is_empty()
                    && r.used < now
            })
            .map(|(id, r)| (now.saturating_sub(r.used) < idle, r.used, *id))
            .collect();
        lru.sort_unstable();
        let hard = self.cfg.cache_bytes.saturating_mul(2);
        for (recent, _, id) in lru {
            if total <= self.cfg.cache_bytes || (recent && total <= hard) {
                break;
            }
            let Some(r) = self.replicas.get_mut(&id) else {
                continue;
            };
            total -= r.bytes;
            evict(id, r, self.cfg.bugs.evict_stale)?;
            self.event(id, || "evicted from memory".into());
        }
        Ok(())
    }

    /// Bytes of range state in memory, and replicas evicted.
    pub fn memory(&self) -> (usize, usize) {
        (
            self.replicas.values().map(|r| r.bytes).sum(),
            self.replicas.values().filter(|r| r.cold.is_some()).count(),
        )
    }

    /// Range states loaded back from snapshots since this node started
    /// (of the replicas it still holds): a fast-growing count means the
    /// memory budget is smaller than the ranges in use.
    pub fn loads(&self) -> u64 {
        self.replicas.values().map(|r| r.loads).sum()
    }

    /// Announces a planned restart to every other node: for up to `ticks`
    /// they keep this node's replicas in place rather than replace them
    /// after the dead interval. The caller sends each envelope on its own
    /// (a node of an older version cannot decode the message).
    pub fn leaving(&self, ticks: u64) -> Vec<Envelope> {
        let me = self.cfg.node;
        self.directory()
            .map(|d| {
                d.nodes
                    .keys()
                    .copied()
                    .filter(|n| *n != me)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
            .into_iter()
            .map(|to| Envelope {
                from: me,
                to,
                body: Wire::Leaving { ticks },
            })
            .collect()
    }

    /// Records range events (see [`Store::take_events`]) for logging.
    pub fn trace_events(&mut self, on: bool) {
        self.trace = on;
    }

    /// Entries applied since the last call (when recording).
    pub fn take_applied(&mut self) -> Vec<Applied> {
        std::mem::take(&mut self.applied_log)
    }

    /// Replica lifecycle events since the last call (when recording).
    pub fn take_events(&mut self) -> Vec<(RangeId, String)> {
        std::mem::take(&mut self.events)
    }

    fn event(&mut self, range: RangeId, what: impl FnOnce() -> String) {
        if self.record || self.trace {
            self.events.push((range, what()));
        }
    }

    /// Stops the node, handing its engine back.
    pub fn shutdown(mut self) -> E {
        for (id, r) in std::mem::take(&mut self.replicas) {
            self.engine.close(id, r.rid, r.raft.into_storage());
        }
        self.engine
    }

    /// This node's id.
    pub fn id(&self) -> NodeId {
        self.cfg.node
    }

    /// Ranges with a replica here: `(range, role, term, leader, applied, digest)`.
    pub fn replica_states(&self) -> Vec<(RangeId, fs_raft::Status, u64, bool)> {
        self.replicas
            .iter()
            .map(|(id, r)| (*id, r.raft.status(), r.applied, r.initialized))
            .collect()
    }

    /// A replica's state (for checkers).
    pub fn range_state(&self, range: RangeId) -> Option<&RangeSm> {
        self.replicas
            .get(&range)
            .filter(|r| r.initialized)
            .map(|r| &r.sm)
    }

    /// Allows or holds back quiet ranges (quiet ones wake as usual).
    pub fn set_quiesce_allowed(&mut self, allowed: bool) {
        self.quiesce_allowed = allowed;
    }

    /// Quiet (not ticking) replicas here: `(leaders, others)`.
    pub fn quiet_ranges(&self) -> (usize, usize) {
        let quiet = self.replicas.values().filter(|r| r.quiet);
        let leaders = quiet
            .clone()
            .filter(|r| r.raft.status().role == fs_raft::Role::Leader)
            .count();
        (
            leaders,
            self.replicas.values().filter(|r| r.quiet).count() - leaders,
        )
    }

    /// Allows or holds back new merges (merges under way still finish).
    /// During a rolling upgrade, hold them back until every node runs a
    /// version that can apply them.
    pub fn set_merges_allowed(&mut self, allowed: bool) {
        self.merges_allowed = allowed;
    }

    /// The local directory replica's contents (may lag).
    pub fn directory(&self) -> Option<&Directory> {
        self.replicas
            .get(&0)
            .filter(|r| r.initialized)
            .map(|r| &r.sm.dir)
    }

    /// Takes the envelopes to send.
    pub fn take_output(&mut self) -> Vec<Envelope> {
        std::mem::take(&mut self.out)
    }

    fn send(&mut self, to: u64, body: Wire) {
        self.out.push(Envelope {
            from: self.cfg.node,
            to,
            body,
        });
    }

    fn reply(&mut self, addr: Addr, reply: Reply) {
        let (to, client, op_id) = addr;
        if to == self.cfg.node {
            return; // an internal request
        }
        self.send(
            to,
            Wire::Response(Response {
                client,
                op_id,
                reply,
            }),
        );
    }

    // ---- time ------------------------------------------------------------

    /// Advances time by one tick; `now_ms` is this node's wall clock.
    pub fn tick(&mut self, now_ms: u64) -> Result<(), StoreError> {
        self.ticks += 1;
        self.now_ms = now_ms;
        let ids: Vec<RangeId> = self.replicas.keys().copied().collect();
        for id in &ids {
            let wake_after = 3 * self.cfg.heartbeat_ticks;
            let now = self.ticks;
            let leader_gone = self.replicas.get(id).and_then(|r| {
                let l = r.raft.status().leader.map(node_of)?;
                (l != self.cfg.node).then(|| {
                    self.seen
                        .get(&l)
                        .is_none_or(|t| now.saturating_sub(*t) > wake_after)
                })
            });
            if let Some(r) = self.replicas.get_mut(id) {
                if r.quiet
                    && !self.cfg.bugs.quiet_deaf
                    && leader_gone.unwrap_or(true)
                    && r.raft.status().role != fs_raft::Role::Leader
                {
                    // The leader's node fell silent: the election clock runs.
                    r.quiet = false;
                    if self.record || self.trace {
                        self.events
                            .push((*id, "wake (leader's node silent)".into()));
                    }
                }
                if r.quiet {
                    continue; // nothing to tick, nothing to drain
                }
                r.raft.tick().map_err(|e| raft_err(*id, e))?;
            }
            self.drain(*id)?;
        }
        if self.ticks.is_multiple_of(self.cfg.heartbeat_ticks) {
            let peers: Vec<NodeId> = self
                .directory()
                .map(|d| d.nodes.keys().copied().collect())
                .unwrap_or_else(|| self.cfg.peers.clone());
            for p in peers {
                if p != self.cfg.node {
                    self.send(p, Wire::Heartbeat { echo: false });
                }
            }
        }
        if self.ticks.is_multiple_of(self.cfg.reconcile_ticks) {
            for id in &ids {
                if self.quiet_and_settled(*id) {
                    continue;
                }
                self.reconcile(*id)?;
            }
            if self.directory().is_none_or(|d| d.merging.is_empty()) {
                self.absorb_to.clear();
            }
        }
        self.evict_idle()?;
        if self.ticks.is_multiple_of(self.cfg.plan_ticks) {
            self.plan()?;
        }
        Ok(())
    }

    // ---- receiving -------------------------------------------------------

    /// Handles an envelope addressed to this node.
    pub fn receive(&mut self, env: Envelope) -> Result<(), StoreError> {
        match env.body {
            Wire::Heartbeat { echo } => {
                self.seen.insert(env.from, self.ticks);
                if !echo {
                    self.send(env.from, Wire::Heartbeat { echo: true });
                }
                Ok(())
            }
            Wire::Raft { range, msg } => self.raft_message(range, msg),
            Wire::Request(req) => self.request(env.from, req),
            Wire::Quiesce { range, term, last } => {
                let from = env.from;
                if let Some(r) = self.replicas.get_mut(&range) {
                    let st = r.raft.status();
                    if st.role == fs_raft::Role::Follower
                        && st.term == term
                        && st.leader.map(node_of) == Some(from)
                        && st.last_index >= last
                        && r.props.is_empty()
                        && r.reads.is_empty()
                    {
                        r.quiet = true;
                        self.event(range, || format!("quiet (leader {from})"));
                    }
                }
                Ok(())
            }
            Wire::Leaving { ticks } => {
                let back = self.ticks + ticks;
                self.expected.insert(env.from, back);
                self.event(0, || {
                    format!(
                        "node {} restarting, expected back in {ticks} ticks",
                        env.from
                    )
                });
                Ok(())
            }
            // Answers to internal requests: only a merge's shipping uses
            // them, to find the absorbing range's leader.
            Wire::Response(r) => {
                let hint = match &r.reply {
                    Reply::NotLeader {
                        range,
                        leader: Some(l),
                        ..
                    } => Some((*range, *l)),
                    Reply::Route(Some(e)) => e.leader.map(|l| (e.desc.id, l)),
                    _ => None,
                };
                if let Some((range, l)) = hint
                    && let Some(t) = self.absorb_to.get_mut(&range)
                {
                    t.0 = Some(l);
                }
                Ok(())
            }
        }
    }

    fn raft_message(&mut self, range: RangeId, msg: Message) -> Result<(), StoreError> {
        self.seen.insert(node_of(msg.from), self.ticks);
        // A replica is created by a leader's message, or by a vote request:
        // a node that got its parent range from a snapshot taken after a
        // split never applied the split, and the child may need its vote to
        // elect the leader that will send it a snapshot. An empty replica's
        // vote is safe: it never acknowledged an entry, so no commit relied
        // on it (and its vote is persisted like any other).
        let from_leader = matches!(
            msg.body,
            Body::Append { .. }
                | Body::Heartbeat { .. }
                | Body::Snapshot(_)
                | Body::PreVote { .. }
                | Body::Vote { .. }
        );
        let have = self.replicas.get(&range).map(|r| r.rid);
        match have {
            Some(rid) if rid == msg.to => {}
            // An older incarnation's message: that replica is gone.
            Some(rid) if rid > msg.to => return Ok(()),
            _ => {
                // A new incarnation (or a first replica) of this range here,
                // addressed by a leader: create it empty; it is sent a
                // snapshot before anything else. An older incarnation still
                // here is replaced (it is no longer a member).
                let tombstoned =
                    self.engine.tombstoned(range, msg.to) && !self.cfg.bugs.reuse_replica_ids;
                if !from_leader || tombstoned || self.is_absorbed(range) {
                    return Ok(());
                }
                if let Some(old) = self.replicas.remove(&range) {
                    self.event(range, || {
                        format!("destroy {:x} (replaced by {:x})", old.rid, msg.to)
                    });
                    drop(old.raft.into_storage());
                    self.engine.destroy(range, old.rid)?;
                }
                self.event(range, || {
                    format!("create {:x} from {:?}", msg.to, msg.body.kind())
                });
                let st = self.engine.open(range, msg.to, Snapshot::default())?;
                let seed = splitmix(&mut self.rng);
                let raft = Raft::new(raft_config(&self.cfg, msg.to, seed), st, 0)
                    .map_err(|e| StoreError::Storage(e.to_string()))?;
                let mut rep = new_replica(msg.to, raft);
                rep.born = self.ticks;
                self.replicas.insert(range, rep);
            }
        }
        if let Some(r) = self.replicas.get_mut(&range) {
            if !matches!(msg.body, Body::HeartbeatResp { .. }) {
                r.heard = self.ticks;
                wake(r);
            }
            r.raft.step(msg).map_err(|e| raft_err(range, e))?;
        }
        self.drain(range)
    }

    /// Whether the directory (as this node knows it) says `range` was
    /// absorbed by a merge.
    fn is_absorbed(&self, range: RangeId) -> bool {
        self.directory()
            .is_some_and(|d| d.absorbed.contains(&range))
    }

    /// The range holding `key` here, if this node has it (a frozen range,
    /// on its way into its left neighbour, holds nothing any more).
    fn local_range(&self, key: &[u8]) -> Option<RangeId> {
        self.replicas
            .iter()
            .filter(|(id, r)| **id != 0 && r.initialized && !r.sm.frozen && r.sm.desc.contains(key))
            .max_by_key(|(_, r)| r.sm.desc.generation)
            .map(|(id, _)| *id)
    }

    /// Where `key` lives, as far as this node knows.
    fn locate(&self, key: &[u8]) -> Option<DirEntry> {
        if let Some(id) = self.local_range(key)
            && let Some(r) = self.replicas.get(&id)
        {
            let st = r.raft.status();
            return Some(DirEntry {
                desc: r.sm.desc.clone(),
                voters: nodes_of(&st.membership.all_voters()),
                learners: nodes_of(&st.membership.learners),
                leader: st.leader.map(node_of),
                version: st.commit,
            });
        }
        let r = self.replicas.get(&0).filter(|r| r.initialized)?;
        match r.sm.read(&Read::Locate { key: key.to_vec() }) {
            Out::Located(Some(e)) => Some(e),
            // Right after a split the parent has reported its new, shorter
            // range and the child has not reported yet: the key is in the
            // child, whose replicas start on the parent's voters. Point
            // there, leaderless (any of them serves or redirects).
            Out::Located(None) => {
                r.sm.dir
                    .ranges
                    .values()
                    .filter(|e| e.desc.id != 0 && e.desc.start.as_slice() <= key)
                    .max_by(|a, b| a.desc.start.cmp(&b.desc.start))
                    .map(|e| DirEntry {
                        leader: None,
                        ..e.clone()
                    })
            }
            _ => None,
        }
    }

    fn request(&mut self, from: u64, req: Request) -> Result<(), StoreError> {
        let addr = (from, req.client, req.op_id);
        let op = match req.op {
            Op::Join {
                token,
                node,
                rack,
                addr: node_addr,
                now_ms,
            } => {
                let Some(dir) = self.directory() else {
                    self.reply(addr, Reply::Retry("no directory here yet".into()));
                    return Ok(());
                };
                if let Err(e) = token::verify(&token, &dir.cluster, &dir.secret, now_ms) {
                    self.reply(addr, Reply::Refused(format!("join token: {e:?}")));
                    return Ok(());
                }
                Op::Write(Cmd::Register {
                    node,
                    rack,
                    addr: node_addr,
                })
            }
            // The leader stamps lock requests with its clock.
            Op::Write(Cmd::Lock {
                name, owner, ttl, ..
            }) => Op::Write(Cmd::Lock {
                name,
                owner,
                ttl,
                now: self.now_ms,
            }),
            op => op,
        };
        let (range, key) = match &op {
            Op::Read(Read::Locate { key }) => {
                let e = self.locate(key);
                self.reply(addr, Reply::Ok(Out::Located(e)));
                return Ok(());
            }
            Op::Read(Read::Directory) => {
                let d = self.directory().cloned().unwrap_or_default();
                self.reply(addr, Reply::Ok(Out::Directory(Box::new(d))));
                return Ok(());
            }
            Op::Write(
                Cmd::Report(_)
                | Cmd::SetTarget { .. }
                | Cmd::Register { .. }
                | Cmd::Size { .. }
                | Cmd::Merge { .. },
            ) => (0, None),
            Op::Write(Cmd::Split { .. } | Cmd::Freeze) => {
                self.reply(
                    addr,
                    Reply::Refused("splits and merges are internal".into()),
                );
                return Ok(());
            }
            // Sent by the frozen right-hand range's leader to the left one.
            Op::Write(Cmd::Absorb { left, .. }) => {
                if !self.replicas.get(left).is_some_and(|r| r.initialized) {
                    let e = self.directory().and_then(|d| d.ranges.get(left)).cloned();
                    self.reply(addr, Reply::Route(e));
                    return Ok(());
                }
                (*left, None)
            }
            Op::Write(c) => (u64::MAX, cmd_key(c)),
            Op::Read(Read::Get { key }) => (u64::MAX, Some(key.clone())),
            Op::Read(Read::Scan { start, .. }) => (u64::MAX, Some(start.clone())),
            Op::Join { .. } => return Ok(()),
        };
        let range = match key {
            Some(k) => match self.local_range(&k) {
                Some(r) => r,
                None => {
                    // This node does not serve the key: if its copy of the
                    // directory still names it the leader (stale: the range
                    // moved, or is frozen for a merge), do not send the
                    // client back here.
                    let me = self.cfg.node;
                    let e = self.locate(&k).map(|mut e| {
                        if e.leader == Some(me) {
                            e.leader = None;
                        }
                        e
                    });
                    self.reply(addr, Reply::Route(e));
                    return Ok(());
                }
            },
            None => range,
        };
        let Some(r) = self.replicas.get_mut(&range) else {
            self.reply(addr, Reply::Route(None));
            return Ok(());
        };
        r.used = self.ticks;
        wake(r);
        let not_leader = |r: &Replica<E::St>| {
            let st = r.raft.status();
            Reply::NotLeader {
                range,
                leader: st.leader.map(node_of),
                voters: nodes_of(&st.membership.all_voters()),
            }
        };
        let reply = match op {
            Op::Write(cmd) => {
                let data = crate::sm::encode_cmd(Some((req.client, req.op_id)), &cmd);
                match r.raft.propose(data) {
                    Ok((index, term)) => {
                        r.props.insert(index, (term, addr, cmd_key(&cmd)));
                        None
                    }
                    Err(RaftError::NotLeader(_)) => Some(not_leader(r)),
                    Err(e @ RaftError::Storage(_)) => return Err(raft_err(range, e)),
                    Err(e) => Some(Reply::Retry(e.to_string())),
                }
            }
            Op::Read(read) if self.cfg.bugs.follower_reads => {
                warm(range, r, self.cfg.bugs.evict_stale)?;
                match r.sm.read(&read) {
                    Out::WrongRange(_) => Some(Reply::Route(None)),
                    out => Some(Reply::Ok(out)),
                }
            }
            Op::Read(read) => {
                let ctx = self.next_ctx;
                self.next_ctx += 1;
                match r.raft.read_index(ctx) {
                    Ok(()) => {
                        r.reads.insert(ctx, (addr, read));
                        None
                    }
                    Err(RaftError::NotLeader(_)) => Some(not_leader(r)),
                    Err(e) => Some(Reply::Retry(e.to_string())),
                }
            }
            Op::Join { .. } => None,
        };
        if let Some(reply) = reply {
            self.reply(addr, reply);
        }
        self.drain(range)
    }

    // ---- applying ----------------------------------------------------------

    fn drain(&mut self, id: RangeId) -> Result<(), StoreError> {
        let Some(mut r) = self.replicas.remove(&id) else {
            return Ok(());
        };
        let result = self.drain_replica(id, &mut r);
        match result {
            Ok(Some(removed_at)) => {
                // This node left the range: drop the replica for good.
                for (_, (_, addr, _)) in std::mem::take(&mut r.props) {
                    self.reply(addr, Reply::Retry("replica removed".into()));
                }
                self.event(id, || {
                    format!("destroy {:x} (removed at {removed_at})", r.rid)
                });
                drop(r.raft.into_storage());
                self.engine.destroy(id, r.rid)?;
                self.leader_since.remove(&id);
                Ok(())
            }
            Ok(None) => {
                self.replicas.insert(id, r);
                Ok(())
            }
            Err(e) => {
                self.replicas.insert(id, r);
                Err(e)
            }
        }
    }

    /// Returns `Some(index)` if this node was removed from the range.
    fn drain_replica(
        &mut self,
        id: RangeId,
        r: &mut Replica<E::St>,
    ) -> Result<Option<u64>, StoreError> {
        let rd = r.raft.ready().map_err(|e| raft_err(id, e))?;
        // Entries to apply need the state in memory. Reads of an evicted
        // range are served from a copy decoded for them and dropped, so a
        // scan (healing, a full listing) does not bring every range back
        // into memory; a range read again and again (three times within
        // the idle time) is loaded for good.
        let reading = !rd.reads.is_empty() || !r.ready_reads.is_empty();
        if rd.snapshot.is_none() && r.cold.is_some() && reading {
            let now = self.ticks;
            if now.saturating_sub(r.cold_reads.0) > self.cfg.idle_ticks {
                r.cold_reads = (now, 0);
            }
            r.cold_reads.1 += 1;
            if r.cold_reads.1 >= 3 {
                warm(id, r, self.cfg.bugs.evict_stale)?;
            }
        }
        // Only commands need the state: every new leader commits a no-op,
        // and after a restart every range elects one (loading all of them
        // then is what kept a restarted node's memory high).
        if rd.snapshot.is_none()
            && rd
                .committed
                .iter()
                .any(|e| matches!(e.payload, Payload::Command(_)))
        {
            warm(id, r, self.cfg.bugs.evict_stale)?;
        }
        if !rd.committed.is_empty() || !rd.reads.is_empty() {
            r.used = self.ticks;
        }
        let st = r.raft.status();
        if (self.record || self.trace) && r.seen_role != Some((st.role, st.term, st.leader)) {
            r.seen_role = Some((st.role, st.term, st.leader));
            self.events.push((
                id,
                format!(
                    "{:?} term {} leader {:?}{}",
                    st.role,
                    st.term,
                    st.leader.map(node_of),
                    if r.quiet { " (quiet)" } else { "" }
                ),
            ));
        }
        if st.role == fs_raft::Role::Leader {
            self.leader_since.entry(id).or_insert(self.ticks);
        } else {
            self.leader_since.remove(&id);
        }
        if let Some(s) = &rd.snapshot {
            r.member |= s.meta.membership.contains(r.rid);
        }
        if let Some(s) = rd.snapshot {
            if self.record || self.trace {
                self.events.push((
                    id,
                    format!(
                        "{:x} snapshot at {} term {} members {:?}",
                        r.rid, s.meta.index, s.meta.term, s.meta.membership
                    ),
                ));
            }
            if self.starting && id != 0 && self.cfg.cache_bytes > 0 {
                // A replica loaded from disk starts evicted, and its keys
                // and values are skipped, not decoded (decoding hundreds of
                // ranges at startup, even one at a time, left the allocator
                // holding hundreds of megabytes). Loaded on first use.
                let (summary, keys) = RangeSm::decode_summary(&s.data)
                    .map_err(|e| format!("range {id} snapshot: {e}"))?;
                r.sm = RangeSm {
                    desc: summary.desc,
                    clock: summary.clock,
                    max_incarnation: summary.max_incarnation,
                    frozen: summary.frozen,
                    absorbed: summary.absorbed,
                    ..RangeSm::default()
                };
                r.cold = Some(keys);
                r.cold_at = s.meta.index;
                r.bytes = 0;
            } else {
                r.sm = RangeSm::decode(&s.data).map_err(|e| format!("range {id} snapshot: {e}"))?;
                r.cold = None;
                r.bytes = state_bytes(&r.sm);
            }
            r.applied = s.meta.index;
            r.initialized = true;
            r.props.retain(|i, _| *i > s.meta.index);
        }
        let mut removed = None;
        let mut children = Vec::new();
        let mut replies = Vec::new();
        for e in rd.committed {
            r.applied = e.index;
            if self.record {
                self.applied_log
                    .push((id, e.index, e.term, fingerprint(&e.payload)));
            }
            let mut result = None;
            match &e.payload {
                Payload::Command(d) => {
                    let (session, cmd) = crate::sm::decode_cmd(d)
                        .map_err(|x| StoreError::Fatal(format!("range {id}: {x}")))?;
                    let (out, effect) = r.sm.apply(e.index, session, &cmd);
                    if (self.record || self.trace)
                        && matches!(cmd, Cmd::Freeze | Cmd::Absorb { .. } | Cmd::Merge { .. })
                    {
                        let what = match &cmd {
                            Cmd::Freeze => "freeze".to_string(),
                            Cmd::Absorb { .. } => "absorb".to_string(),
                            Cmd::Merge { range } => format!("merge {range:x}"),
                            _ => String::new(),
                        };
                        self.events
                            .push((id, format!("applied {what} at {}: {out:?}", e.index)));
                    }
                    if let Effect::Split(child) = effect {
                        children.push((child, r.raft.membership_at(e.index), r.rid));
                    }
                    result = Some(out);
                }
                Payload::Membership(m) => {
                    let top = m
                        .members()
                        .map(|x| x & ((1 << INCARNATION_BITS) - 1))
                        .max()
                        .unwrap_or(0);
                    r.sm.max_incarnation = r.sm.max_incarnation.max(top);
                    if m.contains(r.rid) {
                        r.member = true;
                    } else if r.member {
                        removed = Some(e.index);
                    }
                }
                Payload::Noop => {}
            }
            if let Some((term, addr, key)) = r.props.remove(&e.index) {
                let reply = match result {
                    Some(_) if term != e.term => Reply::Retry("lost leadership".into()),
                    Some(Out::WrongRange(_)) => Reply::Route(None),
                    Some(out) => Reply::Ok(out),
                    None => Reply::Retry("lost leadership".into()),
                };
                replies.push((addr, reply, key));
            }
        }
        for ctx in rd.dropped_reads {
            if let Some((addr, _)) = r.reads.remove(&ctx) {
                replies.push((addr, Reply::Retry("lost leadership".into()), None));
            }
        }
        for rs in rd.reads {
            if let Some((addr, read)) = r.reads.remove(&rs.ctx) {
                r.ready_reads.push((rs.index, addr, read));
            }
        }
        let applied = r.applied;
        let mut keep = Vec::new();
        let mut copy: Option<RangeSm> = None;
        for (idx, addr, read) in std::mem::take(&mut r.ready_reads) {
            if idx > applied {
                keep.push((idx, addr, read));
                continue;
            }
            let sm = if r.cold.is_some() {
                if copy.is_none() {
                    copy = Some(cold_copy(id, r, self.cfg.bugs.evict_stale)?);
                }
                copy.as_ref().unwrap_or(&r.sm)
            } else {
                &r.sm
            };
            let reply = match sm.read(&read) {
                Out::WrongRange(_) => Reply::Route(None),
                out => Reply::Ok(out),
            };
            let key = match &read {
                Read::Get { key } => Some(key.clone()),
                Read::Scan { start, .. } => Some(start.clone()),
                _ => None,
            };
            replies.push((addr, reply, key));
        }
        r.ready_reads = keep;
        for m in rd.messages {
            let to = node_of(m.to);
            self.send(to, Wire::Raft { range: id, msg: m });
        }
        for (child, membership, rid) in children {
            self.create_child(*child, membership, rid)?;
        }
        for (addr, reply, key) in replies {
            // A request that missed its range: point at the right one.
            let reply = match (reply, key) {
                (Reply::Route(None), Some(k)) => Reply::Route(self.locate(&k)),
                (reply, _) => reply,
            };
            self.reply(addr, reply);
        }
        Ok(removed)
    }

    /// Creates the child of a split on this node (with the parent
    /// replica's id), unless it is here already or was destroyed here.
    fn create_child(
        &mut self,
        child: RangeSm,
        membership: Membership,
        rid: NodeId,
    ) -> Result<(), StoreError> {
        let id = child.desc.id;
        if !membership.contains(rid) || self.engine.tombstoned(id, rid) {
            return Ok(());
        }
        let mut hs = HardState::default();
        match self.replicas.get(&id) {
            Some(r) if r.rid != rid || r.initialized => return Ok(()),
            Some(r) if has_state(r.raft.storage()) => return Ok(()),
            Some(_) => {
                // Created from a message before the split applied here, and
                // still empty: give it its initial state, keeping its term
                // and vote.
                if let Some(r) = self.replicas.remove(&id) {
                    hs = r.raft.into_storage().hard_state();
                }
            }
            None => {}
        }
        let snap = Snapshot {
            meta: SnapshotMeta {
                index: INIT_INDEX,
                term: INIT_INDEX,
                membership,
            },
            data: child.encode(),
        };
        self.event(id, || format!("create {rid:x} as split child, hs {hs:?}"));
        let mut st = self.engine.open(id, rid, snap)?;
        if hs != HardState::default() {
            st.set_hard_state(hs)?;
        }
        let seed = splitmix(&mut self.rng);
        let raft = Raft::new(raft_config(&self.cfg, rid, seed), st, 0)
            .map_err(|e| StoreError::Storage(e.to_string()))?;
        let mut rep = new_replica(rid, raft);
        rep.born = self.ticks;
        self.replicas.insert(id, rep);
        self.drain(id)
    }

    // ---- background work ---------------------------------------------------

    fn internal(&mut self, cmd: Cmd) -> Result<(), StoreError> {
        let op_id = self.next_internal;
        self.next_internal += 1;
        let client = self.internal_client;
        let req = Request {
            client,
            op_id,
            op: Op::Write(cmd),
        };
        // Propose here if this node leads the directory; else send it to
        // the directory's leader (or any voter). Fire and forget: the
        // caller repeats it until the directory shows it.
        let target = match self.replicas.get(&0) {
            Some(r) if r.raft.leader_ready() => None,
            Some(r) => {
                let st = r.raft.status();
                st.leader
                    .or_else(|| st.membership.voters.iter().next().copied())
                    .map(node_of)
            }
            None => return Ok(()),
        };
        match target {
            None => self.request(self.cfg.node, req),
            Some(t) => {
                self.send(t, Wire::Request(req));
                Ok(())
            }
        }
    }

    fn reconcile(&mut self, id: RangeId) -> Result<(), StoreError> {
        // A range absorbed by a merge is garbage everywhere (the directory
        // learns it only after the absorbing range committed and reported
        // the merge).
        if id != 0 && self.is_absorbed(id) {
            if let Some(r) = self.replicas.remove(&id) {
                for (_, (_, addr, _)) in r.props {
                    self.reply(addr, Reply::Route(None));
                }
                self.event(id, || format!("destroy {:x} (absorbed)", r.rid));
                drop(r.raft.into_storage());
                self.engine.destroy(id, r.rid)?;
                self.leader_since.remove(&id);
            }
            return Ok(());
        }
        let me = self.cfg.node;
        let compact_entries = self.cfg.compact_entries;
        let reported = self.directory().and_then(|d| d.ranges.get(&id)).cloned();
        let target = self.directory().and_then(|d| d.targets.get(&id)).cloned();
        // Merge state, as the local directory knows it.
        let start = self.replicas.get(&id).map(|r| r.sm.desc.start.clone());
        let dir = self.directory();
        let known_size = dir.and_then(|d| d.sizes.get(&id).copied());
        let merging = id != 0 && dir.is_some_and(|d| d.merging.contains(&id));
        // The left neighbour: the range ending where this one starts (only
        // a merge needs it; finding it scans the directory).
        let frozen_here = self.replicas.get(&id).is_some_and(|r| r.sm.frozen);
        let left = dir.filter(|_| merging || frozen_here).and_then(|d| {
            d.ranges
                .values()
                .filter(|e| {
                    e.desc.id != 0
                        && e.desc.id != id
                        && start
                            .as_deref()
                            .is_some_and(|s| e.desc.end.as_deref() == Some(s))
                })
                .max_by_key(|e| e.desc.generation)
                .cloned()
        });
        let Some(r) = self.replicas.get_mut(&id) else {
            return Ok(());
        };
        if !r.initialized {
            // Created from a message, waiting for its snapshot. Kept: it
            // never acknowledged anything and cannot be promoted, so it is
            // harmless, and dropping it could strand a learner its leader
            // still addresses.
            let _ = &reported;
            return Ok(());
        }
        // Compact the log behind what this replica applied.
        let snap = r.raft.storage().snapshot_meta().index;
        // A snapshot rewrites the whole range: take one only once the log
        // holds at least half as many entries as the range has keys, so a
        // write costs at most about two values' worth of rewriting (with a
        // full range every 64 entries it was a hundred times that), and the
        // large temporary buffers come rarely.
        let every = compact_entries.max(r.sm.data.len() as u64 / 2);
        if r.cold.is_none() && r.applied > snap + every {
            let data = r.sm.encode();
            r.bytes = state_bytes(&r.sm);
            let applied = r.applied;
            r.raft.compact(applied, data).map_err(|e| raft_err(id, e))?;
        }
        if !r.raft.leader_ready() {
            // A replica the directory says was removed (in a report newer
            // than anything it has) is garbage: drop it, with a tombstone so
            // it can only come back through a newer snapshot.
            let st = r.raft.status();
            // Only if the report is newer than this replica's whole log: a
            // replica that was added back holds entries past the report.
            // Only a replica that saw itself in a configuration can learn
            // from the directory that it was removed; one still catching up
            // from an old snapshot is merely new (and is dropped only if it
            // never becomes a member).
            let listed = reported
                .as_ref()
                .is_some_and(|e| e.voters.contains(&me) || e.learners.contains(&me));
            // A replica that never saw itself in a configuration is kept: it
            // may be a learner still catching up, and dropping it would
            // strand its leader.
            let gone = id != 0
                && !listed
                && r.member
                && reported.as_ref().is_some_and(|e| e.version > st.last_index);
            if gone && let Some(r) = self.replicas.remove(&id) {
                self.event(id, || format!("destroy {:x} (garbage)", r.rid));
                drop(r.raft.into_storage());
                self.engine.destroy(id, r.rid)?;
            }
            return Ok(());
        }
        let st = r.raft.status();
        // Report the committed membership only: a newer, uncommitted one
        // may still be rolled back.
        let committed = r.raft.membership_at(st.commit);
        let report = DirEntry {
            desc: r.sm.desc.clone(),
            voters: nodes_of(&committed.all_voters()),
            learners: nodes_of(&committed.learners),
            leader: Some(me),
            version: st.commit,
        };
        let stale = reported.as_ref().is_none_or(|k| {
            k.desc != report.desc
                || k.voters != report.voters
                || k.learners != report.learners
                || k.leader != report.leader
        });
        // One membership step toward the target.
        let commit = st.commit;
        // New replica ids only grow within the range's lineage (above any
        // incarnation it or its ancestors used, and above any a former
        // leader of a lower term may have proposed).
        let incarnation = if self.cfg.bugs.reuse_replica_ids {
            1
        } else {
            (r.sm.max_incarnation + 1).max((st.term << 24) + commit + 2)
        };
        let step = target.and_then(|t| {
            next_step(
                &st.membership,
                &t,
                |n| r.raft.matched(n),
                commit,
                |node| replica_id(node, incarnation),
            )
        });
        let keys = r.cold.unwrap_or(r.sm.data.len() as u64);
        if id != 0 && !r.sm.frozen && keys >= self.cfg.split_keys as u64 {
            warm(id, r, self.cfg.bugs.evict_stale)?;
        }
        let split =
            (id != 0 && !r.sm.frozen && r.sm.data.len() >= self.cfg.split_keys).then(|| {
                let keys: Vec<&Vec<u8>> = r.sm.data.keys().collect();
                keys[keys.len() / 2].clone()
            });
        let size_stale = id != 0 && reported.is_some() && known_size != Some(keys);
        let frozen = r.sm.frozen;
        let ship = if frozen || (merging && self.cfg.bugs.merge_skip_freeze) {
            let mut final_state = r.sm.clone();
            final_state.frozen = true;
            Some(final_state.encode())
        } else {
            None
        };
        let busy = step.is_some() || split.is_some() || merging || frozen || stale || size_stale;
        if stale {
            if self.record || self.trace {
                self.events.push((
                    id,
                    format!(
                        "report voters {:?} at {} gen {} (directory has gen {:?} at {:?}; cold {:?})",
                        report.voters,
                        report.version,
                        report.desc.generation,
                        reported.as_ref().map(|e| e.desc.generation),
                        reported.as_ref().map(|e| e.version),
                        self.replicas.get(&id).map(|r| r.cold)
                    ),
                ));
            }
            self.internal(Cmd::Report(report))?;
        }
        if size_stale {
            self.internal(Cmd::Size { range: id, keys })?;
        }
        if let (Some(state), Some(left)) = (ship, left) {
            self.event(id, || {
                format!(
                    "ship final state to {} (leader {:?})",
                    left.desc.id, left.leader
                )
            });
            self.send_absorb(left, state)?;
        }
        let r = self
            .replicas
            .get_mut(&id)
            .ok_or_else(|| StoreError::Fatal("replica vanished".into()))?;
        if let Some(m) = step {
            match r.raft.propose_membership(m) {
                Ok(_)
                | Err(
                    RaftError::ChangeInProgress | RaftError::NotReady | RaftError::NotLeader(_),
                ) => {}
                Err(e @ RaftError::InvalidChange(_)) => {
                    return Err(StoreError::Fatal(format!(
                        "range {id}: planner step refused: {e}"
                    )));
                }
                Err(e) => return Err(raft_err(id, e)),
            }
        } else if merging && !frozen && !self.cfg.bugs.merge_skip_freeze {
            if self.record || self.trace {
                self.events.push((id, "propose freeze".into()));
            }
            let data = crate::sm::encode_cmd(None, &Cmd::Freeze);
            match r.raft.propose(data) {
                Ok(_) | Err(RaftError::NotLeader(_) | RaftError::NotReady) => {}
                Err(e) => return Err(raft_err(id, e)),
            }
        } else if let Some(at) = split
            && at.as_slice() != r.sm.desc.start.as_slice()
        {
            let data = crate::sm::encode_cmd(None, &Cmd::Split { at });
            match r.raft.propose(data) {
                Ok(_) | Err(RaftError::NotLeader(_) | RaftError::NotReady) => {}
                Err(e) => return Err(raft_err(id, e)),
            }
        }
        if busy {
            wake(r);
        } else if let Some((term, last, nodes)) = self.quiesce_check(id) {
            if let Some(r) = self.replicas.get_mut(&id) {
                r.quiet = true;
            }
            self.event(id, || format!("quiet at {last} (term {term})"));
            for n in nodes {
                self.send(
                    n,
                    Wire::Quiesce {
                        range: id,
                        term,
                        last,
                    },
                );
            }
        }
        self.drain(id)
    }

    /// A quiet replica with nothing for reconcile to do: no planner target
    /// that differs from its voters, no merge, not absorbed, nothing to
    /// compact. (Otherwise reconcile runs, and wakes it if it must act.)
    fn quiet_and_settled(&self, id: RangeId) -> bool {
        let Some(r) = self.replicas.get(&id) else {
            return false;
        };
        if !r.quiet {
            return false;
        }
        let Some(d) = self.directory() else {
            return false;
        };
        let voters = nodes_of(&r.raft.status().membership.all_voters());
        !d.merging.contains(&id)
            && !d.absorbed.contains(&id)
            && d.targets.get(&id).is_none_or(|t| t.voters == voters)
            && d.ranges.get(&id).is_some_and(|e| e.voters == voters)
    }

    /// Whether leader replica `id` may go quiet: idle for `quiesce_ticks`,
    /// everything committed and applied, every member holding the whole log
    /// and its node reachable, no configuration change under way. The term,
    /// last index and the other members' nodes, if so.
    fn quiesce_check(&self, id: RangeId) -> Option<(u64, u64, Vec<NodeId>)> {
        let q = self.cfg.quiesce_ticks;
        if id == 0 || q == 0 || !self.quiesce_allowed {
            return None;
        }
        let r = self.replicas.get(&id)?;
        let now = self.ticks;
        let st = r.raft.status();
        let last = st.last_index;
        let members: Vec<NodeId> = st
            .membership
            .all_voters()
            .into_iter()
            .chain(st.membership.learners.iter().copied())
            .collect();
        let fresh = 2 * self.cfg.heartbeat_ticks;
        let ok = !r.quiet
            && st.role == fs_raft::Role::Leader
            && r.raft.leader_ready()
            && st.commit == last
            && r.applied == last
            && st.membership.outgoing.is_empty()
            && r.props.is_empty()
            && r.reads.is_empty()
            && r.ready_reads.is_empty()
            && now.saturating_sub(r.used) >= q
            && now.saturating_sub(r.heard) >= q
            && members.iter().all(|m| r.raft.matched(*m) == Some(last))
            && members.iter().map(|m| node_of(*m)).all(|n| {
                n == self.cfg.node
                    || self
                        .seen
                        .get(&n)
                        .is_some_and(|t| now.saturating_sub(*t) <= fresh)
            });
        ok.then(|| {
            let nodes = members
                .iter()
                .map(|m| node_of(*m))
                .filter(|n| *n != self.cfg.node)
                .collect();
            (st.term, last, nodes)
        })
    }

    fn plan(&mut self) -> Result<(), StoreError> {
        let Some(r) = self.replicas.get(&0) else {
            return Ok(());
        };
        if !r.initialized || !r.raft.leader_ready() {
            return Ok(());
        }
        // Liveness is soft state: nobody is called dead before a full dead
        // interval has passed under this leader. Until then everyone counts
        // as alive (no replica moves away), but joining nodes are still
        // given their copies.
        let since = self.leader_since.get(&0).copied().unwrap_or(self.ticks);
        let warming = self.ticks < since + self.cfg.dead_ticks;
        let dir = r.sm.dir.clone();
        let me = self.cfg.node;
        let unseen = |id: &NodeId| {
            if *id == me {
                0
            } else {
                self.seen
                    .get(id)
                    .map_or(u64::MAX, |t| self.ticks.saturating_sub(*t))
            }
        };
        let long_dead = self.cfg.gone_ticks;
        let nodes: Vec<NodeInfo> = dir
            .nodes
            .iter()
            // Gone for long: no longer a candidate, nor kept as a voter.
            .filter(|(id, _)| unseen(id) < long_dead || self.ticks < since + long_dead)
            .map(|(id, rack)| NodeInfo {
                id: *id,
                rack: rack.clone(),
                alive: warming
                    || unseen(id) < self.cfg.dead_ticks
                    || self.expected.get(id).is_some_and(|t| *t > self.ticks),
            })
            .collect();
        let known: BTreeSet<NodeId> = nodes.iter().map(|n| n.id).collect();
        // Heard from within a few heartbeats: merges start only while every
        // node is (a merge needs both ranges' quorums until it completes,
        // and the frozen range answers nothing meanwhile).
        let healthy = nodes
            .iter()
            .all(|n| unseen(&n.id) <= 4 * self.cfg.heartbeat_ticks);
        let mut load = BTreeMap::new();
        let mut planned: BTreeMap<RangeId, Target> = BTreeMap::new();
        for (id, entry) in &dir.ranges {
            let want = if *id == 0 {
                self.cfg.dir_replicas
            } else {
                self.cfg.replicas
            };
            // A move under way stays chosen: start from the current target
            // (the planner keeps what it can), not from the voters it is
            // replacing, so a rebalancing step is not undone midway.
            let from = dir.targets.get(id).map_or(&entry.voters, |t| &t.voters);
            let current: BTreeSet<NodeId> = from.intersection(&known).copied().collect();
            let voters = planner::place_keeping(&nodes, &current, want, &mut load, entry.leader);
            let learners: BTreeSet<NodeId> = if *id == 0 {
                // Every other live node keeps a copy of the directory.
                nodes
                    .iter()
                    .filter(|n| n.alive && !voters.contains(&n.id))
                    .map(|n| n.id)
                    .collect()
            } else {
                BTreeSet::new()
            };
            planned.insert(*id, Target { voters, learners });
        }
        // Load balancing: move user-range voters from the most to the least
        // loaded live nodes, a few ranges at a time, each range only once it
        // has reached its target (so repairs always go first).
        let moving = |planned: &BTreeMap<RangeId, Target>| -> BTreeSet<RangeId> {
            dir.ranges
                .iter()
                .filter(|(id, e)| planned.get(id).is_some_and(|t| t.voters != e.voters))
                .map(|(id, _)| *id)
                .collect()
        };
        let leaders: BTreeMap<RangeId, NodeId> = dir
            .ranges
            .iter()
            .filter_map(|(id, e)| Some((*id, e.leader?)))
            .collect();
        let mut busy = moving(&planned);
        // Not while a node is unreachable: its replicas stay put until it is
        // back or counts as dead, and moves meanwhile are churn.
        while healthy && busy.len() < MAX_MOVES {
            let Some((range, voters)) = planner::rebalance(&nodes, &planned, &busy, &leaders)
            else {
                break;
            };
            if let Some(t) = planned.get_mut(&range) {
                t.voters = voters;
            }
            busy.insert(range);
        }
        // Merges: one at a time, of two adjacent settled ranges that are
        // small together.
        if self.cfg.merge_keys > 0 && self.merges_allowed && healthy && dir.merging.is_empty() {
            let mut user: Vec<&DirEntry> = dir.ranges.values().filter(|e| e.desc.id != 0).collect();
            user.sort_by(|a, b| a.desc.start.cmp(&b.desc.start));
            let settled = |e: &DirEntry| {
                e.leader.is_some()
                    && dir
                        .targets
                        .get(&e.desc.id)
                        .is_none_or(|t| t.voters == e.voters)
            };
            let best = user
                .windows(2)
                .filter(|w| w[0].desc.end.as_deref() == Some(w[1].desc.start.as_slice()))
                .filter(|w| settled(w[0]) && settled(w[1]))
                .filter_map(|w| {
                    let (a, b) = (dir.sizes.get(&w[0].desc.id)?, dir.sizes.get(&w[1].desc.id)?);
                    (a + b <= self.cfg.merge_keys as u64).then_some((a + b, w[1].desc.id))
                })
                .min();
            if let Some((_, right)) = best {
                self.event(right, || "plan merge into the left neighbour".into());
                self.internal(Cmd::Merge { range: right })?;
            }
        }
        let changes: Vec<(RangeId, Target)> = planned
            .into_iter()
            .filter(|(id, t)| dir.targets.get(id) != Some(t))
            .collect();
        for (range, target) in changes {
            if self.record || self.trace {
                let view: Vec<String> = nodes
                    .iter()
                    .map(|n| format!("{}{}", n.id, if n.alive { "" } else { "(dead)" }))
                    .collect();
                self.events.push((
                    range,
                    format!(
                        "plan {:?} -> {:?} seeing [{}]",
                        dir.ranges.get(&range).map(|e| &e.voters),
                        target.voters,
                        view.join(" ")
                    ),
                ));
            }
            self.internal(Cmd::SetTarget { range, target })?;
        }
        Ok(())
    }
}

impl<E: Engine> Store<E> {
    /// Sends a frozen range's final state to its left neighbour's leader
    /// (or proposes it here). Fire and forget: repeated every reconcile
    /// until the directory shows the range absorbed.
    fn send_absorb(&mut self, left: DirEntry, state: Vec<u8>) -> Result<(), StoreError> {
        let op_id = self.next_internal;
        self.next_internal += 1;
        let req = Request {
            client: self.internal_client,
            op_id,
            op: Op::Write(Cmd::Absorb {
                left: left.desc.id,
                state,
            }),
        };
        let here = self
            .replicas
            .get(&left.desc.id)
            .is_some_and(|r| r.initialized && r.raft.leader_ready());
        if here {
            return self.request(self.cfg.node, req);
        }
        // Alternate between the best-known leader (a replica's answer, else
        // the directory's) and the voters in turn: a dead or deposed leader
        // must not hold the merge (and the frozen range's keys) for as long
        // as the directory takes to learn of the new one; any voter answers
        // with its leader.
        let slot = self.absorb_to.entry(left.desc.id).or_insert((None, 0));
        slot.1 += 1;
        let attempt = slot.1;
        let best = slot.0.or(left.leader);
        let v: Vec<NodeId> = left.voters.iter().copied().collect();
        let to = match best {
            Some(b) if attempt % 2 == 1 || v.is_empty() => Some(b),
            _ => (!v.is_empty()).then(|| v[(attempt as usize / 2) % v.len()]),
        };
        if let Some(t) = to {
            if t == self.cfg.node {
                return self.request(self.cfg.node, req);
            }
            self.send(t, Wire::Request(req));
        }
        Ok(())
    }
}

/// Ranges moving at once (repairs plus rebalancing) before the planner
/// starts more rebalancing moves.
const MAX_MOVES: usize = 4;

/// The next safe membership step from `m` (replica ids) toward `t` (node
/// ids), if any:
/// 1. add a wanted node that has no replica yet, as a learner with a new
///    replica id (`new_rid`);
/// 2. once every target voter has a caught-up replica, switch to the target
///    voters in one change (Raft goes through a joint configuration when
///    more than one voter changes, so a move never passes through a voter
///    set that one rack failure could take below quorum);
/// 3. drop learners nobody wants.
fn next_step(
    m: &Membership,
    t: &Target,
    matched: impl Fn(NodeId) -> Option<u64>,
    commit: u64,
    new_rid: impl Fn(NodeId) -> NodeId,
) -> Option<Membership> {
    if m.is_joint() {
        return None; // Raft finishes it
    }
    let rid_of: BTreeMap<NodeId, NodeId> = m.members().map(|r| (node_of(r), r)).collect();
    let wanted: BTreeSet<NodeId> = t.voters.union(&t.learners).copied().collect();
    if let Some(n) = wanted.iter().find(|n| !rid_of.contains_key(n)) {
        let mut next = m.clone();
        next.learners.insert(new_rid(*n));
        return Some(next);
    }
    let ready = t.voters.iter().all(|n| {
        rid_of
            .get(n)
            .is_some_and(|r| m.voters.contains(r) || matched(*r).is_some_and(|x| x >= commit))
    });
    if nodes_of(&m.voters) != t.voters && ready {
        return Some(Membership {
            voters: t
                .voters
                .iter()
                .filter_map(|n| rid_of.get(n).copied())
                .collect(),
            learners: t
                .learners
                .iter()
                .filter(|n| !t.voters.contains(n))
                .filter_map(|n| rid_of.get(n).copied())
                .collect(),
            outgoing: BTreeSet::new(),
        });
    }
    if let Some(r) = m.learners.iter().find(|r| !wanted.contains(&node_of(**r))) {
        let mut next = m.clone();
        next.learners.remove(r);
        return Some(next);
    }
    None
}

fn cmd_key(c: &Cmd) -> Option<Vec<u8>> {
    match c {
        Cmd::Put { key, .. } | Cmd::Delete { key } | Cmd::Cas { key, .. } => Some(key.clone()),
        Cmd::Lock { name, .. } | Cmd::Unlock { name, .. } => Some(name.clone()),
        _ => None,
    }
}

fn raft_config(cfg: &StoreConfig, rid: NodeId, seed: u64) -> Config {
    let mut c = Config::new(rid);
    c.election_ticks = cfg.election_ticks;
    c.heartbeat_ticks = cfg.raft_heartbeat_ticks;
    c.seed = seed;
    c
}

/// Whether a replica's storage holds any state (a snapshot or entries).
/// Decided from storage, not from what was replayed so far: at startup a
/// parent's replayed split must never mistake a child that has not been
/// replayed yet for an empty one.
fn has_state<St: Storage>(st: &St) -> bool {
    st.snapshot_meta().index > 0 || st.last_index() > 0
}

/// Ends a replica's quiet period.
fn wake<St: Storage>(r: &mut Replica<St>) {
    if r.quiet {
        r.quiet = false;
        r.raft.wake();
    }
}

/// Rough bytes a range state takes in memory.
fn state_bytes(sm: &RangeSm) -> usize {
    sm.data
        .iter()
        .map(|(k, v)| k.len() + v.len() + 64)
        .sum::<usize>()
        + sm.locks.len() * 96
        + sm.sessions.len() * 64
}

/// Loads an evicted replica's state from its snapshot (taken at `applied`
/// when it was evicted).
fn warm<St: Storage>(id: RangeId, r: &mut Replica<St>, bug: bool) -> Result<(), StoreError> {
    if r.cold.is_none() {
        return Ok(());
    }
    let s = r
        .raft
        .storage()
        .snapshot()
        .map_err(|e| StoreError::Storage(format!("range {id}: {e}")))?;
    if s.meta.index != r.cold_at && !bug {
        return Err(StoreError::Fatal(format!(
            "range {id}: evicted at {} but its snapshot is at {}",
            r.cold_at, s.meta.index
        )));
    }
    let floor = r.sm.max_incarnation;
    r.sm = RangeSm::decode(&s.data).map_err(|e| format!("range {id} snapshot: {e}"))?;
    r.sm.max_incarnation = r.sm.max_incarnation.max(floor);
    r.cold = None;
    r.bytes = state_bytes(&r.sm);
    r.loads += 1;
    Ok(())
}

/// An evicted replica's state, decoded from its snapshot for one use (not
/// kept in memory).
fn cold_copy<St: Storage>(id: RangeId, r: &Replica<St>, bug: bool) -> Result<RangeSm, StoreError> {
    let s = r
        .raft
        .storage()
        .snapshot()
        .map_err(|e| StoreError::Storage(format!("range {id}: {e}")))?;
    if s.meta.index != r.cold_at && !bug {
        return Err(StoreError::Fatal(format!(
            "range {id}: evicted at {} but its snapshot is at {}",
            r.cold_at, s.meta.index
        )));
    }
    Ok(RangeSm::decode(&s.data).map_err(|e| format!("range {id} snapshot: {e}"))?)
}

/// Drops a replica's state from memory, first making its snapshot current.
fn evict<St: Storage>(id: RangeId, r: &mut Replica<St>, bug: bool) -> Result<(), StoreError> {
    if !bug && r.raft.storage().snapshot_meta().index != r.applied {
        let data = r.sm.encode();
        r.raft
            .compact(r.applied, data)
            .map_err(|e| raft_err(id, e))?;
    }
    let keys = r.sm.data.len() as u64;
    let full = std::mem::take(&mut r.sm);
    r.sm = RangeSm {
        desc: full.desc,
        clock: full.clock,
        max_incarnation: full.max_incarnation,
        frozen: full.frozen,
        absorbed: full.absorbed,
        ..RangeSm::default()
    };
    r.cold = Some(keys);
    r.cold_at = r.applied;
    r.bytes = 0;
    Ok(())
}

fn new_replica<St: Storage>(rid: NodeId, raft: Raft<St>) -> Replica<St> {
    Replica {
        rid,
        raft,
        sm: RangeSm::default(),
        initialized: false,
        member: false,
        born: 0,
        applied: 0,
        cold: None,
        cold_at: 0,
        bytes: 0,
        loads: 0,
        cold_reads: (0, 0),
        seen_role: None,
        used: 0,
        quiet: false,
        heard: 0,
        props: BTreeMap::new(),
        reads: HashMap::new(),
        ready_reads: Vec::new(),
    }
}
