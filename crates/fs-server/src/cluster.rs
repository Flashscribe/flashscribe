//! Cluster mode: this server as a node of a Flashscribe cluster.
//!
//! The node runs an [`fs_cluster::Store`] (Raft ranges, the directory,
//! placement) on redb files in its cluster directory, ticked every 10 ms.
//! Nodes talk over HTTP on the S3 port:
//!
//! * `POST /flashscribe/cluster/v1/msg`: a batch of envelopes
//!   ([`fs_cluster::wire`]), authenticated with HMAC-SHA256 under the
//!   cluster's transport key (header `x-flashscribe-mac`).
//! * `POST /flashscribe/cluster/v1/join`: a new node presents a join
//!   token; once the token is verified and the node registered, it receives
//!   the transport key and the address book.
//!
//! A storage error stops the process (fail-stop): it restarts from what
//! its disk holds, under a service manager.
//!
//! Status: the object store's metadata is not on the cluster yet (that
//! comes with cross-node data, M6); the admin API exposes the cluster's
//! state, join tokens, and a key-value interface for checking it.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs_cluster::{
    Cmd, Envelope, Op, Out, Read, Reply, Request, Store, StoreConfig, StoreError, Wire, bootstrap,
    initial_ranges, token, wire,
};
use fs_core_io::real::StdDisk;
use fs_meta::cluster_engine::RedbEngine;
use fs_raft::NodeId;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::oneshot;

/// Local client addresses: the owning node in bits 24.., a counter below.
const CLIENT_FLAG: u64 = 1 << 62;
const TICK: Duration = Duration::from_millis(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// How to start cluster mode.
#[derive(Debug, Clone)]
pub struct ClusterOpts {
    /// Where the node's identity and range replicas live.
    pub dir: PathBuf,
    /// Create a new cluster with this node as its only member.
    pub init: bool,
    /// Join an existing cluster with this token...
    pub join: Option<String>,
    /// ...through this member (`https://host:port`).
    pub join_peer: Option<String>,
    /// Where other nodes reach this one.
    pub advertise: String,
    /// This node's failure domain.
    pub rack: String,
    /// Extra CA certificate for node-to-node TLS.
    pub ca_file: Option<String>,
    /// A secret every node is given (`FLASHSCRIBE_CLUSTER_SECRET`): the
    /// cluster's id and secret derive from it, so nodes join without a
    /// token, and the node whose address is the join peer creates the
    /// cluster (Kubernetes StatefulSets).
    pub bootstrap: Option<String>,
}

/// The cluster id and secret a bootstrap secret derives.
fn from_bootstrap(b: &str) -> (String, Vec<u8>) {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(b.as_bytes()).expect("any key length");
    m.update(b"flashscribe-cluster-secret");
    let secret = m.finalize().into_bytes().to_vec();
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(b.as_bytes()).expect("any key length");
    m.update(b"flashscribe-cluster-id");
    let id = hex(&m.finalize().into_bytes()[..6]);
    (id, secret)
}

/// This node's identity, kept in `identity.json`.
#[derive(Debug, Clone)]
struct Identity {
    node: NodeId,
    cluster: String,
    key: Vec<u8>,
    rack: String,
    addr: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

/// The lock older builds held while restarting into a grown layout.
const RESTART_LOCK: &[u8] = b"C/restart";

/// A random 12-hex-digit id (a new deployment's).
pub fn random_id() -> Result<String, String> {
    Ok(hex(&secure_random(6)?))
}

/// Cryptographic randomness.
fn secure_random(n: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut b = vec![0; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(b)
}

fn mac(key: &[u8], body: &[u8]) -> String {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(body);
    hex(&m.finalize().into_bytes())
}

fn transport_key(secret: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("any key length");
    m.update(b"flashscribe-transport-v1");
    m.finalize().into_bytes().to_vec()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn load_identity(path: &Path) -> Result<Option<Identity>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    let get = |k: &str| v[k].as_str().map(str::to_string);
    Ok(Some(Identity {
        node: v["node"].as_u64().ok_or("identity: no node id")?,
        cluster: get("cluster").ok_or("identity: no cluster")?,
        key: get("key")
            .and_then(|k| unhex(&k))
            .ok_or("identity: bad key")?,
        rack: get("rack").unwrap_or_default(),
        addr: get("addr").unwrap_or_default(),
    }))
}

fn save_identity(path: &Path, id: &Identity) -> Result<(), String> {
    let v = json!({
        "node": id.node, "cluster": id.cluster, "key": hex(&id.key),
        "rack": id.rack, "addr": id.addr,
    });
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, v.to_string()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn new_node_id() -> Result<NodeId, String> {
    let b = secure_random(4)?;
    // Replica ids keep the node in the bits above 40, so ids fit 24 bits.
    Ok((u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])) & 0xFF_FFFF).max(1))
}

fn load_peers(path: &Path) -> BTreeMap<NodeId, String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|r| serde_json::from_str::<BTreeMap<String, String>>(&r).ok())
        .map(|m| {
            m.into_iter()
                .filter_map(|(k, v)| Some((k.parse().ok()?, v)))
                .collect()
        })
        .unwrap_or_default()
}

fn save_peers(path: &Path, peers: &BTreeMap<NodeId, String>) {
    let m: BTreeMap<String, &String> = peers.iter().map(|(k, v)| (k.to_string(), v)).collect();
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, serde_json::to_string(&m).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// A running cluster node.
pub struct Cluster {
    /// This cluster itself (for calls that need an `Arc`).
    me: std::sync::OnceLock<std::sync::Weak<Cluster>>,
    id: Identity,
    peers_path: PathBuf,
    store: Mutex<Store<RedbEngine<StdDisk>>>,
    addrs: RwLock<BTreeMap<NodeId, String>>,
    waiting: Mutex<HashMap<(u64, u64), oneshot::Sender<Reply>>>,
    next: AtomicU64,
    agent: ureq::Agent,
}

impl std::fmt::Debug for Cluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cluster")
            .field("node", &self.id.node)
            .field("cluster", &self.id.cluster)
            .finish_non_exhaustive()
    }
}

impl Cluster {
    /// Starts (initializing or joining first, if asked) and spawns the
    /// ticking task.
    pub async fn start(opts: ClusterOpts) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(&opts.dir).map_err(|e| format!("{}: {e}", opts.dir.display()))?;
        let ident_path = opts.dir.join("identity.json");
        let disk = StdDisk::open(opts.dir.join("replicas")).map_err(|e| e.to_string())?;
        let agent = fs_client::agent(opts.ca_file.as_deref())?;
        let mut engine = RedbEngine::open(disk)?;
        // The address book survives restarts: after a full-cluster restart
        // the nodes must reach each other before their directories catch up.
        let peers_path = opts.dir.join("peers.json");
        let mut addrs = load_peers(&peers_path);
        let id = match load_identity(&ident_path)? {
            Some(id) => id,
            None if opts.init => {
                let node = new_node_id()?;
                let (cluster, secret) = match &opts.bootstrap {
                    Some(b) => from_bootstrap(b),
                    None => (hex(&secure_random(6)?), secure_random(32)?),
                };
                addrs.insert(node, opts.advertise.clone());
                let init = initial_ranges(
                    &[(node, opts.rack.clone())],
                    &addrs,
                    &cluster,
                    &secret,
                    3,
                    5,
                );
                bootstrap(
                    &mut engine,
                    node,
                    init.get(&node).cloned().unwrap_or_default(),
                )
                .map_err(|e| e.to_string())?;
                let id = Identity {
                    node,
                    cluster,
                    key: transport_key(&secret),
                    rack: opts.rack.clone(),
                    addr: opts.advertise.clone(),
                };
                save_identity(&ident_path, &id)?;
                eprintln!("cluster: created cluster {} with node {node}", id.cluster);
                id
            }
            None => {
                let token = opts.join.clone().or_else(|| {
                    let (cluster, secret) = from_bootstrap(opts.bootstrap.as_deref()?);
                    let nonce = u64::from_le_bytes(secure_random(8).ok()?.try_into().ok()?);
                    Some(token::issue(&cluster, &secret, now_ms() + 3_600_000, nonce))
                });
                let (Some(token), Some(peer)) = (token, opts.join_peer.clone()) else {
                    return Err(format!(
                        "{} has no cluster identity: use --cluster-init, or --join TOKEN --join-peer URL",
                        opts.dir.display()
                    ));
                };
                let node = new_node_id()?;
                let body = json!({
                    "token": token, "node": node, "rack": opts.rack, "addr": opts.advertise,
                });
                let url = format!("{}/flashscribe/cluster/v1/join", peer.trim_end_matches('/'));
                let a = agent.clone();
                let resp: Value = tokio::task::spawn_blocking(move || {
                    // The peer may not be up yet (nodes started together):
                    // retry unreachable and starting peers for ten minutes.
                    let deadline = std::time::Instant::now() + Duration::from_secs(600);
                    let r = loop {
                        match a
                            .post(&url)
                            .set("content-type", "application/json")
                            .send_string(&body.to_string())
                        {
                            Ok(r) => break r,
                            Err(ureq::Error::Status(code, r))
                                if code < 500 || std::time::Instant::now() > deadline =>
                            {
                                return Err(r.into_string().unwrap_or_else(|e| e.to_string()));
                            }
                            Err(e) if std::time::Instant::now() > deadline => {
                                return Err(e.to_string());
                            }
                            Err(e) => {
                                eprintln!("cluster: waiting for {url}: {e}");
                                std::thread::sleep(Duration::from_secs(2));
                            }
                        }
                    };
                    let text = r.into_string().map_err(|e| e.to_string())?;
                    serde_json::from_str::<Value>(&text).map_err(|e| e.to_string())
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("join through {peer}: {e}"))?;
                let key = resp["key"]
                    .as_str()
                    .and_then(unhex)
                    .ok_or("join: no transport key in the answer")?;
                if let Some(m) = resp["addrs"].as_object() {
                    for (k, v) in m {
                        if let (Ok(n), Some(a)) = (k.parse::<NodeId>(), v.as_str()) {
                            addrs.insert(n, a.to_string());
                        }
                    }
                }
                let id = Identity {
                    node,
                    cluster: resp["cluster"].as_str().unwrap_or_default().to_string(),
                    key,
                    rack: opts.rack.clone(),
                    addr: opts.advertise.clone(),
                };
                save_identity(&ident_path, &id)?;
                eprintln!("cluster: joined cluster {} as node {node}", id.cluster);
                id
            }
        };
        addrs.insert(id.node, id.addr.clone());
        save_peers(&peers_path, &addrs);
        let mut cfg = StoreConfig::new(id.node, &id.rack);
        cfg.peers = addrs.keys().copied().collect();
        // Range sizes for object metadata (the simulator's defaults are
        // tiny on purpose).
        let knob = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(default)
        };
        // Voters per object-metadata range: 5 (two nodes may fail at once)
        // once the cluster has 5 nodes, 3 below that (the planner caps it
        // at the node count and keeps it odd).
        cfg.replicas = knob("FLASHSCRIBE_CLUSTER_REPLICAS", 5).max(1);
        // Range state kept in memory; idle ranges beyond it are dropped from
        // memory (their state is their on-disk snapshot) and reloaded on
        // use, so a node's memory does not grow with its metadata.
        // Raft timing on real machines (the simulator's defaults are much
        // faster): heartbeats every 50 ms, elections after 0.5 to 1 s of
        // silence (etcd uses 100 ms and 1 s). With 100 to 200 ms, a restart
        // that has hundreds of ranges elect at once on a busy machine
        // delivered votes and heartbeat answers too late: leaders failed
        // their quorum checks, candidates timed out, and a range could stay
        // leaderless for good (an election storm).
        let ticks_of = |ms: u64| (ms / TICK.as_millis() as u64).max(1);
        cfg.raft_heartbeat_ticks =
            ticks_of(knob("FLASHSCRIBE_CLUSTER_HEARTBEAT_MS", 50) as u64) as u32;
        cfg.election_ticks = ticks_of(knob("FLASHSCRIBE_CLUSTER_ELECTION_MS", 500) as u64)
            .max(4 * cfg.raft_heartbeat_ticks as u64) as u32;
        cfg.cache_bytes = knob("FLASHSCRIBE_CLUSTER_CACHE_MB", 256) << 20;
        // An idle range stops ticking and heartbeating after a second (its
        // followers watch the leader's node instead), so a node's CPU and
        // network do not grow with the ranges it holds.
        cfg.quiesce_ticks = 1000 / TICK.as_millis() as u64;
        // 1,024 keys: a range's state (and each snapshot of it) stays around
        // a megabyte or two; with 4,096, snapshots of 6 MiB ranges kept
        // nodes at twice the memory (scripts/bench/metadata-memory.sh),
        // and more, smaller replicas cost little.
        cfg.split_keys = knob("FLASHSCRIBE_CLUSTER_SPLIT_KEYS", 1024);
        cfg.merge_keys = knob("FLASHSCRIBE_CLUSTER_MERGE_KEYS", 128).min(cfg.split_keys / 2);
        // A node unheard of for this long counts as dead and its replicas
        // move elsewhere: long enough to ride out a crash-restart or a
        // network blip, short enough that a second failure soon after finds
        // the first one's ranges repaired. A planned restart (an upgrade)
        // is announced and waited for longer: see `announce_restart`.
        let tick_ms = TICK.as_millis() as u64;
        cfg.dead_ticks = (knob("FLASHSCRIBE_CLUSTER_DEAD_SECS", 10) as u64).max(1) * 1000 / tick_ms;
        cfg.gone_ticks = cfg.gone_ticks.max(cfg.dead_ticks * 2);
        cfg.seed = u64::from_le_bytes(
            secure_random(8)?
                .try_into()
                .map_err(|_| "random".to_string())?,
        );
        let store = Store::new(cfg, engine).map_err(|e| e.to_string())?;
        let c = Arc::new(Self {
            me: std::sync::OnceLock::new(),
            id,
            peers_path,
            store: Mutex::new(store),
            addrs: RwLock::new(addrs),
            waiting: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            agent,
        });
        let _ = c.me.set(Arc::downgrade(&c));
        let me = c.clone();
        // FLASHSCRIBE_CLUSTER_TRACE=on: range events (merges, splits,
        // planner moves, replica lifecycle) to the log, for debugging.
        let trace = std::env::var("FLASHSCRIBE_CLUSTER_TRACE").is_ok_and(|v| v == "on");
        c.store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .trace_events(trace);
        tokio::spawn(async move {
            let mut every = tokio::time::interval(TICK);
            // A late tick must not be followed by a burst of catch-up ticks:
            // timeouts are counted in ticks, and a burst with no messages
            // handled in between expires election timeouts and quorum checks
            // in a few milliseconds (an election storm after a restart with
            // hundreds of ranges). Missed ticks are skipped: under load, Raft
            // time runs slower, never faster, than the messages.
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                every.tick().await;
                let r = {
                    let mut st = me.store.lock().unwrap_or_else(|e| e.into_inner());
                    let t0 = std::time::Instant::now();
                    let r = st.tick(now_ms());
                    let took = t0.elapsed();
                    if trace && took > Duration::from_millis(50) {
                        eprintln!("cluster trace {}: slow tick: {took:?}", now_ms());
                    }
                    if let Some(d) = st.directory() {
                        let mut a = me.addrs.write().unwrap_or_else(|e| e.into_inner());
                        let mut changed = false;
                        for (n, addr) in &d.addrs {
                            if a.get(n) != Some(addr) {
                                a.insert(*n, addr.clone());
                                changed = true;
                            }
                        }
                        if changed {
                            save_peers(&me.peers_path, &a);
                        }
                    }
                    if trace {
                        for (range, e) in st.take_events() {
                            eprintln!("cluster trace {}: range {range:x}: {e}", now_ms());
                        }
                    }
                    r.map(|()| st.take_output())
                };
                match r {
                    Ok(out) => me.route(out),
                    Err(e) => me.stop(&e),
                }
            }
        });
        // Merges and quiet ranges wait for every node's feature level; held
        // back until known.
        {
            let mut st = c.store.lock().unwrap_or_else(|e| e.into_inner());
            st.set_merges_allowed(false);
            st.set_quiesce_allowed(false);
        }
        c.gate_features();
        c.watch_cache();
        // A join token in the cluster directory (like k3s's node-token), so
        // other nodes can join before this node serves S3: refreshed daily,
        // valid for a week, readable by the server's user only.
        {
            let (me, path) = (c.clone(), opts.dir.join("join-token"));
            tokio::spawn(async move {
                loop {
                    match me.issue_token(7 * 86_400) {
                        Ok(t) => {
                            let tmp = path.with_extension("tmp");
                            if std::fs::write(&tmp, format!("{t}\n")).is_ok() {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    let _ = std::fs::set_permissions(
                                        &tmp,
                                        std::fs::Permissions::from_mode(0o600),
                                    );
                                }
                                let _ = std::fs::rename(&tmp, &path);
                            }
                            tokio::time::sleep(Duration::from_secs(86_400)).await;
                        }
                        // No directory copy yet (just joined): try again soon.
                        Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                    }
                }
            });
        }
        Ok(c)
    }

    /// Fail-stop: storage failed (or worse); restart from disk.
    fn stop(&self, e: &StoreError) -> ! {
        eprintln!("cluster: stopping: {e}");
        std::process::exit(70);
    }

    fn local_client(&self, addr: u64) -> bool {
        addr & CLIENT_FLAG != 0 && (addr >> 24) & 0xFF_FFFF == self.id.node
    }

    /// Delivers a store's output: answers to local requests here, the rest
    /// to their nodes (one HTTP request per destination).
    /// Tells the other nodes this node is restarting (an upgrade or a
    /// rollback): they keep its replicas in place for up to
    /// `FLASHSCRIBE_CLUSTER_RESTART_GRACE_SECS` (default 120). One envelope
    /// per batch, as a node of an older version cannot decode it.
    pub fn announce_restart(&self) {
        let secs: u64 = std::env::var("FLASHSCRIBE_CLUSTER_RESTART_GRACE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(120);
        let ticks = secs * 1000 / TICK.as_millis() as u64;
        let envs = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .leaving(ticks);
        for env in envs {
            self.route(vec![env]);
        }
    }

    fn route(&self, out: Vec<Envelope>) {
        let mut by_node: BTreeMap<NodeId, Vec<Envelope>> = BTreeMap::new();
        for env in out {
            if env.to & CLIENT_FLAG != 0 {
                if self.local_client(env.to) {
                    if let Wire::Response(r) = env.body
                        && let Some(tx) = self
                            .waiting
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&(r.client, r.op_id))
                    {
                        let _ = tx.send(r.reply);
                    }
                    continue;
                }
                let owner = (env.to >> 24) & 0xFF_FFFF;
                by_node.entry(owner).or_default().push(env);
            } else {
                by_node.entry(env.to).or_default().push(env);
            }
        }
        for (node, envs) in by_node {
            if node == self.id.node {
                // Our own requests answered by us arrive above; anything
                // else addressed here is fed straight back in.
                let out = {
                    let mut st = self.store.lock().unwrap_or_else(|e| e.into_inner());
                    let mut r = Ok(());
                    for env in envs {
                        r = r.and(st.receive(env));
                    }
                    r.map(|()| st.take_output())
                };
                match out {
                    Ok(out) => self.route(out),
                    Err(e) => self.stop(&e),
                }
                continue;
            }
            let Some(addr) = self
                .addrs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&node)
                .cloned()
            else {
                continue; // unknown yet: Raft and clients retry
            };
            let body = wire::encode_batch(&envs);
            let sig = mac(&self.id.key, &body);
            let agent = self.agent.clone();
            let from = self.id.node.to_string();
            tokio::task::spawn_blocking(move || {
                let url = format!("{}/flashscribe/cluster/v1/msg", addr.trim_end_matches('/'));
                let _ = agent
                    .post(&url)
                    .set("x-flashscribe-mac", &sig)
                    .set("x-flashscribe-node", &from)
                    .timeout(Duration::from_secs(5))
                    .send_bytes(&body);
            });
        }
    }

    /// This node's id.
    pub fn node_id(&self) -> NodeId {
        self.id.node
    }

    /// The key node-to-node requests are authenticated with.
    pub fn transport_key(&self) -> &[u8] {
        &self.id.key
    }

    /// Where `node` listens, if known.
    pub fn addr_of(&self, node: NodeId) -> Option<String> {
        if node == self.id.node {
            return Some(self.id.addr.clone());
        }
        self.addrs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node)
            .cloned()
    }

    /// An HTTP agent for other nodes (trusting the cluster CA, if any).
    pub fn agent(&self) -> ureq::Agent {
        self.agent.clone()
    }

    /// Handles `POST /flashscribe/cluster/v1/msg`.
    pub fn receive(&self, body: &[u8], sig: Option<&str>) -> Result<(), (u16, String)> {
        let want = mac(&self.id.key, body);
        let ok = sig.is_some_and(|s| {
            s.len() == want.len()
                && s.bytes()
                    .zip(want.bytes())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
        });
        if !ok {
            return Err((403, "bad cluster signature".into()));
        }
        let envs = wire::decode_batch(body).map_err(|e| (400, e))?;
        let mut local = Vec::new();
        let mut rest = Vec::new();
        for env in envs {
            if env.to & CLIENT_FLAG != 0 {
                local.push(env);
            } else {
                rest.push(env);
            }
        }
        self.route(local);
        let out = {
            let mut st = self.store.lock().unwrap_or_else(|e| e.into_inner());
            let mut r = Ok(());
            for env in rest {
                if env.to == self.id.node {
                    r = r.and(st.receive(env));
                }
            }
            r.map(|()| st.take_output())
        };
        match out {
            Ok(out) => {
                self.route(out);
                Ok(())
            }
            Err(e) => self.stop(&e),
        }
    }

    /// Runs an operation through the cluster, following redirects to the
    /// right range's leader; a write runs exactly once (its session).
    pub async fn request(&self, op: Op) -> Result<Out, String> {
        // Two different things: `reply_to` routes the answer back to this
        // node; `client` names the exactly-once session. Session ids must
        // never repeat, not even across restarts (a reused id makes a new
        // write look like a duplicate of an old one and be skipped), so it
        // is random; the routing counter may wrap.
        let n = self.next.fetch_add(1, Ordering::Relaxed) & 0xFF_FFFF;
        let reply_to = CLIENT_FLAG | self.id.node << 24 | n;
        let client = secure_random(8)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or("no randomness")?;
        let mut target = self.id.node;
        // A time budget, not a count: right after a split or a failover a
        // range has no leader for up to an election timeout or two.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut attempt = 0u32;
        let mut last = String::from("nothing");
        while tokio::time::Instant::now() < deadline {
            attempt += 1;
            let op_id = 1;
            let (tx, rx) = oneshot::channel();
            self.waiting
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((client, op_id), tx);
            let env = Envelope {
                from: reply_to,
                to: target,
                body: Wire::Request(Request {
                    client,
                    op_id,
                    op: op.clone(),
                }),
            };
            self.route(vec![env]);
            let reply = tokio::time::timeout(REQUEST_TIMEOUT, rx).await;
            self.waiting
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(client, op_id));
            let backoff = Duration::from_millis(10 * u64::from(attempt.min(20)));
            last = match &reply {
                Ok(Ok(Reply::NotLeader { range, leader, .. })) => {
                    format!("node {target}: range {range:x} led by {leader:?}")
                }
                Ok(Ok(Reply::Route(Some(e)))) => format!(
                    "node {target}: route to range {:x} (leader {:?})",
                    e.desc.id, e.leader
                ),
                Ok(Ok(Reply::Route(None))) => format!("node {target}: no route"),
                Ok(Ok(Reply::Retry(m))) => format!("node {target}: retry ({m})"),
                Ok(Ok(_)) => last,
                Ok(Err(_)) | Err(_) => format!("node {target}: no answer"),
            };
            match reply {
                Ok(Ok(Reply::Ok(out))) => return Ok(out),
                Ok(Ok(Reply::Refused(m))) => return Err(m),
                Ok(Ok(Reply::NotLeader { leader, voters, .. })) => {
                    // A node naming itself is no lead (a stale view).
                    let leader = leader.filter(|l| *l != target);
                    if leader.is_none() || attempt > 8 {
                        tokio::time::sleep(backoff).await; // an election is under way
                    }
                    let any = voters.iter().nth(attempt as usize % voters.len().max(1));
                    target = leader.or(any.copied()).unwrap_or(self.id.node);
                }
                Ok(Ok(Reply::Route(Some(e)))) => {
                    let leader = e.leader.filter(|l| *l != target);
                    // Redirects that go nowhere (a stale directory copy) must
                    // not spin.
                    if leader.is_none() || attempt > 8 {
                        tokio::time::sleep(backoff).await;
                    }
                    let any = e
                        .voters
                        .iter()
                        .nth(attempt as usize % e.voters.len().max(1));
                    target = leader.or(any.copied()).unwrap_or(self.id.node);
                }
                Ok(Ok(Reply::Route(None) | Reply::Retry(_))) | Ok(Err(_)) | Err(_) => {
                    tokio::time::sleep(backoff).await;
                    // Every other attempt, ask another node: this node's view
                    // may be the stale one.
                    target = if attempt.is_multiple_of(2) {
                        let peers: Vec<u64> = self
                            .addrs
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .keys()
                            .copied()
                            .filter(|n| *n != self.id.node)
                            .collect();
                        peers
                            .get((attempt as usize / 2) % peers.len().max(1))
                            .copied()
                            .unwrap_or(self.id.node)
                    } else {
                        self.id.node
                    };
                }
            }
        }
        Err(format!(
            "the cluster did not answer (no quorum?) after {attempt} attempts; last: {last}"
        ))
    }

    /// Handles `POST /flashscribe/cluster/v1/join` (authenticated by the
    /// token inside).
    pub async fn join(&self, req: &Value) -> Result<Value, String> {
        let node = req["node"].as_u64().ok_or("no node id")?;
        if node == 0 || node > 0xFF_FFFF {
            return Err("node ids are 1 to 2^24-1".into());
        }
        let op = Op::Join {
            token: req["token"].as_str().unwrap_or_default().to_string(),
            node,
            rack: req["rack"].as_str().unwrap_or("default").to_string(),
            addr: req["addr"].as_str().unwrap_or_default().to_string(),
            now_ms: now_ms(),
        };
        match self.request(op).await? {
            Out::Swapped(_) => {
                let addrs: serde_json::Map<String, Value> = self
                    .addrs
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .map(|(n, a)| (n.to_string(), json!(a)))
                    .collect();
                Ok(json!({"cluster": self.id.cluster, "key": hex(&self.id.key), "addrs": addrs}))
            }
            other => Err(format!("unexpected answer {other:?}")),
        }
    }

    fn status(&self) -> Value {
        let st = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let dir = st.directory().cloned().unwrap_or_default();
        let (resident, evicted) = st.memory();
        let loads = st.loads();
        let quiet = st.quiet_ranges();
        let local: Vec<Value> = st
            .replica_states()
            .iter()
            .map(|(r, s, applied, init)| {
                json!({
                    "range": r.to_string(), "role": format!("{:?}", s.role), "term": s.term,
                    "applied": applied, "initialized": init,
                })
            })
            .collect();
        let ranges: Vec<Value> = dir
            .ranges
            .values()
            .map(|e| {
                json!({
                    "range": e.desc.id.to_string(),
                    "start": String::from_utf8_lossy(&e.desc.start),
                    "end": e.desc.end.as_ref().map(|x| String::from_utf8_lossy(x).into_owned()),
                    "voters": e.voters, "learners": e.learners, "leader": e.leader,
                })
            })
            .collect();
        let nodes: Vec<Value> = dir
            .nodes
            .iter()
            .map(|(n, rack)| json!({"node": n, "rack": rack, "addr": dir.addrs.get(n)}))
            .collect();
        json!({
            "cluster": self.id.cluster, "node": self.id.node,
            "nodes": nodes, "ranges": ranges, "localReplicas": local,
            "memory": {"residentBytes": resident, "evictedReplicas": evicted, "loads": loads},
            "quietReplicas": quiet.0 + quiet.1,
        })
    }

    fn issue_token(&self, ttl_secs: u64) -> Result<String, String> {
        let st = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let dir = st
            .directory()
            .ok_or("this node has no copy of the directory yet")?;
        let nonce = u64::from_le_bytes(
            secure_random(8)?
                .try_into()
                .map_err(|_| "random".to_string())?,
        );
        Ok(token::issue(
            &dir.cluster,
            &dir.secret,
            now_ms() + ttl_secs * 1000,
            nonce,
        ))
    }

    async fn kv_list(&self, prefix: &str) -> Result<Value, String> {
        let mut from = prefix.as_bytes().to_vec();
        let mut rows = Vec::new();
        loop {
            let out = self
                .request(Op::Read(Read::Scan {
                    start: from.clone(),
                    end: None,
                    limit: 1000,
                }))
                .await?;
            let Out::Rows(page, next) = out else {
                return Err(format!("unexpected answer {out:?}"));
            };
            let done = page.iter().any(|(k, _)| !k.starts_with(prefix.as_bytes()));
            for (k, v) in page {
                if k.starts_with(prefix.as_bytes()) {
                    rows.push(json!({
                        "key": String::from_utf8_lossy(&k),
                        "value": String::from_utf8_lossy(&v),
                    }));
                }
            }
            match next {
                Some(n) if !done => from = n,
                _ => break,
            }
        }
        Ok(json!({ "items": rows }))
    }
}

impl fs_s3::ClusterAdmin for Cluster {
    fn call(
        &self,
        op: String,
        args: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, String>> + Send + '_>>
    {
        Box::pin(async move {
            let arg = |k: &str| args[k].as_str().map(str::to_string);
            match op.as_str() {
                "status" => Ok(self.status()),
                "pool/add" => {
                    let me = self
                        .me
                        .get()
                        .and_then(std::sync::Weak::upgrade)
                        .ok_or("cluster is shutting down")?;
                    let l = tokio::task::spawn_blocking(move || crate::storage::add_pool(&me))
                        .await
                        .map_err(|e| e.to_string())??;
                    Ok(json!({
                        "pools": l.topology().len(),
                        "drives": l.drives.len(),
                        "note": "the running nodes add it to their store within seconds, without a restart (see `fsc admin pool list`)",
                    }))
                }
                "token" => {
                    let ttl = arg("ttl").and_then(|t| t.parse().ok()).unwrap_or(86_400);
                    Ok(json!({ "token": self.issue_token(ttl)? }))
                }
                "kv/put" => {
                    let (Some(key), Some(value)) = (arg("key"), arg("value")) else {
                        return Err("key and value needed".into());
                    };
                    self.request(Op::Write(Cmd::Put {
                        key: key.into_bytes(),
                        value: value.into_bytes(),
                    }))
                    .await?;
                    Ok(json!({"ok": true}))
                }
                "kv/get" => {
                    let key = arg("key").ok_or("key needed")?;
                    match self
                        .request(Op::Read(Read::Get {
                            key: key.into_bytes(),
                        }))
                        .await?
                    {
                        Out::Value(v) => Ok(json!({
                            "value": v.map(|v| String::from_utf8_lossy(&v).into_owned()),
                        })),
                        other => Err(format!("unexpected answer {other:?}")),
                    }
                }
                "kv/list" => self.kv_list(&arg("prefix").unwrap_or_default()).await,
                other => Err(format!("unknown cluster operation {other}")),
            }
        })
    }
}

/// The cluster's ranges as the ordered key-value store object metadata
/// lives on (M6). Calls block the calling thread on the async client
/// (inside `block_in_place`, so the runtime keeps running other tasks).
#[derive(Debug, Clone)]
pub struct ClusterKv {
    cluster: Arc<Cluster>,
    rt: tokio::runtime::Handle,
}

impl ClusterKv {
    /// A store over `cluster`, driven on the current runtime.
    pub fn new(cluster: Arc<Cluster>) -> Self {
        Self {
            cluster,
            rt: tokio::runtime::Handle::current(),
        }
    }

    fn run(&self, op: Op) -> Result<Out, String> {
        let c = self.cluster.clone();
        let rt = self.rt.clone();
        tokio::task::block_in_place(move || rt.block_on(async move { c.request(op).await }))
    }
}

impl fs_meta::kvmeta::Kv for ClusterKv {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        match self.run(Op::Read(Read::Get { key: key.to_vec() }))? {
            Out::Value(v) => Ok(v),
            o => Err(format!("unexpected answer {o:?}")),
        }
    }

    fn cas(&self, key: &[u8], expect: Option<&[u8]>, value: Option<&[u8]>) -> Result<bool, String> {
        match self.run(Op::Write(Cmd::Cas {
            key: key.to_vec(),
            expect: expect.map(<[u8]>::to_vec),
            value: value.map(<[u8]>::to_vec),
        }))? {
            Out::Swapped(s) => Ok(s),
            o => Err(format!("unexpected answer {o:?}")),
        }
    }

    fn put(&self, key: &[u8], value: Option<&[u8]>) -> Result<(), String> {
        let cmd = match value {
            Some(v) => Cmd::Put {
                key: key.to_vec(),
                value: v.to_vec(),
            },
            None => Cmd::Delete { key: key.to_vec() },
        };
        match self.run(Op::Write(cmd))? {
            Out::Done => Ok(()),
            o => Err(format!("unexpected answer {o:?}")),
        }
    }

    fn scan(
        &self,
        start: &[u8],
        end: &[u8],
        limit: usize,
    ) -> Result<fs_meta::kvmeta::Rows, String> {
        let mut rows = Vec::new();
        let mut from = start.to_vec();
        // A scan answers within one range; continue into the next ones.
        while rows.len() < limit && from.as_slice() < end {
            let out = self.run(Op::Read(Read::Scan {
                start: from.clone(),
                end: Some(end.to_vec()),
                limit: limit - rows.len(),
            }))?;
            let Out::Rows(page, next) = out else {
                return Err(format!("unexpected answer {out:?}"));
            };
            rows.extend(page.into_iter().filter(|(k, _)| k.as_slice() < end));
            match next {
                Some(n) if n > from => from = n,
                _ => break,
            }
        }
        rows.truncate(limit);
        Ok(rows)
    }
}

/// What this binary can apply in the cluster's logs: 1 = M5 commands,
/// 2 = range merges (freeze/absorb, snapshot format 2), 3 = quiet ranges
/// (`Wire::Quiesce`). Raise it with every new command or format; a feature
/// is used only once every node supports it.
pub const FEATURE_LEVEL: u64 = 3;

impl Cluster {
    /// Records this node's feature level and keeps range merges held back
    /// until every node of the cluster has recorded a level that supports
    /// them (a rolling upgrade from a version without merges).
    pub fn gate_features(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            let key = |n: NodeId| format!("F/{n:016x}").into_bytes();
            let mut was = None;
            loop {
                let _ = me
                    .request(Op::Write(Cmd::Put {
                        key: key(me.id.node),
                        value: FEATURE_LEVEL.to_string().into_bytes(),
                    }))
                    .await;
                let nodes: Vec<NodeId> = {
                    let st = me.store.lock().unwrap_or_else(|e| e.into_inner());
                    st.directory()
                        .map(|d| d.nodes.keys().copied().collect())
                        .unwrap_or_default()
                };
                // Operators can turn merges off (FLASHSCRIBE_CLUSTER_MERGES=off).
                let off = std::env::var("FLASHSCRIBE_CLUSTER_MERGES").is_ok_and(|v| {
                    matches!(v.to_ascii_lowercase().as_str(), "off" | "0" | "false")
                });
                // The lowest level any node of the cluster records.
                let mut min = if nodes.is_empty() { 0 } else { u64::MAX };
                for n in nodes {
                    let level = match me.request(Op::Read(Read::Get { key: key(n) })).await {
                        Ok(Out::Value(Some(v))) => {
                            String::from_utf8_lossy(&v).parse::<u64>().unwrap_or(0)
                        }
                        _ => 0,
                    };
                    min = min.min(level);
                }
                let all = min >= 2 && !off;
                let quiet_off = std::env::var("FLASHSCRIBE_CLUSTER_QUIESCE").is_ok_and(|v| {
                    matches!(v.to_ascii_lowercase().as_str(), "off" | "0" | "false")
                });
                {
                    let mut st = me.store.lock().unwrap_or_else(|e| e.into_inner());
                    st.set_merges_allowed(all);
                    st.set_quiesce_allowed(min >= 3 && !quiet_off);
                }
                if was != Some(all) {
                    if !all {
                        eprintln!("cluster: range merges held back until every node supports them");
                    }
                    was = Some(all);
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }

    /// Warns when range states keep being loaded back from disk: the
    /// memory budget (`FLASHSCRIBE_CLUSTER_CACHE_MB`) is smaller than the
    /// ranges in use, and every use of an evicted range decodes it again.
    pub fn watch_cache(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            let mut last = None;
            let mut warned: Option<tokio::time::Instant> = None;
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let loads = me.store.lock().unwrap_or_else(|e| e.into_inner()).loads();
                if let Some(prev) = last
                    && loads.saturating_sub(prev) > 600
                    && warned.is_none_or(|t: tokio::time::Instant| {
                        t.elapsed() > Duration::from_secs(600)
                    })
                {
                    eprintln!(
                        "WARNING: {} metadata ranges loaded back from disk in the last minute: the metadata cache is smaller than the ranges in use; raise FLASHSCRIBE_CLUSTER_CACHE_MB",
                        loads - prev
                    );
                    warned = Some(tokio::time::Instant::now());
                }
                last = Some(loads);
            }
        });
    }

    /// Releases the restart lock if this node holds it: older builds took
    /// it to restart into a new layout, one node at a time.
    pub async fn release_restart_lock(&self) {
        let _ = self
            .request(Op::Write(Cmd::Unlock {
                name: RESTART_LOCK.to_vec(),
                owner: self.id.node,
            }))
            .await;
    }

    /// Holds (and keeps renewing) the cluster-wide coordinator lease; the
    /// flag is true while this node holds it. Background jobs that must run
    /// on one node at a time (healing, GC, lifecycle, event delivery, usage
    /// scans) check it.
    pub fn coordinator(self: &Arc<Self>) -> Arc<std::sync::atomic::AtomicBool> {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (me, f) = (self.clone(), flag.clone());
        tokio::spawn(async move {
            let mut was = false;
            loop {
                let r = me
                    .request(Op::Write(Cmd::Lock {
                        name: b"C/coordinator".to_vec(),
                        owner: me.id.node,
                        ttl: 15_000,
                        now: 0,
                    }))
                    .await;
                let held = matches!(r, Ok(Out::Lock { granted: true, .. }));
                f.store(held, Ordering::SeqCst);
                if held != was {
                    eprintln!(
                        "cluster: {} the background-job coordinator",
                        if held { "now" } else { "no longer" }
                    );
                    was = held;
                }
                tokio::time::sleep(Duration::from_secs(4)).await;
            }
        });
        flag
    }
}
