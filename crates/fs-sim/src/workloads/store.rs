//! Crash, fault, drive-failure and concurrency workload for the object store.
//!
//! A simulated machine has `drives` drives on one power supply. Each seed runs
//! several epochs:
//!
//! 1. **Between epochs** drives may die (and stay dead) or be replaced by
//!    empty ones, within a budget: at most `m` drives *degraded* at any time,
//!    where degraded means dead, replaced-but-not-yet-healed, or taken offline
//!    by an fsync error and not yet healed. At most one metadata drive is
//!    ever dead at once.
//! 2. The store is **opened** (recovering metadata replicas, GC and orphans)
//!    and sometimes **healed** (quick or deep). A heal that finds every drive
//!    online and nothing unrecoverable clears the degraded set.
//! 3. The recovered state is **checked** against the model.
//! 4. Client tasks and a racing writer/reader pair run concurrently under the
//!    seeded [`Executor`] until a scheduled power loss (which may also hit
//!    during recovery).
//!
//! Invariants:
//! * **Durability under drive loss**: with at most `m` drives degraded, every
//!   key reads back as its last acknowledged state, or the state of an
//!   operation in flight at the power loss. Reads must succeed.
//! * **Integrity**: content always matches its recorded size and checksums;
//!   under bit rot, a value read is always one that was written.
//! * **Read-your-writes** and **snapshot reads** (a racing reader only sees
//!   complete versions) while running.
//! * **Listing** after recovery equals the model.
//! * **Versions**: the bucket is unversioned, versioning-enabled or suspended
//!   (by seed). After recovery every acknowledged version (and delete marker)
//!   is listed, in commit order, with its content; removed versions are gone;
//!   anything else listed was in flight.
//! * **No orphans**: after recovery, every shard file on an online drive
//!   belongs to a referenced part. After a clean heal, every online drive
//!   holds every referenced part.
//! * Recovery on healthy hardware never fails.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use fs_core_io::{Disk, EntropyExt};
use fs_store::{
    ChunkedBody, Deleted, ListEntry, ListQuery, ObjectStore, PutOptions, StoreConfig, StoreError,
    VersionEntry, VersionQuery, Versioning, null_to_empty,
};

use crate::clock::SimClock;
use crate::disk::{DiskStats, FaultConfig, SimDisk};
use crate::exec::{Executor, YieldingDisk};
use crate::rng::SimRng;

const BUCKET: &str = "sim-bucket";

/// Event trace for debugging a seed: `FS_SIM_TRACE=1 fs-sim store --seed N`.
macro_rules! trace {
    ($($arg:tt)*) => {
        if std::env::var_os("FS_SIM_TRACE").is_some() {
            eprintln!($($arg)*);
        }
    };
}
const HOT: &str = "hot";
const META_DRIVES: usize = 3;

/// Workload parameters.
#[derive(Debug, Clone)]
pub struct StoreOptions {
    /// Crash/recover cycles per seed (plus one final clean recovery).
    pub epochs: u32,
    /// Concurrent client tasks (each owns its keys).
    pub clients: u32,
    /// Operations per client per epoch.
    pub ops: u32,
    /// Keys per client.
    pub keys: u32,
    /// Drives in the erasure set.
    pub drives: usize,
    /// Kill and replace drives between epochs.
    pub drive_failures: bool,
    /// Bit rot on durable data (switches durability to integrity-only checks).
    pub bitrot: bool,
    /// Use this fault mix instead of a per-seed swarm mix.
    pub faults: Option<FaultConfig>,
    /// Allow the scheduled crash to hit while the store is recovering.
    pub crash_during_recovery: bool,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            epochs: 5,
            clients: 3,
            ops: 10,
            keys: 4,
            drives: 4,
            drive_failures: true,
            bitrot: false,
            faults: None,
            crash_during_recovery: true,
        }
    }
}

/// What one seed did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreOutcome {
    /// Acknowledged PUTs.
    pub puts_acked: u64,
    /// Acknowledged DELETEs.
    pub deletes_acked: u64,
    /// Operations that failed or were cut off by a crash.
    pub in_flight: u64,
    /// Reads checked against the model (including racing reads).
    pub reads_checked: u64,
    /// Successful recoveries checked.
    pub recoveries: u64,
    /// Orphan shard files removed by recovery.
    pub orphans_removed: u64,
    /// Drives killed.
    pub drives_killed: u64,
    /// Drives replaced with empty ones.
    pub drives_replaced: u64,
    /// Shards rebuilt by healing.
    pub shards_healed: u64,
    /// Metadata replicas rebuilt.
    pub meta_rebuilt: u64,
    /// Bit-rot runs that ended because the store detected corruption and refused to open.
    pub refused_corrupt: u64,
    /// Scheduler steps (interleaving points).
    pub steps: u64,
    /// Disk counters, summed over drives.
    pub disk: DiskStats,
    /// Fingerprint of all disk operations.
    pub trace_hash: u64,
}

type State = Option<Vec<u8>>;

#[derive(Debug, Default)]
struct KeyModel {
    acked: State,
    in_flight: Vec<State>,
    history: Vec<Vec<u8>>,
    /// Acknowledged versions, oldest first: `(version id, content)`, `None`
    /// for a delete marker. (Unversioned keys have at most the null version.)
    versions: Vec<(String, State)>,
    /// Versions whose removal was in flight (may or may not be gone).
    maybe_removed: Vec<String>,
}

impl KeyModel {
    fn current(&self) -> State {
        self.versions.last().and_then(|(_, s)| s.clone())
    }

    fn apply_put(&mut self, version_id: &str, value: Vec<u8>) {
        if version_id.is_empty() {
            self.versions.retain(|(v, _)| !v.is_empty());
        }
        self.versions.push((version_id.to_string(), Some(value)));
        self.acked = self.current();
    }

    fn apply_delete(&mut self, d: &Deleted) {
        match &d.version_id {
            None => self.versions.retain(|(v, _)| !v.is_empty()),
            Some(label) => {
                let vid = null_to_empty(label);
                if vid.is_empty() {
                    self.versions.retain(|(v, _)| !v.is_empty());
                }
                self.versions.push((vid.to_string(), None));
            }
        }
        self.acked = self.current();
    }

    fn apply_remove(&mut self, version_id: &str) {
        self.versions.retain(|(v, _)| v != version_id);
        self.acked = self.current();
    }
}

type Model = BTreeMap<String, KeyModel>;
type Store = ObjectStore<YieldingDisk<SimDisk>>;

/// Sentinel: a bit-rot run stopped because corruption was detected (a pass).
const REFUSED: &str = "refused: corruption detected";

fn short(s: &State) -> String {
    match s {
        None => "<absent>".into(),
        Some(v) => format!("{} bytes (crc32c {:08x})", v.len(), crc32c::crc32c(v)),
    }
}

fn detected_corruption(e: &StoreError) -> bool {
    match e {
        StoreError::Corrupt(_) | StoreError::Meta(fs_store::MetaError::Corrupt(_)) => true,
        StoreError::Meta(fs_store::MetaError::Storage(m)) => m.contains("orrupt"),
        _ => false,
    }
}

async fn read_full(store: &Store, key: &str) -> Result<State, StoreError> {
    read_version(store, key, None).await
}

async fn read_version(
    store: &Store,
    key: &str,
    version: Option<&str>,
) -> Result<State, StoreError> {
    match store.open_version(BUCKET, key, version).await {
        Ok(r) => {
            let (size, crc) = (r.record.size, r.record.crc32c);
            let data = r.stream(0, size, 0).read_to_end().await?;
            if data.len() as u64 != size || crc32c::crc32c(&data) != crc {
                return Err(StoreError::Corrupt(
                    "record size/crc disagree with content".into(),
                ));
            }
            Ok(Some(data))
        }
        Err(StoreError::NoSuchKey | StoreError::DeleteMarker { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

struct Machine {
    drives: Vec<SimDisk>,
    power: Arc<AtomicBool>,
    faults: FaultConfig,
    rng: SimRng,
    dead: BTreeSet<usize>,
    degraded: BTreeSet<usize>,
    /// Replaced metadata drives whose replica has not been rebuilt yet
    /// (a successful open rebuilds them).
    meta_blank: BTreeSet<usize>,
    m: usize,
    retired: DiskStats,
    trace: u64,
}

impl Machine {
    fn new_drive(&mut self) -> SimDisk {
        SimDisk::with_power(self.rng.fork(), self.faults, self.power.clone())
    }
    fn power_lost(&self) -> bool {
        self.drives.iter().any(SimDisk::power_lost)
    }
    fn fsync_failures(&self) -> u64 {
        self.drives.iter().map(|d| d.stats().fsync_failures).sum()
    }
    fn set_faults(&self, f: FaultConfig) {
        for d in &self.drives {
            d.set_faults(f);
        }
    }
    fn power_cycle(&self) {
        for d in &self.drives {
            d.power_cycle();
        }
    }
    fn yielding(&self) -> Vec<YieldingDisk<SimDisk>> {
        self.drives.iter().cloned().map(YieldingDisk).collect()
    }
    fn stats(&self) -> DiskStats {
        let mut s = self.retired;
        for d in &self.drives {
            let x = d.stats();
            s.ops += x.ops;
            s.power_cycles += x.power_cycles;
            s.scheduled_crashes += x.scheduled_crashes;
            s.fsync_failures += x.fsync_failures;
            s.sectors_lost += x.sectors_lost;
            s.sectors_persisted += x.sectors_persisted;
            s.ns_ops_lost += x.ns_ops_lost;
            s.bitflips += x.bitflips;
        }
        s
    }
    fn trace(&self) -> u64 {
        self.drives
            .iter()
            .fold(self.trace, |h, d| h.rotate_left(7) ^ d.trace_hash())
    }

    /// Possibly kills or replaces drives between epochs, within the budget.
    fn churn(&mut self, out: &mut StoreOutcome) {
        let n = self.drives.len();
        if self.rng.gen_bool(0.35) {
            // Metadata survives losing one replica: never take a second
            // metadata drive while another lacks a valid replica.
            let meta_dead = self
                .dead
                .iter()
                .chain(&self.meta_blank)
                .filter(|&&i| i < META_DRIVES.min(n))
                .count();
            let candidates: Vec<usize> = (0..n)
                .filter(|i| !self.dead.contains(i))
                .filter(|i| {
                    let mut d = self.degraded.clone();
                    d.insert(*i);
                    d.len() <= self.m
                })
                .filter(|&i| i >= META_DRIVES.min(n) || meta_dead == 0)
                .filter(|&i| !(n <= 2 && i < META_DRIVES)) // a 1-2 drive set has no spare metadata replica
                .collect();
            if !candidates.is_empty() {
                let i = candidates[self.rng.gen_range(0, candidates.len() as u64) as usize];
                self.drives[i].kill();
                trace!("kill drive {i}");
                self.dead.insert(i);
                self.degraded.insert(i);
                out.drives_killed += 1;
            }
        }
        if !self.dead.is_empty() && self.rng.gen_bool(0.4) {
            let dead: Vec<usize> = self.dead.iter().copied().collect();
            let i = dead[self.rng.gen_range(0, dead.len() as u64) as usize];
            let old = self.drives[i].stats();
            self.retired.ops += old.ops;
            self.retired.fsync_failures += old.fsync_failures;
            self.trace = self.trace.rotate_left(3) ^ self.drives[i].trace_hash();
            self.drives[i] = self.new_drive();
            trace!("replace drive {i}");
            if i < META_DRIVES {
                self.meta_blank.insert(i);
            }
            self.dead.remove(&i); // still degraded until healed
            out.drives_replaced += 1;
        }
    }
}

/// Runs one seed.
pub fn run(seed: u64, opts: &StoreOptions) -> Result<StoreOutcome, String> {
    let root = SimRng::new(seed);
    let swarm = FaultConfig::swarm(&root.fork());
    let mut faults = opts.faults.unwrap_or(swarm);
    if opts.bitrot {
        faults.bitrot = 0.3;
    }
    let power = Arc::new(AtomicBool::new(false));
    let n = opts.drives.max(1);
    let drives: Vec<SimDisk> = (0..n)
        .map(|_| SimDisk::with_power(root.fork(), faults, power.clone()))
        .collect();
    let cfg = StoreConfig {
        inline_max: 128,
        block_size: 192,
        parity: None,
        min_part_size: 0,
        topology: None,
        meta_drives: None,
    };
    let m = fs_ec::Layout::for_drives(n, cfg.block_size).m;
    let mut mach = Machine {
        drives,
        power,
        faults,
        rng: root.fork(),
        dead: BTreeSet::new(),
        degraded: BTreeSet::new(),
        meta_blank: BTreeSet::new(),
        m,
        retired: DiskStats::default(),
        trace: 0,
    };
    let rng = root.fork();
    let entropy = Arc::new(root.fork());
    let clock = Arc::new(SimClock::new());
    let mut out = StoreOutcome::default();
    let model = RefCell::new(Model::new());

    let result = (|| {
        // Setup without faults: create the bucket.
        mach.set_faults(FaultConfig {
            fsync_fail: 0.0,
            bitrot: 0.0,
            ..faults
        });
        {
            let opened = RefCell::new(None);
            let mut ex = Executor::new(rng.fork());
            let fut =
                ObjectStore::open(mach.yielding(), clock.clone(), entropy.clone(), cfg.clone());
            ex.spawn(async { *opened.borrow_mut() = Some(fut.await) });
            ex.run();
            drop(ex);
            let (store, _) = opened
                .into_inner()
                .ok_or("setup did not run")?
                .map_err(|e| format!("setup: {e}"))?;
            store
                .create_bucket(BUCKET)
                .map_err(|e| format!("setup: {e}"))?;
            // Seeds rotate through the three versioning states.
            let states: &[Versioning] = match seed % 3 {
                0 => &[],
                1 => &[Versioning::Enabled],
                _ => &[Versioning::Enabled, Versioning::Suspended],
            };
            for st in states {
                store
                    .set_versioning(BUCKET, *st)
                    .map_err(|e| format!("setup: {e}"))?;
            }
        }
        mach.set_faults(faults);

        for epoch in 0..=opts.epochs {
            let last = epoch == opts.epochs;
            if last {
                mach.set_faults(FaultConfig {
                    fsync_fail: 0.0,
                    bitrot: 0.0,
                    ..faults
                });
            } else if opts.drive_failures && n > 1 {
                mach.churn(&mut out);
            }
            let crash_at = rng.gen_range(1, u64::from(opts.clients * opts.ops) * 40);
            if !last && opts.crash_during_recovery {
                let target = rng.gen_range(0, n as u64) as usize;
                mach.drives[target].schedule_crash_after(crash_at / n as u64 + 1);
            }
            run_epoch(
                crash_at, epoch, last, opts, &mut mach, &rng, &entropy, &clock, &cfg, &model,
                &mut out,
            )?;
            if last {
                break;
            }
            mach.power_cycle();
        }
        Ok(())
    })();

    let result = match result {
        Err(e) if e == REFUSED => Ok(()),
        other => other,
    };
    out.disk = mach.stats();
    out.trace_hash = mach.trace();
    result.map(|()| out).map_err(|e: String| {
        format!(
            "{e} [drives: {n}, dead: {:?}, degraded: {:?}; faults: {faults:?}]",
            mach.dead, mach.degraded
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn run_epoch(
    crash_at: u64,
    epoch: u32,
    last: bool,
    opts: &StoreOptions,
    mach: &mut Machine,
    rng: &SimRng,
    entropy: &Arc<SimRng>,
    clock: &Arc<SimClock>,
    cfg: &StoreConfig,
    model: &RefCell<Model>,
    out: &mut StoreOutcome,
) -> Result<(), String> {
    let n = mach.drives.len();
    // Failures during recovery are excused only by a power loss or an
    // injected fsync error during it; on healthy hardware they are violations.
    let fsync_before = mach.fsync_failures();
    let fsync_at_start: Vec<u64> = mach
        .drives
        .iter()
        .map(|d| d.stats().fsync_failures)
        .collect();

    // --- open + recover + maybe heal ---------------------------------------------
    let opened = RefCell::new(None);
    {
        let mut ex = Executor::new(rng.fork());
        let fut = ObjectStore::open(mach.yielding(), clock.clone(), entropy.clone(), cfg.clone());
        ex.spawn(async { *opened.borrow_mut() = Some(fut.await) });
        out.steps += ex.run();
    }
    let excused = |mach: &Machine| mach.power_lost() || mach.fsync_failures() > fsync_before;
    let store: Store = match opened.into_inner() {
        Some(Ok((s, report))) => {
            trace!("epoch {epoch}: opened {report:?}");

            // A replaced metadata drive holds a real replica only once its rebuild succeeded.
            let in_sync = s.meta_in_sync_drives();
            mach.meta_blank.retain(|i| !in_sync.contains(i));
            out.orphans_removed += report.orphans_removed;
            out.meta_rebuilt += report.meta.rebuilt as u64;
            s
        }
        Some(Err(_)) if opts.bitrot && !excused(mach) => {
            out.refused_corrupt += 1;
            return Err(REFUSED.into());
        }
        Some(Err(e)) if last || !excused(mach) => {
            return Err(format!("epoch {epoch}: recovery failed: {e}"));
        }
        _ => return Ok(()),
    };

    let heal_now = last || !mach.degraded.is_empty() && rng.gen_bool(0.6) || rng.gen_bool(0.2);
    if heal_now {
        let deep = rng.gen_bool(0.5) || opts.bitrot;
        let healed = RefCell::new(None);
        {
            let mut ex = Executor::new(rng.fork());
            ex.spawn(async { *healed.borrow_mut() = Some(store.heal(deep).await) });
            out.steps += ex.run();
        }
        match healed.into_inner() {
            Some(Ok(r)) => {
                trace!("epoch {epoch}: heal(deep={deep}) {r:?}");
                out.shards_healed += r.shards_rebuilt;
                if r.parts_unrecoverable > 0 && std::env::var_os("FS_SIM_TRACE").is_some() {
                    let keys: Vec<String> = model.borrow().keys().cloned().collect();
                    let dumps = RefCell::new(String::new());
                    let mut ex = Executor::new(rng.fork());
                    ex.spawn(async {
                        for k in &keys {
                            let d = store.inspect_object(BUCKET, k).await.unwrap_or_default();
                            dumps.borrow_mut().push_str(&format!("{k}: {d}"));
                        }
                    });
                    ex.run();
                    drop(ex);
                    eprintln!("{}", dumps.into_inner());
                }
                if r.parts_unrecoverable > 0
                    && !opts.bitrot
                    && !excused(mach)
                    && mach.degraded.len() <= mach.m
                {
                    return Err(format!(
                        "epoch {epoch}: heal found unrecoverable parts with degraded drives {:?}: {r:?}",
                        mach.degraded
                    ));
                }
                if r.is_clean() && store.online_drives().len() == n && !excused(mach) {
                    mach.degraded.clear();
                }
            }
            Some(Err(_)) if excused(mach) => return Ok(()),
            Some(Err(e)) if opts.bitrot && detected_corruption(&e) => {
                out.refused_corrupt += 1;
                return Err(REFUSED.into());
            }
            Some(Err(e)) => return Err(format!("epoch {epoch}: heal failed: {e}")),
            None => return Err("heal did not run".into()),
        }
    }

    // --- check recovered state ---------------------------------------------------
    let check = RefCell::new(Ok(()));
    let degraded_ok = mach.degraded.len() <= mach.m;
    let clean_heal = heal_now && mach.degraded.is_empty();
    {
        let mut ex = Executor::new(rng.fork());
        ex.spawn(async {
            let mut mdl = model.take();
            let r = check_recovery(opts, &mach.drives, &store, &mut mdl, clean_heal).await;
            *model.borrow_mut() = mdl;
            *check.borrow_mut() = r;
        });
        out.steps += ex.run();
    }
    match check.into_inner() {
        Ok(()) => out.recoveries += 1,
        // Power loss or an injected fsync error during the check: not a finding.
        Err(e) if e.starts_with("io:") && !last && excused(mach) => return Ok(()),
        Err(e) if opts.bitrot && e.starts_with("io:") => {
            out.refused_corrupt += 1;
            return Err(REFUSED.into());
        }
        // More than m drives degraded: unavailability is expected.
        Err(e) if e.starts_with("io:") && !degraded_ok => return Ok(()),
        Err(e) if e.starts_with("io:") => {
            return Err(format!(
                "epoch {epoch}: data unavailable with at most m drives degraded: {}",
                &e[4..]
            ));
        }
        Err(e) => return Err(format!("epoch {epoch}: {e}")),
    }
    if last {
        return Ok(());
    }
    if !opts.crash_during_recovery {
        let target = rng.gen_range(0, n as u64) as usize;
        mach.drives[target].schedule_crash_after(crash_at / n as u64 + 1);
    }

    // --- concurrent clients ----------------------------------------------------------
    let stats = RefCell::new((0u64, 0u64, 0u64, 0u64)); // puts, deletes, in-flight, reads
    let violation: RefCell<Option<String>> = RefCell::new(None);
    let mref: &Machine = mach;
    let all_online = |s: &Store| s.online_drives().len() == n;
    {
        let mut ex = Executor::new(rng.fork());
        for c in 0..opts.clients {
            let crng = rng.fork();
            let (store, stats, violation) = (&store, &stats, &violation);
            ex.spawn(async move {
                for _ in 0..opts.ops {
                    if violation.borrow().is_some() {
                        return;
                    }
                    let key = format!("c{c}-k{}", crng.gen_range(0, u64::from(opts.keys)));
                    let roll = crng.gen_range(0, 10);
                    if roll < 5 {
                        let value = random_value(&crng);
                        model.borrow_mut().entry(key.clone()).or_default().history.push(value.clone());
                        let mut body = random_chunks(&crng, &value);
                        let r = store.put_object(BUCKET, &key, &mut body, PutOptions::default()).await;
                        match &r {
                            Ok(p) => trace!("put {key} len {} -> {:?} shards {} power_lost {}", value.len(), p.record.part_files(), p.shards_written, mref.power_lost()),
                            Err(e) => trace!("put {key} failed: {e}"),
                        }
                        let mut m = model.borrow_mut();
                        let km = m.entry(key).or_default();
                        match r {
                            Ok(p) if !mref.power_lost() => {
                                km.apply_put(&p.record.version_id, value);
                                km.in_flight.clear();
                                stats.borrow_mut().0 += 1;
                            }
                            _ => {
                                km.in_flight.push(Some(value));
                                stats.borrow_mut().2 += 1;
                                return;
                            }
                        }
                    } else if roll < 7 {
                        // Delete the current version, or remove a specific one.
                        let target = {
                            let m = model.borrow();
                            m.get(&key)
                                // (Under bit rot the version model is not reconciled.)
                                .filter(|km| !opts.bitrot && !km.versions.is_empty() && crng.gen_bool(0.4))
                                .map(|km| {
                                    let i = crng.gen_range(0, km.versions.len() as u64) as usize;
                                    km.versions[i].0.clone()
                                })
                        };
                        let label = target.as_deref().map(|v| if v.is_empty() { "null" } else { v });
                        let r = store.delete_version(BUCKET, &key, label, false).await;
                        let mut m = model.borrow_mut();
                        let km = m.entry(key).or_default();
                        match (r, &target) {
                            (Ok(d), None) if !mref.power_lost() => {
                                km.apply_delete(&d);
                                km.in_flight.clear();
                                stats.borrow_mut().1 += 1;
                            }
                            (Ok(_), Some(v)) if !mref.power_lost() => {
                                km.apply_remove(v);
                                km.in_flight.clear();
                                stats.borrow_mut().1 += 1;
                            }
                            (_, None) => {
                                km.in_flight.push(None);
                                stats.borrow_mut().2 += 1;
                                return;
                            }
                            (_, Some(v)) => {
                                // If it went through, an older version may be current.
                                let mut after: Vec<(String, State)> = km.versions.clone();
                                after.retain(|(x, _)| x != v);
                                km.in_flight.push(after.last().and_then(|(_, s)| s.clone()));
                                km.maybe_removed.push(v.clone());
                                stats.borrow_mut().2 += 1;
                                return;
                            }
                        }
                    } else {
                        match read_full(store, &key).await {
                            Ok(observed) => {
                                let expected = model.borrow().get(&key).and_then(|m| m.acked.clone());
                                if observed != expected && !mref.power_lost() {
                                    *violation.borrow_mut() = Some(format!(
                                        "epoch {epoch}: read-your-writes violated for {key}: expected {}, read {}",
                                        short(&expected),
                                        short(&observed)
                                    ));
                                }
                                stats.borrow_mut().3 += 1;
                            }
                            Err(StoreError::Corrupt(m))
                                if !mref.power_lost() && !opts.bitrot && all_online(store) && mref.degraded.is_empty() =>
                            {
                                *violation.borrow_mut() = Some(format!("epoch {epoch}: corrupt read of {key} with all drives healthy: {m}"));
                            }
                            Err(_) => return,
                        }
                    }
                }
            });
        }
        // Racing writer and reader on the hot key.
        let wrng = rng.fork();
        let (store_w, stats_w) = (&store, &stats);
        ex.spawn(async move {
            for _ in 0..opts.ops {
                let value = random_value(&wrng);
                model
                    .borrow_mut()
                    .entry(HOT.into())
                    .or_default()
                    .history
                    .push(value.clone());
                let mut body = random_chunks(&wrng, &value);
                let r = store_w
                    .put_object(BUCKET, HOT, &mut body, PutOptions::default())
                    .await;
                let mut m = model.borrow_mut();
                let km = m.entry(HOT.into()).or_default();
                match r {
                    Ok(p) if !mref.power_lost() => {
                        km.apply_put(&p.record.version_id, value);
                        km.in_flight.clear();
                        stats_w.borrow_mut().0 += 1;
                    }
                    _ => {
                        km.in_flight.push(Some(value));
                        stats_w.borrow_mut().2 += 1;
                        return;
                    }
                }
            }
        });
        let (store_r, stats_r, violation_r) = (&store, &stats, &violation);
        ex.spawn(async move {
            for _ in 0..opts.ops * 2 {
                match read_full(store_r, HOT).await {
                    Ok(Some(v)) => {
                        let known = model
                            .borrow()
                            .get(HOT)
                            .is_some_and(|m| m.history.contains(&v));
                        if !known {
                            *violation_r.borrow_mut() = Some(format!(
                                "epoch {epoch}: racing read of {HOT} returned content never written"
                            ));
                            return;
                        }
                        stats_r.borrow_mut().3 += 1;
                    }
                    Ok(None) => stats_r.borrow_mut().3 += 1,
                    Err(StoreError::Corrupt(m))
                        if !mref.power_lost()
                            && !opts.bitrot
                            && all_online(store_r)
                            && mref.degraded.is_empty() =>
                    {
                        *violation_r.borrow_mut() =
                            Some(format!("epoch {epoch}: racing read of {HOT} failed: {m}"));
                        return;
                    }
                    Err(_) => return,
                }
            }
        });
        out.steps += ex.run();
    }
    if let Some(v) = violation.into_inner() {
        return Err(v);
    }
    // A drive that failed an fsync may have silently lost unsynced data
    // (fsyncgate); it counts as degraded until healed. (Going offline because
    // the machine lost power is not a drive fault.)
    for (i, d) in mach.drives.iter().enumerate() {
        if d.stats().fsync_failures > fsync_at_start[i] {
            mach.degraded.insert(i);
        }
    }
    trace!(
        "epoch {epoch} end: online {:?} degraded {:?} power_lost {}",
        store.online_drives(),
        mach.degraded,
        mach.power_lost()
    );
    let (p, d, f, r) = stats.into_inner();
    out.puts_acked += p;
    out.deletes_acked += d;
    out.in_flight += f;
    out.reads_checked += r;
    Ok(())
}

fn random_value(rng: &SimRng) -> Vec<u8> {
    // Inline (<= 128), single-block and multi-block erasure-coded sizes.
    let len = match rng.gen_range(0, 4) {
        0 => rng.gen_range(0, 100),
        1 => rng.gen_range(120, 200),
        _ => rng.gen_range(129, 900),
    } as usize;
    let mut v = vec![0u8; len];
    rng.fill_bytes(&mut v);
    v
}

fn random_chunks(rng: &SimRng, value: &[u8]) -> ChunkedBody {
    let mut chunks = std::collections::VecDeque::new();
    let mut rest = value;
    while !rest.is_empty() {
        let n = (rng.gen_range(1, 400) as usize).min(rest.len());
        chunks.push_back(rest[..n].to_vec());
        rest = &rest[n..];
    }
    ChunkedBody(chunks)
}

async fn check_recovery(
    opts: &StoreOptions,
    drives: &[SimDisk],
    store: &Store,
    model: &mut Model,
    clean_heal: bool,
) -> Result<(), String> {
    if !opts.bitrot {
        check_versions(store, model).await?;
    }
    for (key, m) in model.iter_mut() {
        let observed = match read_full(store, key).await {
            Ok(v) => v,
            Err(e) if opts.bitrot && detected_corruption(&e) => None,
            Err(e) => {
                let detail = if std::env::var_os("FS_SIM_TRACE").is_some() {
                    store.inspect_object(BUCKET, key).await.unwrap_or_default()
                } else {
                    String::new()
                };
                return Err(format!("io: {key} unreadable: {e}\n{detail}"));
            }
        };
        let ok = if opts.bitrot {
            observed.as_ref().is_none_or(|v| m.history.contains(v))
        } else {
            observed == m.acked || m.in_flight.contains(&observed)
        };
        if !ok {
            return Err(format!(
                "{} for {key}: expected {} (or one of {} in-flight), recovered {}",
                if opts.bitrot {
                    "corrupt content served"
                } else {
                    "lost or wrong state"
                },
                short(&m.acked),
                m.in_flight.len(),
                short(&observed),
            ));
        }
        if !opts.bitrot && observed != m.current() {
            return Err(format!(
                "{key}: current read {} disagrees with the newest listed version {}",
                short(&observed),
                short(&m.current())
            ));
        }
        m.acked = observed;
        m.in_flight.clear();
    }

    if !opts.bitrot {
        let q = ListQuery {
            max_keys: 10_000,
            ..ListQuery::default()
        };
        let page = store
            .list_objects(BUCKET, &q)
            .map_err(|e| format!("io: {e}"))?;
        let listed: Vec<(String, u64)> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                ListEntry::Object(k, r) => Some((k.clone(), r.size)),
                ListEntry::Prefix(_) => None,
            })
            .collect();
        let expected: Vec<(String, u64)> = model
            .iter()
            .filter_map(|(k, m)| m.acked.as_ref().map(|v| (k.clone(), v.len() as u64)))
            .collect();
        if listed != expected {
            return Err(format!(
                "listing {listed:?} differs from model {expected:?}"
            ));
        }
    }

    // No orphans on any online drive; after a clean heal, nothing missing either.
    let referenced = store.referenced_files().map_err(|e| format!("io: {e}"))?;
    for i in store.online_drives() {
        let on_disk: BTreeSet<String> = drives[i]
            .list()
            .await
            .map_err(|e| format!("io: {e}"))?
            .into_iter()
            .filter(|f| f.starts_with("s-"))
            .collect();
        let orphans: Vec<_> = on_disk.difference(&referenced).collect();
        if !orphans.is_empty() {
            return Err(format!("drive {i}: orphan shard files {orphans:?}"));
        }
        if clean_heal && !opts.bitrot {
            let missing: Vec<_> = referenced.difference(&on_disk).collect();
            if !missing.is_empty() {
                return Err(format!(
                    "drive {i}: shard files {missing:?} still missing after a clean heal"
                ));
            }
        }
    }
    Ok(())
}

/// Checks every key's version list against the model, then adopts it
/// (resolving in-flight operations).
async fn check_versions(store: &Store, model: &mut Model) -> Result<(), String> {
    let q = VersionQuery {
        max_keys: 100_000,
        ..VersionQuery::default()
    };
    let page = store
        .list_versions(BUCKET, &q)
        .map_err(|e| format!("io: {e}"))?;
    // Per key, oldest first: (version id, content or None for a marker).
    let mut listed: BTreeMap<String, Vec<(String, State)>> = BTreeMap::new();
    let mut latest: BTreeMap<String, String> = BTreeMap::new();
    for e in page.entries.iter().rev() {
        let VersionEntry::Version(key, rec, is_latest) = e else {
            continue;
        };
        let content = if rec.delete_marker {
            None
        } else {
            match read_version(store, key, Some(rec.version_label())).await {
                Ok(Some(v)) => Some(v),
                Ok(None) => {
                    return Err(format!(
                        "{key}: listed version {} unreadable",
                        rec.version_label()
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "io: {key} version {} unreadable: {e}",
                        rec.version_label()
                    ));
                }
            }
        };
        if *is_latest {
            latest.insert(key.clone(), rec.version_id.clone());
        }
        listed
            .entry(key.clone())
            .or_default()
            .push((rec.version_id.clone(), content));
    }
    for key in listed.keys() {
        if !model.contains_key(key) {
            return Err(format!(
                "versions listed for {key}, which was never written"
            ));
        }
    }
    for (key, m) in model.iter_mut() {
        let have = listed.remove(key).unwrap_or_default();
        if let Some((vid, _)) = have.last()
            && latest.get(key) != Some(vid)
        {
            return Err(format!(
                "{key}: newest version {vid:?} is not flagged latest"
            ));
        }
        // Acknowledged versions must all be there (unless their removal was in
        // flight), with their content, in commit order.
        let mut pos = 0;
        for (vid, content) in &m.versions {
            match have.iter().position(|(v, _)| v == vid) {
                // The null version may have been replaced by an in-flight write.
                Some(i)
                    if have[i].1 != *content
                        && vid.is_empty()
                        && m.in_flight.contains(&have[i].1) => {}
                Some(i) => {
                    if have[i].1 != *content {
                        return Err(format!(
                            "{key}: version {vid:?} holds {}, expected {}",
                            short(&have[i].1),
                            short(content)
                        ));
                    }
                    if i < pos {
                        return Err(format!("{key}: version {vid:?} is out of order"));
                    }
                    pos = i;
                }
                None if m.maybe_removed.contains(vid) => {}
                // An in-flight delete in an unversioned bucket removes the null version.
                None if vid.is_empty() && m.in_flight.contains(&None) => {}
                None => {
                    return Err(format!(
                        "lost acknowledged version {vid:?} of {key} ({}); listed {:?}",
                        short(content),
                        have.iter().map(|(v, _)| v).collect::<Vec<_>>()
                    ));
                }
            }
        }
        // Anything else must come from an operation in flight.
        for (vid, content) in &have {
            if m.versions.iter().any(|(v, _)| v == vid) {
                continue;
            }
            if !m.in_flight.contains(content) {
                return Err(format!(
                    "{key}: unexpected version {vid:?} ({}) with nothing in flight",
                    short(content)
                ));
            }
        }
        m.versions = have;
        m.maybe_removed.clear();
    }
    Ok(())
}
