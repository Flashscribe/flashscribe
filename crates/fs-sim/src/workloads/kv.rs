//! Crash-recovery workload for [`LogKv`].
//!
//! Each seed runs several *epochs*. An epoch opens (recovers) the store,
//! checks the recovered state against the model, then issues random puts and
//! gets until a scheduled crash or an injected I/O error stops it, and ends
//! with a power cycle. A final epoch recovers without faults and checks again.
//!
//! Invariants:
//! * **Durability** -- after recovery each key holds its last acknowledged
//!   value, or the value of a put that was in flight (unacknowledged) when the
//!   crash hit. Never anything else, never an older value.
//! * **No phantoms** -- no key appears that was never written.
//! * **Read-your-writes** -- while running, `get` returns the last acked value.
//! * With bit rot enabled durability cannot hold on a single disk, so the
//!   invariant weakens to **integrity**: a recovered value is always one that
//!   was actually written for that key (corruption is detected, never served).

use std::collections::BTreeMap;

use fs_core_io::EntropyExt;

use crate::disk::{DiskStats, FaultConfig, SimDisk};
use crate::exec::block_on;
use crate::rng::SimRng;
use crate::subjects::logkv::{Bugs, LogKv};

/// Workload parameters.
#[derive(Debug, Clone)]
pub struct KvOptions {
    /// Crash/recover cycles per seed (plus one final clean recovery).
    pub epochs: u32,
    /// Maximum puts per epoch.
    pub max_ops: u64,
    /// Size of the key space.
    pub keys: u64,
    /// Maximum value size in bytes.
    pub max_value: u64,
    /// Bugs to enable in the subject.
    pub bugs: Bugs,
    /// Enable bit rot (switches the durability invariant to integrity).
    pub bitrot: bool,
}

impl Default for KvOptions {
    fn default() -> Self {
        Self {
            epochs: 8,
            max_ops: 48,
            keys: 12,
            max_value: 2048,
            bugs: Bugs::default(),
            bitrot: false,
        }
    }
}

/// What one seed did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvOutcome {
    /// Puts acknowledged by the store.
    pub puts_acked: u64,
    /// Puts that returned an error (in flight at a crash or failed fsync).
    pub puts_failed: u64,
    /// Successful recoveries checked against the model.
    pub recoveries: u64,
    /// Reads checked against the model.
    pub gets: u64,
    /// Disk counters, including injected faults.
    pub disk: DiskStats,
    /// Fingerprint of every disk operation; equal seeds must give equal traces.
    pub trace_hash: u64,
}

#[derive(Debug, Default)]
struct KeyModel {
    acked: Option<Vec<u8>>,
    in_flight: Vec<Vec<u8>>,
    history: Vec<Vec<u8>>,
}

fn describe(v: Option<&[u8]>) -> String {
    match v {
        None => "<absent>".into(),
        Some(v) => format!(
            "{} bytes (crc {:08x})",
            v.len(),
            crate::subjects::logkv::crc32(&[v])
        ),
    }
}

fn check_recovery(
    kv: &LogKv<SimDisk>,
    model: &mut BTreeMap<Vec<u8>, KeyModel>,
    bitrot: bool,
    epoch: u32,
) -> Result<(), String> {
    for key in kv.keys() {
        if !model.contains_key(key) {
            return Err(format!(
                "epoch {epoch}: phantom key {:?} after recovery",
                String::from_utf8_lossy(key)
            ));
        }
    }
    for (key, m) in model.iter_mut() {
        let observed = kv.get(key);
        let ok = if bitrot {
            observed.is_none_or(|v| m.history.iter().any(|h| h == v))
        } else {
            observed == m.acked.as_deref()
                || observed.is_some_and(|v| m.in_flight.iter().any(|h| h == v))
        };
        if !ok {
            let what = if bitrot {
                "corrupt value served"
            } else {
                "lost or wrong value"
            };
            return Err(format!(
                "epoch {epoch}: {what} for key {:?}: expected {} (or one of {} in-flight), recovered {}",
                String::from_utf8_lossy(key),
                describe(m.acked.as_deref()),
                m.in_flight.len(),
                describe(observed),
            ));
        }
        m.acked = observed.map(<[u8]>::to_vec);
        m.in_flight.clear();
    }
    Ok(())
}

/// Runs one seed. Returns statistics, or a description of the first violation.
pub fn run(seed: u64, opts: &KvOptions) -> Result<KvOutcome, String> {
    let root = SimRng::new(seed);
    let mut faults = FaultConfig::swarm(&root.fork());
    if opts.bitrot {
        faults.bitrot = 0.3;
    }
    let disk = SimDisk::new(root.fork(), faults);
    let rng = root.fork();
    let mut model: BTreeMap<Vec<u8>, KeyModel> = BTreeMap::new();
    let mut out = KvOutcome::default();
    let result = run_epochs(opts, &disk, &rng, faults, &mut model, &mut out);
    out.disk = disk.stats();
    out.trace_hash = disk.trace_hash();
    result
        .map(|()| out)
        .map_err(|e| format!("{e} [faults: {faults:?}; disk: {:?}]", disk.stats()))
}

fn run_epochs(
    opts: &KvOptions,
    disk: &SimDisk,
    rng: &SimRng,
    faults: FaultConfig,
    model: &mut BTreeMap<Vec<u8>, KeyModel>,
    out: &mut KvOutcome,
) -> Result<(), String> {
    for epoch in 0..=opts.epochs {
        let last = epoch == opts.epochs;
        if last {
            disk.set_faults(FaultConfig {
                fsync_fail: 0.0,
                bitrot: 0.0,
                ..faults
            });
        } else {
            disk.schedule_crash_after(rng.gen_range(1, opts.max_ops * 3));
        }

        let mut kv = match block_on(LogKv::open(disk, opts.bugs)) {
            Ok(kv) => kv,
            Err(e) if last => return Err(format!("final recovery failed: {e}")),
            Err(_) => {
                disk.power_cycle();
                continue;
            }
        };
        out.recoveries += 1;
        check_recovery(&kv, model, opts.bitrot, epoch)?;
        if last {
            break;
        }

        for _ in 0..opts.max_ops {
            let key = format!("k{:02}", rng.gen_range(0, opts.keys)).into_bytes();
            let mut value = vec![0u8; rng.gen_range(0, opts.max_value + 1) as usize];
            rng.fill_bytes(&mut value);
            let entry = model.entry(key.clone()).or_default();
            entry.history.push(value.clone());
            let result = block_on(kv.put(&key, &value));
            // The simulated crash returns errors instead of killing the
            // process. An "ack" produced after the crash point could never
            // reach a client in reality, so it is treated as in flight.
            let acked = result.is_ok() && !disk.is_crashed();
            if acked {
                entry.acked = Some(value);
                entry.in_flight.clear();
                out.puts_acked += 1;
            } else {
                entry.in_flight.push(value);
                out.puts_failed += 1;
                break;
            }
            if rng.gen_bool(0.3) {
                let key = format!("k{:02}", rng.gen_range(0, opts.keys)).into_bytes();
                let expected = model.get(&key).and_then(|m| m.acked.as_deref());
                if kv.get(&key) != expected {
                    return Err(format!(
                        "epoch {epoch}: read-your-writes violated for key {:?}",
                        String::from_utf8_lossy(&key)
                    ));
                }
                out.gets += 1;
            }
        }
        disk.power_cycle();
    }
    Ok(())
}
