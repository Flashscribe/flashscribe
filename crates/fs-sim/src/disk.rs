//! A fault-injecting, in-memory disk.
//!
//! [`SimDisk`] tracks two versions of everything: what readers currently see
//! (the "page cache") and what would survive a power loss (the "platter").
//! [`SimDisk::power_cycle`] throws away the page cache and decides, using the
//! simulation RNG, which unsynced changes made it to the platter:
//!
//! * Each unsynced write is split into 512-byte sectors; every sector
//!   independently survives or is lost. This models reordering and torn writes.
//! * Unsynced namespace operations (create/remove/rename) survive as an
//!   in-order prefix, like a metadata journal.
//! * Optionally, one bit of durable data per file is flipped (bit rot).
//!
//! Additionally:
//! * `sync`/`sync_dir` can fail with `EIO`. As on Linux, the data covered by a
//!   failed sync is then never made durable, even by a later successful sync,
//!   although it stays readable until the next power cycle ("fsyncgate").
//! * A crash can be scheduled after N operations; that operation and every
//!   later one fail until `power_cycle`. File handles from before a power
//!   cycle are stale and return errors.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use fs_core_io::{Disk, DiskFile, EntropyExt, validate_name};

use crate::rng::SimRng;

/// Sector size used for torn-write modelling.
pub const SECTOR: u64 = 512;

/// Fault probabilities for a [`SimDisk`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FaultConfig {
    /// Probability that a `sync` or `sync_dir` call fails with `EIO`.
    pub fsync_fail: f64,
    /// Probability that an unsynced sector survives a power loss.
    pub sector_persist: f64,
    /// Probability of each successive unsynced namespace op surviving a power loss.
    pub ns_persist: f64,
    /// Probability, per file per power loss, of one flipped bit in durable data.
    pub bitrot: f64,
}

impl FaultConfig {
    /// Power loss only: no I/O errors, no bit rot.
    pub const CRASH_ONLY: Self = Self {
        fsync_fail: 0.0,
        sector_persist: 0.5,
        ns_persist: 0.5,
        bitrot: 0.0,
    };

    /// Picks a random fault mix ("swarm testing"): different seeds stress
    /// different corners instead of all seeds sharing one average mix.
    pub fn swarm(rng: &SimRng) -> Self {
        let pick = |opts: &[f64]| opts[rng.gen_range(0, opts.len() as u64) as usize];
        Self {
            fsync_fail: pick(&[0.0, 0.0, 0.001, 0.01, 0.05]),
            sector_persist: pick(&[0.0, 0.1, 0.5, 0.9, 1.0]),
            ns_persist: pick(&[0.0, 0.5, 1.0]),
            bitrot: 0.0,
        }
    }
}

/// Counters describing what the disk did and which faults it injected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskStats {
    /// Operations issued (including failed ones).
    pub ops: u64,
    /// Power cycles performed.
    pub power_cycles: u64,
    /// Crashes triggered by `schedule_crash_after`.
    pub scheduled_crashes: u64,
    /// `sync`/`sync_dir` calls that were failed on purpose.
    pub fsync_failures: u64,
    /// Unsynced sectors dropped at power loss.
    pub sectors_lost: u64,
    /// Unsynced sectors that survived power loss.
    pub sectors_persisted: u64,
    /// Unsynced namespace ops dropped at power loss.
    pub ns_ops_lost: u64,
    /// Bits flipped by bit rot.
    pub bitflips: u64,
}

#[derive(Debug, Clone)]
enum Pending {
    Write { off: u64, data: Vec<u8> },
    Truncate(u64),
}

#[derive(Debug, Clone)]
enum NsOp {
    Link(String, u64),
    Unlink(String),
    Rename(String, String),
}

#[derive(Debug, Default)]
struct Inode {
    /// What readers see.
    data: Vec<u8>,
    /// What survives power loss.
    durable: Vec<u8>,
    /// Changes since the last successful sync, in order.
    pending: Vec<Pending>,
}

#[derive(Debug)]
struct State {
    /// Shared by all drives of one simulated machine: a power loss takes them all down.
    power_lost: Arc<AtomicBool>,
    rng: SimRng,
    faults: FaultConfig,
    generation: u64,
    inodes: BTreeMap<u64, Inode>,
    next_ino: u64,
    ns: BTreeMap<String, u64>,
    durable_ns: BTreeMap<String, u64>,
    pending_ns: Vec<NsOp>,
    crash_at: Option<u64>,
    /// Syncs (`sync` or `sync_dir`) left until a scheduled EIO; see
    /// [`SimDisk::schedule_fsync_error`].
    fsync_error_in: Option<u64>,
    crashed: bool,
    dead: bool,
    stats: DiskStats,
    trace: u64,
}

fn mix(trace: &mut u64, v: u64) {
    // FNV-1a over 8-byte words: a cheap fingerprint of the op sequence.
    for b in v.to_le_bytes() {
        *trace ^= u64::from(b);
        *trace = trace.wrapping_mul(0x0000_0100_0000_01B3);
    }
}

fn hash_str(s: &str) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325;
    for b in s.bytes() {
        mix(&mut h, u64::from(b));
    }
    h
}

fn apply(buf: &mut Vec<u8>, p: &Pending) {
    match p {
        Pending::Write { off, data } => {
            let off = *off as usize;
            let end = off + data.len();
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[off..end].copy_from_slice(data);
        }
        Pending::Truncate(len) => buf.resize(*len as usize, 0),
    }
}

fn apply_ns(ns: &mut BTreeMap<String, u64>, op: &NsOp) {
    match op {
        NsOp::Link(name, ino) => {
            ns.insert(name.clone(), *ino);
        }
        NsOp::Unlink(name) => {
            ns.remove(name);
        }
        NsOp::Rename(from, to) => {
            if let Some(ino) = ns.remove(from) {
                ns.insert(to.clone(), ino);
            }
        }
    }
}

fn crashed_err() -> io::Error {
    io::Error::other("simulated power loss: disk unavailable until power_cycle")
}

fn eio() -> io::Error {
    io::Error::other("simulated EIO from fsync")
}

impl State {
    /// Whether this sync fails: by schedule, or at random.
    fn sync_fails(&mut self) -> bool {
        if let Some(n) = self.fsync_error_in {
            if n <= 1 {
                self.fsync_error_in = None;
                return true;
            }
            self.fsync_error_in = Some(n - 1);
        }
        self.rng.gen_bool(self.faults.fsync_fail)
    }

    /// Bookkeeping common to every operation: crash checks and tracing.
    fn begin(&mut self, op: u64, arg: u64) -> io::Result<()> {
        if self.power_lost.load(Ordering::SeqCst) {
            self.crashed = true;
        }
        if self.crashed {
            return Err(crashed_err());
        }
        self.stats.ops += 1;
        mix(&mut self.trace, op);
        mix(&mut self.trace, arg);
        if self.crash_at == Some(self.stats.ops) {
            self.crashed = true;
            self.power_lost.store(true, Ordering::SeqCst);
            self.stats.scheduled_crashes += 1;
            return Err(crashed_err());
        }
        Ok(())
    }

    fn inode(&mut self, ino: u64, generation: u64) -> io::Result<&mut Inode> {
        if generation != self.generation {
            return Err(io::Error::other(
                "stale file handle (opened before a power cycle)",
            ));
        }
        self.inodes
            .get_mut(&ino)
            .ok_or_else(|| io::Error::other("file handle refers to a dropped inode"))
    }
}

/// An in-memory disk with fault injection. Cloning shares the same disk.
#[derive(Debug, Clone)]
pub struct SimDisk {
    state: Arc<Mutex<State>>,
}

impl SimDisk {
    /// Creates an empty disk.
    pub fn new(rng: SimRng, faults: FaultConfig) -> Self {
        Self::with_power(rng, faults, Arc::new(AtomicBool::new(false)))
    }

    /// Creates an empty disk sharing a power supply with others: a scheduled
    /// crash on any of them is a power loss for all of them.
    pub fn with_power(rng: SimRng, faults: FaultConfig, power_lost: Arc<AtomicBool>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                power_lost,
                rng,
                faults,
                generation: 0,
                inodes: BTreeMap::new(),
                next_ino: 1,
                ns: BTreeMap::new(),
                durable_ns: BTreeMap::new(),
                pending_ns: Vec::new(),
                crash_at: None,
                fsync_error_in: None,
                crashed: false,
                dead: false,
                stats: DiskStats::default(),
                trace: 0xCBF2_9CE4_8422_2325,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Replaces the fault configuration.
    pub fn set_faults(&self, faults: FaultConfig) {
        self.lock().faults = faults;
    }

    /// Makes the `n`-th operation from now (1-based) fail and the disk go dark.
    pub fn schedule_crash_after(&self, n: u64) {
        let mut s = self.lock();
        s.crash_at = Some(s.stats.ops + n.max(1));
    }

    /// Makes the `n`-th `sync` or `sync_dir` call from now (1-based) fail
    /// with `EIO`, with the usual fsyncgate consequences. Lets tests target
    /// one specific fsync instead of relying on [`FaultConfig::fsync_fail`].
    /// A power cycle cancels it, like a scheduled crash.
    pub fn schedule_fsync_error(&self, n: u64) {
        self.lock().fsync_error_in = Some(n.max(1));
    }

    /// Kills the drive permanently: every operation fails from now on,
    /// including after power cycles (a dead or pulled drive).
    pub fn kill(&self) {
        let mut s = self.lock();
        s.dead = true;
        s.crashed = true;
    }

    /// Whether the drive was killed.
    pub fn is_dead(&self) -> bool {
        self.lock().dead
    }

    /// Makes the disk go dark immediately.
    pub fn crash_now(&self) {
        self.lock().crashed = true;
    }

    /// Whether the disk is dark, waiting for a power cycle.
    pub fn is_crashed(&self) -> bool {
        let s = self.lock();
        s.crashed || s.power_lost.load(Ordering::SeqCst)
    }

    /// Whether the machine this disk belongs to lost power.
    pub fn power_lost(&self) -> bool {
        self.lock().power_lost.load(Ordering::SeqCst)
    }

    /// Simulates power loss and restart. See the module docs for what survives.
    pub fn power_cycle(&self) {
        let mut guard = self.lock();
        let s = &mut *guard;

        let mut ns = s.durable_ns.clone();
        let mut ops = std::mem::take(&mut s.pending_ns).into_iter();
        for op in ops.by_ref() {
            if !s.rng.gen_bool(s.faults.ns_persist) {
                s.stats.ns_ops_lost += 1;
                break;
            }
            apply_ns(&mut ns, &op);
        }
        s.stats.ns_ops_lost += ops.count() as u64;

        let live: BTreeSet<u64> = ns.values().copied().collect();
        s.inodes.retain(|ino, _| live.contains(ino));

        for inode in s.inodes.values_mut() {
            let mut d = std::mem::take(&mut inode.durable);
            for p in std::mem::take(&mut inode.pending) {
                match p {
                    Pending::Truncate(_) => {
                        if s.rng.gen_bool(s.faults.sector_persist) {
                            apply(&mut d, &p);
                        }
                    }
                    Pending::Write { off, data } => {
                        // Split at absolute sector boundaries.
                        let mut pos = off;
                        let end = off + data.len() as u64;
                        while pos < end {
                            let next = ((pos / SECTOR) + 1) * SECTOR;
                            let chunk_end = next.min(end);
                            let chunk = &data[(pos - off) as usize..(chunk_end - off) as usize];
                            if s.rng.gen_bool(s.faults.sector_persist) {
                                apply(
                                    &mut d,
                                    &Pending::Write {
                                        off: pos,
                                        data: chunk.to_vec(),
                                    },
                                );
                                s.stats.sectors_persisted += 1;
                            } else {
                                s.stats.sectors_lost += 1;
                            }
                            pos = chunk_end;
                        }
                    }
                }
            }
            if !d.is_empty() && s.faults.bitrot > 0.0 && s.rng.gen_bool(s.faults.bitrot) {
                let bit = s.rng.gen_range(0, d.len() as u64 * 8);
                d[(bit / 8) as usize] ^= 1 << (bit % 8);
                s.stats.bitflips += 1;
            }
            inode.data = d.clone();
            inode.durable = d;
        }

        s.durable_ns = ns.clone();
        s.ns = ns;
        s.generation += 1;
        s.crashed = s.dead;
        s.power_lost.store(false, Ordering::SeqCst);
        s.crash_at = None;
        s.fsync_error_in = None;
        s.stats.power_cycles += 1;
        mix(&mut s.trace, 0xFFFF);
    }

    /// Fault and operation counters.
    pub fn stats(&self) -> DiskStats {
        self.lock().stats
    }

    /// Fingerprint of every operation issued so far, for determinism checks.
    pub fn trace_hash(&self) -> u64 {
        self.lock().trace
    }
}

/// A handle to a file on a [`SimDisk`].
#[derive(Debug)]
pub struct SimFile {
    state: Arc<Mutex<State>>,
    ino: u64,
    generation: u64,
}

impl SimFile {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

const OP_CREATE: u64 = 1;
const OP_OPEN: u64 = 2;
const OP_REMOVE: u64 = 3;
const OP_RENAME: u64 = 4;
const OP_LIST: u64 = 5;
const OP_SYNC_DIR: u64 = 6;
const OP_READ: u64 = 7;
const OP_WRITE: u64 = 8;
const OP_LEN: u64 = 9;
const OP_TRUNCATE: u64 = 10;
const OP_SYNC: u64 = 11;

fn not_found(name: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("no such file: {name}"))
}

impl Disk for SimDisk {
    type File = SimFile;

    fn allow_parallel(&self) -> bool {
        false
    }

    async fn create(&self, name: &str) -> io::Result<SimFile> {
        validate_name(name)?;
        let mut s = self.lock();
        s.begin(OP_CREATE, hash_str(name))?;
        let ino = if let Some(&ino) = s.ns.get(name) {
            let generation = s.generation;
            let inode = s.inode(ino, generation)?;
            inode.data.clear();
            inode.pending.push(Pending::Truncate(0));
            ino
        } else {
            let ino = s.next_ino;
            s.next_ino += 1;
            s.inodes.insert(ino, Inode::default());
            s.ns.insert(name.to_string(), ino);
            s.pending_ns.push(NsOp::Link(name.to_string(), ino));
            ino
        };
        Ok(SimFile {
            state: self.state.clone(),
            ino,
            generation: s.generation,
        })
    }

    async fn open(&self, name: &str) -> io::Result<SimFile> {
        validate_name(name)?;
        let mut s = self.lock();
        s.begin(OP_OPEN, hash_str(name))?;
        let ino = *s.ns.get(name).ok_or_else(|| not_found(name))?;
        Ok(SimFile {
            state: self.state.clone(),
            ino,
            generation: s.generation,
        })
    }

    async fn remove(&self, name: &str) -> io::Result<()> {
        validate_name(name)?;
        let mut s = self.lock();
        s.begin(OP_REMOVE, hash_str(name))?;
        s.ns.remove(name).ok_or_else(|| not_found(name))?;
        s.pending_ns.push(NsOp::Unlink(name.to_string()));
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        validate_name(from)?;
        validate_name(to)?;
        let mut s = self.lock();
        s.begin(OP_RENAME, hash_str(from) ^ hash_str(to).rotate_left(1))?;
        let ino = s.ns.remove(from).ok_or_else(|| not_found(from))?;
        s.ns.insert(to.to_string(), ino);
        s.pending_ns
            .push(NsOp::Rename(from.to_string(), to.to_string()));
        Ok(())
    }

    async fn list(&self) -> io::Result<Vec<String>> {
        let mut s = self.lock();
        s.begin(OP_LIST, 0)?;
        Ok(s.ns.keys().cloned().collect())
    }

    async fn sync_dir(&self) -> io::Result<()> {
        let mut guard = self.lock();
        let s = &mut *guard;
        s.begin(OP_SYNC_DIR, 0)?;
        if s.sync_fails() {
            s.stats.fsync_failures += 1;
            s.pending_ns.clear();
            return Err(eio());
        }
        for op in std::mem::take(&mut s.pending_ns) {
            apply_ns(&mut s.durable_ns, &op);
        }
        Ok(())
    }
}

impl DiskFile for SimFile {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut s = self.lock();
        s.begin(OP_READ, offset)?;
        let inode = s.inode(self.ino, self.generation)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(inode.data.len());
        let n = buf.len().min(inode.data.len() - start);
        buf[..n].copy_from_slice(&inode.data[start..start + n]);
        Ok(n)
    }

    async fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut s = self.lock();
        s.begin(OP_WRITE, offset ^ (data.len() as u64).rotate_left(32))?;
        let inode = s.inode(self.ino, self.generation)?;
        let p = Pending::Write {
            off: offset,
            data: data.to_vec(),
        };
        apply(&mut inode.data, &p);
        inode.pending.push(p);
        Ok(())
    }

    async fn len(&self) -> io::Result<u64> {
        let mut s = self.lock();
        s.begin(OP_LEN, 0)?;
        Ok(s.inode(self.ino, self.generation)?.data.len() as u64)
    }

    async fn truncate(&self, len: u64) -> io::Result<()> {
        let mut s = self.lock();
        s.begin(OP_TRUNCATE, len)?;
        let inode = s.inode(self.ino, self.generation)?;
        let p = Pending::Truncate(len);
        apply(&mut inode.data, &p);
        inode.pending.push(p);
        Ok(())
    }

    async fn sync(&self) -> io::Result<()> {
        let mut guard = self.lock();
        let s = &mut *guard;
        s.begin(OP_SYNC, self.ino)?;
        let fail = s.sync_fails();
        let inode = s.inode(self.ino, self.generation)?;
        if fail {
            // fsyncgate: the failed batch is dropped from the durability
            // pipeline but stays visible in `data`.
            inode.pending.clear();
            s.stats.fsync_failures += 1;
            return Err(eio());
        }
        for p in std::mem::take(&mut inode.pending) {
            apply(&mut inode.durable, &p);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_on;
    use fs_core_io::disk::read_exact_at;

    fn disk(faults: FaultConfig) -> SimDisk {
        SimDisk::new(SimRng::new(1), faults)
    }

    const LOSE_ALL: FaultConfig = FaultConfig {
        fsync_fail: 0.0,
        sector_persist: 0.0,
        ns_persist: 0.0,
        bitrot: 0.0,
    };
    const KEEP_ALL: FaultConfig = FaultConfig {
        fsync_fail: 0.0,
        sector_persist: 1.0,
        ns_persist: 1.0,
        bitrot: 0.0,
    };

    async fn read_all(d: &SimDisk, name: &str) -> io::Result<Vec<u8>> {
        let f = d.open(name).await?;
        let len = f.len().await? as usize;
        read_exact_at(&f, 0, len).await
    }

    #[test]
    fn synced_data_survives_and_unsynced_is_lost() {
        let d = disk(LOSE_ALL);
        block_on(async {
            let f = d.create("a").await?;
            d.sync_dir().await?;
            f.write_at(0, b"durable").await?;
            f.sync().await?;
            f.write_at(7, b"-volatile").await?;
            assert_eq!(read_all(&d, "a").await?, b"durable-volatile");
            d.power_cycle();
            assert_eq!(read_all(&d, "a").await?, b"durable");
            Ok::<_, io::Error>(())
        })
        .expect("io");
    }

    #[test]
    fn unsynced_create_is_lost() {
        let d = disk(LOSE_ALL);
        block_on(async {
            let f = d.create("a").await?;
            f.write_at(0, b"x").await?;
            f.sync().await?;
            d.power_cycle();
            assert_eq!(d.list().await?, Vec::<String>::new());
            Ok::<_, io::Error>(())
        })
        .expect("io");
    }

    #[test]
    fn failed_fsync_data_never_becomes_durable() {
        let d = disk(KEEP_ALL);
        block_on(async {
            let f = d.create("a").await?;
            d.sync_dir().await?;
            d.set_faults(FaultConfig {
                fsync_fail: 1.0,
                ..KEEP_ALL
            });
            f.write_at(0, b"lost").await?;
            assert!(f.sync().await.is_err());
            d.set_faults(KEEP_ALL);
            f.sync().await?; // succeeds, but the failed batch is gone
            assert_eq!(read_all(&d, "a").await?, b"lost"); // still visible...
            d.power_cycle();
            assert_eq!(read_all(&d, "a").await?, b""); // ...until power loss
            Ok::<_, io::Error>(())
        })
        .expect("io");
    }

    #[test]
    fn torn_writes_split_at_sectors() {
        let d = SimDisk::new(
            SimRng::new(3),
            FaultConfig {
                sector_persist: 0.5,
                ns_persist: 1.0,
                ..LOSE_ALL
            },
        );
        block_on(async {
            let f = d.create("a").await?;
            d.sync_dir().await?;
            f.write_at(0, &vec![0xAB; 64 * SECTOR as usize]).await?;
            d.power_cycle();
            let data = read_all(&d, "a").await?;
            for (i, sector) in data.chunks(SECTOR as usize).enumerate() {
                let all_written = sector.iter().all(|&b| b == 0xAB);
                let all_zero = sector.iter().all(|&b| b == 0);
                assert!(all_written || all_zero, "sector {i} is partially written");
            }
            let s = d.stats();
            assert!(s.sectors_lost > 0 && s.sectors_persisted > 0, "{s:?}");
            Ok::<_, io::Error>(())
        })
        .expect("io");
    }

    #[test]
    fn scheduled_crash_and_stale_handles() {
        let d = disk(KEEP_ALL);
        block_on(async {
            let f = d.create("a").await?;
            d.schedule_crash_after(2);
            f.write_at(0, b"1").await?;
            assert!(f.write_at(1, b"2").await.is_err());
            assert!(d.is_crashed());
            assert!(d.list().await.is_err());
            d.power_cycle();
            assert!(f.len().await.is_err(), "pre-crash handle must be stale");
            assert_eq!(read_all(&d, "a").await?, b"1");
            Ok::<_, io::Error>(())
        })
        .expect("io");
    }

    #[test]
    fn rename_is_atomic_and_needs_dir_sync() {
        let d = disk(LOSE_ALL);
        block_on(async {
            let f = d.create("tmp").await?;
            f.write_at(0, b"v2").await?;
            f.sync().await?;
            d.sync_dir().await?;
            d.rename("tmp", "cur").await?;
            assert_eq!(d.list().await?, vec!["cur".to_string()]);
            d.power_cycle();
            assert_eq!(d.list().await?, vec!["tmp".to_string()]);
            Ok::<_, io::Error>(())
        })
        .expect("io");
    }
}
