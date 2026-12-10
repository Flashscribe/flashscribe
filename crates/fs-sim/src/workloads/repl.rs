//! Active-active bucket replication: two sites converge.
//!
//! Two sites, each an [`ObjectStore`] on simulated drives with its own clock
//! (skewed against the other's) and its own version-order salt, run the S3
//! layer's replication engine ([`S3Service::replicate_change`] to queue,
//! [`S3Service::deliver_to`] to send). Each site's bucket `data` replicates
//! to the other's, delete markers and version removals included.
//!
//! Both sites take writes at random, interleaved with deliveries: new
//! versions (the same keys on both sides, so concurrent writes race), delete
//! markers, removal of any version the site holds (its own or a replica),
//! and tag changes on its own versions. Deliveries fail at random, either
//! before reaching the other site (the task stays queued and is retried) or
//! after it (the other site applied it but the sender did not hear back, so
//! it is sent again: at-least-once delivery).
//!
//! Invariants, once both queues are drained:
//! * **Convergence**: both sites list the same versions and delete markers
//!   for every key, in the same order (ids, ETags, sizes, which is latest).
//! * **No lost or resurrected versions**: that set is exactly the versions
//!   written on either site and not removed on either.
//! * **Content and tags**: every version reads back on both sites as written,
//!   with the tags its own site last set.
//!
//! Tags are edited only on the site a version was written on: concurrent
//! metadata edits of one version on both sites are last-delivered-wins (as in
//! MinIO), which this workload does not check.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use fs_core_io::{Entropy, EntropyExt, block_on};
use fs_s3::handler::compress::PlainStream;
use fs_s3::replication::{self as repl, Op, Remote, Task};
use fs_s3::{S3Config, S3Service};
use fs_store::{
    ChunkedBody, ObjectRecord, ObjectStore, PutOptions, ReplicaOf, StoreConfig, StoreError,
    VersionEntry, VersionQuery, Versioning,
};

use crate::clock::SimClock;
use crate::disk::{FaultConfig, SimDisk};
use crate::rng::SimRng;

const BUCKET: &str = "data";

type Store = ObjectStore<SimDisk>;
type File = <SimDisk as fs_core_io::Disk>::File;

/// Event trace for debugging a seed: `FS_SIM_TRACE=1 fs-sim repl --seed N`.
macro_rules! trace {
    ($($arg:tt)*) => {
        if std::env::var_os("FS_SIM_TRACE").is_some() {
            eprintln!($($arg)*);
        }
    };
}

/// Workload parameters.
#[derive(Debug, Clone)]
pub struct ReplOptions {
    /// Client operations and deliveries per seed (over both sites).
    pub ops: u32,
    /// Keys (shared by both sites).
    pub keys: u32,
    /// Injected bug: both sites get the same version-order salt (what
    /// `replicate add` refuses), so concurrent writes can get the same
    /// order and version id. Proves the checker catches divergence.
    pub same_salt: bool,
}

impl Default for ReplOptions {
    fn default() -> Self {
        Self {
            ops: 150,
            keys: 6,
            same_salt: false,
        }
    }
}

/// Bugs `--bug` can inject.
pub const BUGS: &[&str] = &["same-salt"];

/// What a seed did.
#[derive(Debug, Clone, Default)]
pub struct ReplOutcome {
    /// Versions written (both sites).
    pub puts: u64,
    /// Versions written while the other site had a change to the same key
    /// not yet delivered (concurrent writes).
    pub concurrent: u64,
    /// Delete markers added.
    pub markers: u64,
    /// Versions and markers removed.
    pub removed: u64,
    /// Tag changes.
    pub tag_edits: u64,
    /// Tasks delivered.
    pub delivered: u64,
    /// Deliveries that failed before reaching the other site (retried).
    pub lost: u64,
    /// Deliveries applied but reported failed (sent again).
    pub resent: u64,
    /// Versions and markers on each site at the end.
    pub versions: u64,
}

/// One site: its store, the S3 layer over it, its clock.
struct Site {
    name: &'static str,
    store: Arc<Store>,
    svc: S3Service<SimDisk>,
    clock: Arc<SimClock>,
}

const NO_FAULT: u8 = 0;
const LOSE_REQUEST: u8 = 1;
const LOSE_REPLY: u8 = 2;

/// The other site as a replication target, written through its store as
/// the S3 handler does for a replica request. An armed fault makes the next
/// call fail without applying it, or after applying it.
struct SimRemote<'a> {
    store: &'a Store,
    armed: AtomicU8,
    fired: AtomicU8,
}

impl SimRemote<'_> {
    fn gate(&self) -> Result<(), String> {
        if self.armed.load(Ordering::SeqCst) == LOSE_REQUEST {
            self.armed.store(NO_FAULT, Ordering::SeqCst);
            self.fired.store(LOSE_REQUEST, Ordering::SeqCst);
            return Err("simulated: the request was lost".into());
        }
        Ok(())
    }

    fn outcome(&self, r: Result<(), String>) -> Result<(), String> {
        r?;
        if self.armed.load(Ordering::SeqCst) == LOSE_REPLY {
            self.armed.store(NO_FAULT, Ordering::SeqCst);
            self.fired.store(LOSE_REPLY, Ordering::SeqCst);
            return Err("simulated: the reply was lost".into());
        }
        Ok(())
    }
}

impl Remote for SimRemote<'_> {
    type Body = PlainStream<File>;

    async fn put_version(
        &self,
        key: &str,
        rec: &ObjectRecord,
        mut body: Self::Body,
    ) -> Result<(), String> {
        self.gate()?;
        let mut chunks = VecDeque::new();
        while let Some(c) = body.next().await.map_err(|e| e.to_string())? {
            chunks.push_back(c);
        }
        let opts = PutOptions {
            content_type: Some(rec.content_type.clone()),
            user_meta: rec.user_meta.clone(),
            tags: rec.tags.clone(),
            replica: Some(ReplicaOf {
                version_id: rec.version_id.clone(),
                mtime_ms: rec.last_modified_ms,
                etag: Some(rec.etag.clone()),
            }),
            ..PutOptions::default()
        };
        let r = self
            .store
            .put_object(BUCKET, key, &mut ChunkedBody(chunks), opts)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string());
        self.outcome(r)
    }

    async fn put_marker(&self, key: &str, vid: &str, mtime_ms: u64) -> Result<(), String> {
        self.gate()?;
        let r = self
            .store
            .put_replica_marker(BUCKET, key, vid, mtime_ms)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string());
        self.outcome(r)
    }

    async fn delete_version(&self, key: &str, vid: &str) -> Result<(), String> {
        self.gate()?;
        let label = if vid.is_empty() { "null" } else { vid };
        // As the S3 handler does for a replicated removal.
        if !vid.is_empty() {
            self.store
                .note_removed(BUCKET, key, vid)
                .map_err(|e| e.to_string())?;
        }
        let r = match self
            .store
            .delete_version(BUCKET, key, Some(label), true)
            .await
        {
            Ok(_) | Err(StoreError::NoSuchKey | StoreError::NoSuchVersion) => Ok(()),
            Err(e) => Err(e.to_string()),
        };
        self.outcome(r)
    }

    async fn put_meta(&self, key: &str, rec: &ObjectRecord) -> Result<(), String> {
        self.gate()?;
        let tags = rec.tags.clone();
        let label = if rec.version_id.is_empty() {
            "null"
        } else {
            &rec.version_id
        };
        let r = match self
            .store
            .update_version(BUCKET, key, Some(label), move |r| {
                r.tags = tags.clone();
                Ok(())
            }) {
            Ok(_)
            | Err(
                StoreError::NoSuchKey | StoreError::NoSuchVersion | StoreError::DeleteMarker { .. },
            ) => Ok(()),
            Err(e) => Err(e.to_string()),
        };
        self.outcome(r)
    }
}

/// What the workload knows of a version (or marker) it wrote.
#[derive(Debug, Clone)]
struct Written {
    key: String,
    site: usize,
    marker: bool,
    data: Vec<u8>,
    tags: Vec<(String, String)>,
}

fn open_site(rng: &SimRng, name: &'static str, skew: Duration) -> Result<Site, String> {
    let disks: Vec<SimDisk> = (0..4)
        .map(|_| SimDisk::new(rng.fork(), FaultConfig::CRASH_ONLY))
        .collect();
    let clock = Arc::new(SimClock::new());
    clock.advance(skew);
    let store = Arc::new(
        block_on(ObjectStore::open(
            disks,
            clock.clone(),
            Arc::new(rng.fork()),
            StoreConfig::default(),
        ))
        .map_err(|e| format!("{name}: open: {e}"))?
        .0,
    );
    let svc = S3Service::new(
        store.clone(),
        ("root".into(), "rootsecret1".into()),
        clock.clone(),
        Arc::new(rng.fork()),
        S3Config::default(),
    )
    .map_err(|e| format!("{name}: service: {}", e.message))?;
    Ok(Site {
        name,
        store,
        svc,
        clock,
    })
}

/// Sets up `data` on `site`, replicating to the other site's bucket.
fn configure(site: &Site, other: &str) -> Result<(), String> {
    let s = &site.store;
    s.create_bucket(BUCKET).map_err(|e| e.to_string())?;
    s.set_versioning(BUCKET, Versioning::Enabled)
        .map_err(|e| e.to_string())?;
    let arn = format!("arn:minio:replication::{other}:{BUCKET}");
    let target = repl::Target {
        arn: arn.clone(),
        endpoint: format!("sim://{other}"),
        access_key: "root".into(),
        secret_key: "rootsecret1".into(),
        bucket: BUCKET.into(),
        sync: false,
    };
    let rules = format!(
        "<ReplicationConfiguration><Role></Role><Rule><ID>to-{other}</ID><Status>Enabled</Status>\
         <Priority>1</Priority><Filter><Prefix></Prefix></Filter>\
         <DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication>\
         <DeleteReplication><Status>Enabled</Status></DeleteReplication>\
         <Destination><Bucket>{arn}</Bucket></Destination></Rule></ReplicationConfiguration>"
    );
    let targets = repl::targets_json(&[target]);
    s.update_bucket(BUCKET, |b| {
        b.set_config("replication", Some(rules.clone()));
        b.set_config(repl::TARGETS_CONFIG, Some(targets.clone()));
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// `site`'s queued replication tasks, oldest first.
fn queued(site: &Site) -> Result<Vec<(u64, Task)>, String> {
    let page = site
        .store
        .events_pending(100_000)
        .map_err(|e| e.to_string())?;
    Ok(page
        .into_iter()
        .filter_map(|(id, e)| Task::decode(&e).map(|t| (id, t)))
        .collect())
}

/// Every version and marker of `key` on `site`, newest first.
fn versions(site: &Site, key: &str) -> Result<Vec<(ObjectRecord, bool)>, String> {
    let mut out = Vec::new();
    let mut q = VersionQuery {
        prefix: key.to_string(),
        max_keys: 1000,
        ..VersionQuery::default()
    };
    loop {
        let page = site
            .store
            .list_versions(BUCKET, &q)
            .map_err(|e| e.to_string())?;
        for e in &page.entries {
            if let VersionEntry::Version(k, r, latest) = e
                && k == key
            {
                out.push((r.clone(), *latest));
            }
        }
        if !page.is_truncated {
            break;
        }
        let Some(VersionEntry::Version(k, r, _)) = page.entries.last() else {
            break;
        };
        q.key_marker = Some(k.clone());
        q.version_id_marker = Some(r.version_label().to_string());
    }
    Ok(out)
}

async fn read(site: &Site, key: &str, vid: &str) -> Result<Vec<u8>, String> {
    let r = site
        .store
        .open_version(BUCKET, key, Some(vid))
        .await
        .map_err(|e| format!("{}: {key}@{vid}: {e}", site.name))?;
    let size = r.record.size;
    r.stream(0, size, 0)
        .read_to_end()
        .await
        .map_err(|e| format!("{}: {key}@{vid}: {e}", site.name))
}

struct Run<'a> {
    rng: SimRng,
    sites: &'a [Site; 2],
    remotes: [SimRemote<'a>; 2],
    fail_pct: u64,
    out: ReplOutcome,
}

impl Run<'_> {
    /// Sends site `i`'s oldest queued task (under a random fault when
    /// `faults`). Returns whether there was one.
    fn deliver(&mut self, i: usize, faults: bool) -> Result<bool, String> {
        let Some((id, task)) = queued(&self.sites[i])?.into_iter().next() else {
            return Ok(false);
        };
        let remote = &self.remotes[i];
        remote.fired.store(NO_FAULT, Ordering::SeqCst);
        if faults && self.rng.gen_range(0, 100) < self.fail_pct {
            let f = if self.rng.gen_range(0, 2) == 0 {
                LOSE_REQUEST
            } else {
                LOSE_REPLY
            };
            remote.armed.store(f, Ordering::SeqCst);
        }
        let r = block_on(self.sites[i].svc.deliver_to(&task, remote));
        remote.armed.store(NO_FAULT, Ordering::SeqCst);
        trace!(
            "{} -> deliver {:?} {} {}: {:?}",
            self.sites[i].name, task.op, task.key, task.version_id, r
        );
        match (r, remote.fired.load(Ordering::SeqCst)) {
            (Ok(()), _) => {
                self.sites[i]
                    .store
                    .events_done(&[id])
                    .map_err(|e| e.to_string())?;
                self.out.delivered += 1;
            }
            (Err(_), LOSE_REQUEST) => self.out.lost += 1,
            (Err(_), LOSE_REPLY) => self.out.resent += 1,
            (Err(e), _) => {
                return Err(format!(
                    "{}: delivering {:?} {}@{} failed: {e}",
                    self.sites[i].name, task.op, task.key, task.version_id
                ));
            }
        }
        Ok(true)
    }
}

/// Runs one seed.
pub fn run(seed: u64, opts: &ReplOptions) -> Result<ReplOutcome, String> {
    let rng = SimRng::new(seed);
    let skew = Duration::from_millis(rng.gen_range(0, 5000));
    let sites = [
        open_site(&rng, "a", Duration::ZERO)?,
        open_site(&rng, "b", skew)?,
    ];
    // Distinct salts, as `replicate add` insists.
    let (sa, sb) = (
        sites[0].store.order_salt().map_err(|e| e.to_string())?,
        sites[1].store.order_salt().map_err(|e| e.to_string())?,
    );
    if opts.same_salt {
        let mut s = sb;
        while s != sa {
            s = sites[1]
                .store
                .reroll_order_salt()
                .map_err(|e| e.to_string())?;
        }
    } else if sa == sb {
        sites[1]
            .store
            .reroll_order_salt()
            .map_err(|e| e.to_string())?;
    }
    configure(&sites[0], "b")?;
    configure(&sites[1], "a")?;
    fn remote(s: &Site) -> SimRemote<'_> {
        SimRemote {
            store: &s.store,
            armed: AtomicU8::new(NO_FAULT),
            fired: AtomicU8::new(NO_FAULT),
        }
    }
    let mut run = Run {
        rng: rng.fork(),
        sites: &sites,
        remotes: [remote(&sites[1]), remote(&sites[0])],
        fail_pct: rng.gen_range(0, 40),
        out: ReplOutcome::default(),
    };
    let deliver_pct = 20 + rng.gen_range(0, 50);
    let mut written: BTreeMap<String, Written> = BTreeMap::new();
    let mut removed: BTreeSet<String> = BTreeSet::new();
    let keys: Vec<String> = (0..opts.keys).map(|i| format!("k{i}")).collect();

    for _ in 0..opts.ops {
        // Time moves on each site (often not at all: same-millisecond writes).
        for s in &sites {
            s.clock.advance(Duration::from_millis(
                rng.gen_range(0, 3) * rng.gen_range(0, 40),
            ));
        }
        let i = rng.gen_range(0, 2) as usize;
        if rng.gen_range(0, 100) < deliver_pct {
            run.deliver(i, true)?;
            continue;
        }
        let site = &sites[i];
        let key = &keys[rng.gen_range(0, keys.len() as u64) as usize];
        match rng.gen_range(0, 10) {
            0..=4 => {
                let size = if rng.gen_range(0, 8) == 0 {
                    rng.gen_range(0, 300_000)
                } else {
                    rng.gen_range(0, 3000)
                } as usize;
                let fill = rng.next_u64();
                let data: Vec<u8> = (0..size)
                    .map(|n| (fill.rotate_left((n % 64) as u32) as u8) ^ (n as u8))
                    .collect();
                let tags = if rng.gen_range(0, 3) == 0 {
                    vec![("t".to_string(), format!("{}", rng.gen_range(0, 100)))]
                } else {
                    Vec::new()
                };
                let put = block_on(site.store.put_object(
                    BUCKET,
                    key,
                    &mut ChunkedBody::whole(data.clone()),
                    PutOptions {
                        tags: tags.clone(),
                        ..PutOptions::default()
                    },
                ))
                .map_err(|e| format!("{}: put {key}: {e}", site.name))?;
                let vid = put.record.version_id.clone();
                if queued(&sites[1 - i])?.iter().any(|(_, t)| t.key == *key) {
                    run.out.concurrent += 1;
                }
                trace!("{}: put {key} {vid} ({} bytes)", site.name, data.len());
                block_on(site.svc.replicate_change(BUCKET, key, &vid, Op::Put));
                written.insert(
                    vid,
                    Written {
                        key: key.clone(),
                        site: i,
                        marker: false,
                        data,
                        tags,
                    },
                );
                run.out.puts += 1;
            }
            5..=6 => {
                let d = block_on(site.store.delete_version(BUCKET, key, None, false))
                    .map_err(|e| format!("{}: delete {key}: {e}", site.name))?;
                let Some(vid) = d.version_id.filter(|_| d.delete_marker) else {
                    continue;
                };
                trace!("{}: delete {key} -> marker {vid}", site.name);
                block_on(
                    site.svc
                        .replicate_change(BUCKET, key, &vid, Op::DeleteMarker),
                );
                written.insert(
                    vid,
                    Written {
                        key: key.clone(),
                        site: i,
                        marker: true,
                        data: Vec::new(),
                        tags: Vec::new(),
                    },
                );
                run.out.markers += 1;
            }
            7..=8 => {
                let vs = versions(site, key)?;
                if vs.is_empty() {
                    continue;
                }
                let (rec, _) = &vs[rng.gen_range(0, vs.len() as u64) as usize];
                let vid = rec.version_id.clone();
                block_on(site.store.delete_version(BUCKET, key, Some(&vid), true))
                    .map_err(|e| format!("{}: remove {key}@{vid}: {e}", site.name))?;
                trace!("{}: remove {key} {vid}", site.name);
                block_on(
                    site.svc
                        .replicate_change(BUCKET, key, &vid, Op::DeleteVersion),
                );
                removed.insert(vid);
                run.out.removed += 1;
            }
            _ => {
                // A tag change on a version this site wrote.
                let mine: Vec<String> = versions(site, key)?
                    .into_iter()
                    .filter(|(r, _)| {
                        !r.delete_marker && written.get(&r.version_id).is_some_and(|w| w.site == i)
                    })
                    .map(|(r, _)| r.version_id)
                    .collect();
                if mine.is_empty() {
                    continue;
                }
                let vid = mine[rng.gen_range(0, mine.len() as u64) as usize].clone();
                let tags = if rng.gen_range(0, 4) == 0 {
                    Vec::new()
                } else {
                    vec![("t".to_string(), format!("e{}", rng.gen_range(0, 1000)))]
                };
                let t2 = tags.clone();
                site.store
                    .update_version(BUCKET, key, Some(&vid), move |r| {
                        r.tags = t2.clone();
                        Ok(())
                    })
                    .map_err(|e| format!("{}: tag {key}@{vid}: {e}", site.name))?;
                trace!("{}: tag {key} {vid} {tags:?}", site.name);
                block_on(site.svc.replicate_change(BUCKET, key, &vid, Op::Meta));
                if let Some(w) = written.get_mut(&vid) {
                    w.tags = tags;
                }
                run.out.tag_edits += 1;
            }
        }
    }

    // Drain both queues, without faults.
    let mut rounds = 0u64;
    while run.deliver(0, false)? | run.deliver(1, false)? {
        rounds += 1;
        if rounds > 1_000_000 {
            return Err("the queues did not drain".into());
        }
    }

    // Convergence, against the model.
    let mut out = run.out;
    for key in &keys {
        let va = versions(&sites[0], key)?;
        let vb = versions(&sites[1], key)?;
        let line = |v: &[(ObjectRecord, bool)]| -> Vec<String> {
            v.iter()
                .map(|(r, latest)| {
                    format!(
                        "{} dm={} etag={} size={} latest={latest}",
                        r.version_id, r.delete_marker, r.etag, r.size
                    )
                })
                .collect()
        };
        if line(&va) != line(&vb) {
            return Err(format!(
                "{key}: the sites differ\n  a: {:#?}\n  b: {:#?}",
                line(&va),
                line(&vb)
            ));
        }
        let have: BTreeSet<&str> = va.iter().map(|(r, _)| r.version_id.as_str()).collect();
        let want: BTreeSet<&str> = written
            .iter()
            .filter(|(v, w)| w.key == *key && !removed.contains(*v))
            .map(|(v, _)| v.as_str())
            .collect();
        if have != want {
            return Err(format!(
                "{key}: versions {have:?}, expected (written, not removed) {want:?}"
            ));
        }
        for (r, _) in &va {
            let w = &written[&r.version_id];
            if r.delete_marker != w.marker {
                return Err(format!(
                    "{key}@{}: delete-marker flag differs",
                    r.version_id
                ));
            }
            if w.marker {
                continue;
            }
            for s in &sites {
                let data = block_on(read(s, key, &r.version_id))?;
                if data != w.data {
                    return Err(format!(
                        "{}: {key}@{}: content differs from what was written",
                        s.name, r.version_id
                    ));
                }
                let rec = s
                    .store
                    .head_version(BUCKET, key, Some(&r.version_id))
                    .map_err(|e| e.to_string())?;
                if rec.tags != w.tags {
                    return Err(format!(
                        "{}: {key}@{}: tags {:?}, last set {:?}",
                        s.name, r.version_id, rec.tags, w.tags
                    ));
                }
            }
        }
        out.versions += va.len() as u64;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_few_seeds_converge() {
        let n = std::env::var("REPL_SEEDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8u64);
        let s0 = std::env::var("REPL_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0u64);
        for seed in s0..s0 + n {
            run(seed, &ReplOptions::default()).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        }
    }
}
