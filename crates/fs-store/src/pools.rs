//! Server pools and erasure sets.
//!
//! The store's drives form pools; each pool is split into erasure sets.
//! All drives are in one list and every object records its shard placement
//! as indices into it (`distribution`), along with its own geometry, so
//! data stays readable whatever the topology is now; pools are only ever
//! appended.
//!
//! A new object goes to an active pool chosen with probability proportional
//! to its free space (equal shares while that is unknown), then to the set
//! picked by a hash of its name. A draining pool (being decommissioned)
//! takes no new objects; [`ObjectStore::drain_pass`] moves its objects to
//! the other pools, and [`ObjectStore::rebalance_pass`] moves objects from
//! fuller pools to emptier ones. Both copy an object's stored bytes part by
//! part and swap the record's placement only if the version did not change
//! meanwhile.

use fs_core_io::Disk;
use fs_ec::Layout;
use fs_meta::{ErasureInfo, MetaError, ObjectRecord, Storage, VersionEntry, VersionQuery};

use crate::write::PartWriter;
use crate::{AtomicBool, ObjectStore, Ordering, Result, StoreError, Topo};
use std::sync::Arc;

/// One erasure set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureSet {
    /// Its pool.
    pub pool: usize,
    /// Its drives (indices into the store's drive list).
    pub drives: Vec<usize>,
    /// Its geometry.
    pub layout: Layout,
}

/// What a pool is doing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PoolState {
    /// Takes new objects.
    #[default]
    Active,
    /// Being decommissioned: no new objects; existing ones move away.
    Draining,
    /// Decommissioned: holds nothing.
    Retired,
}

impl PoolState {
    fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Retired => "retired",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "draining" => Self::Draining,
            "retired" => Self::Retired,
            _ => Self::Active,
        }
    }
}

/// A pool's state and capacity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolInfo {
    /// State.
    pub state: PoolState,
    /// Free bytes on its drives at the last refresh (0: unknown).
    pub free: u64,
    /// Total bytes (free + used) at the last refresh (0: unknown).
    pub total: u64,
}

/// Builds the erasure sets of `topology` over `n` drives, checking that
/// every drive is in at most one set.
pub(crate) fn sets(
    topology: &[Vec<Vec<usize>>],
    n: usize,
    parity: Option<usize>,
    block_size: usize,
) -> Result<Vec<ErasureSet>> {
    let mut used = vec![false; n];
    let mut out = Vec::new();
    for (pool, sets) in topology.iter().enumerate() {
        if sets.is_empty() {
            return Err(StoreError::Corrupt(format!(
                "pool {pool} has no erasure set"
            )));
        }
        for drives in sets {
            if drives.is_empty() {
                return Err(StoreError::Corrupt(format!("pool {pool} has an empty set")));
            }
            for &d in drives {
                if d >= n || std::mem::replace(&mut used[d], true) {
                    return Err(StoreError::Corrupt(format!(
                        "drive {d} is out of range or in two sets"
                    )));
                }
            }
            let len = drives.len();
            let layout = match parity {
                Some(m) if m < len => Layout {
                    k: len - m,
                    m,
                    block_size,
                },
                Some(m) => {
                    return Err(StoreError::InsufficientDrives {
                        have: len,
                        need: m + 1,
                    });
                }
                None => Layout::for_drives(len, block_size),
            };
            layout
                .check()
                .map_err(|e| StoreError::Corrupt(e.to_string()))?;
            out.push(ErasureSet {
                pool,
                drives: drives.clone(),
                layout,
            });
        }
    }
    if out.is_empty() {
        return Err(StoreError::InsufficientDrives { have: n, need: 1 });
    }
    Ok(out)
}

/// The set size for `drives` drives spread over `nodes` nodes (MinIO-like):
/// the largest size from 16 down to 4 that divides the drive count, with a
/// preference for sizes that put the same number of each node's drives in
/// every set; fewer than 4 drives make one set.
pub fn set_size(drives: usize, nodes: usize) -> usize {
    let nodes = nodes.max(1);
    let fits = |s: usize| drives.is_multiple_of(s);
    let even = |s: usize| s.is_multiple_of(nodes) || nodes.is_multiple_of(s);
    (4..=16.min(drives))
        .rev()
        .find(|&s| fits(s) && even(s))
        .or_else(|| (4..=16.min(drives)).rev().find(|&s| fits(s)))
        .unwrap_or(drives.max(1))
}

/// Splits a pool's drives into erasure sets. `drives` lists each drive's
/// node, in drive-index order (`first` is the index of the first one);
/// sets interleave nodes so a node's drives spread over all sets.
pub fn plan_pool(first: usize, drive_nodes: &[u64]) -> Vec<Vec<usize>> {
    let n = drive_nodes.len();
    if n == 0 {
        return Vec::new();
    }
    let nodes: std::collections::BTreeSet<u64> = drive_nodes.iter().copied().collect();
    let size = set_size(n, nodes.len());
    // Order: drive 0 of every node, drive 1 of every node, ...
    let mut seen: std::collections::BTreeMap<u64, usize> = std::collections::BTreeMap::new();
    let mut order: Vec<(usize, u64, usize)> = drive_nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let rank = seen.entry(*node).or_default();
            *rank += 1;
            (*rank, *node, first + i)
        })
        .collect();
    order.sort_unstable();
    order
        .chunks(size)
        .map(|c| c.iter().map(|(_, _, d)| *d).collect())
        .collect()
}

const POOLS_KEY: &str = "pools";

/// Where a version listing continues: `(key, version id)`.
type Marker = (String, String);
/// A version and its key.
type KeyedVersion = (String, ObjectRecord);

/// Progress of a decommission or rebalance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MoveReport {
    /// Versions moved.
    pub moved: u64,
    /// Bytes moved (object sizes).
    pub bytes: u64,
    /// Versions left in place this pass (changed meanwhile, or failed).
    pub skipped: u64,
    /// Versions still in the pool(s) being emptied after this pass.
    pub remaining: u64,
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Every erasure set.
    pub fn sets(&self) -> Vec<ErasureSet> {
        self.topo().sets.clone()
    }

    /// State and capacity of each pool.
    pub fn pools(&self) -> Vec<PoolInfo> {
        self.pools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The pool a drive belongs to.
    pub fn pool_of_drive(&self, drive: usize) -> Option<usize> {
        self.topo()
            .sets
            .iter()
            .find(|s| s.drives.contains(&drive))
            .map(|s| s.pool)
    }

    /// The pool holding a version's data (`None`: inline, or unknown).
    pub fn pool_of(&self, rec: &ObjectRecord) -> Option<usize> {
        match &rec.storage {
            Storage::Erasure(info) => info
                .distribution
                .first()
                .and_then(|&d| self.pool_of_drive(usize::from(d))),
            Storage::Inline(_) => None,
        }
    }

    pub(crate) fn choose_pool(&self) -> usize {
        let pools = self.pools();
        let active: Vec<(usize, u64)> = pools
            .iter()
            .enumerate()
            .filter(|(_, p)| p.state == PoolState::Active)
            .map(|(i, p)| (i, p.free))
            .collect();
        match active.len() {
            0 => 0, // all draining: keep writing to the first (refusing would be worse)
            1 => active[0].0,
            _ => {
                let known = active.iter().all(|(_, f)| *f > 0);
                let weight = |f: u64| if known { f } else { 1 };
                let total: u64 = active.iter().map(|(_, f)| weight(*f)).sum();
                let mut x = self.entropy.next_u64() % total.max(1);
                for (i, f) in &active {
                    let w = weight(*f);
                    if x < w {
                        return *i;
                    }
                    x -= w;
                }
                active[0].0
            }
        }
    }

    /// Placement of a new object in `pool`: the set picked by the name's
    /// hash, shards rotated by it too.
    pub(crate) fn distribution_in(
        &self,
        pool: usize,
        bucket: &str,
        key: &str,
    ) -> (Layout, Vec<u16>) {
        let topo = self.topo();
        let in_pool: Vec<&ErasureSet> = topo.sets.iter().filter(|s| s.pool == pool).collect();
        let in_pool = if in_pool.is_empty() {
            topo.sets.iter().collect()
        } else {
            in_pool
        };
        let h = crc32c::crc32c(format!("{bucket}/{key}").as_bytes()) as usize;
        let set = in_pool[h % in_pool.len()];
        let n = set.drives.len();
        let start = (h / in_pool.len()) % n;
        let dist = (0..n)
            .map(|i| u16::try_from(set.drives[(start + i) % n]).unwrap_or(u16::MAX))
            .collect();
        (set.layout, dist)
    }

    /// Measures free space per pool (the sum over its drives in service).
    pub async fn refresh_capacity(&self) {
        let npools = self.pools().len();
        let mut free = vec![0u64; npools];
        let mut total = vec![0u64; npools];
        let mut known = vec![true; npools];
        let topo = self.topo();
        for set in &topo.sets {
            for &d in &set.drives {
                if !self.is_online(d) {
                    continue;
                }
                if set.pool >= npools {
                    continue; // a pool added meanwhile: the next refresh
                }
                match topo.drives[d].space().await {
                    Ok(Some((f, t))) => {
                        free[set.pool] = free[set.pool].saturating_add(f);
                        total[set.pool] = total[set.pool].saturating_add(t);
                    }
                    _ => known[set.pool] = false,
                }
            }
        }
        let mut pools = self
            .pools
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Pools added since the measurement started keep their values
        // until the next one.
        for (i, p) in pools.iter_mut().enumerate().take(npools) {
            (p.free, p.total) = if known[i] {
                (free[i], total[i])
            } else {
                (0, 0)
            };
        }
    }

    /// Sets a pool's measured capacity (tests).
    #[cfg(test)]
    pub(crate) fn set_capacity(&self, pool: usize, free: u64, total: u64) {
        let mut pools = self
            .pools
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pools[pool].free = free;
        pools[pool].total = total;
    }

    /// Loads pool states saved in the metadata (in a cluster, call it
    /// periodically: other nodes change them too).
    pub fn load_pool_states(&self) -> Result<()> {
        let saved = self.meta.sys_get(POOLS_KEY)?.unwrap_or_default();
        let mut pools = self
            .pools
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (p, state) in pools.iter_mut().zip(saved.split(',')) {
            p.state = PoolState::parse(state.trim());
        }
        Ok(())
    }

    /// Adds pools to a running store: `drives` is the whole new drive list
    /// (the store's drives first, unchanged, then the new ones) and
    /// `topology` the whole new layout, whose existing pools must be as
    /// they are. Operations under way keep the drives they started with;
    /// new ones see the new pools. Only for stores with their metadata
    /// elsewhere (cluster mode): on-drive metadata replicas share the
    /// health flags of the first drives. Returns how many pools were added.
    pub async fn add_pools(&self, drives: Vec<D>, topology: &[Vec<Vec<usize>>]) -> Result<usize> {
        if !self.shared {
            return Err(StoreError::Corrupt(
                "pools are added to a running store only in cluster mode".into(),
            ));
        }
        let old = self.topo();
        let have = old.sets.iter().map(|s| s.pool + 1).max().unwrap_or(0);
        if topology.len() <= have {
            return Ok(0);
        }
        let n = drives.len();
        if n < old.drives.len() {
            return Err(StoreError::Corrupt(
                "the new layout has fewer drives".into(),
            ));
        }
        let sets = sets(topology, n, self.cfg.parity, self.cfg.block_size)?;
        let keeps = sets.len() >= old.sets.len() && sets.iter().zip(&old.sets).all(|(a, b)| a == b);
        if !keeps {
            return Err(StoreError::Corrupt(
                "the new layout changes existing pools".into(),
            ));
        }
        // Existing drives keep their handles (and health); new ones are
        // probed.
        let mut all = old.drives.clone();
        let mut online: Vec<AtomicBool> = old
            .online
            .iter()
            .map(|o| AtomicBool::new(o.load(Ordering::SeqCst)))
            .collect();
        for d in drives.into_iter().skip(old.drives.len()) {
            online.push(AtomicBool::new(d.list().await.is_ok()));
            all.push(d);
        }
        {
            // Pools first, so that a set never names a pool the list lacks.
            let mut pools = self
                .pools
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if pools.len() < topology.len() {
                pools.resize(topology.len(), PoolInfo::default());
            }
            *self
                .topo
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(Topo {
                drives: all,
                online: Arc::new(online),
                sets,
            });
        }
        self.load_pool_states()?;
        self.refresh_capacity().await;
        Ok(topology.len() - have)
    }

    /// Sets a pool's state (persisted).
    pub fn set_pool_state(&self, pool: usize, state: PoolState) -> Result<()> {
        let line = {
            let mut pools = self
                .pools
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if pool >= pools.len() {
                return Err(StoreError::Corrupt(format!("no pool {pool}")));
            }
            if state == PoolState::Draining
                && !pools
                    .iter()
                    .enumerate()
                    .any(|(i, q)| i != pool && q.state == PoolState::Active)
            {
                return Err(StoreError::Corrupt(
                    "cannot decommission the only active pool".into(),
                ));
            }
            pools[pool].state = state;
            pools
                .iter()
                .map(|p| p.state.name())
                .collect::<Vec<_>>()
                .join(",")
        };
        self.meta.sys_set(POOLS_KEY, Some(&line))?;
        Ok(())
    }

    /// Moves one version's data into `pool` (another set), keeping its
    /// parts, ETags and checksums. The record is changed only if the
    /// version still has the placement it had when the copy started.
    /// Returns whether it moved.
    pub async fn move_version(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
        pool: usize,
    ) -> Result<bool> {
        let Storage::Erasure(info) = &rec.storage else {
            return Ok(false);
        };
        let label = if rec.version_id.is_empty() {
            "null"
        } else {
            rec.version_id.as_str()
        };
        let reader = self.open_version(bucket, key, Some(label)).await?;
        if reader.record.storage != rec.storage {
            return Ok(false); // changed since it was listed
        }
        let (layout, dist) = self.distribution_in(pool, bucket, key);
        let mut stream = reader.stream(0, rec.size, 1 << 20);
        let mut parts = Vec::with_capacity(info.parts.len());
        let mut written: Vec<String> = Vec::new();
        // Stream chunks may cross part boundaries: keep what is left over.
        let mut carry: Vec<u8> = Vec::new();
        let copied: Result<()> = async {
            for old in &info.parts {
                let mut w = PartWriter::new(self, layout, &dist).await?;
                let mut left = old.size;
                while left > 0 {
                    if carry.is_empty() {
                        carry = stream
                            .next()
                            .await?
                            .ok_or_else(|| StoreError::Corrupt("object ended early".into()))?;
                    }
                    let take = usize::try_from(left.min(carry.len() as u64)).unwrap_or(0);
                    w.push(&carry[..take]).await?;
                    carry.drain(..take);
                    left -= take as u64;
                }
                let (mut part, _) = w.finish(old.number).await?;
                written.push(part.file_name());
                if part.crc32c != old.crc32c {
                    return Err(StoreError::Corrupt("copy does not match the source".into()));
                }
                part.etag = old.etag.clone();
                part.checksum = old.checksum.clone();
                parts.push(part);
            }
            Ok(())
        }
        .await;
        if let Err(e) = copied {
            self.collect_unconditionally(&written).await;
            return Err(e);
        }
        let new_storage = Storage::Erasure(ErasureInfo {
            k: layout.k as u16,
            m: layout.m as u16,
            block_size: layout.block_size as u32,
            distribution: dist,
            parts,
        });
        let expected = rec.storage.clone();
        let vid = rec.version_id.clone();
        let target = new_storage.clone();
        let swapped = self
            .meta
            .update_version(bucket, key, Some(&vid), &move |r| {
                if r.storage != expected {
                    return Err(MetaError::PreconditionFailed);
                }
                r.storage = target.clone();
                Ok(())
            });
        match swapped {
            Ok(_) => {
                let old_files: Vec<String> = info.parts.iter().map(|p| p.file_name()).collect();
                self.collect_unconditionally(&old_files).await;
                Ok(true)
            }
            Err(e) => {
                self.collect_unconditionally(&written).await;
                match e {
                    MetaError::PreconditionFailed | MetaError::NoSuchVersion => Ok(false),
                    e => Err(e.into()),
                }
            }
        }
    }

    /// One page of the versions (with keys) of `bucket` whose data is in one
    /// of `from`, after `marker`; returns the next marker (`None`: done).
    fn versions_page(
        &self,
        bucket: &str,
        from: &[usize],
        marker: Option<Marker>,
    ) -> Result<(Vec<KeyedVersion>, Option<Marker>)> {
        let q = VersionQuery {
            max_keys: 1000,
            key_marker: marker.as_ref().map(|m| m.0.clone()),
            version_id_marker: marker.map(|m| m.1),
            ..VersionQuery::default()
        };
        let page = self.meta.list_versions(bucket, &q)?;
        let mut out = Vec::new();
        let mut last = None;
        for e in page.entries {
            if let VersionEntry::Version(k, r, _) = e {
                last = Some((k.clone(), r.version_label().to_string()));
                if self.pool_of(&r).is_some_and(|p| from.contains(&p)) {
                    out.push((k, r));
                }
            }
        }
        Ok((out, if page.is_truncated { last } else { None }))
    }

    /// Moves versions of `from` pools to `to()` until `budget` bytes moved.
    async fn move_from(
        &self,
        from: &[usize],
        to: impl Fn() -> usize,
        budget: u64,
        report: &mut MoveReport,
    ) -> Result<()> {
        for (bucket, _) in self.meta.list_buckets()? {
            let mut marker = None;
            loop {
                let (page, next) = self.versions_page(&bucket, from, marker)?;
                for (k, r) in page {
                    if report.bytes >= budget {
                        return Ok(());
                    }
                    // One that would go past the budget waits (for a
                    // rebalance: it would overshoot the even point).
                    if report.bytes.saturating_add(r.size) > budget {
                        continue;
                    }
                    match self.move_version(&bucket, &k, &r, to()).await {
                        Ok(true) => {
                            report.moved += 1;
                            report.bytes += r.size;
                        }
                        Ok(false) | Err(_) => report.skipped += 1,
                    }
                }
                match next {
                    Some(m) => marker = Some(m),
                    None => break,
                }
            }
        }
        Ok(())
    }

    /// How many versions still have data in `from` pools.
    fn count_in(&self, from: &[usize]) -> Result<u64> {
        let mut n = 0;
        for (bucket, _) in self.meta.list_buckets()? {
            let mut marker = None;
            loop {
                let (page, next) = self.versions_page(&bucket, from, marker)?;
                n += page.len() as u64;
                match next {
                    Some(m) => marker = Some(m),
                    None => break,
                }
            }
        }
        Ok(n)
    }

    /// One decommission pass over draining pools: moves their objects to
    /// active pools. A pool with nothing left becomes retired.
    pub async fn drain_pass(&self) -> Result<MoveReport> {
        let draining: Vec<usize> = self
            .pools()
            .iter()
            .enumerate()
            .filter(|(_, p)| p.state == PoolState::Draining)
            .map(|(i, _)| i)
            .collect();
        let mut report = MoveReport::default();
        if draining.is_empty() {
            return Ok(report);
        }
        self.move_from(&draining, || self.choose_pool(), u64::MAX, &mut report)
            .await?;
        // What is left (changed meanwhile, failed, or written by an upload
        // that was in progress) waits for the next pass.
        report.remaining = self.count_in(&draining)?;
        let mut uploads_left = 0;
        for (b, _) in self.meta.list_buckets()? {
            uploads_left += self
                .meta
                .list_uploads(&b)?
                .into_iter()
                .filter(|(_, up)| {
                    up.distribution
                        .first()
                        .and_then(|&d| self.pool_of_drive(usize::from(d)))
                        .is_some_and(|p| draining.contains(&p))
                })
                .count();
        }
        if report.remaining == 0 && uploads_left == 0 {
            for p in draining {
                self.set_pool_state(p, PoolState::Retired)?;
            }
        }
        Ok(report)
    }

    /// One rebalance pass: if the fullest active pool's free fraction is
    /// more than `tolerance` below the emptiest's, moves versions from it to
    /// the emptiest pool, up to `budget` bytes. Needs capacities (call
    /// [`Self::refresh_capacity`] first).
    pub async fn rebalance_pass(&self, tolerance: f64, budget: u64) -> Result<MoveReport> {
        let mut report = MoveReport::default();
        let fraction = |p: &PoolInfo| {
            if p.total == 0 {
                None
            } else {
                Some(p.free as f64 / p.total as f64)
            }
        };
        let pools = self.pools();
        let active: Vec<(usize, f64)> = pools
            .iter()
            .enumerate()
            .filter(|(_, p)| p.state == PoolState::Active)
            .filter_map(|(i, p)| fraction(p).map(|f| (i, f)))
            .collect();
        let (Some(&(full, f_full)), Some(&(empty, f_empty))) = (
            active.iter().min_by(|a, b| a.1.total_cmp(&b.1)),
            active.iter().max_by(|a, b| a.1.total_cmp(&b.1)),
        ) else {
            return Ok(report);
        };
        if full == empty || f_empty - f_full <= tolerance {
            return Ok(report);
        }
        // Move only what evens the two: m raw bytes leave `full` and land
        // in `empty` when (ff + m) / tf = (fe - m) / te. Versions count
        // their object size, so convert with the source sets' overhead
        // (k data of k + m shards). Without this cap a pass with room in
        // its budget would move everything across, and the next pass all
        // of it back.
        let (pf, pe) = (&pools[full], &pools[empty]);
        let raw = (pe.free as f64 * pf.total as f64 - pf.free as f64 * pe.total as f64)
            / (pf.total as f64 + pe.total as f64);
        let ratio = self
            .topo()
            .sets
            .iter()
            .find(|s| s.pool == full)
            .map_or(1.0, |s| {
                s.layout.k as f64 / (s.layout.k + s.layout.m) as f64
            });
        let even = (raw.max(0.0) * ratio) as u64;
        self.move_from(&[full], || empty, budget.min(even), &mut report)
            .await?;
        Ok(report)
    }
}
