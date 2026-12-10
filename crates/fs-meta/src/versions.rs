//! Every version of one object as one value, and listings over a sorted
//! sequence of such values.
//!
//! This is the object model of [`crate::MetaStore`] without redb: the
//! cluster keeps one `Versions` per key (like MinIO keeps every version of
//! an object in one metadata file), so every change to an object is a
//! single-key compare-and-swap. The semantics (null versions, delete
//! markers, promotion, conditions, object lock) are those of `MetaStore`;
//! `tests::matches_metastore` checks that with random operation sequences
//! applied to both.

use crate::codec::{DecodeError, Reader, Writer};
use crate::store::version_id_for;
use crate::{
    DeleteRequest, Deleted, Installed, ListEntry, ListPage, ListQuery, MetaError, ObjectRecord,
    PutCondition, VersionEntry, VersionPage, VersionQuery, Versioning, lock_blocks_delete,
};

/// The order (`vseq`) of a new version of a key whose highest so far is
/// `floor`, written at `now_ms` on a site with `salt` (its low 10 bits):
/// above `floor` and at least the time in ms << 10, with the site's salt in
/// the low bits. Versions of one key then order by time, the same way on
/// every site that holds them, and two sites writing a key in the same
/// millisecond (or after seeing the same newest version) get different
/// orders and so different version ids, as long as their salts differ.
pub fn next_vseq(floor: u64, now_ms: u64, salt: u64) -> u64 {
    let base = (floor + 1).max(now_ms << 10);
    let v = (base & !0x3FF) | (salt & 0x3FF);
    if v < base { v + 0x400 } else { v }
}

/// The order of a replicated version, the same on every site: recovered
/// from a Flashscribe version id (which encodes it), else derived from the
/// modification time and the id (a foreign id, such as MinIO's UUIDs).
pub fn replica_vseq(version_id: &str, key: &str, last_modified_ms: u64) -> u64 {
    if version_id.len() == 32
        && version_id.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(v) = u64::from_str_radix(&version_id[16..], 16)
        && crate::store::version_id_for(v, key) == version_id
    {
        return v;
    }
    // FNV-1a of the id in the low 10 bits.
    let h = version_id.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    (last_modified_ms << 10) | (h & 0x3FF)
}

/// The order of versions removed while their `vseq` was not yet behind the
/// clock, per key, so that a new version of that key cannot be given a
/// removed one's `vseq` (and so its version id): once the newest version is
/// removed, the key's own floor drops below it, and a write in the same
/// millisecond (or one after a replica from a site whose clock runs ahead)
/// would land on it again. Entries are dropped once the clock passes them,
/// normally within a millisecond. Kept in memory: a restart takes longer
/// than that window, except after replicas from a clock seconds ahead.
#[derive(Debug, Default)]
pub struct Floors(std::sync::Mutex<std::collections::HashMap<(String, String), u64>>);

impl Floors {
    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<(String, String), u64>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The floor for a new version of `key` at `now_ms` (0: none).
    pub fn get(&self, bucket: &str, key: &str, now_ms: u64) -> u64 {
        let m = self.lock();
        if m.is_empty() {
            return 0;
        }
        m.get(&(bucket.to_string(), key.to_string()))
            .copied()
            .filter(|v| *v >= now_ms << 10)
            .unwrap_or(0)
    }

    /// Notes that a version of `key` with order `vseq` was removed at `now_ms`.
    pub fn removed(&self, bucket: &str, key: &str, vseq: u64, now_ms: u64) {
        let mut m = self.lock();
        if m.len() >= 1024 {
            m.retain(|_, v| *v >= now_ms << 10);
        }
        if vseq >= now_ms << 10 {
            let e = m.entry((bucket.to_string(), key.to_string())).or_insert(0);
            *e = (*e).max(vseq);
        }
    }
}

/// All versions of one key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Versions {
    /// The current version (not a delete marker), if any.
    pub current: Option<ObjectRecord>,
    /// Noncurrent versions and delete markers, newest (highest `vseq`) first.
    pub stashed: Vec<ObjectRecord>,
}

const FORMAT: u8 = 1;

impl Versions {
    /// Whether nothing is left (the key can be removed).
    pub fn is_empty(&self) -> bool {
        self.current.is_none() && self.stashed.is_empty()
    }

    /// The highest `vseq` used under this key.
    pub fn max_vseq(&self) -> u64 {
        self.current
            .iter()
            .chain(&self.stashed)
            .map(|r| r.vseq)
            .max()
            .unwrap_or(0)
    }

    /// Every version, in listing order: current, then newest first.
    pub fn in_order(&self) -> impl Iterator<Item = &ObjectRecord> {
        self.current.iter().chain(self.stashed.iter())
    }

    /// Encodes all versions.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(FORMAT);
        match &self.current {
            Some(c) => w.u8(1).bytes(&c.encode()),
            None => w.u8(0),
        };
        w.u32(u32::try_from(self.stashed.len()).unwrap_or(u32::MAX));
        for r in &self.stashed {
            w.bytes(&r.encode());
        }
        w.finish()
    }

    /// Decodes [`Self::encode`]'s output.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let (mut r, v) = Reader::new(b)?;
        if v != FORMAT {
            return Err(DecodeError(format!("unknown versions format {v}")));
        }
        let current = match r.u8()? {
            0 => None,
            _ => Some(ObjectRecord::decode(r.bytes()?)?),
        };
        let n = r.u32()?;
        let mut stashed = Vec::with_capacity(n.min(1 << 16) as usize);
        for _ in 0..n {
            stashed.push(ObjectRecord::decode(r.bytes()?)?);
        }
        r.end()?;
        Ok(Self { current, stashed })
    }

    fn stash(&mut self, rec: ObjectRecord) {
        let at = self
            .stashed
            .iter()
            .position(|s| s.vseq < rec.vseq)
            .unwrap_or(self.stashed.len());
        self.stashed.insert(at, rec);
    }

    fn unstash(&mut self, version_id: &str) -> Option<ObjectRecord> {
        let i = self
            .stashed
            .iter()
            .position(|s| s.version_id == version_id)?;
        Some(self.stashed.remove(i))
    }

    /// After a removal: the newest stashed version becomes current again,
    /// unless it is a delete marker.
    fn promote(&mut self) {
        if self.current.is_some() {
            return;
        }
        if self.stashed.first().is_some_and(|n| !n.delete_marker) {
            self.current = Some(self.stashed.remove(0));
        }
    }

    /// Makes room for a new current version; returns unreachable files.
    fn displace(&mut self, new_version_id: &str) -> Vec<String> {
        let mut garbage = Vec::new();
        if let Some(cur) = self.current.take() {
            if new_version_id.is_empty() && cur.version_id.is_empty() {
                garbage.extend(cur.part_files());
            } else {
                self.stash(cur);
            }
        }
        if new_version_id.is_empty()
            && let Some(old) = self.unstash("")
        {
            garbage.extend(old.part_files());
        }
        garbage
    }

    /// Installs `rec` as the new current version, with order `vseq` (higher
    /// than every earlier one under this key).
    pub fn install(
        &mut self,
        key: &str,
        versioning: Versioning,
        vseq: u64,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        if *cond == PutCondition::Replica {
            return Ok(self.install_replica(rec));
        }
        if *cond != PutCondition::Always && !cond.holds(self.current.as_ref()) {
            return Err(MetaError::PreconditionFailed);
        }
        let mut rec = rec.clone();
        rec.vseq = vseq;
        rec.version_id = match versioning {
            Versioning::Enabled => version_id_for(vseq, key),
            _ => String::new(),
        };
        rec.delete_marker = false;
        let mut garbage = self.displace(&rec.version_id);
        let keep = rec.part_files();
        garbage.retain(|f| !keep.contains(f));
        self.current = Some(rec.clone());
        Ok(Installed {
            record: rec,
            garbage,
        })
    }

    /// Installs a version replicated from another site, keeping its
    /// version id, `vseq` and modification time, at its place in the
    /// order: on top if it is the newest (a delete marker then hides the
    /// current version), else among the noncurrent versions. A version id
    /// the key already has is left as it is (replication is at least once).
    /// A null version replaces an older null version and is dropped if the
    /// one here is newer. `garbage` lists the files no longer referenced:
    /// a replaced version's, or the replica's own if it was not kept.
    pub fn install_replica(&mut self, rec: &ObjectRecord) -> Installed {
        let unused = |r: &ObjectRecord| Installed {
            record: r.clone(),
            garbage: rec.part_files(),
        };
        let existing = self
            .in_order()
            .find(|v| v.version_id == rec.version_id)
            .cloned();
        let mut garbage = Vec::new();
        if let Some(old) = existing {
            if !rec.version_id.is_empty() || old.vseq >= rec.vseq {
                return unused(&old);
            }
            // An older null version: replaced.
            if self
                .current
                .as_ref()
                .is_some_and(|c| c.version_id.is_empty())
            {
                self.current = None;
            } else {
                self.unstash("");
            }
            garbage.extend(old.part_files());
        }
        let newest = self.in_order().map(|v| v.vseq).max().unwrap_or(0);
        if rec.vseq > newest {
            if let Some(cur) = self.current.take() {
                self.stash(cur);
            }
            if rec.delete_marker {
                self.stash(rec.clone());
            } else {
                self.current = Some(rec.clone());
            }
        } else {
            self.stash(rec.clone());
            self.promote();
        }
        let keep = rec.part_files();
        garbage.retain(|f| !keep.contains(f));
        Installed {
            record: rec.clone(),
            garbage,
        }
    }

    /// Deletes the current version (adding a marker when versioned) or one
    /// version; `vseq` orders a new marker.
    pub fn delete(
        &mut self,
        key: &str,
        versioning: Versioning,
        vseq: u64,
        req: &DeleteRequest,
    ) -> Result<Deleted, MetaError> {
        let mut out = Deleted::default();
        match &req.version_id {
            None if versioning == Versioning::Unversioned => {
                if let Some(cur) = self.current.take() {
                    out.garbage = cur.part_files();
                    out.existed = true;
                }
            }
            None => {
                let marker = ObjectRecord {
                    last_modified_ms: req.now_ms,
                    version_id: match versioning {
                        Versioning::Enabled => version_id_for(vseq, key),
                        _ => String::new(),
                    },
                    vseq,
                    delete_marker: true,
                    ..ObjectRecord::default()
                };
                out.garbage = self.displace(&marker.version_id);
                out.version_id = Some(marker.version_label().to_string());
                self.stash(marker);
                out.delete_marker = true;
                out.existed = true;
            }
            Some(vid) => {
                let removed = if self.current.as_ref().is_some_and(|c| c.version_id == *vid) {
                    let cur = self.current.as_ref().expect("checked");
                    if lock_blocks_delete(cur, req.now_ms, req.bypass_governance) {
                        return Err(MetaError::ObjectLocked);
                    }
                    self.current.take()
                } else {
                    if let Some(o) = self.stashed.iter().find(|s| s.version_id == *vid)
                        && lock_blocks_delete(o, req.now_ms, req.bypass_governance)
                    {
                        return Err(MetaError::ObjectLocked);
                    }
                    self.unstash(vid)
                };
                out.version_id = Some(if vid.is_empty() {
                    "null".into()
                } else {
                    vid.clone()
                });
                if let Some(r) = removed {
                    out.delete_marker = r.delete_marker;
                    out.garbage = r.part_files();
                    out.existed = true;
                    self.promote();
                }
            }
        }
        Ok(out)
    }

    /// A version: `None` for the latest (which may be a delete marker),
    /// `Some("")` for the null version.
    pub fn get_version(&self, version_id: Option<&str>) -> Option<ObjectRecord> {
        match version_id {
            None => self
                .current
                .clone()
                .or_else(|| self.stashed.first().filter(|r| r.delete_marker).cloned()),
            Some(vid) => self
                .current
                .iter()
                .chain(&self.stashed)
                .find(|r| r.version_id == vid)
                .cloned(),
        }
    }

    /// Changes a version in place; `f` may refuse.
    pub fn update_version(
        &mut self,
        version_id: Option<&str>,
        f: &dyn Fn(&mut ObjectRecord) -> Result<(), MetaError>,
    ) -> Result<ObjectRecord, MetaError> {
        match (&mut self.current, version_id) {
            (Some(c), None) => {
                f(c)?;
                Ok(c.clone())
            }
            (Some(c), Some(vid)) if c.version_id == vid => {
                f(c)?;
                Ok(c.clone())
            }
            (_, Some(vid)) => {
                let i = self
                    .stashed
                    .iter()
                    .position(|s| s.version_id == vid)
                    .ok_or(MetaError::NoSuchVersion)?;
                let mut rec = self.stashed[i].clone();
                f(&mut rec)?;
                self.stashed[i] = rec.clone();
                Ok(rec)
            }
            (None, None) => match self.stashed.first() {
                // As in MetaStore: a latest delete marker is offered to `f`
                // (which refuses markers) but not changed.
                Some(m) if m.delete_marker => {
                    let mut m = m.clone();
                    f(&mut m)?;
                    Ok(m)
                }
                _ => Err(MetaError::NoSuchVersion),
            },
        }
    }
}

const MAX_CHAR: char = char::MAX;

/// A `ListObjects` page from `(key, versions)` pairs in key order, starting
/// at or before the first key the query can return.
pub fn list_objects<I, S, V>(items: I, q: &ListQuery) -> ListPage
where
    I: IntoIterator<Item = (S, V)>,
    S: AsRef<str>,
    V: std::borrow::Borrow<Versions>,
{
    let mut page = ListPage::default();
    if q.max_keys == 0 {
        return page;
    }
    let delim = q.delimiter.as_deref().filter(|d| !d.is_empty());
    // A start-after that is itself a common prefix skips that whole group.
    let start_after = q
        .start_after
        .as_deref()
        .filter(|sa| *sa >= q.prefix.as_str());
    let mut skip: Option<String> = None;
    if let (Some(sa), Some(d)) = (start_after, delim)
        && let Some(rest) = sa.strip_prefix(q.prefix.as_str())
        && rest.ends_with(d)
        && rest.find(d) == Some(rest.len() - d.len())
    {
        skip = Some(sa.to_string());
    }
    for (key, v) in items {
        let (key, v) = (key.as_ref(), v.borrow());
        if key < q.prefix.as_str() || start_after.is_some_and(|sa| key <= sa) {
            continue;
        }
        if !key.starts_with(q.prefix.as_str()) {
            break;
        }
        let Some(cur) = &v.current else { continue };
        if skip.as_deref().is_some_and(|s| key.starts_with(s)) {
            continue;
        }
        if page.entries.len() == q.max_keys {
            page.is_truncated = true;
            break;
        }
        if let Some(d) = delim {
            let rest = &key[q.prefix.len()..];
            if let Some(i) = rest.find(d) {
                let cp = format!("{}{}", q.prefix, &rest[..i + d.len()]);
                page.entries.push(ListEntry::Prefix(cp.clone()));
                skip = Some(cp);
                continue;
            }
        }
        page.entries
            .push(ListEntry::Object(key.to_string(), cur.clone()));
    }
    let _ = MAX_CHAR;
    page
}

/// A `ListObjectVersions` page from `(key, versions)` pairs in key order.
pub fn list_versions<I, S, V>(items: I, q: &VersionQuery) -> VersionPage
where
    I: IntoIterator<Item = (S, V)>,
    S: AsRef<str>,
    V: std::borrow::Borrow<Versions>,
{
    let mut page = VersionPage::default();
    if q.max_keys == 0 {
        return page;
    }
    let delim = q.delimiter.as_deref().filter(|d| !d.is_empty());
    let start = match &q.key_marker {
        Some(m) if m.as_str() > q.prefix.as_str() => m.clone(),
        _ => q.prefix.clone(),
    };
    let marker_key = q.key_marker.as_deref().unwrap_or("");
    let marker_vid = q
        .version_id_marker
        .as_deref()
        .filter(|_| q.key_marker.is_some())
        .map(|m| if m == "null" { "" } else { m });
    let mut passed_marker_version = false;
    let mut last_prefix: Option<String> = None;
    'keys: for (key, v) in items {
        let (key, v) = (key.as_ref(), v.borrow());
        if key < start.as_str() {
            continue;
        }
        if !key.starts_with(q.prefix.as_str()) {
            break;
        }
        for (i, rec) in v.in_order().enumerate() {
            let is_latest = i == 0;
            if q.key_marker.is_some() {
                if key < marker_key {
                    continue;
                }
                if key == marker_key {
                    match marker_vid {
                        None => continue,
                        Some(mv) => {
                            if !passed_marker_version {
                                passed_marker_version = rec.version_id == mv;
                                continue;
                            }
                        }
                    }
                }
            }
            if let Some(d) = delim {
                let rest = &key[q.prefix.len()..];
                if let Some(i) = rest.find(d) {
                    let cp = format!("{}{}", q.prefix, &rest[..i + d.len()]);
                    if last_prefix.as_deref() == Some(cp.as_str())
                        || q.key_marker.as_deref() == Some(cp.as_str())
                    {
                        continue;
                    }
                    if page.entries.len() == q.max_keys {
                        page.is_truncated = true;
                        break 'keys;
                    }
                    last_prefix = Some(cp.clone());
                    page.entries.push(VersionEntry::Prefix(cp));
                    continue;
                }
            }
            if page.entries.len() == q.max_keys {
                page.is_truncated = true;
                break 'keys;
            }
            page.entries.push(VersionEntry::Version(
                key.to_string(),
                rec.clone(),
                is_latest,
            ));
        }
    }
    page
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use fs_sim::{FaultConfig, SimDisk, SimRng};

    use super::*;
    use crate::{BucketRecord, ErasureInfo, ErasurePart, MetaStore, Storage};

    /// A tiny deterministic generator for the test.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[self.below(xs.len() as u64) as usize]
        }
    }

    const KEYS: &[&str] = &["a", "a/b", "a/c/d", "b", "b/x", "c"];

    fn record(rng: &mut Rng, n: u64) -> ObjectRecord {
        let inline = vec![7u8; (n % 5) as usize];
        let mut rec = ObjectRecord {
            size: inline.len() as u64,
            etag: format!("{:032x}", rng.below(4)),
            last_modified_ms: 1000 + n,
            storage: Storage::Inline(inline),
            ..ObjectRecord::default()
        };
        if rng.below(3) == 0 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&n.to_le_bytes());
            rec.size = n;
            rec.storage = Storage::Erasure(ErasureInfo {
                k: 1,
                m: 0,
                block_size: 1024,
                distribution: vec![0],
                parts: vec![ErasurePart {
                    number: 1,
                    id,
                    size: n,
                    etag: rec.etag.clone(),
                    crc32c: 0,
                    checksum: None,
                }],
            });
        }
        match rng.below(6) {
            0 => rec.sys.push(("legal-hold".into(), "ON".into())),
            1 => {
                rec.sys.push(("lock-mode".into(), "GOVERNANCE".into()));
                rec.sys.push(("lock-until".into(), "5000".into()));
            }
            _ => {}
        }
        rec
    }

    #[test]
    fn matches_metastore() {
        for seed in 1..=60u64 {
            run(seed);
        }
    }

    fn run(seed: u64) {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let disk = SimDisk::new(SimRng::new(seed), FaultConfig::CRASH_ONLY);
        let store = MetaStore::open(&disk, "m").expect("open");
        let bucket = "bkt";
        store
            .create_bucket(bucket, &BucketRecord::default())
            .expect("bucket");
        let mut versioning = Versioning::Unversioned;
        let mut model: BTreeMap<String, Versions> = BTreeMap::new();
        let floors = Floors::default();
        for step in 0..400u64 {
            let key = *rng.pick(KEYS);
            let floor = model.get(key).map_or(0, Versions::max_vseq);
            // (What the store adds to it for removed versions.)
            let floor_at = |now_ms| floor.max(floors.get(bucket, key, now_ms));
            let ctx = format!("seed {seed} step {step} key {key}");
            match rng.below(12) {
                10 | 11 => {
                    // A replicated version: an id seen before (a redelivery),
                    // the null version, or a new one, at a random time (maybe
                    // older than what the key has).
                    let v = model.entry(key.to_string()).or_default();
                    let mut rec = record(&mut rng, step);
                    rec.last_modified_ms = 1 + rng.below(12_000);
                    let known: Vec<ObjectRecord> = v.in_order().cloned().collect();
                    match rng.below(5) {
                        0 if !known.is_empty() => rec = rng.pick(&known).clone(),
                        1 => rec.version_id = String::new(),
                        _ => rec.version_id = format!("site-b-{step}"),
                    }
                    rec.delete_marker = rng.below(4) == 0;
                    if rec.delete_marker {
                        rec.storage = Storage::Inline(Vec::new());
                        rec.size = 0;
                    }
                    rec.vseq = replica_vseq(&rec.version_id, key, rec.last_modified_ms);
                    let want = store.install_replica(bucket, key, &rec);
                    let got = v.install_replica(&rec);
                    assert_eq!(Ok(got), want, "replica {ctx}");
                }
                0..=3 => {
                    let rec = record(&mut rng, step);
                    let vseq = next_vseq(floor_at(rec.last_modified_ms), rec.last_modified_ms, 0);
                    let cond = match rng.below(6) {
                        0 => PutCondition::IfAbsent,
                        1 => PutCondition::IfEtag(format!("{:032x}", rng.below(4))),
                        2 => PutCondition::IfExists,
                        3 => PutCondition::IfNotEtag(format!("{:032x}", rng.below(4))),
                        _ => PutCondition::Always,
                    };
                    let want = store.put_object_if(bucket, key, &rec, &cond);
                    let v = model.entry(key.to_string()).or_default();
                    let got = v.install(key, versioning, vseq, &rec, &cond);
                    assert_eq!(got, want, "put {ctx}");
                }
                4..=6 => {
                    let v = model.entry(key.to_string()).or_default();
                    let vid = match rng.below(4) {
                        0 => None,
                        1 => Some(String::new()),
                        2 => Some("nope".to_string()),
                        _ => {
                            let ids: Vec<String> =
                                v.in_order().map(|r| r.version_id.clone()).collect();
                            if ids.is_empty() {
                                None
                            } else {
                                Some(rng.pick(&ids).clone())
                            }
                        }
                    };
                    let req = DeleteRequest {
                        version_id: vid,
                        now_ms: 1000 + rng.below(8000),
                        bypass_governance: rng.below(2) == 0,
                    };
                    let want = store.delete_object(bucket, key, &req);
                    let removed = req
                        .version_id
                        .as_deref()
                        .and_then(|vid| v.get_version(Some(vid)))
                        .map(|r| r.vseq);
                    let got = v.delete(
                        key,
                        versioning,
                        next_vseq(floor_at(req.now_ms), req.now_ms, 0),
                        &req,
                    );
                    if let (Some(vseq), Ok(d)) = (removed, &got)
                        && d.existed
                    {
                        floors.removed(bucket, key, vseq, req.now_ms);
                    }
                    assert_eq!(got, want, "delete {ctx} {req:?}");
                }
                7 => {
                    let next = if rng.below(2) == 0 {
                        Versioning::Enabled
                    } else {
                        Versioning::Suspended
                    };
                    store
                        .update_bucket(bucket, |b| {
                            b.versioning = next;
                            Ok(())
                        })
                        .expect("versioning");
                    versioning = next;
                }
                8 => {
                    let v = model.entry(key.to_string()).or_default();
                    let ids: Vec<String> = v.in_order().map(|r| r.version_id.clone()).collect();
                    let vid = if ids.is_empty() || rng.below(2) == 0 {
                        None
                    } else {
                        Some(rng.pick(&ids).clone())
                    };
                    let tag = format!("t{step}");
                    let f = |r: &mut ObjectRecord| {
                        if r.delete_marker {
                            return Err(MetaError::InvalidState("delete-marker".into()));
                        }
                        r.tags = vec![("k".into(), tag.clone())];
                        Ok(())
                    };
                    let want = store.update_version(bucket, key, vid.as_deref(), f);
                    let got = v.update_version(vid.as_deref(), &f);
                    assert_eq!(got, want, "update {ctx}");
                }
                _ => {
                    let v = model.entry(key.to_string()).or_default();
                    for vid in [None, Some(""), Some("nope")] {
                        assert_eq!(
                            Ok(v.get_version(vid)),
                            store.get_version(bucket, key, vid),
                            "get {ctx} {vid:?}"
                        );
                    }
                }
            }
            model.retain(|_, v| !v.is_empty());
            // Listings with random parameters.
            let prefix = rng.pick(&["", "a", "a/", "b", "z"]).to_string();
            let delimiter = rng.pick(&[None, Some("/".to_string())]).clone();
            let max_keys = 1 + rng.below(4) as usize;
            let items = || model.iter().map(|(k, v)| (k.as_str(), v));
            let lq = ListQuery {
                prefix: prefix.clone(),
                delimiter: delimiter.clone(),
                start_after: rng
                    .pick(&[None, Some("a".into()), Some("a/".into()), Some("b".into())])
                    .clone(),
                max_keys,
            };
            assert_eq!(
                Ok(list_objects(items(), &lq)),
                store.list_objects(bucket, &lq),
                "list {ctx} {lq:?}"
            );
            let mut vmark: Vec<String> = vec!["null".into(), "nope".into()];
            for v in model.values() {
                vmark.extend(v.in_order().map(|r| r.version_label().to_string()));
            }
            let vq = VersionQuery {
                prefix,
                delimiter,
                key_marker: rng
                    .pick(&[None, Some("a".into()), Some("a/".into()), Some("b".into())])
                    .clone(),
                version_id_marker: if rng.below(2) == 0 {
                    None
                } else {
                    Some(rng.pick(&vmark).clone())
                },
                max_keys,
            };
            assert_eq!(
                Ok(list_versions(items(), &vq)),
                store.list_versions(bucket, &vq),
                "versions {ctx} {vq:?}"
            );
        }
        // Round trip through the encoding.
        for v in model.values() {
            assert_eq!(&Versions::decode(&v.encode()).expect("decode"), v);
        }
    }
}
