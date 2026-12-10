//! Object metadata on an ordered, linearizable key-value store with
//! compare-and-swap: the cluster's Raft ranges (M6), or a map in tests.
//!
//! Layout (keys are bytes, compared bytewise):
//!
//! | Key | Value |
//! |---|---|
//! | `B/<bucket>` | bucket id (8 bytes) + [`BucketRecord`] |
//! | `O/<bucket>/<id hex>/<object key>` | [`Versions`]: every version of the object |
//! | `U/<upload id>` | [`UploadRecord`] |
//! | `I` | all IAM records (one value, so changes are atomic) |
//! | `E#`, `E/<seq>` | event outbox counter and events |
//! | `G/<file>` | data files queued for deletion |
//!
//! Every change to one object, bucket or upload is a single-key
//! compare-and-swap, retried on conflict, so concurrent writers on
//! different nodes serialize per key. The bucket id in object keys makes a
//! deleted and recreated bucket start empty even if a racing write landed
//! under the old one. Garbage (data files a change made unreachable) is
//! queued after the change commits: a crash in between leaks files (found
//! by the orphan scan) but never queues a live one.

use std::collections::{BTreeSet, VecDeque};

use crate::codec::{Reader, Writer};
use crate::versions::{self, Versions};
use crate::{
    BucketRecord, DeleteRequest, Deleted, Edit, ErasurePart, Installed, ListPage, ListQuery,
    MetaBackend, MetaError, ObjectRecord, PutCondition, UploadRecord, VersionPage, VersionQuery,
};

/// Scan rows: `(key, value)` in key order.
pub type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// An ordered key-value store with linearizable reads and compare-and-swap.
pub trait Kv: Send + Sync + std::fmt::Debug {
    /// A key's value.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String>;
    /// Sets (`Some`) or removes (`None`) `key` if its value is `expect`
    /// (`None`: absent); whether it applied.
    fn cas(&self, key: &[u8], expect: Option<&[u8]>, value: Option<&[u8]>) -> Result<bool, String>;
    /// Sets or removes `key` unconditionally.
    fn put(&self, key: &[u8], value: Option<&[u8]>) -> Result<(), String>;
    /// Up to `limit` rows with `start <= key < end`, in key order.
    fn scan(&self, start: &[u8], end: &[u8], limit: usize) -> Result<Rows, String>;
}

/// Picks a version order for a key whose highest so far is `floor`: must
/// return more than `floor`, and should never repeat across deletions of
/// the key (a time-based value does that).
pub type VseqSource = Box<dyn Fn(u64) -> u64 + Send + Sync>;

/// A `vseq` from the wall clock: `max(floor + 1, now_ms << 10)`.
pub fn wall_vseq(clock: std::sync::Arc<dyn fs_core_io::Clock>) -> VseqSource {
    Box::new(move |floor| {
        let ms = u64::try_from(clock.wall_unix_nanos() / 1_000_000).unwrap_or(0);
        (floor + 1).max(ms << 10)
    })
}

/// [`MetaBackend`] over a [`Kv`].
pub struct KvMeta<K> {
    kv: K,
    vseq: VseqSource,
    /// This site's salt in new versions' order.
    salt: std::sync::atomic::AtomicU64,
    /// Removed versions' order not yet behind the clock.
    floors: crate::versions::Floors,
}

impl<K: std::fmt::Debug> std::fmt::Debug for KvMeta<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvMeta")
            .field("kv", &self.kv)
            .finish_non_exhaustive()
    }
}

const RETRIES: usize = 100;

fn storage(e: String) -> MetaError {
    MetaError::Storage(e)
}

fn corrupt(e: crate::codec::DecodeError) -> MetaError {
    MetaError::Corrupt(e.0)
}

/// The smallest key greater than every key starting with `p`.
fn prefix_end(p: &[u8]) -> Vec<u8> {
    let mut e = p.to_vec();
    while let Some(last) = e.pop() {
        if last < 0xFF {
            e.push(last + 1);
            return e;
        }
    }
    vec![0xFF; 8] // all 0xFF: effectively unbounded for our keys
}

fn bucket_key(name: &str) -> Vec<u8> {
    format!("B/{name}").into_bytes()
}

fn objects_prefix(name: &str, id: u64) -> Vec<u8> {
    format!("O/{name}/{id:016x}/").into_bytes()
}

fn upload_key(id: &str) -> Vec<u8> {
    format!("U/{id}").into_bytes()
}

const IAM_KEY: &[u8] = b"I";
const EVENT_SEQ: &[u8] = b"E#";

fn event_key(id: u64) -> Vec<u8> {
    let mut k = b"E/".to_vec();
    k.extend_from_slice(&id.to_be_bytes());
    k
}

fn gc_key(file: &str) -> Vec<u8> {
    format!("G/{file}").into_bytes()
}

fn encode_bucket(id: u64, rec: &BucketRecord) -> Vec<u8> {
    let mut v = id.to_be_bytes().to_vec();
    v.extend_from_slice(&rec.encode());
    v
}

fn decode_bucket(v: &[u8]) -> Result<(u64, BucketRecord), MetaError> {
    if v.len() < 8 {
        return Err(MetaError::Corrupt("short bucket entry".into()));
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&v[..8]);
    Ok((
        u64::from_be_bytes(id),
        BucketRecord::decode(&v[8..]).map_err(corrupt)?,
    ))
}

/// Rows of `[start, end)`, fetched a page at a time.
struct Scan<'a, K> {
    kv: &'a K,
    next: Vec<u8>,
    end: Vec<u8>,
    buf: VecDeque<(Vec<u8>, Vec<u8>)>,
    done: bool,
    err: Option<String>,
}

impl<'a, K: Kv> Scan<'a, K> {
    fn new(kv: &'a K, start: Vec<u8>, end: Vec<u8>) -> Self {
        Self {
            kv,
            next: start,
            end,
            buf: VecDeque::new(),
            done: false,
            err: None,
        }
    }
}

impl<K: Kv> Iterator for Scan<'_, K> {
    type Item = (Vec<u8>, Vec<u8>);
    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() && !self.done {
            const PAGE: usize = 500;
            match self.kv.scan(&self.next, &self.end, PAGE) {
                Ok(rows) => {
                    if rows.len() < PAGE {
                        self.done = true;
                    }
                    if let Some((k, _)) = rows.last() {
                        self.next = k.clone();
                        self.next.push(0);
                    }
                    self.buf.extend(rows);
                }
                Err(e) => {
                    self.err = Some(e);
                    self.done = true;
                }
            }
        }
        self.buf.pop_front()
    }
}

impl<K: Kv> KvMeta<K> {
    /// Metadata over `kv`, ordering versions with `vseq`.
    pub fn new(kv: K, vseq: VseqSource) -> Self {
        Self {
            kv,
            vseq,
            salt: std::sync::atomic::AtomicU64::new(0),
            floors: crate::versions::Floors::default(),
        }
    }

    /// The key-value store.
    pub fn kv(&self) -> &K {
        &self.kv
    }

    fn bucket(&self, name: &str) -> Result<(u64, BucketRecord), MetaError> {
        let v = self
            .kv
            .get(&bucket_key(name))
            .map_err(storage)?
            .ok_or(MetaError::NoSuchBucket)?;
        decode_bucket(&v)
    }

    fn object_key(&self, bucket: &str, key: &str) -> Result<(Vec<u8>, BucketRecord), MetaError> {
        let (id, rec) = self.bucket(bucket)?;
        let mut k = objects_prefix(bucket, id);
        k.extend_from_slice(key.as_bytes());
        Ok((k, rec))
    }

    fn load_versions(&self, key: &[u8]) -> Result<(Option<Vec<u8>>, Versions), MetaError> {
        let raw = self.kv.get(key).map_err(storage)?;
        let v = match &raw {
            Some(b) => Versions::decode(b).map_err(corrupt)?,
            None => Versions::default(),
        };
        Ok((raw, v))
    }

    /// Read-modify-CAS on one object; `f` returns the result and whether
    /// anything changed.
    /// `now_ms` orders a new version (see [`crate::versions::next_vseq`]).
    fn modify_object<T>(
        &self,
        bucket: &str,
        key: &str,
        now_ms: u64,
        f: impl Fn(&BucketRecord, u64, &mut Versions) -> Result<(T, bool), MetaError>,
    ) -> Result<T, MetaError> {
        for _ in 0..RETRIES {
            let (k, b) = self.object_key(bucket, key)?;
            let (raw, mut v) = self.load_versions(&k)?;
            let vseq = crate::versions::next_vseq(
                v.max_vseq().max(self.floors.get(bucket, key, now_ms)),
                now_ms,
                self.salt.load(std::sync::atomic::Ordering::SeqCst),
            );
            let (out, changed) = f(&b, vseq, &mut v)?;
            if !changed {
                return Ok(out);
            }
            let new = (!v.is_empty()).then(|| v.encode());
            if self
                .kv
                .cas(&k, raw.as_deref(), new.as_deref())
                .map_err(storage)?
            {
                return Ok(out);
            }
        }
        Err(MetaError::Storage(format!(
            "too much contention on {bucket}/{key}"
        )))
    }

    /// Read-modify-CAS on any key holding an encoded value.
    fn modify<T, V>(
        &self,
        key: &[u8],
        decode: impl Fn(&[u8]) -> Result<V, MetaError>,
        encode: impl Fn(&V) -> Vec<u8>,
        f: impl Fn(Option<V>) -> Result<(T, Option<V>), MetaError>,
    ) -> Result<T, MetaError> {
        for _ in 0..RETRIES {
            let raw = self.kv.get(key).map_err(storage)?;
            let cur = raw.as_deref().map(&decode).transpose()?;
            let (out, next) = f(cur)?;
            let new = next.as_ref().map(&encode);
            if self
                .kv
                .cas(key, raw.as_deref(), new.as_deref())
                .map_err(storage)?
            {
                return Ok(out);
            }
        }
        Err(MetaError::Storage("too much contention".into()))
    }

    fn queue_gc(&self, files: &[String], keep: &[String]) -> Result<(), MetaError> {
        for f in files.iter().filter(|f| !keep.contains(f)) {
            self.kv.put(&gc_key(f), Some(b"")).map_err(storage)?;
        }
        Ok(())
    }

    fn scan_all(&self, prefix: &[u8]) -> Result<Rows, MetaError> {
        let mut s = Scan::new(&self.kv, prefix.to_vec(), prefix_end(prefix));
        let rows: Vec<_> = s.by_ref().collect();
        match s.err {
            Some(e) => Err(storage(e)),
            None => Ok(rows),
        }
    }

    /// `(object key, versions)` of a bucket from `from` on, lazily.
    fn objects_from<'a>(
        &'a self,
        bucket: &str,
        from: &str,
    ) -> Result<(Scan<'a, K>, usize), MetaError> {
        let (id, _) = self.bucket(bucket)?;
        let p = objects_prefix(bucket, id);
        let mut start = p.clone();
        start.extend_from_slice(from.as_bytes());
        Ok((Scan::new(&self.kv, start, prefix_end(&p)), p.len()))
    }
}

/// Decodes scan rows into `(object key, versions)`, stopping at the first
/// corrupt row (reported through `err`).
fn decoded<'a, I>(
    rows: I,
    skip: usize,
    err: &'a std::cell::RefCell<Option<MetaError>>,
) -> impl Iterator<Item = (String, Versions)> + 'a
where
    I: Iterator<Item = (Vec<u8>, Vec<u8>)> + 'a,
{
    rows.map_while(move |(k, v)| {
        let key = String::from_utf8_lossy(k.get(skip..).unwrap_or_default()).into_owned();
        match Versions::decode(&v) {
            Ok(v) => Some((key, v)),
            Err(e) => {
                *err.borrow_mut() = Some(corrupt(e));
                None
            }
        }
    })
}

fn encode_iam(rows: &[(String, String)]) -> Vec<u8> {
    let mut w = Writer::new(1);
    w.pairs(rows);
    w.finish()
}

fn decode_iam(b: &[u8]) -> Result<Vec<(String, String)>, MetaError> {
    let (mut r, _) = Reader::new(b).map_err(corrupt)?;
    r.pairs().map_err(corrupt)
}

impl<K: Kv> MetaBackend for KvMeta<K> {
    fn create_bucket(&self, name: &str, rec: &BucketRecord) -> Result<(), MetaError> {
        let id = (self.vseq)(0);
        if self
            .kv
            .cas(&bucket_key(name), None, Some(&encode_bucket(id, rec)))
            .map_err(storage)?
        {
            Ok(())
        } else {
            Err(MetaError::BucketExists)
        }
    }

    fn delete_bucket(&self, name: &str) -> Result<(), MetaError> {
        let key = bucket_key(name);
        let raw = self
            .kv
            .get(&key)
            .map_err(storage)?
            .ok_or(MetaError::NoSuchBucket)?;
        let (id, _) = decode_bucket(&raw)?;
        let p = objects_prefix(name, id);
        if !self
            .kv
            .scan(&p, &prefix_end(&p), 1)
            .map_err(storage)?
            .is_empty()
        {
            return Err(MetaError::BucketNotEmpty);
        }
        if self.kv.cas(&key, Some(&raw), None).map_err(storage)? {
            Ok(())
        } else {
            // Changed meanwhile (configuration, or deleted): try again.
            self.delete_bucket(name)
        }
    }

    fn get_bucket(&self, name: &str) -> Result<Option<BucketRecord>, MetaError> {
        match self.bucket(name) {
            Ok((_, b)) => Ok(Some(b)),
            Err(MetaError::NoSuchBucket) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn list_buckets(&self) -> Result<Vec<(String, BucketRecord)>, MetaError> {
        self.scan_all(b"B/")?
            .into_iter()
            .map(|(k, v)| {
                Ok((
                    String::from_utf8_lossy(&k[2..]).into_owned(),
                    decode_bucket(&v)?.1,
                ))
            })
            .collect()
    }

    fn update_bucket(
        &self,
        name: &str,
        f: Edit<'_, BucketRecord>,
    ) -> Result<BucketRecord, MetaError> {
        self.modify(
            &bucket_key(name),
            decode_bucket,
            |(id, rec)| encode_bucket(*id, rec),
            |cur| {
                let (id, mut rec) = cur.ok_or(MetaError::NoSuchBucket)?;
                f(&mut rec)?;
                Ok((rec.clone(), Some((id, rec))))
            },
        )
    }

    fn get_object(&self, bucket: &str, key: &str) -> Result<Option<ObjectRecord>, MetaError> {
        let k = match self.object_key(bucket, key) {
            Ok((k, _)) => k,
            Err(MetaError::NoSuchBucket) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(self.load_versions(&k)?.1.current)
    }

    fn put_object_if(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        let installed = self.modify_object(bucket, key, rec.last_modified_ms, |b, vseq, v| {
            Ok((v.install(key, b.versioning, vseq, rec, cond)?, true))
        })?;
        self.queue_gc(&installed.garbage, &[])?;
        Ok(installed)
    }

    fn install_replica(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<Installed, MetaError> {
        let installed = self.modify_object(bucket, key, rec.last_modified_ms, |_, _, v| {
            let before = v.clone();
            let i = v.install_replica(rec);
            let changed = *v != before;
            Ok((i, changed))
        })?;
        self.queue_gc(&installed.garbage, &[])?;
        Ok(installed)
    }

    fn set_order_salt(&self, salt: u64) -> Result<(), MetaError> {
        self.salt.store(salt, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn delete_object(
        &self,
        bucket: &str,
        key: &str,
        req: &DeleteRequest,
    ) -> Result<Deleted, MetaError> {
        let removed = std::sync::atomic::AtomicU64::new(0);
        let deleted = self.modify_object(bucket, key, req.now_ms, |b, vseq, v| {
            let was = req
                .version_id
                .as_deref()
                .and_then(|vid| v.get_version(Some(vid)))
                .map_or(0, |r| r.vseq);
            let d = v.delete(key, b.versioning, vseq, req)?;
            removed.store(was, std::sync::atomic::Ordering::SeqCst);
            let changed = d.existed;
            Ok((d, changed))
        })?;
        if deleted.existed {
            let vseq = removed.load(std::sync::atomic::Ordering::SeqCst);
            self.floors.removed(bucket, key, vseq, req.now_ms);
        }
        self.queue_gc(&deleted.garbage, &[])?;
        Ok(deleted)
    }

    fn get_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        let k = match self.object_key(bucket, key) {
            Ok((k, _)) => k,
            Err(MetaError::NoSuchBucket) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(self.load_versions(&k)?.1.get_version(version_id))
    }

    fn update_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        f: Edit<'_, ObjectRecord>,
    ) -> Result<ObjectRecord, MetaError> {
        self.modify_object(bucket, key, 0, |_, _, v| {
            let before = v.clone();
            let r = v.update_version(version_id, f)?;
            let changed = *v != before;
            Ok((r, changed))
        })
    }

    fn list_versions(&self, bucket: &str, q: &VersionQuery) -> Result<VersionPage, MetaError> {
        let from = match &q.key_marker {
            Some(m) if m.as_str() > q.prefix.as_str() => m.as_str(),
            _ => q.prefix.as_str(),
        };
        let (mut scan, skip) = self.objects_from(bucket, from)?;
        let err = std::cell::RefCell::new(None);
        let page = versions::list_versions(decoded(scan.by_ref(), skip, &err), q);
        if let Some(e) = scan.err.take() {
            return Err(storage(e));
        }
        match err.into_inner() {
            Some(e) => Err(e),
            None => Ok(page),
        }
    }

    fn list_objects(&self, bucket: &str, q: &ListQuery) -> Result<ListPage, MetaError> {
        let from = match q.start_after.as_deref() {
            Some(sa) if sa >= q.prefix.as_str() => sa,
            _ => q.prefix.as_str(),
        };
        let (mut scan, skip) = self.objects_from(bucket, from)?;
        let err = std::cell::RefCell::new(None);
        let page = versions::list_objects(decoded(scan.by_ref(), skip, &err), q);
        if let Some(e) = scan.err.take() {
            return Err(storage(e));
        }
        match err.into_inner() {
            Some(e) => Err(e),
            None => Ok(page),
        }
    }

    fn create_upload(&self, id: &str, rec: &UploadRecord) -> Result<(), MetaError> {
        self.bucket(&rec.bucket)?;
        self.kv
            .put(&upload_key(id), Some(&rec.encode()))
            .map_err(storage)
    }

    fn get_upload(&self, id: &str) -> Result<Option<UploadRecord>, MetaError> {
        self.kv
            .get(&upload_key(id))
            .map_err(storage)?
            .map(|v| UploadRecord::decode(&v).map_err(corrupt))
            .transpose()
    }

    fn put_upload_part(&self, id: &str, part: &ErasurePart) -> Result<(), MetaError> {
        let replaced = self.modify(
            &upload_key(id),
            |b| UploadRecord::decode(b).map_err(corrupt),
            UploadRecord::encode,
            |cur| {
                let mut up = cur.ok_or(MetaError::NoSuchUpload)?;
                let replaced: Vec<String> = up
                    .parts
                    .iter()
                    .filter(|p| p.number == part.number)
                    .map(ErasurePart::file_name)
                    .collect();
                up.parts.retain(|p| p.number != part.number);
                up.parts.push(part.clone());
                up.parts.sort_by_key(|p| p.number);
                Ok((replaced, Some(up)))
            },
        )?;
        self.queue_gc(&replaced, &[part.file_name()])
    }

    fn abort_upload(&self, id: &str) -> Result<UploadRecord, MetaError> {
        let up = self.modify(
            &upload_key(id),
            |b| UploadRecord::decode(b).map_err(corrupt),
            UploadRecord::encode,
            |cur| Ok((cur.ok_or(MetaError::NoSuchUpload)?, None)),
        )?;
        let files: Vec<String> = up.parts.iter().map(ErasurePart::file_name).collect();
        self.queue_gc(&files, &[])?;
        Ok(up)
    }

    fn complete_upload(
        &self,
        id: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        let ukey = upload_key(id);
        let raw = self
            .kv
            .get(&ukey)
            .map_err(storage)?
            .ok_or(MetaError::NoSuchUpload)?;
        let up = UploadRecord::decode(&raw).map_err(corrupt)?;
        // Claim the upload first, so two completions cannot both install.
        if !self.kv.cas(&ukey, Some(&raw), None).map_err(storage)? {
            return Err(MetaError::NoSuchUpload);
        }
        let installed = match self.put_object_if(&up.bucket, &up.key, rec, cond) {
            Ok(i) => i,
            Err(e) => {
                // Give the upload back (the client may retry with other
                // conditions), unless someone recreated it meanwhile.
                let _ = self.kv.cas(&ukey, None, Some(&raw));
                return Err(e);
            }
        };
        let used = rec.part_files();
        let unused: Vec<String> = up.parts.iter().map(ErasurePart::file_name).collect();
        self.queue_gc(&unused, &used)?;
        Ok(installed)
    }

    fn list_uploads(&self, bucket: &str) -> Result<Vec<(String, UploadRecord)>, MetaError> {
        let mut out = Vec::new();
        for (k, v) in self.scan_all(b"U/")? {
            let up = UploadRecord::decode(&v).map_err(corrupt)?;
            if up.bucket == bucket {
                out.push((String::from_utf8_lossy(&k[2..]).into_owned(), up));
            }
        }
        Ok(out)
    }

    fn iam_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        self.modify(
            IAM_KEY,
            decode_iam,
            |rows| encode_iam(rows),
            |cur| {
                let mut map: std::collections::BTreeMap<String, String> =
                    cur.unwrap_or_default().into_iter().collect();
                for (k, v) in changes {
                    match v {
                        Some(v) => {
                            map.insert(k.clone(), v.clone());
                        }
                        None => {
                            map.remove(k);
                        }
                    }
                }
                Ok(((), Some(map.into_iter().collect())))
            },
        )
    }

    fn iam_all(&self) -> Result<Vec<(String, String)>, MetaError> {
        match self.kv.get(IAM_KEY).map_err(storage)? {
            Some(b) => decode_iam(&b),
            None => Ok(Vec::new()),
        }
    }

    fn sys_get(&self, name: &str) -> Result<Option<String>, MetaError> {
        Ok(self
            .kv
            .get(format!("S/{name}").as_bytes())
            .map_err(storage)?
            .map(|v| String::from_utf8_lossy(&v).into_owned()))
    }

    fn sys_set(&self, name: &str, value: Option<&str>) -> Result<(), MetaError> {
        self.kv
            .put(format!("S/{name}").as_bytes(), value.map(str::as_bytes))
            .map_err(storage)
    }

    fn sys_scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>, MetaError> {
        let p = format!("S/{prefix}");
        let start = match after {
            // Just after `after`.
            Some(a) => {
                let mut s = format!("S/{a}").into_bytes();
                s.push(0);
                s
            }
            None => p.clone().into_bytes(),
        };
        Ok(self
            .kv
            .scan(&start, &prefix_end(p.as_bytes()), limit)
            .map_err(storage)?
            .into_iter()
            .map(|(k, v)| {
                (
                    String::from_utf8_lossy(&k[2..]).into_owned(),
                    String::from_utf8_lossy(&v).into_owned(),
                )
            })
            .collect())
    }

    fn events_enqueue(&self, events: &[String]) -> Result<u64, MetaError> {
        if events.is_empty() {
            return Ok(0);
        }
        let n = events.len() as u64;
        let first = self.modify(
            EVENT_SEQ,
            |b| {
                b.try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| MetaError::Corrupt("event counter".into()))
            },
            |v| v.to_be_bytes().to_vec(),
            |cur| {
                let first = cur.unwrap_or(0);
                Ok((first, Some(first + n)))
            },
        )?;
        for (i, e) in events.iter().enumerate() {
            self.kv
                .put(&event_key(first + i as u64), Some(e.as_bytes()))
                .map_err(storage)?;
        }
        Ok(first + n)
    }

    fn events_pending_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, String)>, MetaError> {
        let start = match after {
            Some(u64::MAX) => return Ok(Vec::new()),
            Some(a) => event_key(a + 1),
            None => b"E/".to_vec(),
        };
        let rows = self
            .kv
            .scan(&start, &prefix_end(b"E/"), limit)
            .map_err(storage)?;
        rows.into_iter()
            .map(|(k, v)| {
                let id: [u8; 8] = k[2..]
                    .try_into()
                    .map_err(|_| MetaError::Corrupt("event key".into()))?;
                Ok((
                    u64::from_be_bytes(id),
                    String::from_utf8_lossy(&v).into_owned(),
                ))
            })
            .collect()
    }

    fn events_done(&self, ids: &[u64]) -> Result<(), MetaError> {
        for id in ids {
            self.kv.put(&event_key(*id), None).map_err(storage)?;
        }
        Ok(())
    }

    fn gc_pending(&self) -> Result<Vec<String>, MetaError> {
        Ok(self
            .scan_all(b"G/")?
            .into_iter()
            .map(|(k, _)| String::from_utf8_lossy(&k[2..]).into_owned())
            .collect())
    }

    fn gc_done(&self, files: &[String]) -> Result<(), MetaError> {
        for f in files {
            self.kv.put(&gc_key(f), None).map_err(storage)?;
        }
        Ok(())
    }

    fn referenced_files(&self) -> Result<BTreeSet<String>, MetaError> {
        let mut out = BTreeSet::new();
        for (_, v) in self.scan_all(b"O/")? {
            let v = Versions::decode(&v).map_err(corrupt)?;
            for r in v.in_order() {
                out.extend(r.part_files());
            }
        }
        for (_, v) in self.scan_all(b"U/")? {
            let up = UploadRecord::decode(&v).map_err(corrupt)?;
            out.extend(up.parts.iter().map(ErasurePart::file_name));
        }
        Ok(out)
    }
}

/// A [`Kv`] in memory (tests, simulation of a single node).
#[derive(Debug, Default)]
pub struct MemKv(std::sync::Mutex<std::collections::BTreeMap<Vec<u8>, Vec<u8>>>);

impl MemKv {
    fn map(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<Vec<u8>, Vec<u8>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Kv for MemKv {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        Ok(self.map().get(key).cloned())
    }
    fn cas(&self, key: &[u8], expect: Option<&[u8]>, value: Option<&[u8]>) -> Result<bool, String> {
        let mut m = self.map();
        if m.get(key).map(Vec::as_slice) != expect {
            return Ok(false);
        }
        match value {
            Some(v) => m.insert(key.to_vec(), v.to_vec()),
            None => m.remove(key),
        };
        Ok(true)
    }
    fn put(&self, key: &[u8], value: Option<&[u8]>) -> Result<(), String> {
        let mut m = self.map();
        match value {
            Some(v) => m.insert(key.to_vec(), v.to_vec()),
            None => m.remove(key),
        };
        Ok(())
    }
    fn scan(&self, start: &[u8], end: &[u8], limit: usize) -> Result<Rows, String> {
        Ok(self
            .map()
            .range(start.to_vec()..end.to_vec())
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use fs_sim::{FaultConfig, SimDisk, SimRng};

    use super::*;
    use crate::{ErasureInfo, MetaStore, Storage, Versioning};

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

    fn part(n: u64) -> ErasurePart {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&n.to_le_bytes());
        ErasurePart {
            number: 1 + (n % 3) as u32,
            id,
            size: 10,
            etag: format!("{n:032x}"),
            crc32c: 0,
            checksum: None,
        }
    }

    fn record(rng: &mut Rng, n: u64) -> ObjectRecord {
        let inline = vec![1u8; (n % 4) as usize];
        let mut rec = ObjectRecord {
            size: inline.len() as u64,
            etag: format!("{:032x}", rng.below(3)),
            last_modified_ms: n,
            storage: Storage::Inline(inline),
            ..ObjectRecord::default()
        };
        if rng.below(2) == 0 {
            rec.size = 10;
            rec.storage = Storage::Erasure(ErasureInfo {
                k: 1,
                m: 0,
                block_size: 64,
                distribution: vec![0],
                parts: vec![part(n)],
            });
        }
        if rng.below(8) == 0 {
            rec.sys.push(("legal-hold".into(), "ON".into()));
        }
        rec
    }

    #[test]
    fn concurrent_writers_lose_nothing() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let ctr = Arc::new(AtomicU64::new(0));
        let c2 = ctr.clone();
        let kv = Arc::new(KvMeta::new(
            MemKv::default(),
            Box::new(move |floor| (floor + 1).max(c2.fetch_add(1, Ordering::SeqCst) + 1)),
        ));
        let rec = BucketRecord {
            versioning: Versioning::Enabled,
            ..BucketRecord::default()
        };
        kv.create_bucket("b", &rec).expect("bucket");
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let kv = kv.clone();
                std::thread::spawn(move || {
                    let mut ids = Vec::new();
                    for i in 0..50u64 {
                        let key = if i % 2 == 0 { "x" } else { "y" };
                        let r = ObjectRecord {
                            etag: format!("{t}-{i}"),
                            ..ObjectRecord::default()
                        };
                        let got = kv
                            .put_object_if("b", key, &r, &PutCondition::Always)
                            .expect("put");
                        ids.push((key, got.record.version_id));
                    }
                    ids
                })
            })
            .collect();
        let acked: Vec<(&str, String)> = threads
            .into_iter()
            .flat_map(|h| h.join().expect("thread"))
            .collect();
        let page = kv
            .list_versions(
                "b",
                &VersionQuery {
                    max_keys: 10_000,
                    ..VersionQuery::default()
                },
            )
            .expect("versions");
        let listed: BTreeSet<(String, String)> = page
            .entries
            .iter()
            .filter_map(|e| match e {
                crate::VersionEntry::Version(k, r, _) => Some((k.clone(), r.version_id.clone())),
                crate::VersionEntry::Prefix(_) => None,
            })
            .collect();
        assert_eq!(listed.len(), 400, "every acknowledged version is there");
        for (k, v) in acked {
            assert!(listed.contains(&(k.to_string(), v)));
        }
    }

    #[test]
    fn matches_metastore() {
        for seed in 1..=40u64 {
            run(seed);
        }
    }

    fn run(seed: u64) {
        let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1);
        let disk = SimDisk::new(SimRng::new(seed), FaultConfig::CRASH_ONLY);
        let ms = Arc::new(MetaStore::open(&disk, "m").expect("open"));
        let ms2 = ms.clone();
        // Bucket ids: the commit seq the MetaStore is about to use. (Versions
        // are ordered by time and salt alike in both.)
        let kv = KvMeta::new(
            MemKv::default(),
            Box::new(move |_| ms2.seq().expect("seq") + 1),
        );
        let buckets = ["b1", "b2"];
        let keys = ["a", "a/b", "b", "c/d"];
        let mut uploads: Vec<String> = Vec::new();
        for step in 0..300u64 {
            let ctx = format!("seed {seed} step {step}");
            let b = *rng.pick(&buckets);
            let key = *rng.pick(&keys);
            match rng.below(18) {
                16 | 17 => {
                    // A replicated version (see versions::tests).
                    let mut rec = record(&mut rng, step);
                    rec.last_modified_ms = 1 + rng.below(12_000);
                    rec.version_id = match rng.below(3) {
                        0 => String::new(),
                        _ => format!("remote-{}", rng.below(20)),
                    };
                    rec.delete_marker = rng.below(4) == 0;
                    if rec.delete_marker {
                        rec.storage = crate::Storage::Inline(Vec::new());
                        rec.size = 0;
                    }
                    rec.vseq =
                        crate::versions::replica_vseq(&rec.version_id, key, rec.last_modified_ms);
                    assert_eq!(
                        kv.install_replica(b, key, &rec),
                        ms.install_replica(b, key, &rec),
                        "replica {ctx}"
                    );
                }
                0 => {
                    let rec = BucketRecord {
                        created_ms: step,
                        ..BucketRecord::default()
                    };
                    assert_eq!(
                        kv.create_bucket(b, &rec),
                        ms.create_bucket(b, &rec),
                        "create {ctx}"
                    );
                }
                1 => assert_eq!(
                    kv.delete_bucket(b),
                    ms.delete_bucket(b),
                    "delete bucket {ctx}"
                ),
                2 => {
                    let v = *rng.pick(&[Versioning::Enabled, Versioning::Suspended]);
                    let f = move |r: &mut BucketRecord| {
                        r.versioning = v;
                        Ok(())
                    };
                    assert_eq!(
                        kv.update_bucket(b, &f),
                        ms.update_bucket(b, f),
                        "versioning {ctx}"
                    );
                }
                3..=6 => {
                    let rec = record(&mut rng, step);
                    let cond = rng
                        .pick(&[
                            PutCondition::Always,
                            PutCondition::IfAbsent,
                            PutCondition::IfEtag(format!("{:032x}", 1)),
                        ])
                        .clone();
                    let got = kv.put_object_if(b, key, &rec, &cond);
                    assert_eq!(got, ms.put_object_if(b, key, &rec, &cond), "put {ctx}");
                }
                7 | 8 => {
                    let vid = match rng.below(3) {
                        0 => None,
                        1 => Some(String::new()),
                        _ => ms
                            .get_version(b, key, None)
                            .ok()
                            .flatten()
                            .map(|r| r.version_id),
                    };
                    let req = DeleteRequest {
                        version_id: vid,
                        now_ms: 1,
                        bypass_governance: false,
                    };
                    let got = kv.delete_object(b, key, &req);
                    assert_eq!(got, ms.delete_object(b, key, &req), "delete {ctx}");
                }
                9 => {
                    let tag = format!("t{step}");
                    let f = move |r: &mut ObjectRecord| {
                        r.tags = vec![("k".into(), tag.clone())];
                        Ok(())
                    };
                    let got = kv.update_version(b, key, None, &f);
                    assert_eq!(got, ms.update_version(b, key, None, f), "update {ctx}");
                }
                10 => {
                    let id = format!("up{step}");
                    let rec = UploadRecord {
                        bucket: b.into(),
                        key: key.into(),
                        initiated_ms: step,
                        ..UploadRecord::default()
                    };
                    let got = kv.create_upload(&id, &rec);
                    assert_eq!(got, ms.create_upload(&id, &rec), "create upload {ctx}");
                    if got.is_ok() {
                        uploads.push(id);
                    }
                }
                11 if !uploads.is_empty() => {
                    let id = rng.pick(&uploads).clone();
                    let p = part(step);
                    assert_eq!(
                        kv.put_upload_part(&id, &p),
                        ms.put_upload_part(&id, &p),
                        "part {ctx}"
                    );
                }
                12 if !uploads.is_empty() => {
                    let id = rng.pick(&uploads).clone();
                    if rng.below(2) == 0 {
                        assert_eq!(kv.abort_upload(&id), ms.abort_upload(&id), "abort {ctx}");
                    } else {
                        let up = ms.get_upload(&id).ok().flatten();
                        let mut rec = record(&mut rng, step);
                        if let Some(up) = up.as_ref().filter(|u| !u.parts.is_empty()) {
                            let parts: Vec<ErasurePart> =
                                up.parts.iter().take(1).cloned().collect();
                            rec.size = parts.iter().map(|p| p.size).sum();
                            rec.storage = Storage::Erasure(ErasureInfo {
                                k: 1,
                                m: 0,
                                block_size: 64,
                                distribution: vec![0],
                                parts,
                            });
                        }
                        let got = kv.complete_upload(&id, &rec, &PutCondition::Always);
                        let want = ms.complete_upload(&id, &rec, &PutCondition::Always);
                        assert_eq!(got, want, "complete {ctx}");
                    }
                }
                13 => {
                    let changes = vec![(
                        format!("user/{}", rng.below(3)),
                        (rng.below(3) > 0).then(|| format!("v{step}")),
                    )];
                    assert_eq!(kv.iam_apply(&changes), ms.iam_apply(&changes), "iam {ctx}");
                    assert_eq!(kv.iam_all(), ms.iam_all(), "iam all {ctx}");
                }
                14 => {
                    let evs = vec![format!("e{step}"), format!("f{step}")];
                    kv.events_enqueue(&evs).expect("enqueue");
                    ms.events_enqueue(&evs).expect("enqueue");
                    let a = kv.events_pending_after(None, 3).expect("pending");
                    let m = ms.events_pending_after(None, 3).expect("pending");
                    let pay =
                        |v: &[(u64, String)]| v.iter().map(|(_, e)| e.clone()).collect::<Vec<_>>();
                    assert_eq!(pay(&a), pay(&m), "events {ctx}");
                    if rng.below(2) == 0 {
                        kv.events_done(&a.iter().map(|(i, _)| *i).take(1).collect::<Vec<_>>())
                            .expect("done");
                        ms.events_done(&m.iter().map(|(i, _)| *i).take(1).collect::<Vec<_>>())
                            .expect("done");
                    }
                }
                _ => {
                    for vid in [None, Some("")] {
                        assert_eq!(
                            kv.get_version(b, key, vid),
                            ms.get_version(b, key, vid),
                            "get {ctx}"
                        );
                    }
                    assert_eq!(
                        kv.get_object(b, key),
                        ms.get_object(b, key),
                        "get object {ctx}"
                    );
                }
            }
            assert_eq!(kv.gc_pending(), ms.gc_pending(), "gc {ctx}");
            if rng.below(5) == 0 {
                let g = ms.gc_pending().expect("gc");
                kv.gc_done(&g).expect("gc done");
                ms.gc_done(&g).expect("gc done");
            }
            assert_eq!(kv.list_buckets(), ms.list_buckets(), "buckets {ctx}");
            assert_eq!(kv.list_uploads(b), ms.list_uploads(b), "uploads {ctx}");
            assert_eq!(
                kv.referenced_files(),
                ms.referenced_files(),
                "referenced {ctx}"
            );
            let lq = ListQuery {
                prefix: rng.pick(&["", "a", "c/"]).to_string(),
                delimiter: rng.pick(&[None, Some("/".to_string())]).clone(),
                start_after: rng.pick(&[None, Some("a".to_string())]).clone(),
                max_keys: 1 + rng.below(3) as usize,
            };
            assert_eq!(
                kv.list_objects(b, &lq),
                ms.list_objects(b, &lq),
                "list {ctx}"
            );
            let vq = VersionQuery {
                prefix: lq.prefix.clone(),
                delimiter: lq.delimiter.clone(),
                key_marker: lq.start_after.clone(),
                version_id_marker: None,
                max_keys: lq.max_keys,
            };
            assert_eq!(
                kv.list_versions(b, &vq),
                ms.list_versions(b, &vq),
                "versions {ctx}"
            );
        }
    }
}
