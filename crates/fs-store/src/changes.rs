//! Change marks for indexed buckets: the feed the metadata indexer reads.
//!
//! [`Tracked`] wraps the metadata backend. After every call that can
//! change an object's versions in a bucket with indexing enabled (put,
//! replica install, delete, version update, multipart completion), it
//! writes a mark, a system setting named
//! `ixq/<bucket>/<key>\0<nonce>` whose value is the wall time in ms. The
//! mark is written whether the call succeeded or failed, since a failed
//! call may still have committed (a timeout after the commit).
//!
//! A mark says only "this key changed": the indexer re-reads the key's
//! versions from the metadata, so marks can be duplicated, reordered or
//! processed late without effect on the result. Marks sort by key, so the
//! indexer finds the table files to rewrite in one ordered scan; the nonce
//! keeps a later change's mark distinct from one being processed.
//!
//! A mark is lost only if the process stops between the commit and the
//! mark; the indexer covers that with a full reconcile when a node starts
//! (see [`request_reconcile`]).
//!
//! The search tier (I2) has its own queue: buckets with a search
//! configuration (`srcfg/<bucket>`) get marks named `sxq/...` as well, so
//! the two indexers consume changes independently.
//!
//! Which buckets are indexed comes from `ixcfg/<bucket>` settings, cached
//! for [`REFRESH`]: another node starts marking within that time of a
//! bucket being enabled, so the first full build waits longer than it.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use fs_core_io::{Clock, Entropy};
use fs_meta::{
    BucketRecord, DeleteRequest, Deleted, Edit, ErasurePart, Installed, ListPage, ListQuery,
    MetaBackend, MetaError, ObjectRecord, PutCondition, UploadRecord, VersionPage, VersionQuery,
};

/// Prefix of index configurations (`ixcfg/<bucket>`).
pub const CONFIG_PREFIX: &str = "ixcfg/";
/// Prefix of change marks (`ixq/<bucket>/<key>\0<nonce>`).
pub const MARK_PREFIX: &str = "ixq/";
/// Setting asking the indexer for a full reconcile of every table.
pub const RECONCILE: &str = "ixreconcile";
/// Prefix of search configurations (`srcfg/<bucket>`).
pub const SEARCH_CONFIG_PREFIX: &str = "srcfg/";
/// Prefix of search change marks (`sxq/<bucket>/<key>\0<nonce>`).
pub const SEARCH_MARK_PREFIX: &str = "sxq/";
/// Setting asking the search indexer for a reconcile of every bucket.
pub const SEARCH_RECONCILE: &str = "sxreconcile";
/// How long the set of indexed buckets is cached.
pub const REFRESH: Duration = Duration::from_secs(5);

/// The setting name of a mark for `key` in `bucket`.
pub fn mark_name(bucket: &str, key: &str, nonce: u64) -> String {
    queue_mark_name(MARK_PREFIX, bucket, key, nonce)
}

/// The prefix of `bucket`'s marks.
pub fn mark_prefix(bucket: &str) -> String {
    queue_mark_prefix(MARK_PREFIX, bucket)
}

/// The object key of a mark name under [`mark_prefix`]`(bucket)`.
pub fn mark_key<'a>(bucket: &str, name: &'a str) -> Option<&'a str> {
    queue_mark_key(MARK_PREFIX, bucket, name)
}

/// The name of a mark in the queue `queue` ([`MARK_PREFIX`] or
/// [`SEARCH_MARK_PREFIX`]).
pub fn queue_mark_name(queue: &str, bucket: &str, key: &str, nonce: u64) -> String {
    format!("{queue}{bucket}/{key}\0{nonce:016x}")
}

/// The prefix of `bucket`'s marks in `queue`.
pub fn queue_mark_prefix(queue: &str, bucket: &str) -> String {
    format!("{queue}{bucket}/")
}

/// The object key of a mark name in `queue` under `bucket`.
pub fn queue_mark_key<'a>(queue: &str, bucket: &str, name: &'a str) -> Option<&'a str> {
    let rest = name.strip_prefix(queue)?.strip_prefix(bucket)?;
    let rest = rest.strip_prefix('/')?;
    rest.rsplit_once('\0').map(|(k, _)| k)
}

/// Asks the indexer to reconcile every table with the metadata: called by
/// a node when it starts, since marks of changes committed just before it
/// stopped may be missing.
pub fn request_reconcile(meta: &dyn MetaBackend, now_ms: u64) -> Result<(), MetaError> {
    meta.sys_set(RECONCILE, Some(&now_ms.to_string()))?;
    meta.sys_set(SEARCH_RECONCILE, Some(&now_ms.to_string()))
}

#[derive(Debug, Default)]
struct Cache {
    /// Buckets with a metadata table.
    buckets: BTreeSet<String>,
    /// Buckets with search.
    search: BTreeSet<String>,
    /// Monotonic time of the last refresh; `None`: never.
    at: Option<Duration>,
}

/// A metadata backend that marks changes to indexed buckets.
pub struct Tracked {
    inner: Arc<dyn MetaBackend>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    cache: RwLock<Cache>,
}

impl std::fmt::Debug for Tracked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tracked")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl Tracked {
    /// Wraps `inner`.
    pub fn new(
        inner: Arc<dyn MetaBackend>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            inner,
            clock,
            entropy,
            cache: RwLock::new(Cache::default()),
        }
    }

    fn scan_configs(&self, prefix: &str) -> Result<BTreeSet<String>, MetaError> {
        let mut buckets = BTreeSet::new();
        let mut after: Option<String> = None;
        loop {
            let page = self.inner.sys_scan(prefix, after.as_deref(), 1000)?;
            let full = page.len() == 1000;
            for (name, _) in &page {
                if let Some(b) = name.strip_prefix(prefix) {
                    buckets.insert(b.to_string());
                }
            }
            after = page.last().map(|(n, _)| n.clone());
            if !full {
                break;
            }
        }
        Ok(buckets)
    }

    /// Reloads the sets of indexed buckets now; returns every bucket with
    /// a metadata table or search.
    pub fn refresh(&self) -> Result<BTreeSet<String>, MetaError> {
        let buckets = self.scan_configs(CONFIG_PREFIX)?;
        let search = self.scan_configs(SEARCH_CONFIG_PREFIX)?;
        let all = buckets.union(&search).cloned().collect();
        let mut c = self.cache.write().unwrap_or_else(|e| e.into_inner());
        c.buckets = buckets;
        c.search = search;
        c.at = Some(self.clock.now());
        Ok(all)
    }

    /// The queues `bucket`'s changes go to (from the cache, refreshed when
    /// stale).
    fn queues(&self, bucket: &str) -> Vec<&'static str> {
        let pick = |c: &Cache| {
            let mut q = Vec::new();
            if c.buckets.contains(bucket) {
                q.push(MARK_PREFIX);
            }
            if c.search.contains(bucket) {
                q.push(SEARCH_MARK_PREFIX);
            }
            q
        };
        {
            let c = self.cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(at) = c.at
                && self.clock.now().saturating_sub(at) < REFRESH
            {
                return pick(&c);
            }
        }
        match self.refresh() {
            Ok(_) => pick(&self.cache.read().unwrap_or_else(|e| e.into_inner())),
            // Unknown: mark (a mark too many costs a re-read).
            Err(_) => vec![MARK_PREFIX, SEARCH_MARK_PREFIX],
        }
    }

    fn mark(&self, bucket: &str, key: &str) {
        let queues = self.queues(bucket);
        if queues.is_empty() {
            return;
        }
        let now_ms = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(0);
        for q in queues {
            let name = queue_mark_name(q, bucket, key, self.entropy.next_u64());
            // A lost mark is repaired by the next reconcile; the change
            // itself stands either way.
            let _ = self.inner.sys_set(&name, Some(&now_ms.to_string()));
        }
    }
}

impl MetaBackend for Tracked {
    fn create_bucket(&self, name: &str, rec: &BucketRecord) -> Result<(), MetaError> {
        self.inner.create_bucket(name, rec)
    }
    fn delete_bucket(&self, name: &str) -> Result<(), MetaError> {
        self.inner.delete_bucket(name)
    }
    fn get_bucket(&self, name: &str) -> Result<Option<BucketRecord>, MetaError> {
        self.inner.get_bucket(name)
    }
    fn list_buckets(&self) -> Result<Vec<(String, BucketRecord)>, MetaError> {
        self.inner.list_buckets()
    }
    fn update_bucket(
        &self,
        name: &str,
        f: Edit<'_, BucketRecord>,
    ) -> Result<BucketRecord, MetaError> {
        self.inner.update_bucket(name, f)
    }
    fn get_object(&self, bucket: &str, key: &str) -> Result<Option<ObjectRecord>, MetaError> {
        self.inner.get_object(bucket, key)
    }
    fn put_object_if(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        let r = self.inner.put_object_if(bucket, key, rec, cond);
        self.mark(bucket, key);
        r
    }
    fn install_replica(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<Installed, MetaError> {
        let r = self.inner.install_replica(bucket, key, rec);
        self.mark(bucket, key);
        r
    }
    fn set_order_salt(&self, salt: u64) -> Result<(), MetaError> {
        self.inner.set_order_salt(salt)
    }
    fn delete_object(
        &self,
        bucket: &str,
        key: &str,
        req: &DeleteRequest,
    ) -> Result<Deleted, MetaError> {
        let r = self.inner.delete_object(bucket, key, req);
        self.mark(bucket, key);
        r
    }
    fn get_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        self.inner.get_version(bucket, key, version_id)
    }
    fn update_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        f: Edit<'_, ObjectRecord>,
    ) -> Result<ObjectRecord, MetaError> {
        let r = self.inner.update_version(bucket, key, version_id, f);
        self.mark(bucket, key);
        r
    }
    fn list_versions(&self, bucket: &str, q: &VersionQuery) -> Result<VersionPage, MetaError> {
        self.inner.list_versions(bucket, q)
    }
    fn list_objects(&self, bucket: &str, q: &ListQuery) -> Result<ListPage, MetaError> {
        self.inner.list_objects(bucket, q)
    }
    fn create_upload(&self, id: &str, rec: &UploadRecord) -> Result<(), MetaError> {
        self.inner.create_upload(id, rec)
    }
    fn get_upload(&self, id: &str) -> Result<Option<UploadRecord>, MetaError> {
        self.inner.get_upload(id)
    }
    fn put_upload_part(&self, id: &str, part: &ErasurePart) -> Result<(), MetaError> {
        self.inner.put_upload_part(id, part)
    }
    fn abort_upload(&self, id: &str) -> Result<UploadRecord, MetaError> {
        self.inner.abort_upload(id)
    }
    fn complete_upload(
        &self,
        id: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        let target = self.inner.get_upload(id).ok().flatten();
        let r = self.inner.complete_upload(id, rec, cond);
        if let Some(u) = target {
            self.mark(&u.bucket, &u.key);
        }
        r
    }
    fn list_uploads(&self, bucket: &str) -> Result<Vec<(String, UploadRecord)>, MetaError> {
        self.inner.list_uploads(bucket)
    }
    fn iam_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        self.inner.iam_apply(changes)
    }
    fn iam_all(&self) -> Result<Vec<(String, String)>, MetaError> {
        self.inner.iam_all()
    }
    fn sys_get(&self, name: &str) -> Result<Option<String>, MetaError> {
        self.inner.sys_get(name)
    }
    fn sys_set(&self, name: &str, value: Option<&str>) -> Result<(), MetaError> {
        let r = self.inner.sys_set(name, value);
        if name.starts_with(CONFIG_PREFIX) || name.starts_with(SEARCH_CONFIG_PREFIX) {
            // Enabling or disabling indexing here takes effect here at once.
            let _ = self.refresh();
        }
        r
    }
    fn sys_remove(&self, names: &[String]) -> Result<(), MetaError> {
        self.inner.sys_remove(names)
    }
    fn sys_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        self.inner.sys_apply(changes)
    }
    fn sys_scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>, MetaError> {
        self.inner.sys_scan(prefix, after, limit)
    }
    fn events_enqueue(&self, events: &[String]) -> Result<u64, MetaError> {
        self.inner.events_enqueue(events)
    }
    fn events_pending_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, String)>, MetaError> {
        self.inner.events_pending_after(after, limit)
    }
    fn events_done(&self, ids: &[u64]) -> Result<(), MetaError> {
        self.inner.events_done(ids)
    }
    fn gc_pending(&self) -> Result<Vec<String>, MetaError> {
        self.inner.gc_pending()
    }
    fn gc_done(&self, files: &[String]) -> Result<(), MetaError> {
        self.inner.gc_done(files)
    }
    fn referenced_files(&self) -> Result<BTreeSet<String>, MetaError> {
        self.inner.referenced_files()
    }
    fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }
    fn in_sync(&self) -> usize {
        self.inner.in_sync()
    }
    fn in_sync_indices(&self) -> Vec<usize> {
        self.inner.in_sync_indices()
    }
    fn heal(&self) -> usize {
        self.inner.heal()
    }
    fn scrub(&self) -> (usize, usize) {
        self.inner.scrub()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_names_round_trip_and_sort_by_key() {
        let a = mark_name("b", "dir/a", 7);
        let a2 = mark_name("b", "dir/a", 1);
        let b = mark_name("b", "dir/a0", 0);
        assert_eq!(mark_key("b", &a), Some("dir/a"));
        assert_eq!(mark_key("b", &b), Some("dir/a0"));
        assert_eq!(mark_key("bb", &a), None);
        // Every mark of a key sorts before the next key's.
        let mut v = vec![b.clone(), a.clone(), a2.clone()];
        v.sort();
        assert_eq!(v, vec![a2, a, b]);
        // A key containing a NUL still parses.
        assert_eq!(mark_key("b", &mark_name("b", "x\0y", 3)), Some("x\0y"));
    }
}
