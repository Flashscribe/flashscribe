//! The metadata interface the object store is written against.
//!
//! Two implementations: [`crate::ReplicatedMeta`] (one node: redb replicas
//! on the erasure set's drives) and the cluster's ranges (M6, object
//! metadata on Raft). Every call is durable and linearizable when it
//! returns `Ok`.

use std::collections::BTreeSet;

use crate::{
    BucketRecord, DeleteRequest, Deleted, ErasurePart, Installed, ListPage, ListQuery, MetaError,
    ObjectRecord, PutCondition, UploadRecord, VersionPage, VersionQuery,
};

/// A mutation of one record, applied inside the metadata transaction.
pub type Edit<'a, T> = &'a (dyn Fn(&mut T) -> Result<(), MetaError> + Send + Sync);

/// Object, bucket, upload, IAM, event and GC metadata.
pub trait MetaBackend: Send + Sync + std::fmt::Debug {
    // Buckets.
    /// Creates a bucket (`BucketExists` if it does).
    fn create_bucket(&self, name: &str, rec: &BucketRecord) -> Result<(), MetaError>;
    /// Deletes an empty bucket.
    fn delete_bucket(&self, name: &str) -> Result<(), MetaError>;
    /// A bucket's record.
    fn get_bucket(&self, name: &str) -> Result<Option<BucketRecord>, MetaError>;
    /// Every bucket, by name.
    fn list_buckets(&self) -> Result<Vec<(String, BucketRecord)>, MetaError>;
    /// Changes a bucket's record.
    fn update_bucket(
        &self,
        name: &str,
        f: Edit<'_, BucketRecord>,
    ) -> Result<BucketRecord, MetaError>;

    // Objects.
    /// The current version of an object.
    fn get_object(&self, bucket: &str, key: &str) -> Result<Option<ObjectRecord>, MetaError>;
    /// Installs a new version if `cond` holds.
    fn put_object_if(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError>;
    /// Installs a version replicated from another site, keeping its version
    /// id, order and time (see [`crate::versions::Versions::install_replica`]).
    fn install_replica(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<Installed, MetaError>;
    /// Sets this site's salt in new versions' order (see
    /// [`crate::versions::next_vseq`]).
    fn set_order_salt(&self, salt: u64) -> Result<(), MetaError>;
    /// Deletes a version or adds a delete marker.
    fn delete_object(
        &self,
        bucket: &str,
        key: &str,
        req: &DeleteRequest,
    ) -> Result<Deleted, MetaError>;
    /// A version (`None`: the current one).
    fn get_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Option<ObjectRecord>, MetaError>;
    /// Changes a version's record (tags, retention, ...).
    fn update_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        f: Edit<'_, ObjectRecord>,
    ) -> Result<ObjectRecord, MetaError>;
    /// One page of every version.
    fn list_versions(&self, bucket: &str, q: &VersionQuery) -> Result<VersionPage, MetaError>;
    /// One page of current objects.
    fn list_objects(&self, bucket: &str, q: &ListQuery) -> Result<ListPage, MetaError>;

    // Multipart uploads.
    /// Records a new upload.
    fn create_upload(&self, id: &str, rec: &UploadRecord) -> Result<(), MetaError>;
    /// An upload's record.
    fn get_upload(&self, id: &str) -> Result<Option<UploadRecord>, MetaError>;
    /// Adds or replaces a part.
    fn put_upload_part(&self, id: &str, part: &ErasurePart) -> Result<(), MetaError>;
    /// Removes an upload (its part files go to GC).
    fn abort_upload(&self, id: &str) -> Result<UploadRecord, MetaError>;
    /// Installs the completed object and removes the upload.
    fn complete_upload(
        &self,
        id: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError>;
    /// Uploads in progress in a bucket.
    fn list_uploads(&self, bucket: &str) -> Result<Vec<(String, UploadRecord)>, MetaError>;

    // IAM.
    /// Sets (`Some`) or removes (`None`) IAM records, atomically.
    fn iam_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError>;
    /// Every IAM record.
    fn iam_all(&self) -> Result<Vec<(String, String)>, MetaError>;

    // System settings (pool states, job progress).
    /// A setting.
    fn sys_get(&self, name: &str) -> Result<Option<String>, MetaError>;
    /// Sets (or with `None` removes) a setting.
    fn sys_set(&self, name: &str, value: Option<&str>) -> Result<(), MetaError>;
    /// Removes settings (atomically where the backend can).
    fn sys_remove(&self, names: &[String]) -> Result<(), MetaError> {
        for n in names {
            self.sys_set(n, None)?;
        }
        Ok(())
    }
    /// Sets (`Some`) or removes (`None`) settings (atomically where the
    /// backend can).
    fn sys_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        for (n, v) in changes {
            self.sys_set(n, v.as_deref())?;
        }
        Ok(())
    }
    /// Up to `limit` settings whose names start with `prefix`, after
    /// `after` (exclusive), in name order.
    fn sys_scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>, MetaError>;

    // Event outbox.
    /// Queues events (the returned count is implementation-defined: the
    /// outbox length, or the next event id).
    fn events_enqueue(&self, events: &[String]) -> Result<u64, MetaError>;
    /// Up to `limit` queued events after id `after`, oldest first.
    fn events_pending_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, String)>, MetaError>;
    /// Removes delivered events.
    fn events_done(&self, ids: &[u64]) -> Result<(), MetaError>;

    // Data-file garbage collection.
    /// Files queued for deletion.
    fn gc_pending(&self) -> Result<Vec<String>, MetaError>;
    /// Marks queued files deleted.
    fn gc_done(&self, files: &[String]) -> Result<(), MetaError>;
    /// Every data file a record or upload refers to.
    fn referenced_files(&self) -> Result<BTreeSet<String>, MetaError>;

    // Health (defaults suit a backend without local replicas).
    /// Whether an earlier storage failure stopped the backend.
    fn is_poisoned(&self) -> bool {
        false
    }
    /// Replicas in sync.
    fn in_sync(&self) -> usize {
        1
    }
    /// Which local replicas (indices into the erasure set's drives) are in
    /// sync; empty when the metadata does not live on those drives.
    fn in_sync_indices(&self) -> Vec<usize> {
        Vec::new()
    }
    /// Rebuilds out-of-sync replicas; returns how many.
    fn heal(&self) -> usize {
        0
    }
    /// Verifies replicas: `(verified, rebuilt)`.
    fn scrub(&self) -> (usize, usize) {
        (0, 0)
    }
}

impl<D> MetaBackend for crate::ReplicatedMeta<D>
where
    D: fs_core_io::Disk + Send + Sync,
    D::File: fs_core_io::DiskFile + std::fmt::Debug + 'static,
{
    fn create_bucket(&self, name: &str, rec: &BucketRecord) -> Result<(), MetaError> {
        Self::create_bucket(self, name, rec)
    }
    fn delete_bucket(&self, name: &str) -> Result<(), MetaError> {
        Self::delete_bucket(self, name)
    }
    fn install_replica(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
    ) -> Result<Installed, MetaError> {
        Self::install_replica(self, bucket, key, rec)
    }
    fn set_order_salt(&self, salt: u64) -> Result<(), MetaError> {
        Self::set_order_salt(self, salt)
    }
    fn get_bucket(&self, name: &str) -> Result<Option<BucketRecord>, MetaError> {
        Self::get_bucket(self, name)
    }
    fn list_buckets(&self) -> Result<Vec<(String, BucketRecord)>, MetaError> {
        Self::list_buckets(self)
    }
    fn update_bucket(
        &self,
        name: &str,
        f: Edit<'_, BucketRecord>,
    ) -> Result<BucketRecord, MetaError> {
        Self::update_bucket(self, name, f)
    }
    fn get_object(&self, bucket: &str, key: &str) -> Result<Option<ObjectRecord>, MetaError> {
        Self::get_object(self, bucket, key)
    }
    fn put_object_if(
        &self,
        bucket: &str,
        key: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        Self::put_object_if(self, bucket, key, rec, cond)
    }
    fn delete_object(
        &self,
        bucket: &str,
        key: &str,
        req: &DeleteRequest,
    ) -> Result<Deleted, MetaError> {
        Self::delete_object(self, bucket, key, req)
    }
    fn get_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Option<ObjectRecord>, MetaError> {
        Self::get_version(self, bucket, key, version_id)
    }
    fn update_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        f: Edit<'_, ObjectRecord>,
    ) -> Result<ObjectRecord, MetaError> {
        Self::update_version(self, bucket, key, version_id, f)
    }
    fn list_versions(&self, bucket: &str, q: &VersionQuery) -> Result<VersionPage, MetaError> {
        Self::list_versions(self, bucket, q)
    }
    fn list_objects(&self, bucket: &str, q: &ListQuery) -> Result<ListPage, MetaError> {
        Self::list_objects(self, bucket, q)
    }
    fn create_upload(&self, id: &str, rec: &UploadRecord) -> Result<(), MetaError> {
        Self::create_upload(self, id, rec)
    }
    fn get_upload(&self, id: &str) -> Result<Option<UploadRecord>, MetaError> {
        Self::get_upload(self, id)
    }
    fn put_upload_part(&self, id: &str, part: &ErasurePart) -> Result<(), MetaError> {
        Self::put_upload_part(self, id, part)
    }
    fn abort_upload(&self, id: &str) -> Result<UploadRecord, MetaError> {
        Self::abort_upload(self, id)
    }
    fn complete_upload(
        &self,
        id: &str,
        rec: &ObjectRecord,
        cond: &PutCondition,
    ) -> Result<Installed, MetaError> {
        Self::complete_upload(self, id, rec, cond)
    }
    fn list_uploads(&self, bucket: &str) -> Result<Vec<(String, UploadRecord)>, MetaError> {
        Self::list_uploads(self, bucket)
    }
    fn iam_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        Self::iam_apply(self, changes)
    }
    fn iam_all(&self) -> Result<Vec<(String, String)>, MetaError> {
        Self::iam_all(self)
    }
    fn sys_get(&self, name: &str) -> Result<Option<String>, MetaError> {
        Self::sys_get(self, name)
    }
    fn sys_set(&self, name: &str, value: Option<&str>) -> Result<(), MetaError> {
        Self::sys_set(self, name, value)
    }
    fn sys_remove(&self, names: &[String]) -> Result<(), MetaError> {
        Self::sys_remove(self, names)
    }
    fn sys_apply(&self, changes: &[(String, Option<String>)]) -> Result<(), MetaError> {
        Self::sys_apply(self, changes)
    }
    fn sys_scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String)>, MetaError> {
        Self::sys_scan(self, prefix, after, limit)
    }
    fn events_enqueue(&self, events: &[String]) -> Result<u64, MetaError> {
        Self::events_enqueue(self, events)
    }
    fn events_pending_after(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, String)>, MetaError> {
        Self::events_pending_after(self, after, limit)
    }
    fn events_done(&self, ids: &[u64]) -> Result<(), MetaError> {
        Self::events_done(self, ids)
    }
    fn gc_pending(&self) -> Result<Vec<String>, MetaError> {
        Self::gc_pending(self)
    }
    fn gc_done(&self, files: &[String]) -> Result<(), MetaError> {
        Self::gc_done(self, files)
    }
    fn referenced_files(&self) -> Result<BTreeSet<String>, MetaError> {
        Self::referenced_files(self)
    }
    fn is_poisoned(&self) -> bool {
        Self::is_poisoned(self)
    }
    fn in_sync(&self) -> usize {
        Self::in_sync(self)
    }
    fn in_sync_indices(&self) -> Vec<usize> {
        Self::in_sync_indices(self)
    }
    fn heal(&self) -> usize {
        Self::heal(self)
    }
    fn scrub(&self) -> (usize, usize) {
        Self::scrub(self)
    }
}
