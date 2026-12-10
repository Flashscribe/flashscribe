//! Versions whose content moved to a remote tier (lifecycle transition).
//!
//! A transitioned version keeps its record (metadata, tags, ETag, size); its
//! content lives in one object on the tier, named in the record's `sys`
//! ([`crate::TIER`], [`crate::TIER_KEY`]), and its local data is freed.
//! Reads fetch from the tier through the [`TierBackend`] the server installs,
//! so a transitioned version reads like any other. A restore writes a local
//! copy back for a while ([`crate::RESTORE_UNTIL`]); the tier keeps its copy.
//!
//! When a transitioned version is removed (or overwritten), its remote
//! object goes into the tier GC queue (system settings under
//! [`TIER_GC_PREFIX`]), for the server to delete on the tier.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use fs_core_io::Disk;

use crate::{
    BodySource, MetaError, ObjectRecord, ObjectStore, RESTORE_UNTIL, Result, Storage, StoreError,
    TIER, TIER_GARBAGE, TIER_KEY, TIER_PARTS, null_to_empty,
};

/// System settings naming remote objects to delete:
/// `tier-gc/{tier}!{remote key}` = time queued (ms).
pub const TIER_GC_PREFIX: &str = "tier-gc/";

/// A future returned by [`TierRead::read`].
pub type ReadFuture = Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send>>;

/// Reads one remote object.
pub trait TierRead: Send + Sync {
    /// Bytes `start..end` of the object.
    fn read(&self, start: u64, end: u64) -> ReadFuture;
}

/// Reaches the configured remote tiers.
pub trait TierBackend: Send + Sync {
    /// A reader for `remote_key` on tier `tier` (`size` bytes long).
    fn open(&self, tier: &str, remote_key: &str, size: u64) -> io::Result<Arc<dyn TierRead>>;
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Installs the backend that reads transitioned content.
    pub fn set_tier_backend(&self, backend: Arc<dyn TierBackend>) {
        *self
            .tiers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(backend);
    }

    pub(crate) fn tier_reader(&self, rec: &ObjectRecord) -> Result<Arc<dyn TierRead>> {
        let (tier, key) = rec
            .tiered()
            .ok_or_else(|| StoreError::Corrupt("not a transitioned version".into()))?;
        let backend = self
            .tiers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                StoreError::Io(io::Error::other(format!(
                    "the content is on remote tier {tier}, which this server cannot reach"
                )))
            })?;
        backend.open(tier, key, rec.size).map_err(StoreError::Io)
    }

    /// Changes one version's record; `f` sees the current record and may
    /// refuse with [`StoreError::PreconditionFailed`]. Returns the new
    /// record and the old one.
    fn swap_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        f: impl Fn(&mut ObjectRecord) -> bool + Send + Sync,
    ) -> Result<(ObjectRecord, ObjectRecord)> {
        self.check()?;
        let old = Mutex::new(None::<ObjectRecord>);
        let r = self.meta.update_version(
            bucket,
            key,
            Some(null_to_empty(version_id)),
            &|rec: &mut ObjectRecord| {
                *old.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(rec.clone());
                if rec.delete_marker || !f(rec) {
                    return Err(MetaError::InvalidState("changed".into()));
                }
                Ok(())
            },
        );
        match r {
            Ok(new) => {
                let old = old
                    .into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .unwrap_or_default();
                Ok((new, old))
            }
            Err(MetaError::InvalidState(m)) if m == "changed" => {
                Err(StoreError::PreconditionFailed)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Records that version `version_id`'s content, as of ETag `etag`, was
    /// copied to `remote_key` on tier `tier`, and frees the local data.
    /// Fails with [`StoreError::PreconditionFailed`] if the version changed
    /// or was transitioned meanwhile (the caller then removes its copy).
    pub async fn transition_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        etag: &str,
        tier: &str,
        remote_key: &str,
    ) -> Result<ObjectRecord> {
        let (new, old) = self.swap_version(bucket, key, version_id, |rec| {
            if rec.etag != etag || rec.tiered().is_some() || rec.size == 0 {
                return false;
            }
            if let Storage::Erasure(e) = &rec.storage {
                rec.set_sys(TIER_PARTS, Some(crate::encode_tier_parts(&e.parts)));
            }
            rec.storage = Storage::Inline(Vec::new());
            // Shown as the storage class (listings, HEAD), as on MinIO.
            rec.headers.retain(|(n, _)| n != "x-amz-storage-class");
            rec.headers
                .push(("x-amz-storage-class".to_string(), tier.to_string()));
            rec.set_sys(TIER, Some(tier.to_string()));
            rec.set_sys(TIER_KEY, Some(remote_key.to_string()));
            rec.set_sys(RESTORE_UNTIL, None);
            true
        })?;
        self.free_local(&old, &new).await;
        Ok(new)
    }

    /// Writes a restored copy of a transitioned version's content (read
    /// from `body`, which must be the content the tier holds), kept until
    /// `until_ms`. A version already restored only has its expiry moved.
    pub async fn restore_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        body: &mut impl BodySource,
        until_ms: u64,
    ) -> Result<ObjectRecord> {
        let cur = self.head_version(bucket, key, Some(version_id))?;
        let Some((_, remote)) = cur.tiered() else {
            return Err(StoreError::Corrupt(
                "the version is not transitioned".into(),
            ));
        };
        let remote = remote.to_string();
        let w = if cur.content_remote() {
            let w = self.write_content(bucket, key, body).await?;
            if w.size != cur.size || w.crc != cur.crc32c {
                self.collect_unconditionally(&w.files).await;
                return Err(StoreError::Corrupt(format!(
                    "the copy on the tier does not match {bucket}/{key} (size {} of {}, or its CRC)",
                    w.size, cur.size
                )));
            }
            Some(w)
        } else {
            None
        };
        let storage = w.as_ref().map(|w| w.storage.clone());
        let r = self.swap_version(bucket, key, version_id, |rec| {
            if rec.tiered().map(|(_, k)| k) != Some(remote.as_str()) {
                return false;
            }
            if let Some(s) = &storage {
                if !rec.content_remote() {
                    return false;
                }
                rec.storage = s.clone();
            }
            rec.set_sys(RESTORE_UNTIL, Some(until_ms.to_string()));
            true
        });
        match r {
            Ok((new, _)) => Ok(new),
            Err(e) => {
                if let Some(w) = w {
                    self.collect_unconditionally(&w.files).await;
                }
                Err(e)
            }
        }
    }

    /// Drops a restored copy whose time is up (`now_ms` past
    /// [`RESTORE_UNTIL`]). Returns whether it did.
    pub async fn expire_restored(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
        now_ms: u64,
    ) -> Result<bool> {
        let r = self.swap_version(bucket, key, version_id, |rec| {
            let due = rec
                .sys(RESTORE_UNTIL)
                .and_then(|t| t.parse::<u64>().ok())
                .is_some_and(|t| now_ms >= t);
            if rec.tiered().is_none() || !due {
                return false;
            }
            rec.storage = Storage::Inline(Vec::new());
            rec.set_sys(RESTORE_UNTIL, None);
            true
        });
        match r {
            Ok((new, old)) => {
                self.free_local(&old, &new).await;
                Ok(true)
            }
            Err(StoreError::PreconditionFailed) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Removes the shard files `old` had and `new` no longer has.
    async fn free_local(&self, old: &ObjectRecord, new: &ObjectRecord) {
        let keep = new.part_files();
        let gone: Vec<String> = old
            .part_files()
            .into_iter()
            .filter(|f| !keep.contains(f) && !f.starts_with(TIER_GARBAGE))
            .collect();
        // Through the GC queue's path: a reader that opened the old files
        // first still has them open.
        self.collect_unconditionally(&gone).await;
    }

    pub(crate) fn queue_tier_gc(&self, names: &[String]) -> Result<()> {
        let now = self.now_ms().to_string();
        for n in names {
            if let Some(rest) = n.strip_prefix(TIER_GARBAGE) {
                self.meta
                    .sys_set(&format!("{TIER_GC_PREFIX}{rest}"), Some(&now))?;
            }
        }
        Ok(())
    }

    /// Remote objects waiting to be deleted: `(setting name, tier, remote
    /// key)`, up to `limit` after setting `after`.
    pub fn tier_gc_pending(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, String, String)>> {
        Ok(self
            .meta
            .sys_scan(TIER_GC_PREFIX, after, limit)?
            .into_iter()
            .filter_map(|(name, _)| {
                let rest = name.strip_prefix(TIER_GC_PREFIX)?;
                let (tier, key) = rest.split_once('!')?;
                Some((tier.to_string(), key.to_string(), name.clone()))
            })
            .map(|(t, k, n)| (n, t, k))
            .collect())
    }

    /// Marks a queued remote object deleted.
    pub fn tier_gc_done(&self, name: &str) -> Result<()> {
        self.meta.sys_set(name, None)?;
        Ok(())
    }
}
