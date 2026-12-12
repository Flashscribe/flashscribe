//! Rewriting a version's content in place (for example to re-encrypt it in
//! a newer format): new content is written next to the old, then the
//! record is switched to it if the version has not changed meanwhile. The
//! version keeps its id, ETags and checksums; only how its content is
//! stored changes.

use fs_ec::Layout;

use crate::write::PartWriter;
use crate::{
    BodySource, ErasureInfo, ErasurePart, MetaError, ObjectRecord, ObjectStore, Result, Storage,
    StoreError, null_to_empty,
};
use fs_core_io::Disk;

/// Content written for a [`ObjectStore::commit_rewrite`].
#[derive(Debug)]
pub struct Rewrite {
    expected: ObjectRecord,
    layout: Layout,
    distribution: Vec<u16>,
    parts: Vec<ErasurePart>,
    whole: Option<(Storage, u64, u32)>,
    files: Vec<String>,
}

impl Rewrite {
    /// Whether the version is stored as a multipart object (rewrite it part
    /// by part, keeping the part numbers).
    pub fn multipart(&self) -> bool {
        self.expected.parts().len() > 1 || self.expected.etag.contains('-')
    }
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Starts rewriting the content of `rec` (a version of `bucket/key`).
    pub fn begin_rewrite(&self, bucket: &str, key: &str, rec: &ObjectRecord) -> Rewrite {
        let (layout, distribution) = self.distribution(bucket, key);
        Rewrite {
            expected: rec.clone(),
            layout,
            distribution,
            parts: Vec::new(),
            whole: None,
            files: Vec::new(),
        }
    }

    /// Writes the whole new content of a version that is not multipart.
    pub async fn rewrite_whole(
        &self,
        bucket: &str,
        key: &str,
        rw: &mut Rewrite,
        body: &mut impl BodySource,
    ) -> Result<()> {
        let w = self.write_content(bucket, key, body).await?;
        rw.files.extend(w.files);
        rw.whole = Some((w.storage, w.size, w.crc));
        Ok(())
    }

    /// Writes the new content of part `old` of a multipart version (in part
    /// order); the part keeps its number, ETag and checksum.
    pub async fn rewrite_part(
        &self,
        rw: &mut Rewrite,
        old: &ErasurePart,
        body: &mut impl BodySource,
    ) -> Result<()> {
        let mut w = PartWriter::new(self, rw.layout, &rw.distribution).await?;
        let streamed: Result<()> = async {
            while let Some(chunk) = body.next_chunk().await.map_err(StoreError::Body)? {
                w.push(&chunk).await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = streamed {
            w.discard().await;
            return Err(e);
        }
        let (mut part, _) = w.finish(old.number).await?;
        rw.files.push(part.file_name());
        part.etag = old.etag.clone();
        part.checksum = old.checksum.clone();
        rw.parts.push(part);
        Ok(())
    }

    /// Removes what a rewrite wrote (it will not be committed).
    pub async fn abandon_rewrite(&self, rw: Rewrite) {
        self.collect_unconditionally(&rw.files).await;
    }

    /// Switches the version to the rewritten content and applies `sys`
    /// changes (`None` removes a setting), if its content and its `guard`
    /// system setting are as they were when the rewrite began. Returns
    /// whether it did; otherwise the new content is removed.
    pub async fn commit_rewrite(
        &self,
        bucket: &str,
        key: &str,
        rw: Rewrite,
        guard: &str,
        sys: Vec<(String, Option<String>)>,
    ) -> Result<bool> {
        self.check()?;
        let (storage, size, crc) = match rw.whole.clone() {
            Some(w) => w,
            None => {
                if rw.parts.len() != rw.expected.parts().len() {
                    self.collect_unconditionally(&rw.files).await;
                    return Err(StoreError::Corrupt("rewrite is missing parts".into()));
                }
                let mut crc = 0u32;
                let mut size = 0u64;
                for p in &rw.parts {
                    crc = crc32c::crc32c_combine(crc, p.crc32c, p.size as usize);
                    size += p.size;
                }
                let info = ErasureInfo {
                    k: rw.layout.k as u16,
                    m: rw.layout.m as u16,
                    block_size: rw.layout.block_size as u32,
                    distribution: rw.distribution.clone(),
                    parts: rw.parts.clone(),
                };
                (Storage::Erasure(info), size, crc)
            }
        };
        let expected_storage = rw.expected.storage.clone();
        let expected_guard = rw.expected.sys(guard).map(str::to_string);
        let vid = rw.expected.version_id.clone();
        let target = storage.clone();
        let swapped = self
            .meta
            .update_version(bucket, key, Some(null_to_empty(&vid)), &|r| {
                if r.storage != expected_storage
                    || r.sys(guard).map(str::to_string) != expected_guard
                    || r.tiered().is_some()
                {
                    return Err(MetaError::PreconditionFailed);
                }
                r.storage = target.clone();
                r.size = size;
                r.crc32c = crc;
                for (k, v) in &sys {
                    r.set_sys(k, v.clone());
                }
                Ok(())
            });
        match swapped {
            Ok(new) => {
                let keep = new.part_files();
                let gone: Vec<String> = rw
                    .expected
                    .part_files()
                    .into_iter()
                    .filter(|f| !keep.contains(f))
                    .collect();
                self.collect_unconditionally(&gone).await;
                Ok(true)
            }
            Err(e) => {
                self.collect_unconditionally(&rw.files).await;
                match e {
                    MetaError::PreconditionFailed | MetaError::NoSuchVersion => Ok(false),
                    e => Err(e.into()),
                }
            }
        }
    }
}
