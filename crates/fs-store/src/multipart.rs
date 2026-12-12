//! Multipart uploads.

use fs_core_io::Disk;
use fs_ec::Layout;
use md5::{Digest, Md5};

use crate::write::PartWriter;
use crate::{
    BodySource, ErasureInfo, ErasurePart, ObjectRecord, ObjectStore, PutCondition, PutOptions,
    Result, Storage, StoreError, UploadRecord,
};

/// Highest part number S3 allows.
pub const MAX_PART_NUMBER: u32 = 10_000;

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Starts a multipart upload; returns its id.
    pub fn create_multipart(&self, bucket: &str, key: &str, opts: PutOptions) -> Result<String> {
        Self::check_key(key)?;
        self.check()?;
        let id = crate::hex(&self.new_id());
        let (layout, distribution) = self.distribution(bucket, key);
        let rec = UploadRecord {
            bucket: bucket.to_string(),
            key: key.to_string(),
            initiated_ms: self.now_ms(),
            content_type: opts
                .content_type
                .unwrap_or_else(|| "binary/octet-stream".into()),
            headers: opts.headers,
            user_meta: opts.user_meta,
            k: layout.k as u16,
            m: layout.m as u16,
            block_size: layout.block_size as u32,
            distribution,
            parts: Vec::new(),
            checksum_algorithm: opts.checksum_algorithm.unwrap_or_default(),
            checksum_type: opts.checksum_type.unwrap_or_default(),
            tags: opts.tags,
            sys: opts.sys,
        };
        self.meta.create_upload(&id, &rec)?;
        Ok(id)
    }

    fn load_upload(&self, bucket: &str, key: &str, upload_id: &str) -> Result<UploadRecord> {
        match self.meta.get_upload(upload_id)? {
            Some(up) if up.bucket == bucket && up.key == key => Ok(up),
            _ => Err(StoreError::NoSuchUpload),
        }
    }

    /// Uploads (or replaces) one part. Returns the part (its `etag` is the hex MD5).
    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        number: u32,
        body: &mut impl BodySource,
        content_md5: Option<[u8; 16]>,
    ) -> Result<ErasurePart> {
        self.check()?;
        let up = self.load_upload(bucket, key, upload_id)?;
        let layout = Layout {
            k: usize::from(up.k),
            m: usize::from(up.m),
            block_size: up.block_size as usize,
        };
        let mut w = PartWriter::new(self, layout, &up.distribution).await?;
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
        if content_md5.is_some_and(|m| m != w.md5_so_far()) {
            w.discard().await;
            return Err(StoreError::BadDigest);
        }
        let (mut part, _) = w.finish(number).await?;
        if let Some(e) = body.etag_override() {
            part.etag = e;
        }
        part.checksum = body
            .trailing_headers()
            .into_iter()
            .find(|(k, _)| k.starts_with("x-amz-checksum-") && k != "x-amz-checksum-type");
        if let Err(e) = self.meta.put_upload_part(upload_id, &part) {
            if crate::write::definitely_rejected(&e) {
                self.collect_unconditionally(&[part.file_name()]).await;
            }
            return Err(e.into());
        }
        self.run_gc().await; // a replaced part with the same number
        Ok(part)
    }

    /// Lists an upload's parts.
    pub fn list_parts(&self, bucket: &str, key: &str, upload_id: &str) -> Result<UploadRecord> {
        self.load_upload(bucket, key, upload_id)
    }

    /// All in-progress uploads in a bucket, by upload id.
    pub fn list_uploads(&self, bucket: &str) -> Result<Vec<(String, UploadRecord)>> {
        self.head_bucket(bucket)?;
        Ok(self.meta.list_uploads(bucket)?)
    }

    /// Abandons an upload and removes its parts.
    pub async fn abort_multipart(&self, bucket: &str, key: &str, upload_id: &str) -> Result<()> {
        self.check()?;
        self.load_upload(bucket, key, upload_id)?;
        self.meta.abort_upload(upload_id)?;
        self.run_gc().await;
        Ok(())
    }

    /// Completes an upload from the given `(part number, etag)` list.
    pub async fn complete_multipart(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        requested: &[(u32, String)],
        condition: PutCondition,
        extra_headers: Vec<(String, String)>,
    ) -> Result<ObjectRecord> {
        self.check()?;
        let up = match self.load_upload(bucket, key, upload_id) {
            Ok(up) => up,
            // Completing the same upload again is idempotent (as on AWS): if
            // the current object was built from exactly these parts, return it.
            Err(StoreError::NoSuchUpload) => {
                return match self.head_object(bucket, key) {
                    Ok(rec) if completed_from(&rec, requested) => Ok(rec),
                    _ => Err(StoreError::NoSuchUpload),
                };
            }
            Err(e) => return Err(e),
        };
        if requested.is_empty() {
            return Err(StoreError::InvalidPart(0));
        }
        // A part number listed several times in a row (a client that resent
        // a part and recorded both answers) means its last upload, the one
        // stored now.
        let deduped: Vec<(u32, String)> = requested
            .iter()
            .enumerate()
            .filter(|(i, (n, _))| requested.get(i + 1).is_none_or(|(next, _)| next != n))
            .map(|(_, p)| p.clone())
            .collect();
        let requested = deduped.as_slice();
        let mut parts: Vec<ErasurePart> = Vec::with_capacity(requested.len());
        let mut last = 0;
        for (i, (number, etag)) in requested.iter().enumerate() {
            if *number <= last {
                return Err(StoreError::InvalidPartOrder);
            }
            last = *number;
            let etag = etag.trim().trim_matches('"');
            let part = up
                .parts
                .iter()
                .find(|p| p.number == *number && p.etag == etag)
                .ok_or(StoreError::InvalidPart(*number))?;
            if i + 1 < requested.len() && part.size < self.cfg.min_part_size {
                return Err(StoreError::EntityTooSmall(*number));
            }
            parts.push(part.clone());
        }
        let mut md5s = Md5::new();
        let mut crc = 0u32;
        let mut size = 0u64;
        for p in &parts {
            let raw: Vec<u8> = (0..p.etag.len() / 2)
                .filter_map(|i| u8::from_str_radix(&p.etag[2 * i..2 * i + 2], 16).ok())
                .collect();
            md5s.update(&raw);
            crc = crc32c::crc32c_combine(crc, p.crc32c, p.size as usize);
            size += p.size;
        }
        let digest: [u8; 16] = md5s.finalize().into();
        let record = ObjectRecord {
            size,
            etag: format!("{}-{}", crate::hex(&digest), parts.len()),
            crc32c: crc,
            last_modified_ms: self.now_ms(),
            content_type: up.content_type.clone(),
            headers: {
                let mut h = up.headers.clone();
                for (k, v) in extra_headers {
                    h.retain(|(n, _)| *n != k);
                    h.push((k, v));
                }
                h
            },
            user_meta: up.user_meta.clone(),
            storage: Storage::Erasure(ErasureInfo {
                k: up.k,
                m: up.m,
                block_size: up.block_size,
                distribution: up.distribution.clone(),
                parts,
            }),
            tags: up.tags.clone(),
            sys: up.sys.clone(),
            ..ObjectRecord::default()
        };
        // An upload of a version replicated from another site (see
        // `ReplicaOf`): installed with the source's id, time and ETag.
        let mut record = record;
        let mut condition = condition;
        if let Some(vid) = up
            .sys
            .iter()
            .find(|(k, _)| k == "replica-vid")
            .map(|(_, v)| v.clone())
        {
            let get = |n: &str| up.sys.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
            record.version_id = vid;
            record.last_modified_ms = get("replica-mtime")
                .and_then(|m| m.parse().ok())
                .unwrap_or(record.last_modified_ms);
            record.vseq = fs_meta::versions::replica_vseq(
                &record.version_id,
                &up.key,
                record.last_modified_ms,
            );
            if let Some(e) = get("replica-etag") {
                record.etag = e;
            }
            record
                .sys
                .retain(|(k, _)| !k.starts_with("replica-") && k != crate::REPLICATION_STATUS);
            record
                .sys
                .push((crate::REPLICATION_STATUS.into(), "REPLICA".into()));
            condition = PutCondition::Replica;
            if self.replica_removed(bucket, key, &record.version_id)? {
                self.meta.abort_upload(upload_id)?;
                self.run_gc().await;
                return Ok(Self::removed_replica(
                    &record.version_id,
                    record.last_modified_ms,
                    false,
                ));
            }
        }
        let installed = self.meta.complete_upload(upload_id, &record, &condition)?;
        self.run_gc().await; // unused parts and the replaced object
        Ok(installed.record)
    }
}

/// Whether `rec` is the result of completing an upload with `requested` parts.
fn completed_from(rec: &ObjectRecord, requested: &[(u32, String)]) -> bool {
    let Storage::Erasure(info) = &rec.storage else {
        return false;
    };
    info.parts.len() == requested.len()
        && info
            .parts
            .iter()
            .zip(requested)
            .all(|(p, (n, e))| p.number == *n && p.etag == e.trim().trim_matches('"'))
        && rec.etag.ends_with(&format!("-{}", requested.len()))
}
