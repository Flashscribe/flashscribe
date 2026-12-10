//! The write path: inline objects and erasure-coded parts.

use std::sync::atomic::Ordering;

use fs_core_io::{Disk, DiskFile};
use fs_ec::{HASH_LEN, Layout, ShardHeader, block_hash, encode_block};
use md5::{Digest, Md5};

use crate::{
    BodySource, ErasureInfo, ErasurePart, ObjectRecord, ObjectStore, PutOptions, PutResult, Result,
    Storage, StoreError, part_file_name,
};

/// Streams one part's content into shard files on the set's drives.
pub(crate) struct PartWriter<'a, D: Disk> {
    store: &'a ObjectStore<D>,
    layout: Layout,
    id: [u8; 16],
    name: String,
    /// `(drive, file)` per shard index; `None` once a shard failed.
    shards: Vec<Option<(usize, D::File)>>,
    block: Vec<u8>,
    blocks_written: u64,
    size: u64,
    md5: Md5,
    crc: u32,
}

impl<'a, D> PartWriter<'a, D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    pub(crate) async fn new(
        store: &'a ObjectStore<D>,
        layout: Layout,
        distribution: &[u16],
    ) -> Result<Self> {
        let id = store.new_id();
        let name = part_file_name(&id);
        let creates: Vec<_> = distribution
            .iter()
            .map(|&drive| {
                let drive = usize::from(drive);
                let name = &name;
                async move {
                    if !store.is_online(drive) {
                        return None;
                    }
                    match store.topo().drives[drive].create(name).await {
                        Ok(f) => Some((drive, f)),
                        Err(_) => {
                            store.take_offline(drive);
                            None
                        }
                    }
                }
            })
            .collect();
        let shards = fs_core_io::join_all(creates).await;
        let w = Self {
            store,
            layout,
            id,
            name,
            shards,
            block: Vec::with_capacity(layout.block_size),
            blocks_written: 0,
            size: 0,
            md5: Md5::new(),
            crc: 0,
        };
        w.require_quorum()?;
        Ok(w)
    }

    fn live(&self) -> usize {
        self.shards
            .iter()
            .filter(|s| s.as_ref().is_some_and(|(d, _)| self.store.is_online(*d)))
            .count()
    }

    fn require_quorum(&self) -> Result<()> {
        let have = self.live();
        let need = self.layout.k + usize::from(self.layout.m > 0);
        if have < need {
            Err(StoreError::InsufficientDrives { have, need })
        } else {
            Ok(())
        }
    }

    fn fail_shard(&mut self, i: usize) {
        if let Some((drive, _)) = self.shards[i].take() {
            self.store.take_offline(drive);
        }
    }

    /// Appends content. Its MD5 and CRC are computed a block at a time, in
    /// [`Self::flush_block`].
    pub(crate) async fn push(&mut self, mut data: &[u8]) -> Result<()> {
        self.size += data.len() as u64;
        while !data.is_empty() {
            let room = self.layout.block_size - self.block.len();
            let n = room.min(data.len());
            self.block.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.block.len() == self.layout.block_size {
                self.flush_block().await?;
            }
        }
        Ok(())
    }

    async fn flush_block(&mut self) -> Result<()> {
        if self.block.is_empty() {
            return Ok(());
        }
        // The block's MD5 and CRC are computed on another thread (where the
        // host offers one: the server's blocking pool) while it is encoded
        // and written: on large objects hashing is otherwise the slowest
        // step of a PUT. The simulator runs it in place.
        let block = std::sync::Arc::new(std::mem::take(&mut self.block));
        let (data, mut md5, crc) = (block.clone(), std::mem::take(&mut self.md5), self.crc);
        let hash = fs_core_io::real::offload(move || {
            md5.update(&data[..]);
            let crc = crc32c::crc32c_append(crc, &data);
            (md5, crc)
        });
        let (layout, id, b) = (self.layout, self.id, self.blocks_written);
        let shards_ref = &self.shards;
        let write = async {
            let shards =
                encode_block(&layout, &block).map_err(|e| StoreError::Corrupt(e.to_string()))?;
            let offset = layout.record_offset(b);
            // Every shard of the block at once (drives on other nodes are a
            // network round trip each).
            let mut writes = Vec::new();
            for (i, shard) in shards.iter().enumerate() {
                let Some((_, file)) = &shards_ref[i] else {
                    continue;
                };
                let mut rec = Vec::with_capacity(HASH_LEN + shard.len());
                rec.extend_from_slice(&block_hash(&id, i as u16, b, shard));
                rec.extend_from_slice(shard);
                writes.push(async move { (i, file.write_at(offset, &rec).await.is_ok()) });
            }
            Ok::<_, StoreError>(fs_core_io::join_all(writes).await)
        };
        let ((md5, crc), written) = fs_core_io::join2(hash, write).await;
        (self.md5, self.crc) = (md5, crc);
        for (i, ok) in written? {
            if !ok {
                self.fail_shard(i);
            }
        }
        self.blocks_written += 1;
        // Reuse the buffer (the hashing job has dropped its reference).
        self.block = std::sync::Arc::try_unwrap(block).unwrap_or_default();
        self.block.clear();
        self.require_quorum()
    }

    /// Writes headers, syncs everything, and re-checks drive health. Returns
    /// the part and how many shards are durable.
    pub(crate) async fn finish(mut self, number: u32) -> Result<(ErasurePart, usize)> {
        let result = self.finish_inner(number).await;
        if result.is_err() {
            self.discard().await;
        }
        result
    }

    async fn finish_inner(&mut self, number: u32) -> Result<(ErasurePart, usize)> {
        self.flush_block().await?;
        let mut syncs = Vec::new();
        for i in 0..self.shards.len() {
            let Some((_, file)) = &self.shards[i] else {
                continue;
            };
            let header = ShardHeader {
                object_id: self.id,
                shard_index: i as u16,
                layout: self.layout,
                size: self.size,
            }
            .encode();
            syncs.push(async move {
                (
                    i,
                    file.write_at(0, &header).await.is_ok() && file.sync().await.is_ok(),
                )
            });
        }
        for (i, ok) in fs_core_io::join_all(syncs).await {
            if !ok {
                self.fail_shard(i);
            }
        }
        let topo = self.store.topo();
        let mut dirs = Vec::new();
        for i in 0..self.shards.len() {
            let Some((drive, _)) = &self.shards[i] else {
                continue;
            };
            let d = &topo.drives[*drive];
            dirs.push(async move { (i, d.sync_dir().await.is_ok()) });
        }
        for (i, ok) in fs_core_io::join_all(dirs).await {
            if !ok {
                self.fail_shard(i);
            }
        }
        // A peer's failed fsync on one of our drives may have dropped our
        // unsynced data even though our own syncs succeeded: only drives
        // still healthy now count.
        self.require_quorum()?;
        let digest: [u8; 16] = std::mem::take(&mut self.md5).finalize().into();
        let part = ErasurePart {
            number,
            id: self.id,
            size: self.size,
            etag: crate::hex(&digest),
            crc32c: self.crc,
            checksum: None,
        };
        Ok((part, self.live()))
    }

    /// Best-effort removal of all shard files (the part never became visible).
    pub(crate) async fn discard(&self) {
        for (i, d) in self.store.topo().drives.iter().enumerate() {
            if self.store.topo().online[i].load(Ordering::SeqCst) {
                let _ = d.remove(&self.name).await;
            }
        }
    }

    /// The MD5 of the content so far.
    pub(crate) fn md5_so_far(&self) -> [u8; 16] {
        let mut md5 = self.md5.clone();
        md5.update(&self.block);
        md5.finalize().into()
    }
}

/// Whether a metadata error proves the mutation was not applied anywhere.
pub(crate) fn definitely_rejected(e: &crate::MetaError) -> bool {
    use crate::MetaError::{
        BucketExists, BucketNotEmpty, NoSuchBucket, NoSuchUpload, PreconditionFailed,
    };
    matches!(
        e,
        NoSuchBucket | BucketExists | BucketNotEmpty | PreconditionFailed | NoSuchUpload
    )
}

/// Content written to the drives (or kept inline), not yet referenced.
pub(crate) struct Written {
    pub(crate) storage: Storage,
    pub(crate) size: u64,
    pub(crate) crc: u32,
    pub(crate) md5: [u8; 16],
    pub(crate) shards_written: usize,
    /// Shard files written (to remove if the record is not committed).
    pub(crate) files: Vec<String>,
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Writes `body` for an object at `key`: inline if small, else
    /// erasure-coded on the key's erasure set.
    pub(crate) async fn write_content(
        &self,
        bucket: &str,
        key: &str,
        body: &mut impl BodySource,
    ) -> Result<Written> {
        let (set_layout, distribution) = self.distribution(bucket, key);
        let mut inline: Vec<u8> = Vec::new();
        let mut writer: Option<PartWriter<'_, D>> = None;
        let outcome: Result<()> = async {
            while let Some(chunk) = body.next_chunk().await.map_err(StoreError::Body)? {
                match &mut writer {
                    Some(w) => w.push(&chunk).await?,
                    None if inline.len() + chunk.len() <= self.cfg.inline_max => {
                        inline.extend_from_slice(&chunk)
                    }
                    None => {
                        let mut w = PartWriter::new(self, set_layout, &distribution).await?;
                        w.push(&std::mem::take(&mut inline)).await?;
                        w.push(&chunk).await?;
                        writer = Some(w);
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = outcome {
            if let Some(w) = &writer {
                w.discard().await;
            }
            return Err(e);
        }
        Ok(match writer {
            None => Written {
                crc: crc32c::crc32c(&inline),
                size: inline.len() as u64,
                md5: Md5::digest(&inline).into(),
                storage: Storage::Inline(inline),
                shards_written: 0,
                files: Vec::new(),
            },
            Some(w) => {
                let md5 = w.md5_so_far();
                let (part, written) = w.finish(1).await?;
                let (size, crc, file) = (part.size, part.crc32c, part.file_name());
                let info = ErasureInfo {
                    k: set_layout.k as u16,
                    m: set_layout.m as u16,
                    block_size: set_layout.block_size as u32,
                    distribution,
                    parts: vec![part],
                };
                Written {
                    storage: Storage::Erasure(info),
                    size,
                    crc,
                    md5,
                    shards_written: written,
                    files: vec![file],
                }
            }
        })
    }
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Stores an object, streaming its body from `body`.
    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: &mut impl BodySource,
        opts: PutOptions,
    ) -> Result<PutResult> {
        Self::check_key(key)?;
        self.check()?;
        self.head_bucket(bucket)?;
        let removed = |r: &crate::ReplicaOf| -> Result<Option<PutResult>> {
            Ok(self
                .replica_removed(bucket, key, &r.version_id)?
                .then(|| PutResult {
                    record: Self::removed_replica(&r.version_id, r.mtime_ms, false),
                    shards_written: 0,
                }))
        };
        if let Some(r) = &opts.replica
            && let Some(skip) = removed(r)?
        {
            return Ok(skip);
        }

        let Written {
            storage,
            size,
            crc,
            md5,
            shards_written,
            files,
        } = self.write_content(bucket, key, body).await?;
        if opts.content_md5.is_some_and(|m| m != md5) {
            self.collect_unconditionally(&files).await;
            return Err(StoreError::BadDigest);
        }
        let mut headers = opts.headers;
        for (k, v) in body.trailing_headers() {
            headers.retain(|(n, _)| *n != k);
            headers.push((k, v));
        }
        let replica = opts.replica.clone();
        let mut record = ObjectRecord {
            size,
            etag: body.etag_override().unwrap_or_else(|| crate::hex(&md5)),
            crc32c: crc,
            last_modified_ms: self.now_ms(),
            content_type: opts
                .content_type
                .unwrap_or_else(|| "binary/octet-stream".into()),
            headers,
            user_meta: opts.user_meta,
            storage,
            tags: opts.tags,
            sys: {
                let mut sys = opts.sys;
                for (k, v) in body.trailing_sys() {
                    sys.retain(|(n, _)| *n != k);
                    sys.push((k, v));
                }
                sys
            },
            ..ObjectRecord::default()
        };
        if let Some(r) = &replica {
            record.version_id = r.version_id.clone();
            record.last_modified_ms = r.mtime_ms;
            record.vseq = fs_meta::versions::replica_vseq(&r.version_id, key, r.mtime_ms);
            if let Some(e) = &r.etag {
                record.etag = e.clone();
            }
            record.sys.retain(|(n, _)| n != crate::REPLICATION_STATUS);
            record
                .sys
                .push((crate::REPLICATION_STATUS.into(), "REPLICA".into()));
        }
        if let Some(r) = &replica
            && let Some(skip) = removed(r)?
        {
            // Removed while the content was being written.
            self.collect_unconditionally(&files).await;
            return Ok(skip);
        }
        let committed = match &replica {
            Some(_) => self.meta.install_replica(bucket, key, &record),
            None => self
                .meta
                .put_object_if(bucket, key, &record, &opts.condition),
        };
        let installed = match committed {
            Ok(old) => old,
            Err(e) => {
                // Only a definite rejection proves the record was not
                // committed. After a storage/quorum failure the commit may be
                // on the replica recovery will pick, so the shard files must
                // stay; the next open removes them if nothing references them.
                if definitely_rejected(&e) {
                    self.collect_unconditionally(&files).await;
                }
                return Err(e.into());
            }
        };
        self.collect(&installed.garbage).await;
        Ok(PutResult {
            record: installed.record,
            shards_written,
        })
    }

    /// Removes shard files that never became visible (no GC queue involved).
    pub(crate) async fn collect_unconditionally(&self, files: &[String]) {
        for (i, d) in self.topo().drives.iter().enumerate() {
            if self.is_online(i) {
                for f in files.iter().filter(|f| !f.starts_with(crate::TIER_GARBAGE)) {
                    let _ = d.remove(f).await;
                }
            }
        }
    }
}
