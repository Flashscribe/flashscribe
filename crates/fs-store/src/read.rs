//! The read path: consistent snapshots of one object version.

use std::io;

use fs_core_io::disk::read_exact_at;
use fs_core_io::{Disk, DiskFile};
use fs_ec::{HASH_LEN, HEADER_LEN, Layout, ShardHeader, block_hash, decode_block_slices};

use crate::{BodySource, ErasurePart, ObjectRecord, ObjectStore, Result, Storage, StoreError};

/// How much of a remote tier's object one read fetches.
const REMOTE_CHUNK: u64 = 4 << 20;

struct PartShards<F> {
    part: ErasurePart,
    /// Shard files by shard index; `None` if missing or found bad.
    files: Vec<Option<F>>,
    verified_header: Vec<bool>,
}

enum Content<F> {
    Inline(Vec<u8>),
    /// On a remote tier (a transitioned version).
    Remote(std::sync::Arc<dyn crate::TierRead>),
    Erasure {
        layout: Layout,
        parts: Vec<PartShards<F>>,
    },
}

/// An object opened for reading: a consistent snapshot of one version.
/// Shard files are never modified after they are written (a new version gets
/// new files), so the snapshot stays valid even if the object is overwritten
/// or deleted while it is being read.
pub struct ObjectReader<F> {
    /// The object's metadata.
    pub record: ObjectRecord,
    content: Content<F>,
}

impl<F> std::fmt::Debug for ObjectReader<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectReader")
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

/// A stream over (part of) an object's content.
pub struct ContentStream<F> {
    content: Content<F>,
    record_crc: u32,
    size: u64,
    pos: u64,
    end: u64,
    /// Running CRC for the part (or inline object) being read in full: `(part index, crc)`.
    verify: Option<(usize, u32)>,
    degraded: bool,
}

impl<F> std::fmt::Debug for ContentStream<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentStream")
            .field("pos", &self.pos)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl<F: DiskFile> ObjectReader<F> {
    /// Streams bytes `start..end` (clamped to the object). Parts read in
    /// full are checked against their CRC-32C. `_chunk` is a hint only;
    /// erasure-coded content streams one block at a time.
    pub fn stream(self, start: u64, end: u64, _chunk: usize) -> ContentStream<F> {
        let size = self.record.size;
        let end = end.min(size);
        let start = start.min(end);
        ContentStream {
            record_crc: self.record.crc32c,
            content: self.content,
            size,
            pos: start,
            end,
            verify: None,
            degraded: false,
        }
    }
}

impl<F: DiskFile> ContentStream<F> {
    /// Whether any read so far had to use parity (the object needs healing).
    pub fn degraded(&self) -> bool {
        self.degraded
    }

    /// Returns the next chunk of content, or `None` at the end.
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>> {
        if self.pos >= self.end {
            return Ok(None);
        }
        match &mut self.content {
            Content::Inline(d) => {
                let (start, end) = (self.pos as usize, self.end as usize);
                let whole = start == 0 && self.end == self.size;
                let chunk = d[start..end].to_vec();
                self.pos = self.end;
                if whole && crc32c::crc32c(&chunk) != self.record_crc {
                    return Err(StoreError::Corrupt(
                        "inline content fails its CRC-32C".into(),
                    ));
                }
                Ok(Some(chunk))
            }
            Content::Remote(r) => {
                // Whole-object reads are checked against the CRC-32C.
                if self.pos == 0 && self.end == self.size && self.verify.is_none() {
                    self.verify = Some((0, 0));
                }
                let end = self.end.min(self.pos + REMOTE_CHUNK);
                let chunk = r.read(self.pos, end).await.map_err(StoreError::Io)?;
                if chunk.len() as u64 != end - self.pos {
                    return Err(StoreError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "the remote tier returned {} bytes of {}",
                            chunk.len(),
                            end - self.pos
                        ),
                    )));
                }
                self.pos = end;
                if let Some((_, crc)) = &mut self.verify {
                    *crc = crc32c::crc32c_append(*crc, &chunk);
                    if self.pos == self.size && *crc != self.record_crc {
                        return Err(StoreError::Corrupt(
                            "the copy on the remote tier fails its CRC-32C".into(),
                        ));
                    }
                }
                Ok(Some(chunk))
            }
            Content::Erasure { layout, parts } => {
                let layout = *layout;
                // Locate the part.
                let mut part_start = 0u64;
                let mut p = 0;
                while p < parts.len() && part_start + parts[p].part.size <= self.pos {
                    part_start += parts[p].part.size;
                    p += 1;
                }
                let part_size = parts[p].part.size;
                let po = self.pos - part_start;
                // Every shard is checked against its own hash, so a part
                // read from healthy shards is what was written; the whole
                // part's CRC-32C is checked as well when the part starts
                // with a shard missing or found bad (reconstructed blocks).
                if po == 0
                    && self.end >= part_start + part_size
                    && parts[p].files.iter().any(Option::is_none)
                {
                    self.verify = Some((p, 0));
                }
                let b = po / layout.block_size as u64;
                let block_len = layout.block_len(part_size, b);
                let (data, degraded) = read_block(&layout, &mut parts[p], b, block_len).await?;
                self.degraded |= degraded;
                let from = (po - b * layout.block_size as u64) as usize;
                let to = ((self.end - part_start - b * layout.block_size as u64) as usize)
                    .min(block_len);
                let chunk = if from == 0 && to == data.len() {
                    data
                } else {
                    data[from..to].to_vec()
                };
                self.pos += chunk.len() as u64;
                if let Some((vp, crc)) = &mut self.verify
                    && *vp == p
                {
                    *crc = crc32c::crc32c_append(*crc, &chunk);
                    if self.pos == part_start + part_size {
                        if *crc != parts[p].part.crc32c {
                            return Err(StoreError::Corrupt(format!(
                                "part {} fails its CRC-32C",
                                parts[p].part.number
                            )));
                        }
                        self.verify = None;
                    }
                }
                Ok(Some(chunk))
            }
        }
    }

    /// Reads the rest of the stream into memory.
    pub async fn read_to_end(mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(c) = self.next().await? {
            out.extend_from_slice(&c);
        }
        Ok(out)
    }
}

impl<F: DiskFile> BodySource for ContentStream<F> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.next().await.map_err(io::Error::other)
    }
}

/// Reads and verifies a shard file's header against what metadata expects.
pub(crate) async fn check_header<F: DiskFile>(
    file: &F,
    part: &ErasurePart,
    index: usize,
    layout: &Layout,
) -> bool {
    match read_exact_at(file, 0, HEADER_LEN).await {
        Ok(h) => ShardHeader::decode(&h).is_ok_and(|h| {
            h.object_id == part.id
                && usize::from(h.shard_index) == index
                && h.layout == *layout
                && h.size == part.size
        }),
        Err(_) => false,
    }
}

/// Reads one verified shard of block `b`, if possible.
pub(crate) async fn read_shard<F: DiskFile>(
    file: &F,
    part: &ErasurePart,
    index: usize,
    layout: &Layout,
    b: u64,
    block_len: usize,
) -> Option<Vec<u8>> {
    let rec = read_record(file, part, index, layout, b, block_len).await?;
    Some(rec[HASH_LEN..].to_vec())
}

/// Reads block `b`'s shard record (its hash, then the shard), returned whole
/// once the hash checks out: the shard is `rec[HASH_LEN..]`, not copied.
async fn read_record<F: DiskFile>(
    file: &F,
    part: &ErasurePart,
    index: usize,
    layout: &Layout,
    b: u64,
    block_len: usize,
) -> Option<Vec<u8>> {
    let len = HASH_LEN + layout.shard_len(block_len);
    let rec = read_exact_at(file, layout.record_offset(b), len)
        .await
        .ok()?;
    let (hash, bytes) = rec.split_at(HASH_LEN);
    (block_hash(&part.id, index as u16, b, bytes) == hash).then_some(rec)
}

/// Decodes block `b` of a part from the first `k` verified shards. The
/// shards are read in rounds, each round all at once (drives on other nodes
/// are a network round trip each): first the first `k` available shards,
/// then, for any that failed, as many of the next ones.
#[allow(clippy::needless_range_loop)] // indexes shards, files and flags together
async fn read_block<F: DiskFile>(
    layout: &Layout,
    ps: &mut PartShards<F>,
    b: u64,
    block_len: usize,
) -> Result<(Vec<u8>, bool)> {
    let n = layout.n();
    let mut shards: Vec<Option<Vec<u8>>> = vec![None; n];
    let mut tried = vec![false; n];
    let mut good = 0;
    let mut degraded = false;
    while good < layout.k {
        let mut round = Vec::new();
        for i in 0..n {
            if tried[i] || round.len() == layout.k - good {
                continue;
            }
            if ps.files[i].is_none() {
                tried[i] = true;
                degraded = true;
                continue;
            }
            round.push(i);
        }
        if round.is_empty() {
            break;
        }
        let part = &ps.part;
        let reads: Vec<_> = round
            .iter()
            .filter_map(|&i| {
                let file = ps.files[i].as_ref()?;
                let check = !ps.verified_header[i];
                Some(async move {
                    if check && !check_header(file, part, i, layout).await {
                        return (i, false, None);
                    }
                    (
                        i,
                        true,
                        read_record(file, part, i, layout, b, block_len).await,
                    )
                })
            })
            .collect();
        for (i, header_ok, bytes) in fs_core_io::join_all(reads).await {
            tried[i] = true;
            if !header_ok {
                ps.files[i] = None;
                degraded = true;
                continue;
            }
            ps.verified_header[i] = true;
            match bytes {
                Some(bytes) => {
                    shards[i] = Some(bytes);
                    good += 1;
                }
                None => {
                    // Unreadable or failed its hash: never trust this shard again in this stream.
                    ps.files[i] = None;
                    degraded = true;
                }
            }
        }
    }
    let slices: Vec<Option<&[u8]>> = shards
        .iter()
        .map(|r| r.as_deref().map(|r| &r[HASH_LEN..]))
        .collect();
    let data = decode_block_slices(layout, block_len, &slices).map_err(|e| {
        StoreError::Corrupt(format!(
            "part {} block {b} cannot be reconstructed: {e}",
            ps.part.number
        ))
    })?;
    Ok((data, degraded))
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Opens an object for reading, returning a consistent snapshot even if the
    /// object is overwritten concurrently.
    pub async fn open_object(&self, bucket: &str, key: &str) -> Result<ObjectReader<D::File>> {
        self.open_version(bucket, key, None).await
    }

    /// Opens a version for reading (`None`: the latest; `"null"`: the null version).
    pub async fn open_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<ObjectReader<D::File>> {
        Self::check_key(key)?;
        // An overwrite can commit and collect the old shard files between our
        // metadata read and file opens; then re-read the metadata.
        for attempt in 0..8 {
            let record = self.head_version(bucket, key, version_id)?;
            if record.content_remote() {
                let r = self.tier_reader(&record)?;
                return Ok(ObjectReader {
                    record,
                    content: Content::Remote(r),
                });
            }
            let content = match &record.storage {
                Storage::Inline(d) => Content::Inline(d.clone()),
                Storage::Erasure(info) => {
                    let layout = Layout {
                        k: usize::from(info.k),
                        m: usize::from(info.m),
                        block_size: info.block_size as usize,
                    };
                    let mut parts = Vec::with_capacity(info.parts.len());
                    let mut vanished = false;
                    for part in &info.parts {
                        let name = part.file_name();
                        // Every shard's file at once.
                        let opens: Vec<_> = info
                            .distribution
                            .iter()
                            .map(|&drive| {
                                let drive = usize::from(drive);
                                let name = &name;
                                async move {
                                    if self.is_online(drive) {
                                        Some(self.topo().drives[drive].open(name).await)
                                    } else {
                                        None
                                    }
                                }
                            })
                            .collect();
                        let mut files = Vec::with_capacity(layout.n());
                        let mut not_found = 0;
                        for r in fs_core_io::join_all(opens).await {
                            files.push(match r {
                                Some(Ok(f)) => Some(f),
                                Some(Err(e)) => {
                                    if e.kind() == io::ErrorKind::NotFound {
                                        not_found += 1;
                                    }
                                    None
                                }
                                None => None,
                            });
                        }
                        let opened = files.iter().filter(|f| f.is_some()).count();
                        vanished |= opened < layout.k && not_found > 0;
                        parts.push(PartShards {
                            part: part.clone(),
                            verified_header: vec![false; files.len()],
                            files,
                        });
                    }
                    if vanished && attempt < 7 {
                        continue;
                    }
                    Content::Erasure { layout, parts }
                }
            };
            return Ok(ObjectReader { record, content });
        }
        Err(StoreError::Corrupt(format!(
            "shard files for {bucket}/{key} are missing"
        )))
    }
}
