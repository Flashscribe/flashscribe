//! Transparent compression of object content.
//!
//! Content is cut into independent blocks of `BLOCK` plaintext bytes, each
//! LZ4-compressed (or kept raw when that would not shrink it). The block
//! index, the plaintext size and the plaintext MD5 (the ETag) go into the
//! version's system metadata, so a range read touches only the blocks it
//! needs. Compression happens before encryption: the encrypting wrapper sees
//! compressed bytes, and decryption runs before decompression on reads.
//!
//! Only single-request writes (PUT, POST, copy) are compressed; multipart
//! uploads are stored as sent.

use std::collections::VecDeque;
use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use md5::{Digest, Md5};

use fs_store::{BodySource, ObjectRecord};

use crate::error::S3Error;

/// Plaintext bytes per block.
pub(crate) const BLOCK: usize = 1 << 20;
/// Marks a block stored uncompressed in the index.
const RAW: u32 = 1 << 31;

/// `sys` key: the compression scheme.
pub(crate) const SYS_SCHEME: &str = "compression";
/// `sys` key: plaintext size.
pub(crate) const SYS_SIZE: &str = "compression-size";
/// `sys` key: block index (base64 of little-endian u32 stored lengths).
pub(crate) const SYS_INDEX: &str = "compression-index";
const SCHEME: &str = "lz4-blocks-1m";

/// Which writes are compressed.
#[derive(Debug, Clone)]
pub struct CompressionConfig {
    /// Object-name suffixes to compress (with the dot: `.txt`). Empty with
    /// empty `mime_types` means everything.
    pub extensions: Vec<String>,
    /// Content types to compress; a trailing `*` matches a prefix
    /// (`text/*`).
    pub mime_types: Vec<String>,
    /// Also compress objects that are encrypted (compression leaks some
    /// information about the plaintext through the stored size).
    pub allow_encryption: bool,
}

impl Default for CompressionConfig {
    /// MinIO's default selection.
    fn default() -> Self {
        Self {
            extensions: [".txt", ".log", ".csv", ".json", ".tar", ".xml", ".bin"]
                .map(String::from)
                .to_vec(),
            mime_types: [
                "text/*",
                "application/json",
                "application/xml",
                "binary/octet-stream",
            ]
            .map(String::from)
            .to_vec(),
            allow_encryption: false,
        }
    }
}

/// Content types that are already compressed.
const INCOMPRESSIBLE: &[&str] = &[
    "video/",
    "audio/",
    "image/",
    "application/zip",
    "application/x-gzip",
    "application/gzip",
    "application/x-zip-compressed",
    "application/x-compress",
    "application/x-spoon",
    "application/zstd",
];

impl CompressionConfig {
    /// Parses `extensions=.txt,.log mime_types=text/* allow_encryption=on`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut c = Self::default();
        for kv in s.split_whitespace() {
            let (k, v) = kv
                .split_once('=')
                .ok_or_else(|| format!("bad compression setting {kv}"))?;
            let list = || {
                v.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(String::from)
                    .collect::<Vec<_>>()
            };
            match k {
                "extensions" => c.extensions = list(),
                "mime_types" => c.mime_types = list(),
                "allow_encryption" => c.allow_encryption = matches!(v, "on" | "true" | "1"),
                _ => return Err(format!("unknown compression setting {k}")),
            }
        }
        Ok(c)
    }

    /// Whether to compress `key` sent as `content_type`.
    pub fn wants(
        &self,
        key: &str,
        content_type: &str,
        content_encoding: Option<&str>,
        encrypted: bool,
    ) -> bool {
        if encrypted && !self.allow_encryption {
            return false;
        }
        if content_encoding.is_some_and(|e| !e.is_empty() && !e.eq_ignore_ascii_case("identity")) {
            return false;
        }
        let ct = content_type.to_ascii_lowercase();
        if INCOMPRESSIBLE.iter().any(|p| ct.starts_with(p)) {
            return false;
        }
        if self.extensions.is_empty() && self.mime_types.is_empty() {
            return true;
        }
        let lower = key.to_ascii_lowercase();
        self.extensions
            .iter()
            .any(|e| lower.ends_with(&e.to_ascii_lowercase()))
            || self.mime_types.iter().any(|m| {
                let m = m.to_ascii_lowercase();
                match m.strip_suffix('*') {
                    Some(prefix) => ct.starts_with(prefix),
                    None => ct == m,
                }
            })
    }
}

/// The plaintext size of a version.
pub(crate) fn logical_size(rec: &ObjectRecord) -> u64 {
    if let Some(n) = rec.sys(SYS_SIZE).and_then(|s| s.parse().ok()) {
        return n;
    }
    if super::encrypt::packaged(&rec.sys) {
        return super::encrypt::Segments::of(rec).map_or(rec.size, |s| s.inner_size());
    }
    rec.size
}

/// A compressed version's block index: `(stored offset, stored length,
/// raw)` per block.
#[derive(Debug, Clone)]
pub(crate) struct Index {
    blocks: Vec<(u64, u32, bool)>,
    size: u64,
}

impl Index {
    /// The index of `rec`, if it is compressed.
    pub fn of(rec: &ObjectRecord) -> Result<Option<Self>, S3Error> {
        match rec.sys(SYS_SCHEME) {
            None => return Ok(None),
            Some(SCHEME) => {}
            Some(_) => return Err(S3Error::internal()),
        }
        let bad = || S3Error::internal();
        let raw = B64
            .decode(rec.sys(SYS_INDEX).unwrap_or(""))
            .map_err(|_| bad())?;
        if raw.len() % 4 != 0 {
            return Err(bad());
        }
        let mut at = 0u64;
        let blocks = raw
            .chunks_exact(4)
            .map(|c| {
                let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                let len = v & !RAW;
                let b = (at, len, v & RAW != 0);
                at += u64::from(len);
                b
            })
            .collect();
        Ok(Some(Self {
            blocks,
            size: logical_size(rec),
        }))
    }

    /// Stored byte range `[s, e)` covering plaintext `[start, end)`, and
    /// the first block's number.
    pub fn stored_range(&self, start: u64, end: u64) -> (u64, u64, usize) {
        let b = BLOCK as u64;
        let first = usize::try_from(start / b).unwrap_or(usize::MAX);
        let last = usize::try_from(end.div_ceil(b)).unwrap_or(usize::MAX);
        let s = self.blocks.get(first).map_or(0, |x| x.0);
        let e = match last.checked_sub(1).and_then(|l| self.blocks.get(l)) {
            Some(x) if end > start => x.0 + u64::from(x.1),
            _ => s,
        };
        (s, e, first)
    }
}

/// Compresses a body source block by block.
pub(crate) struct CompressBody<'a, B> {
    inner: &'a mut B,
    pending: Vec<u8>,
    out: VecDeque<Vec<u8>>,
    index: Vec<u8>,
    size: u64,
    md5: Md5,
    expected_md5: Option<[u8; 16]>,
    etag: Option<String>,
    done: bool,
    on: bool,
}

impl<'a, B: BodySource> CompressBody<'a, B> {
    /// Compresses `inner` when `on` (else passes it through untouched).
    /// `expected_md5` (`Content-MD5`) is checked against the plaintext.
    pub fn new(inner: &'a mut B, expected_md5: Option<[u8; 16]>, on: bool) -> Self {
        Self {
            on,
            inner,
            pending: Vec::with_capacity(BLOCK),
            out: VecDeque::new(),
            index: Vec::new(),
            size: 0,
            md5: Md5::new(),
            expected_md5,
            etag: None,
            done: false,
        }
    }

    fn emit(&mut self, block: &[u8]) {
        let c = lz4_flex::block::compress(block);
        let (data, tag) = if c.len() < block.len() {
            (c, 0)
        } else {
            (block.to_vec(), RAW)
        };
        let len = u32::try_from(data.len()).unwrap_or(0) | tag;
        self.index.extend_from_slice(&len.to_le_bytes());
        self.out.push_back(data);
    }
}

impl<B: BodySource> BodySource for CompressBody<'_, B> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        if !self.on {
            return self.inner.next_chunk().await;
        }
        loop {
            if let Some(c) = self.out.pop_front() {
                return Ok(Some(c));
            }
            if self.done {
                return Ok(None);
            }
            match self.inner.next_chunk().await? {
                Some(c) => {
                    self.md5.update(&c);
                    self.size += c.len() as u64;
                    let mut rest = c.as_slice();
                    while !rest.is_empty() {
                        let n = (BLOCK - self.pending.len()).min(rest.len());
                        self.pending.extend_from_slice(&rest[..n]);
                        rest = &rest[n..];
                        if self.pending.len() == BLOCK {
                            let block = std::mem::take(&mut self.pending);
                            self.emit(&block);
                            self.pending = block;
                            self.pending.clear();
                        }
                    }
                }
                None => {
                    if !self.pending.is_empty() {
                        let block = std::mem::take(&mut self.pending);
                        self.emit(&block);
                    }
                    let digest: [u8; 16] = std::mem::take(&mut self.md5).finalize().into();
                    if self.expected_md5.is_some_and(|m| m != digest) {
                        return Err(io::Error::other(S3Error::bad_digest()));
                    }
                    self.etag = Some(digest.iter().map(|b| format!("{b:02x}")).collect());
                    self.done = true;
                }
            }
        }
    }

    fn trailing_headers(&self) -> Vec<(String, String)> {
        self.inner.trailing_headers()
    }

    fn etag_override(&self) -> Option<String> {
        if self.on {
            self.etag.clone()
        } else {
            self.inner.etag_override()
        }
    }

    fn trailing_sys(&self) -> Vec<(String, String)> {
        let mut sys = self.inner.trailing_sys();
        if !self.on {
            return sys;
        }
        sys.push((SYS_SCHEME.into(), SCHEME.into()));
        sys.push((SYS_SIZE.into(), self.size.to_string()));
        sys.push((SYS_INDEX.into(), B64.encode(&self.index)));
        sys
    }
}

/// Turns a stream of stored (decrypted) bytes starting at a block boundary
/// back into plaintext `[start, end)`.
#[derive(Debug)]
pub(crate) struct Decompressor {
    index: Index,
    block: usize,
    buf: Vec<u8>,
    /// Plaintext offset of the next block's first byte.
    at: u64,
    start: u64,
    end: u64,
}

impl Decompressor {
    pub fn new(index: Index, start: u64, end: u64) -> Self {
        let (_, _, first) = index.stored_range(start, end);
        Self {
            index,
            block: first,
            buf: Vec::new(),
            at: first as u64 * BLOCK as u64,
            start,
            end,
        }
    }

    /// Feeds stored bytes; returns the plaintext they complete.
    pub fn feed(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while let Some(&(_, len, raw)) = self.index.blocks.get(self.block) {
            let len = len as usize;
            if self.buf.len() < len || self.at >= self.end {
                break;
            }
            let stored: Vec<u8> = self.buf.drain(..len).collect();
            let plain_len =
                usize::try_from((self.index.size - self.at).min(BLOCK as u64)).unwrap_or(BLOCK);
            let plain = if raw {
                stored
            } else {
                lz4_flex::block::decompress(&stored, plain_len)
                    .map_err(|e| io::Error::other(format!("corrupt compressed block: {e}")))?
            };
            if plain.len() != plain_len {
                return Err(io::Error::other("corrupt compressed block length"));
            }
            let from = usize::try_from(self.start.saturating_sub(self.at)).unwrap_or(0);
            let to = usize::try_from((self.end - self.at).min(plain_len as u64)).unwrap_or(0);
            if from < to {
                out.extend_from_slice(&plain[from..to]);
            }
            self.at += plain_len as u64;
            self.block += 1;
        }
        Ok(out)
    }

    /// Whether all of `[start, end)` was produced.
    pub fn finished(&self) -> bool {
        self.at >= self.end
    }
}

/// A version's plaintext `[start, end)`: stored bytes, decrypted, then
/// decompressed.
pub struct PlainStream<F> {
    inner: super::encrypt::DecryptStream<F>,
    dec: Option<Decompressor>,
}

impl<F: fs_core_io::DiskFile> PlainStream<F> {
    /// Reads plaintext `[start, end)` of `rec` from `reader`.
    pub fn new(
        reader: fs_store::ObjectReader<F>,
        key: Option<crate::sse::ObjectKey>,
        start: u64,
        end: u64,
        chunk: usize,
    ) -> Result<Self, S3Error> {
        let rec = reader.record.clone();
        let index = Index::of(&rec)?;
        // Compressed coordinates (the bytes under the encryption).
        let (s, e) = match &index {
            Some(i) => {
                let (s, e, _) = i.stored_range(start, end);
                (s, e)
            }
            None => (start, end),
        };
        super::encrypt::check_format(&rec, key.as_ref())?;
        let segments = super::encrypt::Segments::of(&rec)?;
        let stored = if key.is_some() {
            segments.stored_range(s, e)
        } else {
            (s, e)
        };
        let stream = reader.stream(stored.0, stored.1, chunk);
        Ok(Self {
            inner: super::encrypt::DecryptStream::new(stream, key, segments, (s, e), stored),
            dec: index.map(|i| Decompressor::new(i, start, end)),
        })
    }

    /// The next plaintext chunk.
    pub async fn next(&mut self) -> fs_store::Result<Option<Vec<u8>>> {
        let Some(d) = &mut self.dec else {
            return self.inner.next().await;
        };
        loop {
            if d.finished() {
                return Ok(None);
            }
            match self.inner.next().await? {
                Some(c) => {
                    let out = d
                        .feed(&c)
                        .map_err(|e| fs_store::StoreError::Corrupt(e.to_string()))?;
                    if !out.is_empty() {
                        return Ok(Some(out));
                    }
                }
                None => {
                    return Err(fs_store::StoreError::Corrupt(
                        "compressed content ended early".into(),
                    ));
                }
            }
        }
    }
}

impl<F: fs_core_io::DiskFile + std::fmt::Debug + 'static> BodySource for PlainStream<F> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.next()
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

impl<F> std::fmt::Debug for PlainStream<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlainStream").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_store::ChunkedBody;

    fn compress(data: &[u8], chunk: usize) -> (Vec<u8>, ObjectRecord) {
        let mut body = ChunkedBody(data.chunks(chunk).map(<[u8]>::to_vec).collect());
        let mut c = CompressBody::new(&mut body, None, true);
        let mut stored = Vec::new();
        fs_core_io::block_on(async {
            while let Some(x) = c.next_chunk().await.expect("chunk") {
                stored.extend(x);
            }
        });
        let rec = ObjectRecord {
            size: stored.len() as u64,
            etag: c.etag_override().expect("etag"),
            sys: c.trailing_sys(),
            ..ObjectRecord::default()
        };
        (stored, rec)
    }

    #[test]
    fn ranges_round_trip() {
        let mut data = Vec::new();
        for i in 0..(BLOCK * 2 + 12_345) {
            data.push(if i % 7 == 0 { (i % 251) as u8 } else { b'a' });
        }
        // One incompressible block in the middle.
        let mut x: u32 = 1;
        for b in &mut data[BLOCK..BLOCK + 50_000] {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            *b = (x >> 16) as u8;
        }
        let (stored, rec) = compress(&data, 70_001);
        assert!(stored.len() < data.len());
        assert_eq!(logical_size(&rec), data.len() as u64);
        assert_eq!(
            rec.etag,
            Md5::digest(&data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let n = data.len() as u64;
        for (s, e) in [
            (0, n),
            (0, 1),
            (5, 10),
            (BLOCK as u64 - 3, BLOCK as u64 + 3),
            (n - 1, n),
            (BLOCK as u64 * 2, n),
            (7, 7),
        ] {
            let index = Index::of(&rec).expect("index").expect("compressed");
            let (ss, se, _) = index.stored_range(s, e);
            let mut d = Decompressor::new(index, s, e);
            let mut got = Vec::new();
            for c in stored[ss as usize..se as usize].chunks(33_333) {
                got.extend(d.feed(c).expect("feed"));
            }
            assert!(d.finished() || s == e);
            assert_eq!(got, &data[s as usize..e as usize], "range {s}..{e}");
        }
    }

    #[test]
    fn selection() {
        let c = CompressionConfig::default();
        assert!(!c.wants("a/log.txt", "image/png", None, false));
        assert!(c.wants("a.txt", "binary/octet-stream", None, false));
        assert!(c.wants("a", "text/plain", None, false));
        assert!(!c.wants("a.txt", "text/plain", Some("gzip"), false));
        assert!(!c.wants("a.txt", "text/plain", None, true));
        assert!(!c.wants("a.jpg", "application/x-other", None, false));
        let all = CompressionConfig::parse("extensions= mime_types=").expect("parse");
        assert!(all.wants("x.jpg", "application/x-other", None, false));
    }
}
