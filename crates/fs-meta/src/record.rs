//! Metadata record types and their encodings.

use crate::codec::{DecodeError, Reader, Writer};

/// A bucket.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BucketRecord {
    /// Creation time, ms since the UNIX epoch.
    pub created_ms: u64,
    /// `LocationConstraint` given at creation (empty: the server's default region).
    pub location: String,
    /// Versioning state.
    pub versioning: Versioning,
    /// Whether object lock was enabled at creation (it can never be disabled).
    pub object_lock: bool,
    /// Bucket subresource configurations (`tagging`, `cors`, `policy`,
    /// `lifecycle`, `encryption`, `object-lock`, `acl`, ...), stored as the
    /// document the client sent, by subresource name.
    pub configs: Vec<(String, String)>,
}

/// A bucket's versioning state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Versioning {
    /// Never enabled: every object has the `null` version.
    #[default]
    Unversioned,
    /// New writes get fresh version ids; old versions are kept.
    Enabled,
    /// New writes replace the `null` version; existing versions are kept.
    Suspended,
}

impl Versioning {
    fn code(self) -> u8 {
        match self {
            Self::Unversioned => 0,
            Self::Enabled => 1,
            Self::Suspended => 2,
        }
    }

    fn from_code(c: u8) -> Result<Self, DecodeError> {
        Ok(match c {
            0 => Self::Unversioned,
            1 => Self::Enabled,
            2 => Self::Suspended,
            _ => return Err(DecodeError(format!("unknown versioning state {c}"))),
        })
    }
}

impl BucketRecord {
    /// The stored configuration document for a subresource.
    pub fn config(&self, name: &str) -> Option<&str> {
        self.configs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Sets (`Some`) or removes (`None`) a subresource configuration.
    pub fn set_config(&mut self, name: &str, value: Option<String>) {
        self.configs.retain(|(n, _)| n != name);
        if let Some(v) = value {
            self.configs.push((name.to_string(), v));
            self.configs.sort();
        }
    }
}

impl BucketRecord {
    /// v3: versioning, object lock and subresource configurations.
    const VERSION: u8 = 3;

    /// Encodes the record.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(Self::VERSION);
        w.u64(self.created_ms)
            .str(&self.location)
            .u8(self.versioning.code())
            .u8(u8::from(self.object_lock))
            .pairs(&self.configs);
        w.finish()
    }

    /// Decodes a record (versions 1 to 3).
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let (mut r, v) = Reader::new(b)?;
        let rec = match v {
            1 => Self {
                created_ms: r.u64()?,
                ..Self::default()
            },
            2 => Self {
                created_ms: r.u64()?,
                location: r.str()?,
                ..Self::default()
            },
            3 => Self {
                created_ms: r.u64()?,
                location: r.str()?,
                versioning: Versioning::from_code(r.u8()?)?,
                object_lock: match r.u8()? {
                    0 => false,
                    1 => true,
                    b => return Err(DecodeError(format!("bad object-lock flag {b}"))),
                },
                configs: r.pairs()?,
            },
            _ => return Err(DecodeError(format!("unknown bucket record version {v}"))),
        };
        r.end()?;
        Ok(rec)
    }
}

/// One erasure-coded part of an object. A single PUT has one part; a
/// multipart upload has one per uploaded part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasurePart {
    /// Part number (1-based; 1 for single PUTs).
    pub number: u32,
    /// Random id naming the part's shard files (`s-<hex id>` on each drive).
    pub id: [u8; 16],
    /// Content bytes.
    pub size: u64,
    /// The part's ETag (hex MD5).
    pub etag: String,
    /// CRC-32C of the part's content, verified when the part is read in full.
    pub crc32c: u32,
    /// Flexible checksum supplied with the part: `(x-amz-checksum-<algo>, base64)`.
    pub checksum: Option<(String, String)>,
}

impl ErasurePart {
    /// Name of this part's shard file on every drive.
    pub fn file_name(&self) -> String {
        part_file_name(&self.id)
    }
}

/// Shard-file name for a part id.
pub fn part_file_name(id: &[u8; 16]) -> String {
    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
    format!("s-{hex}")
}

/// Erasure geometry and placement of an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureInfo {
    /// Data shards per block.
    pub k: u16,
    /// Parity shards per block.
    pub m: u16,
    /// Content bytes per block.
    pub block_size: u32,
    /// `distribution[i]` is the drive (index in the erasure set) holding shard `i`.
    pub distribution: Vec<u16>,
    /// The parts, in order.
    pub parts: Vec<ErasurePart>,
}

/// Where an object's bytes live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Storage {
    /// Small objects: stored in the (replicated) metadata record itself.
    Inline(Vec<u8>),
    /// Larger objects: erasure-coded shard files across the drives.
    Erasure(ErasureInfo),
}

impl Default for Storage {
    fn default() -> Self {
        Self::Inline(Vec::new())
    }
}

/// `sys` entry: the remote tier a version's content was transitioned to.
pub const TIER: &str = "tier";
/// `sys` entry: the object on the remote tier holding a transitioned
/// version's content.
pub const TIER_KEY: &str = "tier-key";
/// `sys` entry: until when (ms) a restored copy of a transitioned version
/// is kept.
pub const RESTORE_UNTIL: &str = "restore-until";
/// `sys` entry: a transitioned version's parts (see [`ObjectRecord::parts`]).
pub const TIER_PARTS: &str = "tier-parts";
/// Prefix of the names [`ObjectRecord::part_files`] gives remote copies.
pub const TIER_GARBAGE: &str = "tier!";

/// An object's metadata. One record per object version (delete markers included).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectRecord {
    /// Size in bytes.
    pub size: u64,
    /// ETag without quotes (hex MD5, or `md5-of-md5s-N` for multipart).
    pub etag: String,
    /// CRC-32C of the full content, verified on full reads.
    pub crc32c: u32,
    /// Last-Modified, ms since the UNIX epoch.
    pub last_modified_ms: u64,
    /// `Content-Type`.
    pub content_type: String,
    /// Other stored system headers (`Cache-Control`, `Content-Encoding`, ...), lowercased names.
    pub headers: Vec<(String, String)>,
    /// User metadata (`x-amz-meta-*`), names lowercased and without the prefix.
    pub user_meta: Vec<(String, String)>,
    /// Content location.
    pub storage: Storage,
    /// Version id; empty for the `null` version.
    pub version_id: String,
    /// Commit order of this version (assigned by the metadata store; newer is larger).
    pub vseq: u64,
    /// Whether this version is a delete marker (no content).
    pub delete_marker: bool,
    /// Object tags, in the order given.
    pub tags: Vec<(String, String)>,
    /// System metadata that is not an HTTP header: object lock (`lock-mode`,
    /// `lock-until`, `legal-hold`), encryption parameters, and so on.
    pub sys: Vec<(String, String)>,
}

fn write_parts(w: &mut Writer, parts: &[ErasurePart]) {
    w.u32(parts.len() as u32);
    for p in parts {
        w.u32(p.number)
            .bytes(&p.id)
            .u64(p.size)
            .str(&p.etag)
            .u32(p.crc32c);
        match &p.checksum {
            None => w.u8(0),
            Some((name, value)) => w.u8(1).str(name).str(value),
        };
    }
}

/// Reads parts; `with_checksum` for record versions that store part checksums.
fn read_parts(r: &mut Reader<'_>, with_checksum: bool) -> Result<Vec<ErasurePart>, DecodeError> {
    let n = r.u32()?;
    (0..n)
        .map(|_| {
            let number = r.u32()?;
            let id: [u8; 16] = r
                .bytes()?
                .try_into()
                .map_err(|_| DecodeError("part id must be 16 bytes".into()))?;
            let (size, etag, crc32c) = (r.u64()?, r.str()?, r.u32()?);
            let checksum = if with_checksum && r.u8()? == 1 {
                Some((r.str()?, r.str()?))
            } else {
                None
            };
            Ok(ErasurePart {
                number,
                id,
                size,
                etag,
                crc32c,
                checksum,
            })
        })
        .collect()
}

impl ObjectRecord {
    /// v4: version id, order, delete-marker flag, tags and system metadata.
    /// v3 (part checksums) and v2 are still read.
    const VERSION: u8 = 4;

    /// Encodes the record.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(Self::VERSION);
        w.u64(self.size)
            .str(&self.etag)
            .u32(self.crc32c)
            .u64(self.last_modified_ms)
            .str(&self.content_type)
            .pairs(&self.headers)
            .pairs(&self.user_meta);
        match &self.storage {
            Storage::Inline(data) => {
                w.u8(0).bytes(data);
            }
            Storage::Erasure(e) => {
                w.u8(2)
                    .u32(u32::from(e.k))
                    .u32(u32::from(e.m))
                    .u32(e.block_size);
                w.u32(e.distribution.len() as u32);
                for d in &e.distribution {
                    w.u32(u32::from(*d));
                }
                write_parts(&mut w, &e.parts);
            }
        }
        w.str(&self.version_id)
            .u64(self.vseq)
            .u8(u8::from(self.delete_marker))
            .pairs(&self.tags)
            .pairs(&self.sys);
        w.finish()
    }

    /// Decodes a record.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let (mut r, v) = Reader::new(b)?;
        if !(2..=Self::VERSION).contains(&v) {
            return Err(DecodeError(format!(
                "unsupported object record version {v}"
            )));
        }
        let size = r.u64()?;
        let etag = r.str()?;
        let crc32c = r.u32()?;
        let last_modified_ms = r.u64()?;
        let content_type = r.str()?;
        let headers = r.pairs()?;
        let user_meta = r.pairs()?;
        let small = |v: u32| {
            u16::try_from(v).map_err(|_| DecodeError("erasure parameter out of range".into()))
        };
        let storage = match r.u8()? {
            0 => Storage::Inline(r.bytes()?.to_vec()),
            2 => {
                let (k, m, block_size) = (small(r.u32()?)?, small(r.u32()?)?, r.u32()?);
                let n = r.u32()?;
                let distribution = (0..n)
                    .map(|_| small(r.u32()?))
                    .collect::<Result<Vec<_>, _>>()?;
                let parts = read_parts(&mut r, v >= 3)?;
                if distribution.len() != usize::from(k) + usize::from(m) {
                    return Err(DecodeError("distribution does not match k+m".into()));
                }
                if parts.iter().map(|p| p.size).sum::<u64>() != size {
                    return Err(DecodeError(
                        "part sizes do not add up to the object size".into(),
                    ));
                }
                Storage::Erasure(ErasureInfo {
                    k,
                    m,
                    block_size,
                    distribution,
                    parts,
                })
            }
            t => return Err(DecodeError(format!("unknown storage tag {t}"))),
        };
        let (version_id, vseq, delete_marker, tags, sys) = if v >= 4 {
            let vid = r.str()?;
            let vseq = r.u64()?;
            let dm = match r.u8()? {
                0 => false,
                1 => true,
                b => return Err(DecodeError(format!("bad delete-marker flag {b}"))),
            };
            (vid, vseq, dm, r.pairs()?, r.pairs()?)
        } else {
            Default::default()
        };
        r.end()?;
        if let Storage::Inline(d) = &storage
            && d.len() as u64 != size
            && !(d.is_empty() && sys.iter().any(|(n, _)| n == TIER_KEY))
        {
            return Err(DecodeError("inline data length does not match size".into()));
        }
        Ok(Self {
            size,
            etag,
            crc32c,
            last_modified_ms,
            content_type,
            headers,
            user_meta,
            storage,
            version_id,
            vseq,
            delete_marker,
            tags,
            sys,
        })
    }

    /// The S3 version id (`null` for the null version).
    pub fn version_label(&self) -> &str {
        if self.version_id.is_empty() {
            "null"
        } else {
            &self.version_id
        }
    }

    /// A system metadata value.
    pub fn sys(&self, name: &str) -> Option<&str> {
        self.sys
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Sets (`Some`) or removes (`None`) a system metadata value.
    pub fn set_sys(&mut self, name: &str, value: Option<String>) {
        self.sys.retain(|(n, _)| n != name);
        if let Some(v) = value {
            self.sys.push((name.to_string(), v));
        }
    }

    /// Shard-file names of all parts (empty for inline objects), and for a
    /// version transitioned to a remote tier, its remote object (named
    /// [`TIER_GARBAGE`]`tier!key`), so that the remote copy is removed with
    /// the version.
    pub fn part_files(&self) -> Vec<String> {
        let mut files = match &self.storage {
            Storage::Erasure(e) => e.parts.iter().map(ErasurePart::file_name).collect(),
            Storage::Inline(_) => Vec::new(),
        };
        if let Some((tier, key)) = self.tiered() {
            files.push(format!("{TIER_GARBAGE}{tier}!{key}"));
        }
        files
    }

    /// The content's parts (empty for content stored in one piece inline).
    /// A transitioned version keeps the parts it had (sizes, ETags,
    /// checksums), whatever holds the content now.
    pub fn parts(&self) -> Vec<ErasurePart> {
        if self.tiered().is_some()
            && let Some(p) = self.sys(TIER_PARTS)
        {
            return decode_tier_parts(p);
        }
        match &self.storage {
            Storage::Erasure(e) => e.parts.clone(),
            Storage::Inline(_) => Vec::new(),
        }
    }

    /// For a version transitioned to a remote tier: the tier's name and the
    /// remote object holding the content.
    pub fn tiered(&self) -> Option<(&str, &str)> {
        Some((self.sys(TIER)?, self.sys(TIER_KEY)?))
    }

    /// Whether the content is only on the remote tier (transitioned and
    /// not restored).
    pub fn content_remote(&self) -> bool {
        self.tiered().is_some()
            && self.size > 0
            && matches!(&self.storage, Storage::Inline(d) if d.is_empty())
    }
}

/// Parts as kept in [`TIER_PARTS`]: `number size crc etag [checksum-name
/// checksum]`, comma-separated.
pub fn encode_tier_parts(parts: &[ErasurePart]) -> String {
    parts
        .iter()
        .map(|p| {
            let mut s = format!("{} {} {} {}", p.number, p.size, p.crc32c, p.etag);
            if let Some((n, v)) = &p.checksum {
                s.push_str(&format!(" {n} {v}"));
            }
            s
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_tier_parts(s: &str) -> Vec<ErasurePart> {
    s.split(',')
        .filter_map(|p| {
            let f: Vec<&str> = p.split(' ').collect();
            Some(ErasurePart {
                number: f.first()?.parse().ok()?,
                id: [0; 16],
                size: f.get(1)?.parse().ok()?,
                crc32c: f.get(2)?.parse().ok()?,
                etag: f.get(3)?.to_string(),
                checksum: match (f.get(4), f.get(5)) {
                    (Some(n), Some(v)) => Some((n.to_string(), v.to_string())),
                    _ => None,
                },
            })
        })
        .collect()
}

/// An in-progress multipart upload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadRecord {
    /// Bucket.
    pub bucket: String,
    /// Object key.
    pub key: String,
    /// Initiation time, ms since the UNIX epoch.
    pub initiated_ms: u64,
    /// `Content-Type` for the final object.
    pub content_type: String,
    /// Stored system headers for the final object.
    pub headers: Vec<(String, String)>,
    /// User metadata for the final object.
    pub user_meta: Vec<(String, String)>,
    /// Erasure geometry the parts use.
    pub k: u16,
    /// Parity shards.
    pub m: u16,
    /// Block size.
    pub block_size: u32,
    /// Shard placement for all parts.
    pub distribution: Vec<u16>,
    /// Uploaded parts, by number (ascending).
    pub parts: Vec<ErasurePart>,
    /// Checksum algorithm declared at creation (`sha256`, `crc32`, ...; empty: none).
    pub checksum_algorithm: String,
    /// `COMPOSITE` or `FULL_OBJECT` (empty: none).
    pub checksum_type: String,
    /// Tags for the final object.
    pub tags: Vec<(String, String)>,
    /// System metadata for the final object (object lock, encryption).
    pub sys: Vec<(String, String)>,
}

impl UploadRecord {
    /// v3: tags and system metadata. v2: part checksums and the declared
    /// checksum algorithm/type.
    const VERSION: u8 = 3;

    /// Encodes the record.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(Self::VERSION);
        w.str(&self.bucket)
            .str(&self.key)
            .u64(self.initiated_ms)
            .str(&self.content_type)
            .pairs(&self.headers)
            .pairs(&self.user_meta)
            .u32(u32::from(self.k))
            .u32(u32::from(self.m))
            .u32(self.block_size);
        w.u32(self.distribution.len() as u32);
        for d in &self.distribution {
            w.u32(u32::from(*d));
        }
        write_parts(&mut w, &self.parts);
        w.str(&self.checksum_algorithm)
            .str(&self.checksum_type)
            .pairs(&self.tags)
            .pairs(&self.sys);
        w.finish()
    }

    /// Decodes a record.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let (mut r, v) = Reader::new(b)?;
        if !(1..=Self::VERSION).contains(&v) {
            return Err(DecodeError(format!("unknown upload record version {v}")));
        }
        let small = |v: u32| {
            u16::try_from(v).map_err(|_| DecodeError("erasure parameter out of range".into()))
        };
        let bucket = r.str()?;
        let key = r.str()?;
        let initiated_ms = r.u64()?;
        let content_type = r.str()?;
        let headers = r.pairs()?;
        let user_meta = r.pairs()?;
        let (k, m, block_size) = (small(r.u32()?)?, small(r.u32()?)?, r.u32()?);
        let n = r.u32()?;
        let distribution = (0..n)
            .map(|_| small(r.u32()?))
            .collect::<Result<Vec<_>, _>>()?;
        let parts = read_parts(&mut r, v >= 2)?;
        let (checksum_algorithm, checksum_type) = if v >= 2 {
            (r.str()?, r.str()?)
        } else {
            (String::new(), String::new())
        };
        let (tags, sys) = if v >= 3 {
            (r.pairs()?, r.pairs()?)
        } else {
            (Vec::new(), Vec::new())
        };
        r.end()?;
        Ok(Self {
            checksum_algorithm,
            checksum_type,
            tags,
            sys,
            bucket,
            key,
            initiated_ms,
            content_type,
            headers,
            user_meta,
            k,
            m,
            block_size,
            distribution,
            parts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(storage: Storage) -> ObjectRecord {
        ObjectRecord {
            size: 3,
            etag: "abc".into(),
            crc32c: 7,
            last_modified_ms: 1_767_225_600_000,
            content_type: "text/plain".into(),
            headers: vec![("cache-control".into(), "no-cache".into())],
            user_meta: vec![("owner".into(), "ünïcode".into())],
            storage,
            version_id: "v1".into(),
            vseq: 9,
            delete_marker: false,
            tags: vec![("t".into(), "1".into())],
            sys: vec![("legal-hold".into(), "ON".into())],
        }
    }

    #[test]
    fn roundtrip() {
        let erasure = Storage::Erasure(ErasureInfo {
            k: 2,
            m: 1,
            block_size: 1024,
            distribution: vec![2, 0, 1],
            parts: vec![ErasurePart {
                number: 1,
                id: [9; 16],
                size: 3,
                etag: "e".into(),
                crc32c: 1,
                checksum: None,
            }],
        });
        for rec in [sample(Storage::Inline(b"xyz".to_vec())), sample(erasure)] {
            assert_eq!(ObjectRecord::decode(&rec.encode()), Ok(rec));
        }
        let up = UploadRecord {
            checksum_algorithm: "sha256".into(),
            checksum_type: "COMPOSITE".into(),
            tags: vec![("a".into(), "b".into())],
            sys: vec![],
            bucket: "b".into(),
            key: "k".into(),
            initiated_ms: 5,
            content_type: "x/y".into(),
            headers: vec![],
            user_meta: vec![("a".into(), "b".into())],
            k: 2,
            m: 1,
            block_size: 1024,
            distribution: vec![0, 1, 2],
            parts: vec![ErasurePart {
                number: 3,
                id: [1; 16],
                size: 10,
                etag: "p".into(),
                crc32c: 2,
                checksum: None,
            }],
        };
        assert_eq!(UploadRecord::decode(&up.encode()), Ok(up));
        let b = BucketRecord {
            created_ms: 42,
            location: "eu-west-1".into(),
            versioning: Versioning::Suspended,
            object_lock: true,
            configs: vec![("cors".into(), "<x/>".into())],
        };
        assert_eq!(BucketRecord::decode(&b.encode()), Ok(b));
    }

    #[test]
    fn rejects_garbage() {
        let enc = sample(Storage::Inline(b"xyz".to_vec())).encode();
        for cut in 0..enc.len() {
            assert!(
                ObjectRecord::decode(&enc[..cut]).is_err(),
                "truncation at {cut} accepted"
            );
        }
        let mut extra = enc.clone();
        extra.push(0);
        assert!(ObjectRecord::decode(&extra).is_err());
        let mut bad_len = sample(Storage::Inline(b"xyz".to_vec()));
        bad_len.size = 4;
        assert!(ObjectRecord::decode(&bad_len.encode()).is_err());
        for bit in 0..enc.len() * 8 {
            let mut flipped = enc.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            assert!(
                ObjectRecord::decode(&flipped).is_err(),
                "bit flip {bit} not detected"
            );
        }
    }
}
