//! Erasure coding for Flashscribe (pure computation, no I/O).
//!
//! An object's content is cut into blocks of `block_size` bytes. Each block is
//! split into `k` data shards and extended with `m` parity shards
//! (Reed-Solomon over GF(2^16)). Any `k` of the `k + m` shards rebuild the
//! block. Shard `i` of every block goes to drive `i` of the erasure set, in
//! one shard file per object per drive:
//!
//! ```text
//! shard file = header (HEADER_LEN bytes, self-checksummed)
//!            + for each block: hash (32 bytes) + shard bytes
//! ```
//!
//! Every block's shard carries a BLAKE3 hash keyed by `(object id, shard
//! index, block index)`. Bit rot is therefore detected per block, and a shard
//! that landed in the wrong file or position cannot pass as a valid one.

use std::fmt;

/// Bytes of the fixed shard-file header.
pub const HEADER_LEN: usize = 64;
/// Bytes of the per-block hash.
pub const HASH_LEN: usize = 32;
const MAGIC: &[u8; 8] = b"FSSHARD1";
const VERSION: u16 = 1;

/// Errors from encoding or decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcError {
    /// Fewer than `k` usable shards: the block cannot be rebuilt.
    NotEnoughShards {
        /// Shards available.
        have: usize,
        /// Shards needed.
        need: usize,
    },
    /// The shard-file header is damaged or belongs to another object/shard.
    BadHeader(String),
    /// The parameters are unsupported.
    Unsupported(String),
}

impl fmt::Display for EcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEnoughShards { have, need } => {
                write!(f, "only {have} of the {need} required shards are readable")
            }
            Self::BadHeader(m) => write!(f, "bad shard header: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported erasure layout: {m}"),
        }
    }
}

impl std::error::Error for EcError {}

/// The erasure-coding geometry of one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Data shards per block.
    pub k: usize,
    /// Parity shards per block.
    pub m: usize,
    /// Content bytes per block (the last block may be shorter).
    pub block_size: usize,
}

impl Layout {
    /// Default geometry for a set of `drives` drives, MinIO-style: parity grows
    /// with the set size (1 drive: none; 2-3: 1; 4-5: 2; 6-7: 3; 8+: 4).
    pub fn for_drives(drives: usize, block_size: usize) -> Self {
        let m = match drives {
            0 | 1 => 0,
            2 | 3 => 1,
            4 | 5 => 2,
            6 | 7 => 3,
            _ => 4,
        };
        Self {
            k: drives.max(1) - m,
            m,
            block_size,
        }
    }

    /// Validates the layout.
    pub fn check(&self) -> Result<(), EcError> {
        if self.k == 0 || self.k + self.m > 256 || self.block_size == 0 {
            return Err(EcError::Unsupported(format!(
                "k={} m={} block={}",
                self.k, self.m, self.block_size
            )));
        }
        if self.m > 0 && !reed_solomon_simd::ReedSolomonEncoder::supports(self.k, self.m) {
            return Err(EcError::Unsupported(format!("k={} m={}", self.k, self.m)));
        }
        Ok(())
    }

    /// Total shards per block.
    pub fn n(&self) -> usize {
        self.k + self.m
    }

    /// Number of blocks for an object of `size` bytes.
    pub fn blocks(&self, size: u64) -> u64 {
        size.div_ceil(self.block_size as u64)
    }

    /// Content bytes in block `b` of an object of `size` bytes.
    pub fn block_len(&self, size: u64, b: u64) -> usize {
        let start = b * self.block_size as u64;
        (size.saturating_sub(start)).min(self.block_size as u64) as usize
    }

    /// Bytes per shard for a block of `block_len` content bytes (even, >= 2).
    pub fn shard_len(&self, block_len: usize) -> usize {
        let s = block_len.div_ceil(self.k).max(1);
        s + (s & 1)
    }

    /// Offset of block `b`'s record (hash + shard) inside a shard file.
    pub fn record_offset(&self, b: u64) -> u64 {
        let full = (HASH_LEN + self.shard_len(self.block_size)) as u64;
        HEADER_LEN as u64 + b * full
    }

    /// Total length of one shard file for an object of `size` bytes.
    pub fn shard_file_len(&self, size: u64) -> u64 {
        let blocks = self.blocks(size);
        if blocks == 0 {
            return HEADER_LEN as u64;
        }
        let last = self.block_len(size, blocks - 1);
        self.record_offset(blocks - 1) + (HASH_LEN + self.shard_len(last)) as u64
    }
}

/// Splits one block into `k + m` shards.
pub fn encode_block(layout: &Layout, data: &[u8]) -> Result<Vec<Vec<u8>>, EcError> {
    layout.check()?;
    let s = layout.shard_len(data.len());
    let mut shards: Vec<Vec<u8>> = (0..layout.k)
        .map(|i| {
            let start = (i * s).min(data.len());
            let end = ((i + 1) * s).min(data.len());
            let mut shard = data[start..end].to_vec();
            shard.resize(s, 0);
            shard
        })
        .collect();
    if layout.m > 0 {
        let parity = reed_solomon_simd::encode(layout.k, layout.m, &shards)
            .map_err(|e| EcError::Unsupported(e.to_string()))?;
        shards.extend(parity);
    }
    Ok(shards)
}

/// Rebuilds all `k + m` shards of a block from any `k` valid ones.
/// `shards[i]` is `None` for a missing or failed shard.
pub fn reconstruct(
    layout: &Layout,
    block_len: usize,
    shards: &[Option<Vec<u8>>],
) -> Result<Vec<Vec<u8>>, EcError> {
    layout.check()?;
    let s = layout.shard_len(block_len);
    let have = shards
        .iter()
        .filter(|x| x.as_ref().is_some_and(|v| v.len() == s))
        .count();
    if have < layout.k {
        return Err(EcError::NotEnoughShards {
            have,
            need: layout.k,
        });
    }
    let get = |i: usize| {
        shards
            .get(i)
            .and_then(|x| x.as_ref())
            .filter(|v| v.len() == s)
    };
    let mut data: Vec<Option<Vec<u8>>> = (0..layout.k).map(|i| get(i).cloned()).collect();
    if data.iter().any(Option::is_none) {
        let originals = (0..layout.k).filter_map(|i| get(i).map(|v| (i, v.as_slice())));
        let recovery = (0..layout.m).filter_map(|j| get(layout.k + j).map(|v| (j, v.as_slice())));
        let restored = reed_solomon_simd::decode(layout.k, layout.m, originals, recovery)
            .map_err(|e| EcError::Unsupported(e.to_string()))?;
        for (i, v) in restored {
            data[i] = Some(v);
        }
    }
    let data: Vec<Vec<u8>> = data.into_iter().map(|d| d.unwrap_or_default()).collect();
    // Recompute parity from the (now complete) data shards.
    let mut all = data.clone();
    if layout.m > 0 {
        all.extend(
            reed_solomon_simd::encode(layout.k, layout.m, &data)
                .map_err(|e| EcError::Unsupported(e.to_string()))?,
        );
    }
    Ok(all)
}

/// Rebuilds one block's content from any `k` valid shards.
pub fn decode_block(
    layout: &Layout,
    block_len: usize,
    shards: &[Option<Vec<u8>>],
) -> Result<Vec<u8>, EcError> {
    let slices: Vec<Option<&[u8]>> = shards.iter().map(|s| s.as_deref()).collect();
    decode_block_slices(layout, block_len, &slices)
}

/// [`decode_block`] over borrowed shards. When the `k` data shards are all
/// present the block is copied once, straight from them.
pub fn decode_block_slices(
    layout: &Layout,
    block_len: usize,
    shards: &[Option<&[u8]>],
) -> Result<Vec<u8>, EcError> {
    let s = layout.shard_len(block_len);
    let direct = (0..layout.k).all(|i| {
        shards
            .get(i)
            .copied()
            .flatten()
            .is_some_and(|v| v.len() == s)
    });
    let mut out = Vec::with_capacity(block_len.max(s * layout.k));
    if direct {
        for d in shards.iter().take(layout.k).flatten() {
            out.extend_from_slice(d);
        }
    } else {
        let owned: Vec<Option<Vec<u8>>> = shards.iter().map(|x| x.map(<[u8]>::to_vec)).collect();
        let mut all = reconstruct(layout, block_len, &owned)?;
        all.truncate(layout.k);
        for d in all {
            out.extend_from_slice(&d);
        }
    }
    out.truncate(block_len);
    Ok(out)
}

/// Hash of one block's shard, bound to its identity.
pub fn block_hash(
    object_id: &[u8; 16],
    shard_index: u16,
    block: u64,
    bytes: &[u8],
) -> [u8; HASH_LEN] {
    let mut h = blake3::Hasher::new_keyed(&{
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(object_id);
        key[16..18].copy_from_slice(&shard_index.to_le_bytes());
        key[18..26].copy_from_slice(&block.to_le_bytes());
        key
    });
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// The header at the start of every shard file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardHeader {
    /// The object's random 128-bit id (shared by all its shard files).
    pub object_id: [u8; 16],
    /// Which shard of each block this file holds.
    pub shard_index: u16,
    /// The geometry.
    pub layout: Layout,
    /// Object content size.
    pub size: u64,
}

impl ShardHeader {
    /// Encodes the header (with its own checksum).
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..8].copy_from_slice(MAGIC);
        b[8..10].copy_from_slice(&VERSION.to_le_bytes());
        b[10..12].copy_from_slice(&(self.layout.k as u16).to_le_bytes());
        b[12..14].copy_from_slice(&(self.layout.m as u16).to_le_bytes());
        b[14..16].copy_from_slice(&self.shard_index.to_le_bytes());
        b[16..20].copy_from_slice(&(self.layout.block_size as u32).to_le_bytes());
        b[20..28].copy_from_slice(&self.size.to_le_bytes());
        b[28..44].copy_from_slice(&self.object_id);
        let h = blake3::hash(&b[..48]);
        b[48..64].copy_from_slice(&h.as_bytes()[..16]);
        b
    }

    /// Decodes and verifies a header.
    pub fn decode(b: &[u8]) -> Result<Self, EcError> {
        if b.len() < HEADER_LEN {
            return Err(EcError::BadHeader("truncated".into()));
        }
        if &b[0..8] != MAGIC {
            return Err(EcError::BadHeader("wrong magic".into()));
        }
        if blake3::hash(&b[..48]).as_bytes()[..16] != b[48..64] {
            return Err(EcError::BadHeader("checksum mismatch".into()));
        }
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        if u16_at(8) != VERSION {
            return Err(EcError::BadHeader(format!("unknown version {}", u16_at(8))));
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&b[28..44]);
        let layout = Layout {
            k: usize::from(u16_at(10)),
            m: usize::from(u16_at(12)),
            block_size: u32::from_le_bytes([b[16], b[17], b[18], b[19]]) as usize,
        };
        layout.check()?;
        Ok(Self {
            object_id: id,
            shard_index: u16_at(14),
            layout,
            size: u64::from_le_bytes([b[20], b[21], b[22], b[23], b[24], b[25], b[26], b[27]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Every subset of exactly k shards rebuilds the block, for several geometries.
    #[test]
    fn any_k_shards_rebuild() {
        for (k, m) in [
            (1, 0),
            (1, 1),
            (2, 1),
            (2, 2),
            (3, 2),
            (4, 2),
            (5, 3),
            (8, 4),
        ] {
            let layout = Layout {
                k,
                m,
                block_size: 1000,
            };
            for len in [1, 2, 7, 999, 1000] {
                let block = data(len, k as u8);
                let shards = encode_block(&layout, &block).expect("encode");
                assert_eq!(shards.len(), k + m);
                let n = k + m;
                for mask in 0u32..(1 << n) {
                    if mask.count_ones() as usize != k {
                        continue;
                    }
                    let subset: Vec<Option<Vec<u8>>> = (0..n)
                        .map(|i| (mask >> i & 1 == 1).then(|| shards[i].clone()))
                        .collect();
                    assert_eq!(
                        decode_block(&layout, len, &subset).expect("decode"),
                        block,
                        "k={k} m={m} len={len} mask={mask:b}"
                    );
                    assert_eq!(reconstruct(&layout, len, &subset).expect("rebuild"), shards);
                }
            }
        }
    }

    #[test]
    fn too_few_shards_is_an_error() {
        let layout = Layout {
            k: 4,
            m: 2,
            block_size: 64,
        };
        let shards = encode_block(&layout, &data(64, 1)).expect("encode");
        let three: Vec<Option<Vec<u8>>> = shards
            .iter()
            .enumerate()
            .map(|(i, s)| (i < 3).then(|| s.clone()))
            .collect();
        assert_eq!(
            decode_block(&layout, 64, &three),
            Err(EcError::NotEnoughShards { have: 3, need: 4 })
        );
        let mut wrong_len = shards.iter().cloned().map(Some).collect::<Vec<_>>();
        wrong_len[0] = Some(vec![0; 3]);
        wrong_len[1] = None;
        wrong_len[2] = None;
        assert!(
            decode_block(&layout, 64, &wrong_len).is_err(),
            "a wrong-length shard must not count"
        );
    }

    #[test]
    fn geometry() {
        let l = Layout {
            k: 4,
            m: 2,
            block_size: 1 << 20,
        };
        assert_eq!(l.blocks(0), 0);
        assert_eq!(l.blocks(1), 1);
        assert_eq!(l.blocks((1 << 20) + 1), 2);
        assert_eq!(l.block_len((1 << 20) + 1, 1), 1);
        assert_eq!(l.shard_len(1 << 20), 1 << 18);
        assert_eq!(l.shard_len(1), 2);
        assert_eq!(l.shard_file_len(0), HEADER_LEN as u64);
        let size = (1 << 20) * 2 + 10;
        let expected = HEADER_LEN as u64 + 2 * (HASH_LEN as u64 + (1 << 18)) + HASH_LEN as u64 + 4;
        assert_eq!(l.shard_file_len(size), expected);
        for (n, (k, m)) in [
            (1, (1, 0)),
            (2, (1, 1)),
            (3, (2, 1)),
            (4, (2, 2)),
            (6, (3, 3)),
            (12, (8, 4)),
            (16, (12, 4)),
        ] {
            let l = Layout::for_drives(n, 1024);
            assert_eq!((l.k, l.m), (k, m), "{n} drives");
            l.check().expect("valid");
        }
    }

    #[test]
    fn header_roundtrip_and_tamper() {
        let h = ShardHeader {
            object_id: [7; 16],
            shard_index: 3,
            layout: Layout {
                k: 4,
                m: 2,
                block_size: 4096,
            },
            size: 12345,
        };
        let enc = h.encode();
        assert_eq!(ShardHeader::decode(&enc), Ok(h));
        for byte in 0..HEADER_LEN {
            let mut bad = enc;
            bad[byte] ^= 0x10;
            assert!(
                ShardHeader::decode(&bad).is_err(),
                "flip in byte {byte} not detected"
            );
        }
    }

    #[test]
    fn hashes_bind_identity() {
        let id = [1; 16];
        let a = block_hash(&id, 0, 0, b"x");
        assert_ne!(a, block_hash(&id, 1, 0, b"x"));
        assert_ne!(a, block_hash(&id, 0, 1, b"x"));
        assert_ne!(a, block_hash(&[2; 16], 0, 0, b"x"));
        assert_ne!(a, block_hash(&id, 0, 0, b"y"));
    }
}
