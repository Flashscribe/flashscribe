//! S3 "flexible checksums": CRC32, CRC32C, CRC64NVME, SHA1, SHA256.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// A checksum algorithm and its running state.
#[derive(Clone)]
pub enum Checksum {
    /// CRC-32 (IEEE).
    Crc32(crc32fast::Hasher),
    /// CRC-32C (Castagnoli).
    Crc32c(u32),
    /// CRC-64/NVME.
    Crc64Nvme(u64),
    /// SHA-1.
    Sha1(Sha1),
    /// SHA-256.
    Sha256(Sha256),
}

impl std::fmt::Debug for Checksum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

const CRC64_NVME_POLY: u64 = 0x9A6C_9329_AC4B_C9B5; // reflected 0xAD93D23594C93659

const fn crc64_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ CRC64_NVME_POLY
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC64_TABLE: [u64; 256] = crc64_table();

impl Checksum {
    /// Creates a hasher from an algorithm name (`crc32`, `CRC32C`, ...).
    pub fn new(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "crc32" => Self::Crc32(crc32fast::Hasher::new()),
            "crc32c" => Self::Crc32c(0),
            "crc64nvme" => Self::Crc64Nvme(!0),
            "sha1" => Self::Sha1(Sha1::new()),
            "sha256" => Self::Sha256(Sha256::new()),
            _ => return None,
        })
    }

    /// Lowercase algorithm name as used in `x-amz-checksum-<name>`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Crc32(_) => "crc32",
            Self::Crc32c(_) => "crc32c",
            Self::Crc64Nvme(_) => "crc64nvme",
            Self::Sha1(_) => "sha1",
            Self::Sha256(_) => "sha256",
        }
    }

    /// Feeds data.
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Crc32(h) => h.update(data),
            Self::Crc32c(c) => *c = crc32c::crc32c_append(*c, data),
            Self::Crc64Nvme(c) => {
                for &b in data {
                    *c = CRC64_TABLE[((*c ^ u64::from(b)) & 0xFF) as usize] ^ (*c >> 8);
                }
            }
            Self::Sha1(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
        }
    }

    /// The base64-encoded digest (big-endian for CRCs), as S3 transmits it.
    pub fn finish_base64(self) -> String {
        let bytes: Vec<u8> = match self {
            Self::Crc32(h) => h.finalize().to_be_bytes().to_vec(),
            Self::Crc32c(c) => c.to_be_bytes().to_vec(),
            Self::Crc64Nvme(c) => (!c).to_be_bytes().to_vec(),
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
        };
        B64.encode(bytes)
    }
}

/// Polynomial (reflected) and width of a CRC algorithm, for combining.
fn crc_params(algo: &str) -> Option<(u64, u32)> {
    match algo {
        "crc32" => Some((0xEDB8_8320, 32)),
        "crc32c" => Some((0x82F6_3B78, 32)),
        "crc64nvme" => Some((CRC64_NVME_POLY, 64)),
        _ => None,
    }
}

fn gf2_times(mat: &[u64], mut vec: u64) -> u64 {
    let mut sum = 0;
    let mut i = 0;
    while vec != 0 {
        if vec & 1 != 0 {
            sum ^= mat[i];
        }
        vec >>= 1;
        i += 1;
    }
    sum
}

fn gf2_square(square: &mut [u64], mat: &[u64]) {
    for n in 0..mat.len() {
        square[n] = gf2_times(mat, mat[n]);
    }
}

/// CRC of `A || B` from `crc(A)`, `crc(B)` and `len(B)` (zlib's method,
/// generalised to 64-bit CRCs). Works for CRCs with all-ones init and
/// xor-out, which all S3 CRCs are.
pub fn crc_combine(algo: &str, crc1: u64, crc2: u64, len2: u64) -> Option<u64> {
    let (poly, width) = crc_params(algo)?;
    if len2 == 0 {
        return Some(crc1);
    }
    let w = width as usize;
    let mut odd = vec![0u64; w];
    let mut even = vec![0u64; w];
    odd[0] = poly;
    let mut row = 1u64;
    for o in odd.iter_mut().skip(1) {
        *o = row;
        row <<= 1;
    }
    gf2_square(&mut even, &odd); // two zero bits
    gf2_square(&mut odd, &even); // four zero bits
    let (mut crc1, mut len2) = (crc1, len2);
    loop {
        gf2_square(&mut even, &odd);
        if len2 & 1 != 0 {
            crc1 = gf2_times(&even, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
        gf2_square(&mut odd, &even);
        if len2 & 1 != 0 {
            crc1 = gf2_times(&odd, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
    }
    Some(crc1 ^ crc2)
}

/// Decodes a base64 CRC (big-endian) into an integer.
pub fn crc_from_base64(v: &str) -> Option<u64> {
    let raw = B64.decode(v.trim()).ok()?;
    if raw.len() > 8 {
        return None;
    }
    Some(raw.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

/// Encodes a CRC of `algo`'s width as base64 (big-endian).
pub fn crc_to_base64(algo: &str, v: u64) -> Option<String> {
    let (_, width) = crc_params(algo)?;
    let bytes = v.to_be_bytes();
    Some(B64.encode(&bytes[8 - width as usize / 8..]))
}

/// The multipart object checksum. `parts` are `(base64 checksum, size)`.
/// `COMPOSITE`: the checksum of the concatenated raw part checksums, plus
/// `-N`. `FULL_OBJECT` (CRCs only): the CRC of the whole content, combined
/// from the parts.
pub fn multipart_checksum(algo: &str, kind: &str, parts: &[(String, u64)]) -> Option<String> {
    if kind.eq_ignore_ascii_case("FULL_OBJECT") {
        let mut crc: Option<u64> = None;
        for (v, size) in parts {
            let c = crc_from_base64(v)?;
            crc = Some(match crc {
                None => c,
                Some(acc) => crc_combine(algo, acc, c, *size)?,
            });
        }
        return crc_to_base64(algo, crc.unwrap_or(0));
    }
    let mut h = Checksum::new(algo)?;
    for (v, _) in parts {
        h.update(&B64.decode(v.trim()).ok()?);
    }
    Some(format!("{}-{}", h.finish_base64(), parts.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64_of(algo: &str, data: &[u8]) -> String {
        let mut c = Checksum::new(algo).expect("algo");
        c.update(data);
        c.finish_base64()
    }

    #[test]
    fn check_values() {
        // Standard "123456789" check values, base64 of the big-endian digest.
        let hexv = |algo| {
            let raw = B64.decode(b64_of(algo, b"123456789")).expect("b64");
            raw.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        assert_eq!(hexv("crc32"), "cbf43926");
        assert_eq!(hexv("crc32c"), "e3069283");
        assert_eq!(hexv("crc64nvme"), "ae8b14860a799888");
        assert_eq!(hexv("sha1"), "f7c3bc1d808e04732adf679965ccc34ca7ae3441");
        assert!(Checksum::new("md5").is_none());
    }

    #[test]
    fn combine_matches_whole_content() {
        let a = b"hello, ";
        let b = b"wonderful world of erasure codes";
        for algo in ["crc32", "crc32c", "crc64nvme"] {
            let whole = b64_of(algo, &[&a[..], &b[..]].concat());
            let ca = crc_from_base64(&b64_of(algo, a)).expect("a");
            let cb = crc_from_base64(&b64_of(algo, b)).expect("b");
            let combined = crc_combine(algo, ca, cb, b.len() as u64).expect("combine");
            assert_eq!(crc_to_base64(algo, combined).expect("b64"), whole, "{algo}");
            let parts = vec![
                (b64_of(algo, a), a.len() as u64),
                (b64_of(algo, b), b.len() as u64),
            ];
            assert_eq!(
                multipart_checksum(algo, "FULL_OBJECT", &parts).expect("full"),
                whole,
                "{algo}"
            );
        }
    }

    #[test]
    fn composite_matches_s3_tests_vector() {
        // From s3-tests test_multipart_checksum_sha256: one 1024-byte part of 'A'.
        let part = b64_of("sha256", &[b'A'; 1024]);
        assert_eq!(part, "arcu6553sHVAiX4MjW0j7I7vD4w6R+Gz9Ok0Q9lTa+0=");
        assert_eq!(
            multipart_checksum("sha256", "COMPOSITE", &[(part, 1024)]).expect("composite"),
            "Ok6Cs5b96ux6+MWQkJO7UBT5sKPBeXBLwvj/hK89smg=-1"
        );
    }
}
