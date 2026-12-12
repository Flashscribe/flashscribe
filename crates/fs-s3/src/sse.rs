//! Server-side encryption (SSE-S3, SSE-KMS and SSE-C).
//!
//! Every encrypted object version has its own random 256-bit data key. The
//! data key is sealed with AES-256-GCM under a key-encryption key bound to
//! the bucket and object name: for SSE-S3 and SSE-KMS derived from a key the
//! KMS holds, for SSE-C derived from the customer's key (which is never
//! stored; only a salted MAC of it, to recognise the right key). A wrong key
//! fails to unseal, so a GET with the wrong SSE-C key is refused, not
//! garbled.
//!
//! Content (format 2, [`FORMAT`]) is cut into packages of [`PACKAGE`]
//! plaintext bytes, each sealed with AES-256-GCM: a random 12-byte nonce,
//! the ciphertext, and a 16-byte tag. Each part (a single PUT is part 1) has
//! its own subkey derived from the data key and the part number, and every
//! package's associated data holds its sequence number in the part and
//! whether it is the part's last one. So changed, reordered, moved or
//! dropped packages, packages taken from another part or object, and
//! truncated parts all fail to decrypt. A part of `n` plaintext bytes is
//! stored as `n + OVERHEAD` bytes per package (at least one package), so
//! plaintext offsets map to stored offsets by arithmetic and range reads
//! decrypt only the packages they cover.
//!
//! The format is recorded inside the sealed data key (its associated data),
//! so it cannot be changed without the key-encryption key. Versions written
//! before format 2 (format 1: AES-256-CTR, no authentication) stay readable;
//! rewriting them (a copy onto themselves) moves them to format 2.

use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type Ctr = ctr::Ctr128BE<Aes256>;

fn hmac256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Which encryption a version uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Server-managed keys (`x-amz-server-side-encryption: AES256`).
    S3,
    /// Customer-provided keys.
    C,
}

impl Kind {
    /// The `sse` system-metadata value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S3 => "SSE-S3",
            Self::C => "SSE-C",
        }
    }

    /// Parses the `sse` system-metadata value.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "SSE-S3" => Some(Self::S3),
            "SSE-C" => Some(Self::C),
            _ => None,
        }
    }
}

/// A version's data key and base IV.
#[derive(Clone)]
pub struct ObjectKey {
    key: [u8; 32],
    iv: [u8; 16],
    format: u8,
}

impl std::fmt::Debug for ObjectKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ObjectKey(..)")
    }
}

/// The key-encryption key for SSE-S3, bound to the object name.
pub fn s3_kek(master: &[u8; 32], bucket: &str, key: &str) -> [u8; 32] {
    hmac256(
        master,
        format!("flashscribe-sse-s3\0{bucket}\0{key}").as_bytes(),
    )
}

/// The key-encryption key for a KMS data key, bound to the object name.
pub fn dek_kek(dek: &[u8; 32], bucket: &str, key: &str) -> [u8; 32] {
    hmac256(
        dek,
        format!("flashscribe-sse-kms\0{bucket}\0{key}").as_bytes(),
    )
}

/// The key-encryption key for SSE-C, bound to the object name.
pub fn c_kek(customer_key: &[u8; 32], bucket: &str, key: &str) -> [u8; 32] {
    hmac256(
        customer_key,
        format!("flashscribe-sse-c\0{bucket}\0{key}").as_bytes(),
    )
}

/// A salted MAC of an SSE-C key, stored to recognise the key on reads.
pub fn customer_key_mac(customer_key: &[u8; 32], salt: &[u8]) -> String {
    B64.encode(hmac256(
        customer_key,
        &[b"flashscribe-sse-c-mac\0".as_slice(), salt].concat(),
    ))
}

impl ObjectKey {
    /// A new random key for the current content format (from 48 random
    /// bytes).
    pub fn generate(random: &[u8; 48]) -> Self {
        Self::with_format(random, FORMAT)
    }

    /// A format 1 key (AES-CTR content), as written before format 2. For
    /// tests of older data.
    #[cfg(test)]
    pub(crate) fn legacy(random: &[u8; 48]) -> Self {
        Self::with_format(random, 1)
    }

    fn with_format(random: &[u8; 48], format: u8) -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        key.copy_from_slice(&random[..32]);
        iv.copy_from_slice(&random[32..]);
        Self { key, iv, format }
    }

    /// The content format this key encrypts (1: AES-CTR, 2: packages).
    pub fn format(&self) -> u8 {
        self.format
    }

    /// Whether content under this key is authenticated (format 2).
    pub fn authenticated(&self) -> bool {
        self.format >= 2
    }

    /// Seals the key under `kek` (with a 12-byte random nonce): base64 text.
    /// The associated data records the content format.
    pub fn seal(&self, kek: &[u8; 32], nonce: &[u8; 12]) -> String {
        let aead = Aes256Gcm::new(kek.into());
        let mut plain = [0u8; 48];
        plain[..32].copy_from_slice(&self.key);
        plain[32..].copy_from_slice(&self.iv);
        let sealed = aead
            .encrypt(
                &Nonce::from(*nonce),
                Payload {
                    msg: &plain,
                    aad: key_aad(self.format),
                },
            )
            .unwrap_or_default();
        B64.encode([nonce.as_slice(), &sealed].concat())
    }

    /// Unseals a key; `None` if `kek` is wrong or the text is corrupt.
    pub fn unseal(kek: &[u8; 32], sealed: &str) -> Option<Self> {
        let raw = B64.decode(sealed).ok()?;
        if raw.len() < 12 {
            return None;
        }
        let aead = Aes256Gcm::new(kek.into());
        let nonce: [u8; 12] = raw[..12].try_into().ok()?;
        [FORMAT, 1].into_iter().find_map(|format| {
            let plain = aead
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &raw[12..],
                        aad: key_aad(format),
                    },
                )
                .ok()?;
            let k: [u8; 48] = plain.as_slice().try_into().ok()?;
            Some(Self::with_format(&k, format))
        })
    }

    /// The subkey sealing the packages of part `part`.
    fn part_key(&self, part: u32) -> [u8; 32] {
        hmac256(
            &self.key,
            &[b"flashscribe-sse-part\0".as_slice(), &part.to_be_bytes()].concat(),
        )
    }

    /// A sealer for part `part` (1 for single PUTs) of a format 2 key;
    /// `nonce_prefix` is random per sealer.
    pub fn sealer(&self, part: u32, nonce_prefix: [u8; 8]) -> Sealer {
        Sealer {
            aead: Aes256Gcm::new(&self.part_key(part).into()),
            part,
            prefix: nonce_prefix,
            seq: 0,
            pending: Vec::new(),
        }
    }

    /// An opener for the packages of part `part`.
    pub fn opener(&self, part: u32) -> Opener {
        Opener {
            aead: Aes256Gcm::new(&self.part_key(part).into()),
            part,
        }
    }

    /// The IV of a part (`0` for single-part objects).
    fn part_iv(&self, part: u32) -> [u8; 16] {
        if part == 0 {
            return self.iv;
        }
        let d = Sha256::digest([self.iv.as_slice(), &part.to_be_bytes()].concat());
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&d[..16]);
        iv
    }

    /// A keystream for `part`, positioned at byte `offset` within it.
    pub fn stream(&self, part: u32, offset: u64) -> Keystream {
        let mut c = Ctr::new(&self.key.into(), &self.part_iv(part).into());
        c.seek(offset);
        Keystream(c)
    }
}

/// The content format of new writes.
pub const FORMAT: u8 = 2;
/// Plaintext bytes per package (format 2).
pub const PACKAGE: u64 = 64 * 1024;
/// Stored bytes added to each package: nonce and tag.
pub const OVERHEAD: u64 = 12 + 16;
/// Stored bytes of a full package.
pub const SEALED: u64 = PACKAGE + OVERHEAD;

fn key_aad(format: u8) -> &'static [u8] {
    if format >= 2 {
        b"flashscribe-object-key-v2"
    } else {
        b"flashscribe-object-key-v1"
    }
}

fn package_aad(part: u32, seq: u64, last: bool) -> [u8; 17] {
    let mut a = [0u8; 17];
    a[..4].copy_from_slice(b"fse2");
    a[4..8].copy_from_slice(&part.to_be_bytes());
    a[8..16].copy_from_slice(&seq.to_be_bytes());
    a[16] = u8::from(last);
    a
}

/// Stored size of a part of `plain` plaintext bytes (format 2).
pub fn sealed_size(plain: u64) -> u64 {
    let packages = plain.div_ceil(PACKAGE).max(1);
    plain + packages * OVERHEAD
}

/// Plaintext size of a part stored in `sealed` bytes (format 2); `None` if
/// no plaintext size gives that stored size.
pub fn plain_size(sealed: u64) -> Option<u64> {
    let packages = sealed.div_ceil(SEALED).max(1);
    let plain = sealed.checked_sub(packages * OVERHEAD)?;
    (sealed_size(plain) == sealed).then_some(plain)
}

/// Seals a part's plaintext into packages as it arrives.
pub struct Sealer {
    aead: Aes256Gcm,
    part: u32,
    prefix: [u8; 8],
    seq: u64,
    pending: Vec<u8>,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer(..)")
    }
}

impl Sealer {
    fn seal_one(&mut self, plain: &[u8], last: bool, out: &mut Vec<u8>) {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&self.prefix);
        // The sequence number keeps nonces unique under this sealer; a part
        // has at most 2^32 packages (256 TiB).
        nonce[8..].copy_from_slice(&u32::try_from(self.seq).unwrap_or(u32::MAX).to_be_bytes());
        let aad = package_aad(self.part, self.seq, last);
        let sealed = self
            .aead
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .unwrap_or_default();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        self.seq += 1;
    }

    /// Takes more plaintext; returns the packages it completes. A full
    /// package is held back until more data shows it is not the last.
    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let p = PACKAGE as usize;
        let mut data = data;
        while !data.is_empty() {
            if self.pending.len() == p {
                let block = std::mem::take(&mut self.pending);
                self.seal_one(&block, false, &mut out);
            }
            let n = (p - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        out
    }

    /// Seals what is left as the last package.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let block = std::mem::take(&mut self.pending);
        self.seal_one(&block, true, &mut out);
        out
    }
}

/// Opens the sealed packages of one part.
pub struct Opener {
    aead: Aes256Gcm,
    part: u32,
}

impl std::fmt::Debug for Opener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Opener(..)")
    }
}

impl Opener {
    /// Opens package `seq` of the part (`last`: it ends the part); `None`
    /// if it was altered, moved or is not the part's last when it should be.
    pub fn open(&self, seq: u64, last: bool, sealed: &[u8]) -> Option<Vec<u8>> {
        if (sealed.len() as u64) < OVERHEAD || sealed.len() as u64 > SEALED {
            return None;
        }
        let nonce: [u8; 12] = sealed[..12].try_into().ok()?;
        let aad = package_aad(self.part, seq, last);
        self.aead
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &sealed[12..],
                    aad: &aad,
                },
            )
            .ok()
    }
}

/// An AES-256-CTR keystream (format 1); applying it encrypts and decrypts.
pub struct Keystream(Ctr);

impl std::fmt::Debug for Keystream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keystream(..)")
    }
}

impl Keystream {
    /// XORs the keystream into `data` in place.
    pub fn apply(&mut self, data: &mut [u8]) {
        self.0.apply_keystream(data);
    }
}

/// Parses a master key given as `name:base64(32 bytes)` (MinIO's
/// `MINIO_KMS_SECRET_KEY` format) or bare base64.
/// `NAME:BASE64` (or `BASE64`): the key's name (`None` without one) and the
/// key.
pub fn parse_named_master_key(s: &str) -> Option<(Option<String>, [u8; 32])> {
    let key = parse_master_key(s)?;
    let name = s
        .rsplit_once(':')
        .map(|(n, _)| n.trim().to_string())
        .filter(|n| !n.is_empty());
    Some((name, key))
}

/// The key of `NAME:BASE64` (or `BASE64`).
pub fn parse_master_key(s: &str) -> Option<[u8; 32]> {
    let b64 = s.rsplit_once(':').map_or(s, |(_, k)| k);
    let raw = B64.decode(b64.trim()).ok()?;
    raw.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_ranges() {
        let k = ObjectKey::generate(&[7u8; 48]);
        let plain: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let mut enc = plain.clone();
        k.stream(0, 0).apply(&mut enc);
        assert_ne!(enc, plain);
        // Decrypt an arbitrary range from its offset.
        let mut part = enc[333..777].to_vec();
        k.stream(0, 333).apply(&mut part);
        assert_eq!(part, plain[333..777]);
        // Parts use different keystreams.
        let mut p1 = plain.clone();
        k.stream(1, 0).apply(&mut p1);
        assert_ne!(p1, enc);
    }

    #[test]
    fn sealing() {
        let k = ObjectKey::generate(&[9u8; 48]);
        let kek = s3_kek(&[1u8; 32], "b", "k");
        let sealed = k.seal(&kek, &[3u8; 12]);
        let back = ObjectKey::unseal(&kek, &sealed).expect("unseal");
        assert_eq!(back.key, k.key);
        assert_eq!(back.format(), FORMAT);
        // A format 1 key stays format 1: the format is sealed with the key.
        let old = ObjectKey::with_format(&[9u8; 48], 1);
        let back = ObjectKey::unseal(&kek, &old.seal(&kek, &[3u8; 12])).expect("unseal");
        assert_eq!(back.format(), 1);
        assert!(ObjectKey::unseal(&s3_kek(&[1u8; 32], "b", "other"), &sealed).is_none());
        assert!(ObjectKey::unseal(&c_kek(&[2u8; 32], "b", "k"), &sealed).is_none());
        assert_eq!(
            parse_master_key("my-key:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
            Some([1u8; 32])
        );
    }

    fn seal_all(k: &ObjectKey, part: u32, data: &[u8], chunk: usize) -> Vec<u8> {
        let mut s = k.sealer(part, [5u8; 8]);
        let mut out = Vec::new();
        for c in data.chunks(chunk.max(1)) {
            out.extend(s.update(c));
        }
        out.extend(s.finish());
        out
    }

    fn open_all(k: &ObjectKey, part: u32, sealed: &[u8]) -> Option<Vec<u8>> {
        let o = k.opener(part);
        let n = sealed.len().div_ceil(SEALED as usize).max(1);
        let mut out = Vec::new();
        for (i, c) in sealed.chunks(SEALED as usize).enumerate() {
            out.extend(o.open(i as u64, i + 1 == n, c)?);
        }
        if sealed.is_empty() {
            return None;
        }
        Some(out)
    }

    #[test]
    fn packages() {
        let k = ObjectKey::generate(&[7u8; 48]);
        let p = PACKAGE as usize;
        for len in [0, 1, p - 1, p, p + 1, 3 * p, 3 * p + 17] {
            let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            for chunk in [1000, p, 7 * p] {
                let sealed = seal_all(&k, 3, &data, chunk);
                assert_eq!(sealed.len() as u64, sealed_size(len as u64), "len {len}");
                assert_eq!(plain_size(sealed.len() as u64), Some(len as u64));
                assert_eq!(open_all(&k, 3, &sealed).as_deref(), Some(data.as_slice()));
                // Another part number's subkey does not open it.
                assert!(open_all(&k, 4, &sealed).is_none());
            }
        }
        let data = vec![1u8; 2 * p + 5];
        let sealed = seal_all(&k, 1, &data, p);
        // A flipped bit anywhere fails.
        for at in [0, 12, 100, SEALED as usize + 40, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[at] ^= 1;
            assert!(open_all(&k, 1, &bad).is_none(), "flip at {at}");
        }
        // Truncated at a package boundary: the new last package was not
        // sealed as the last.
        assert!(open_all(&k, 1, &sealed[..2 * SEALED as usize]).is_none());
        // Reordered packages fail.
        let mut swapped = sealed[SEALED as usize..2 * SEALED as usize].to_vec();
        swapped.extend_from_slice(&sealed[..SEALED as usize]);
        swapped.extend_from_slice(&sealed[2 * SEALED as usize..]);
        assert!(open_all(&k, 1, &swapped).is_none());
        // Another object's key fails.
        let other = ObjectKey::generate(&[8u8; 48]);
        assert!(open_all(&other, 1, &sealed).is_none());
        // Impossible stored sizes.
        assert_eq!(plain_size(0), None);
        assert_eq!(plain_size(OVERHEAD - 1), None);
        assert_eq!(plain_size(SEALED + 1), None);
        assert_eq!(plain_size(SEALED + OVERHEAD), None);
        assert_eq!(plain_size(SEALED + OVERHEAD + 1), Some(PACKAGE + 1));
    }
}
