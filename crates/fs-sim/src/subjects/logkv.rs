//! A minimal append-only, checksummed key-value log.
//!
//! Record layout (little endian):
//! `magic: u32 | key_len: u32 | val_len: u32 | crc32: u32 | key | value`
//! where the CRC covers `key_len | val_len | key | value`.
//!
//! Durability protocol: append record, `sync`, then acknowledge. On open the
//! log is replayed up to the first invalid record; any torn tail is truncated
//! and the truncation synced before new appends, so a stale tail can never be
//! resurrected later.

use std::collections::BTreeMap;
use std::io;

use fs_core_io::disk::read_exact_at;
use fs_core_io::{Disk, DiskFile};

/// File name of the log.
pub const LOG: &str = "kv.log";
const MAGIC: u32 = 0x4653_4B56; // "FSKV"
const HEADER: usize = 16;
const MAX_KEY: usize = 1024;
const MAX_VALUE: usize = 1 << 20;

/// Durability bugs that can be switched on to check the simulator catches them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bugs {
    /// Acknowledge writes without `sync`.
    pub skip_fsync: bool,
    /// Do not `sync_dir` after creating the log file.
    pub skip_dir_sync: bool,
    /// Accept records without verifying their checksum.
    pub no_checksum: bool,
    /// Treat a failed `sync` as success.
    pub ignore_fsync_error: bool,
}

impl Bugs {
    /// Parses a bug name as used on the `fs-sim` command line.
    pub fn enable(&mut self, name: &str) -> Result<(), String> {
        match name {
            "skip-fsync" => self.skip_fsync = true,
            "skip-dir-sync" => self.skip_dir_sync = true,
            "no-checksum" => self.no_checksum = true,
            "ignore-fsync-error" => self.ignore_fsync_error = true,
            other => {
                return Err(format!(
                    "unknown bug {other:?}; expected one of: {}",
                    Self::NAMES.join(", ")
                ));
            }
        }
        Ok(())
    }

    /// Names of the enabled bugs, in `--bug` syntax.
    pub fn enabled(&self) -> Vec<&'static str> {
        let flags = [
            self.skip_fsync,
            self.skip_dir_sync,
            self.no_checksum,
            self.ignore_fsync_error,
        ];
        Self::NAMES
            .iter()
            .zip(flags)
            .filter(|(_, on)| *on)
            .map(|(n, _)| *n)
            .collect()
    }

    /// All bug names.
    pub const NAMES: [&'static str; 4] = [
        "skip-fsync",
        "skip-dir-sync",
        "no-checksum",
        "ignore-fsync-error",
    ];
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = crc_table();

/// CRC-32 (IEEE). M2 replaces this with BLAKE3 for shard checksums.
pub fn crc32(parts: &[&[u8]]) -> u32 {
    let mut c = !0u32;
    for part in parts {
        for &b in *part {
            c = CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
        }
    }
    !c
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[off..off + 4]);
    u32::from_le_bytes(a)
}

fn encode(key: &[u8], value: &[u8]) -> Vec<u8> {
    let klen = (key.len() as u32).to_le_bytes();
    let vlen = (value.len() as u32).to_le_bytes();
    let crc = crc32(&[&klen, &vlen, key, value]);
    let mut rec = Vec::with_capacity(HEADER + key.len() + value.len());
    rec.extend_from_slice(&MAGIC.to_le_bytes());
    rec.extend_from_slice(&klen);
    rec.extend_from_slice(&vlen);
    rec.extend_from_slice(&crc.to_le_bytes());
    rec.extend_from_slice(key);
    rec.extend_from_slice(value);
    rec
}

type Index = BTreeMap<Vec<u8>, Vec<u8>>;

/// Replays records; returns the index and the offset of the first invalid byte.
fn replay(bytes: &[u8], verify: bool) -> (Index, u64) {
    let mut index = BTreeMap::new();
    let mut off = 0usize;
    while off + HEADER <= bytes.len() {
        if u32_at(bytes, off) != MAGIC {
            break;
        }
        let klen = u32_at(bytes, off + 4) as usize;
        let vlen = u32_at(bytes, off + 8) as usize;
        if klen > MAX_KEY || vlen > MAX_VALUE || off + HEADER + klen + vlen > bytes.len() {
            break;
        }
        let key = &bytes[off + HEADER..off + HEADER + klen];
        let value = &bytes[off + HEADER + klen..off + HEADER + klen + vlen];
        if verify && crc32(&[&bytes[off + 4..off + 12], key, value]) != u32_at(bytes, off + 12) {
            break;
        }
        index.insert(key.to_vec(), value.to_vec());
        off += HEADER + klen + vlen;
    }
    (index, off as u64)
}

/// The key-value store.
#[derive(Debug)]
pub struct LogKv<D: Disk> {
    file: D::File,
    end: u64,
    index: Index,
    poisoned: bool,
    bugs: Bugs,
}

impl<D: Disk> LogKv<D>
where
    D::File: std::fmt::Debug,
{
    /// Opens (recovering) or creates the store on `disk`.
    pub async fn open(disk: &D, bugs: Bugs) -> io::Result<Self> {
        let exists = disk.list().await?.iter().any(|n| n == LOG);
        let file = if exists {
            disk.open(LOG).await?
        } else {
            let f = disk.create(LOG).await?;
            if !bugs.skip_dir_sync {
                disk.sync_dir().await?;
            }
            f
        };
        let len = file.len().await?;
        let bytes = read_exact_at(&file, 0, usize::try_from(len).unwrap_or(usize::MAX)).await?;
        let (index, end) = replay(&bytes, !bugs.no_checksum);
        if end < len {
            file.truncate(end).await?;
            file.sync().await?;
        }
        Ok(Self {
            file,
            end,
            index,
            poisoned: false,
            bugs,
        })
    }

    /// Durably stores `value` under `key`. On error the store is poisoned and
    /// must be reopened; the write may or may not have been persisted.
    pub async fn put(&mut self, key: &[u8], value: &[u8]) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::other(
                "store poisoned by an earlier I/O error; reopen it",
            ));
        }
        if key.len() > MAX_KEY || value.len() > MAX_VALUE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "key or value too large",
            ));
        }
        let rec = encode(key, value);
        if let Err(e) = self.file.write_at(self.end, &rec).await {
            self.poisoned = true;
            return Err(e);
        }
        if !self.bugs.skip_fsync
            && let Err(e) = self.file.sync().await
            && !self.bugs.ignore_fsync_error
        {
            self.poisoned = true;
            return Err(e);
        }
        self.end += rec.len() as u64;
        self.index.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    /// Returns the current value for `key`.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.index.get(key).map(Vec::as_slice)
    }

    /// Iterates over all keys.
    pub fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.index.keys().map(Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_known_vector() {
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
        assert_eq!(crc32(&[b"1234", b"56789"]), 0xCBF4_3926);
    }

    #[test]
    fn replay_stops_at_torn_tail() {
        let mut log = encode(b"a", b"1");
        log.extend(encode(b"b", b"2"));
        let good = log.len();
        log.extend(&encode(b"c", b"3")[..10]);
        let (index, end) = replay(&log, true);
        assert_eq!(end as usize, good);
        assert_eq!(index.len(), 2);
    }

    #[test]
    fn replay_rejects_corruption() {
        let mut log = encode(b"a", b"hello");
        let last = log.len() - 1;
        log[last] ^= 1;
        assert_eq!(replay(&log, true).0.len(), 0);
        assert_eq!(
            replay(&log, false).0.len(),
            1,
            "without checksums corruption is accepted"
        );
    }
}
