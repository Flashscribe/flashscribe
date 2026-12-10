//! The disk seam.
//!
//! The model is deliberately close to POSIX so that the simulator can be
//! faithful to it:
//!
//! * Writes become visible to readers immediately but are **not durable**
//!   until [`DiskFile::sync`] returns `Ok`.
//! * Creating, removing or renaming a file is **not durable** until
//!   [`Disk::sync_dir`] returns `Ok`.
//! * If `sync` fails, the unsynced data must be considered lost even though it
//!   may still be readable ("fsyncgate"). Callers must not retry and carry on.
//! * After a crash, unsynced writes may be lost, persisted, or torn at
//!   sector granularity, in any combination and any order.
//!
//! The namespace is flat for M0: names match `[A-Za-z0-9._-]{1,255}`.
//! Directory hierarchy arrives with the shard layout in M2.

use std::future::Future;
use std::io;

/// A single drive (or directory standing in for one).
pub trait Disk: Send + Sync {
    /// Handle type for open files.
    type File: DiskFile;

    /// Creates `name`, truncating it if it already exists.
    fn create(&self, name: &str) -> impl Future<Output = io::Result<Self::File>> + Send;

    /// Opens an existing file for reading and writing.
    fn open(&self, name: &str) -> impl Future<Output = io::Result<Self::File>> + Send;

    /// Removes `name`.
    fn remove(&self, name: &str) -> impl Future<Output = io::Result<()>> + Send;

    /// Atomically renames `from` to `to`, replacing `to` if it exists.
    fn rename(&self, from: &str, to: &str) -> impl Future<Output = io::Result<()>> + Send;

    /// Lists all names, sorted.
    fn list(&self) -> impl Future<Output = io::Result<Vec<String>>> + Send;

    /// Makes all previous create/remove/rename operations durable.
    fn sync_dir(&self) -> impl Future<Output = io::Result<()>> + Send;

    /// `(available, total)` bytes, if known.
    fn space(&self) -> impl Future<Output = io::Result<Option<(u64, u64)>>> + Send {
        async { Ok(None) }
    }

    /// Whether callers may drive this disk from several OS threads at once
    /// (for example, verifying metadata replicas in parallel). Simulated
    /// disks return `false`, so that runs stay a pure function of the seed.
    fn allow_parallel(&self) -> bool {
        true
    }
}

/// An open file.
#[allow(clippy::len_without_is_empty)] // async `len`; an `is_empty` would just duplicate it
pub trait DiskFile: Send + Sync {
    /// Reads up to `buf.len()` bytes at `offset`; returns the number read (0 at EOF).
    fn read_at(
        &self,
        offset: u64,
        buf: &mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send;

    /// Writes all of `data` at `offset`, extending the file (zero-filled) if needed.
    fn write_at(&self, offset: u64, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// Current length in bytes.
    fn len(&self) -> impl Future<Output = io::Result<u64>> + Send;

    /// Sets the length, truncating or zero-extending.
    fn truncate(&self, len: u64) -> impl Future<Output = io::Result<()>> + Send;

    /// Makes all previous writes and truncations to this file durable.
    fn sync(&self) -> impl Future<Output = io::Result<()>> + Send;
}

/// Validates a file name for the flat M0 namespace.
pub fn validate_name(name: &str) -> io::Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid file name {name:?}"),
        ))
    }
}

/// Reads exactly `len` bytes starting at `offset`, failing on short reads.
pub async fn read_exact_at<F: DiskFile>(file: &F, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut done = 0;
    while done < len {
        let n = file.read_at(offset + done as u64, &mut buf[done..]).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
        }
        done += n;
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::validate_name;

    #[test]
    fn names() {
        assert!(validate_name("kv.log").is_ok());
        assert!(validate_name("shard-0001_a").is_ok());
        for bad in ["", ".", "..", "a/b", "a b", "ä"] {
            assert!(validate_name(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(validate_name(&"x".repeat(256)).is_err());
    }
}
