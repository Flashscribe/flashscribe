//! A small explicit binary codec (commands, snapshots, directory entries).

use std::collections::BTreeSet;

/// Appends fields.
#[derive(Debug, Default)]
pub struct Enc(pub Vec<u8>);

impl Enc {
    /// A u64.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    /// A byte string, length-prefixed.
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u64(v.len() as u64);
        self.0.extend_from_slice(v);
        self
    }
    /// An optional byte string.
    pub fn opt(&mut self, v: Option<&[u8]>) -> &mut Self {
        match v {
            Some(b) => self.u64(1).bytes(b),
            None => self.u64(0),
        }
    }
    /// A set of ids.
    pub fn set(&mut self, v: &BTreeSet<u64>) -> &mut Self {
        self.u64(v.len() as u64);
        for x in v {
            self.u64(*x);
        }
        self
    }
}

/// Reads fields; every read fails cleanly on short or malformed input.
#[derive(Debug)]
pub struct Dec<'a>(pub &'a [u8]);

/// A decoding failure.
pub type DecResult<T> = Result<T, String>;

impl<'a> Dec<'a> {
    /// A u64.
    pub fn u64(&mut self) -> DecResult<u64> {
        if self.0.len() < 8 {
            return Err("truncated".into());
        }
        let (a, b) = self.0.split_at(8);
        self.0 = b;
        Ok(u64::from_le_bytes(a.try_into().map_err(|_| "truncated")?))
    }
    /// A byte string.
    /// Skips a byte string (no allocation).
    pub fn skip(&mut self) -> DecResult<()> {
        let n = usize::try_from(self.u64()?).map_err(|_| "too long")?;
        if self.0.len() < n {
            return Err("truncated".into());
        }
        self.0 = &self.0[n..];
        Ok(())
    }

    /// A byte string.
    pub fn bytes(&mut self) -> DecResult<Vec<u8>> {
        let n = usize::try_from(self.u64()?).map_err(|_| "too long")?;
        if self.0.len() < n {
            return Err("truncated".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a.to_vec())
    }
    /// An optional byte string.
    pub fn opt(&mut self) -> DecResult<Option<Vec<u8>>> {
        match self.u64()? {
            0 => Ok(None),
            _ => Ok(Some(self.bytes()?)),
        }
    }
    /// A set of ids.
    pub fn set(&mut self) -> DecResult<BTreeSet<u64>> {
        let n = self.u64()?;
        let mut s = BTreeSet::new();
        for _ in 0..n {
            s.insert(self.u64()?);
        }
        Ok(s)
    }
}
