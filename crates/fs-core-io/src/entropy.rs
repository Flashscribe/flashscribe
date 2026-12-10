//! Randomness sources.
//!
//! Note: [`Entropy`] is for *decisions* (placement, jitter, sampling) and is
//! deliberately not cryptographic. Key material must come from a CSPRNG, which
//! will get its own seam when encryption lands (M3).

/// A source of pseudo-random numbers.
///
/// Implementations use interior mutability so a single source can be shared.
pub trait Entropy: Send + Sync {
    /// Returns the next uniformly distributed `u64`.
    fn next_u64(&self) -> u64;
}

/// Convenience helpers available on every [`Entropy`].
pub trait EntropyExt: Entropy {
    /// Uniform integer in `lo..hi` (`hi` exclusive). Returns `lo` if the range is empty.
    fn gen_range(&self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        let span = hi - lo;
        // Multiply-shift reduction (Lemire); bias is negligible for test purposes.
        lo + ((u128::from(self.next_u64()) * u128::from(span)) >> 64) as u64
    }

    /// Uniform float in `[0, 1)`.
    fn gen_f64(&self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// `true` with probability `p`.
    fn gen_bool(&self, p: f64) -> bool {
        self.gen_f64() < p
    }

    /// Fills `buf` with random bytes.
    fn fill_bytes(&self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

impl<T: Entropy + ?Sized> EntropyExt for T {}
