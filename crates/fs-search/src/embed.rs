//! The built-in embedder.
//!
//! [`HashEmbedder`] needs no model: each token, and each character
//! trigram of it, adds a signed weight to a dimension picked by a stable
//! hash (the "hashing trick"), and the vector is normalised to unit length.
//! Cosine similarity then measures shared words and word parts, so it
//! finds spelling variants and related forms, but not synonyms: real
//! semantic search uses an embedding model served over HTTP (configured
//! per bucket, see the server). It is the default because it is fast,
//! deterministic (the simulator uses it) and works air-gapped.

use crate::text::tokens;

/// Dimensions of [`HashEmbedder`] vectors by default.
pub const DIMS: usize = 256;
/// Weight of a whole token.
const TOKEN_WEIGHT: f32 = 1.0;
/// Weight of each character trigram of a token.
const TRIGRAM_WEIGHT: f32 = 0.35;

/// The FNV-1a hash (stable across builds and platforms).
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The model-free embedder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashEmbedder {
    /// Dimensions.
    pub dims: usize,
}

impl Default for HashEmbedder {
    fn default() -> Self {
        Self { dims: DIMS }
    }
}

impl HashEmbedder {
    /// The unit vector of `text` (all zeros for a text without words).
    pub fn embed(&self, text: &str) -> Vec<f32> {
        let mut v = vec![0f32; self.dims];
        for t in tokens(text) {
            self.add(&mut v, t.as_bytes(), TOKEN_WEIGHT);
            let padded: Vec<char> = format!("^{t}$").chars().collect();
            for w in padded.windows(3) {
                let tri: String = w.iter().collect();
                self.add(&mut v, tri.as_bytes(), TRIGRAM_WEIGHT);
            }
        }
        normalize(&mut v);
        v
    }

    fn add(&self, v: &mut [f32], feature: &[u8], weight: f32) {
        let h = fnv1a(feature);
        let i = (h % self.dims as u64) as usize;
        v[i] += if h >> 63 == 0 { weight } else { -weight };
    }
}

/// Scales `v` to unit length (a zero vector stays zero).
pub fn normalize(v: &mut [f32]) {
    let n = crate::ivf::dot(v, v).sqrt();
    if n > 0.0 {
        for x in v {
            *x /= n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ivf::dot;

    #[test]
    fn similar_texts_are_closer() {
        let e = HashEmbedder::default();
        let q = e.embed("quarterly revenue report");
        let near = e.embed("the revenue reports for each quarter");
        let far = e.embed("a recipe for banana bread");
        assert!((dot(&q, &q) - 1.0).abs() < 1e-5);
        assert!(dot(&q, &near) > dot(&q, &far) + 0.2);
        assert_eq!(e.embed("same text"), e.embed("same text"));
        assert!(e.embed(" ;; ").iter().all(|&x| x == 0.0));
    }
}
