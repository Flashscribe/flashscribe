//! Seeded pseudo-random number generation (xoshiro256**).

use std::sync::Mutex;

use fs_core_io::Entropy;

/// A deterministic, shareable random source.
#[derive(Debug)]
pub struct SimRng {
    state: Mutex<[u64; 4]>,
}

fn splitmix64(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl SimRng {
    /// Creates a generator from a seed.
    pub fn new(seed: u64) -> Self {
        let mut x = seed;
        let state = [
            splitmix64(&mut x),
            splitmix64(&mut x),
            splitmix64(&mut x),
            splitmix64(&mut x),
        ];
        Self {
            state: Mutex::new(state),
        }
    }

    /// Derives an independent generator.
    ///
    /// Give each component its own fork so that adding a random draw in one
    /// place does not perturb the decisions made everywhere else.
    pub fn fork(&self) -> Self {
        Self::new(self.next_u64() ^ 0xD1B5_4A32_D192_ED03)
    }
}

impl Entropy for SimRng {
    fn next_u64(&self) -> u64 {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_core_io::EntropyExt;

    #[test]
    fn deterministic_and_seed_sensitive() {
        let draw = |seed| {
            let r = SimRng::new(seed);
            (0..8).map(|_| r.next_u64()).collect::<Vec<_>>()
        };
        assert_eq!(draw(7), draw(7));
        assert_ne!(draw(7), draw(8));
    }

    #[test]
    fn ranges() {
        let r = SimRng::new(1);
        for _ in 0..10_000 {
            let v = r.gen_range(3, 9);
            assert!((3..9).contains(&v));
            let f = r.gen_f64();
            assert!((0.0..1.0).contains(&f));
        }
        assert_eq!(r.gen_range(5, 5), 5);
    }
}
