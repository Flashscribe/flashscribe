//! Approximate nearest neighbours: an inverted-file (IVF) index.
//!
//! Vectors are grouped by their nearest centroid (k-means over a sample);
//! a query scans the lists of its `nprobe` nearest centroids exactly. The
//! index trains itself when it first holds [`MIN_TRAIN`] vectors and again
//! each time it has grown fourfold, so its cost stays proportional to the
//! number of vectors; below that size every search is exact.
//!
//! Everything is deterministic: training samples and initial centroids
//! come from a seeded generator, so the same vectors added in the same
//! order give the same index on every node and in the simulator.

/// Below this many vectors the index is not trained (searches are exact).
pub const MIN_TRAIN: usize = 1024;
/// k-means iterations per training.
const ITERATIONS: usize = 8;
/// Training sample per list.
const SAMPLE_PER_LIST: usize = 48;

/// How vectors are compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    /// 1 − cosine similarity (vectors are normalised when added).
    Cosine,
    /// Euclidean distance.
    Euclidean,
}

/// `a · b`, with independent accumulators so it vectorises.
pub fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0f32; 8];
    let (ca, cb) = (a.chunks_exact(8), b.chunks_exact(8));
    let (ra, rb) = (ca.remainder(), cb.remainder());
    for (x, y) in ca.zip(cb) {
        for i in 0..8 {
            acc[i] += x[i] * y[i];
        }
    }
    let mut s: f32 = acc.iter().sum();
    for (x, y) in ra.iter().zip(rb) {
        s += x * y;
    }
    s
}

/// `|a − b|²`.
pub fn dist2(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0f32; 8];
    let (ca, cb) = (a.chunks_exact(8), b.chunks_exact(8));
    let (ra, rb) = (ca.remainder(), cb.remainder());
    for (x, y) in ca.zip(cb) {
        for i in 0..8 {
            let d = x[i] - y[i];
            acc[i] += d * d;
        }
    }
    let mut s: f32 = acc.iter().sum();
    for (x, y) in ra.iter().zip(rb) {
        s += (x - y) * (x - y);
    }
    s
}

/// A small deterministic generator (SplitMix64).
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// A generator from `seed`.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// An IVF index of vectors numbered from 0 in the order added.
#[derive(Debug, Clone)]
pub struct Ivf {
    dims: usize,
    metric: Metric,
    /// All vectors, `dims` floats each (normalised for cosine).
    vecs: Vec<f32>,
    live: Vec<bool>,
    /// Centroids, `dims` floats each (empty: untrained).
    centroids: Vec<f32>,
    /// Vector numbers by list.
    lists: Vec<Vec<u32>>,
    /// Vectors held at the last training.
    trained_at: usize,
}

impl Ivf {
    /// An empty index.
    pub fn new(dims: usize, metric: Metric) -> Self {
        Self {
            dims,
            metric,
            vecs: Vec::new(),
            live: Vec::new(),
            centroids: Vec::new(),
            lists: Vec::new(),
            trained_at: 0,
        }
    }

    /// Dimensions.
    pub fn dims(&self) -> usize {
        self.dims
    }

    /// The metric.
    pub fn metric(&self) -> Metric {
        self.metric
    }

    /// Vectors added (removed ones included).
    pub fn len(&self) -> usize {
        self.live.len()
    }

    /// Whether no vector was added.
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Number of lists (0: untrained).
    pub fn lists(&self) -> usize {
        self.lists.len()
    }

    /// The lists a search scans by default: about a tenth of them (8 to
    /// 128), which keeps recall@10 at 0.9 or more on the test data.
    pub fn default_nprobe(&self) -> usize {
        (self.lists.len() / 10).clamp(8, 128)
    }

    /// Vector `id` as stored (normalised for cosine).
    pub fn vector(&self, id: u32) -> &[f32] {
        let i = id as usize * self.dims;
        &self.vecs[i..i + self.dims]
    }

    /// Adds a vector (of [`Ivf::dims`] floats); returns its number.
    pub fn add(&mut self, v: &[f32]) -> u32 {
        assert_eq!(v.len(), self.dims, "vector dimensions");
        let id = self.live.len() as u32;
        let start = self.vecs.len();
        self.vecs.extend_from_slice(v);
        if self.metric == Metric::Cosine {
            crate::embed::normalize(&mut self.vecs[start..]);
        }
        self.live.push(true);
        if self.lists.is_empty() {
            if self.live.len() >= MIN_TRAIN {
                self.train();
            }
        } else if self.live.len() >= 4 * self.trained_at {
            self.train();
        } else {
            let c = self.nearest_centroid(self.vector(id));
            self.lists[c].push(id);
        }
        id
    }

    /// Removes vector `id` from search results.
    pub fn remove(&mut self, id: u32) {
        if let Some(l) = self.live.get_mut(id as usize) {
            *l = false;
        }
    }

    /// Whether vector `id` is present (added and not removed).
    pub fn is_live(&self, id: u32) -> bool {
        self.live.get(id as usize).copied().unwrap_or(false)
    }

    /// The distance between a stored vector and a prepared query.
    fn distance(&self, q: &[f32], id: u32) -> f32 {
        match self.metric {
            Metric::Cosine => 1.0 - dot(q, self.vector(id)),
            Metric::Euclidean => dist2(q, self.vector(id)),
        }
    }

    fn prepare(&self, q: &[f32]) -> Vec<f32> {
        let mut q = q.to_vec();
        if self.metric == Metric::Cosine {
            crate::embed::normalize(&mut q);
        }
        q
    }

    fn finish(&self, mut hits: Vec<(u32, f32)>, k: usize) -> Vec<(u32, f32)> {
        hits.sort_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
        hits.truncate(k);
        if self.metric == Metric::Euclidean {
            for h in &mut hits {
                h.1 = h.1.max(0.0).sqrt();
            }
        }
        hits
    }

    /// The `k` live vectors nearest to `q` that `keep` accepts, scanning
    /// the `nprobe` nearest lists; nearest first, with their distances.
    pub fn search(
        &self,
        q: &[f32],
        k: usize,
        nprobe: usize,
        keep: impl Fn(u32) -> bool,
    ) -> Vec<(u32, f32)> {
        if q.len() != self.dims || k == 0 {
            return Vec::new();
        }
        if self.lists.is_empty() {
            return self.exact(q, k, keep);
        }
        let q = self.prepare(q);
        let mut order: Vec<(usize, f32)> = (0..self.lists.len())
            .map(|c| (c, dist2(&q, self.centroid(c))))
            .collect();
        order.sort_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
        let mut top = TopK::new(k);
        for &(c, _) in order.iter().take(nprobe.max(1)) {
            for &id in &self.lists[c] {
                if self.live[id as usize] && keep(id) {
                    top.push(id, self.distance(&q, id));
                }
            }
        }
        self.finish(top.into_vec(), k)
    }

    /// The `k` nearest live vectors `keep` accepts, by a full scan.
    pub fn exact(&self, q: &[f32], k: usize, keep: impl Fn(u32) -> bool) -> Vec<(u32, f32)> {
        if q.len() != self.dims || k == 0 {
            return Vec::new();
        }
        let q = self.prepare(q);
        let mut top = TopK::new(k);
        for id in 0..self.live.len() as u32 {
            if self.live[id as usize] && keep(id) {
                top.push(id, self.distance(&q, id));
            }
        }
        self.finish(top.into_vec(), k)
    }

    fn centroid(&self, c: usize) -> &[f32] {
        &self.centroids[c * self.dims..(c + 1) * self.dims]
    }

    fn nearest_centroid(&self, v: &[f32]) -> usize {
        nearest(&self.centroids, self.dims, v)
    }

    /// k-means over a sample, then every vector assigned to its list.
    fn train(&mut self) {
        let n = self.live.len();
        let nlist = ((n as f64).sqrt() as usize).clamp(1, 4096);
        let d = self.dims;
        let mut rng = Rng::new(0x5eed ^ n as u64);
        // Sample (with replacement; deterministic).
        let sample_n = (nlist * SAMPLE_PER_LIST).min(n);
        let sample: Vec<u32> = if sample_n == n {
            (0..n as u32).collect()
        } else {
            (0..sample_n).map(|_| rng.below(n) as u32).collect()
        };
        let mut centroids = Vec::with_capacity(nlist * d);
        for _ in 0..nlist {
            let id = sample[rng.below(sample.len())];
            centroids.extend_from_slice(self.vector(id));
        }
        let mut assign = vec![0usize; sample.len()];
        for _ in 0..ITERATIONS {
            for (a, &id) in assign.iter_mut().zip(&sample) {
                *a = nearest(&centroids, d, self.vector(id));
            }
            let mut sums = vec![0f32; nlist * d];
            let mut counts = vec![0u32; nlist];
            for (&c, &id) in assign.iter().zip(&sample) {
                counts[c] += 1;
                for (s, x) in sums[c * d..(c + 1) * d].iter_mut().zip(self.vector(id)) {
                    *s += x;
                }
            }
            for c in 0..nlist {
                if counts[c] == 0 {
                    // An empty cluster restarts at a random sample point.
                    let id = sample[rng.below(sample.len())];
                    centroids[c * d..(c + 1) * d].copy_from_slice(self.vector(id));
                } else {
                    for (dst, s) in centroids[c * d..(c + 1) * d]
                        .iter_mut()
                        .zip(&sums[c * d..(c + 1) * d])
                    {
                        *dst = s / counts[c] as f32;
                    }
                }
            }
        }
        self.centroids = centroids;
        let mut lists = vec![Vec::new(); nlist];
        for id in 0..n as u32 {
            lists[nearest(&self.centroids, d, self.vector(id))].push(id);
        }
        self.lists = lists;
        self.trained_at = n;
    }
}

fn nearest(centroids: &[f32], dims: usize, v: &[f32]) -> usize {
    let mut best = (0, f32::INFINITY);
    for (c, cv) in centroids.chunks_exact(dims).enumerate() {
        let dd = dist2(v, cv);
        if dd < best.1 {
            best = (c, dd);
        }
    }
    best.0
}

/// The `k` smallest (id, distance) pairs seen.
#[derive(Debug)]
struct TopK {
    k: usize,
    heap: std::collections::BinaryHeap<Entry>,
}

#[derive(Debug, PartialEq)]
struct Entry(f32, u32);

impl Eq for Entry {}

impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Entry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0).then(self.1.cmp(&other.1))
    }
}

impl TopK {
    fn new(k: usize) -> Self {
        Self {
            k,
            heap: std::collections::BinaryHeap::with_capacity(k + 1),
        }
    }

    fn push(&mut self, id: u32, d: f32) {
        if self.heap.len() < self.k {
            self.heap.push(Entry(d, id));
        } else if let Some(worst) = self.heap.peek()
            && Entry(d, id) < *worst
        {
            self.heap.pop();
            self.heap.push(Entry(d, id));
        }
    }

    fn into_vec(self) -> Vec<(u32, f32)> {
        self.heap.into_iter().map(|e| (e.1, e.0)).collect()
    }
}

/// Clustered test vectors: `n` points around `clusters` random centres,
/// each coordinate offset by up to `spread`.
pub fn clustered(n: usize, dims: usize, clusters: usize, spread: f32, seed: u64) -> Vec<f32> {
    let mut rng = Rng::new(seed);
    let mut unit = move || (rng.next_u64() >> 40) as f32 / (1u64 << 24) as f32 * 2.0 - 1.0;
    let centres: Vec<f32> = (0..clusters * dims).map(|_| unit()).collect();
    let mut out = Vec::with_capacity(n * dims);
    let mut pick = Rng::new(seed ^ 0xc1u64);
    for _ in 0..n {
        let c = pick.below(clusters);
        for j in 0..dims {
            out.push(centres[c * dims + j] + spread * unit());
        }
    }
    out
}

/// recall@k of `index.search(q, k, nprobe)` against the exact result,
/// averaged over `queries` (each `dims` floats).
pub fn recall(index: &Ivf, queries: &[f32], k: usize, nprobe: usize) -> f64 {
    let d = index.dims();
    let mut found = 0usize;
    let mut total = 0usize;
    for q in queries.chunks_exact(d) {
        let truth: std::collections::HashSet<u32> =
            index.exact(q, k, |_| true).iter().map(|h| h.0).collect();
        let got = index.search(q, k, nprobe, |_| true);
        found += got.iter().filter(|h| truth.contains(&h.0)).count();
        total += truth.len();
    }
    found as f64 / total.max(1) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_index_is_exact_and_honours_removals_and_filters() {
        let mut ix = Ivf::new(3, Metric::Euclidean);
        for v in [
            [0.0, 0.0, 0.0],
            [1.0, 0.0, 0.0],
            [5.0, 5.0, 5.0],
            [0.9, 0.1, 0.0],
        ] {
            ix.add(&v);
        }
        let hits = ix.search(&[1.0, 0.0, 0.0], 2, 1, |_| true);
        assert_eq!(hits[0], (1, 0.0));
        assert_eq!(hits[1].0, 3);
        ix.remove(1);
        let hits = ix.search(&[1.0, 0.0, 0.0], 2, 1, |id| id != 3);
        assert_eq!(hits.iter().map(|h| h.0).collect::<Vec<_>>(), [0, 2]);
        assert!(ix.search(&[1.0, 0.0], 2, 1, |_| true).is_empty());
    }

    #[test]
    fn cosine_ignores_length() {
        let mut ix = Ivf::new(2, Metric::Cosine);
        ix.add(&[10.0, 0.0]);
        ix.add(&[0.0, 1.0]);
        let hits = ix.search(&[1.0, 0.1], 1, 1, |_| true);
        assert_eq!(hits[0].0, 0);
        assert!(hits[0].1 < 0.01);
    }

    #[test]
    fn trained_index_keeps_high_recall_as_it_grows() {
        let (n, d) = (20_000, 32);
        let all = clustered(n + 50, d, 200, 0.3, 7);
        let (data, queries) = all.split_at(n * d);
        let mut ix = Ivf::new(d, Metric::Euclidean);
        for v in data.chunks_exact(d) {
            ix.add(v);
        }
        assert!(ix.lists() > 0);
        let r = recall(&ix, queries, 10, 16);
        assert!(r >= 0.9, "recall@10 {r}");
        // Deterministic: the same input gives the same index.
        let mut again = Ivf::new(d, Metric::Euclidean);
        for v in data.chunks_exact(d) {
            again.add(v);
        }
        assert_eq!(again.lists, ix.lists);
    }

    /// The I2 exit criterion: recall@10 ≥ 0.9 at 1M chunks.
    /// `cargo test --release -p fs-search -- --ignored recall_at_1m`
    #[test]
    #[ignore = "1M vectors: run in release mode"]
    fn recall_at_1m() {
        let (n, d) = (1_000_000, 64);
        let all = clustered(n + 200, d, 2_000, 1.0, 11);
        let (data, queries) = all.split_at(n * d);
        let mut ix = Ivf::new(d, Metric::Cosine);
        for v in data.chunks_exact(d) {
            ix.add(v);
        }
        let r = recall(&ix, queries, 10, ix.default_nprobe());
        eprintln!("lists {} recall@10 {r:.3}", ix.lists());
        assert!(r >= 0.9, "recall@10 {r}");
    }
}
