//! A small graph neural network over a bucket's objects (I4): a learned
//! reranker for graph-expanded retrieval, and link prediction (related
//! objects that no edge joins yet).
//!
//! **Model.** One GraphSAGE-style layer: an object's embedding is
//! `z_u = W · [x_u ; mean(x_v for v in N(u))]`, where `x` is the object's
//! mean chunk embedding (normalised) and `N(u)` its neighbours among the
//! objects (stored edges between objects, and objects sharing a tag or an
//! entity). `W` (`h × 2d`) is trained for link prediction: the score of a
//! pair is `σ(z_u · z_v)`, pushed towards 1 for edges and 0 for random
//! pairs (one negative per positive), by SGD with a deterministic seed.
//! Training needs only the graph, so each node trains its own copy from
//! the index it already holds; it is never on the write path.
//!
//! Inputs are plain data ([`GraphData`]) so the server, the evaluation and
//! the tests feed it the same way.

use std::collections::{HashMap, HashSet};

/// Objects, their features and their undirected edges.
#[derive(Debug, Clone, Default)]
pub struct GraphData {
    /// Object keys, by index.
    pub keys: Vec<String>,
    /// Normalised features, one per key (all the same length).
    pub features: Vec<Vec<f32>>,
    /// Undirected edges between key indexes (each pair once).
    pub edges: Vec<(usize, usize)>,
}

impl GraphData {
    /// Builds the object graph from an index: features are the objects'
    /// mean vectors; edges are stored object-to-object edges, plus pairs
    /// sharing a tag or an entity (at most `fanout` per tag or entity).
    pub fn from_index(ix: &crate::index::Index, fanout: usize) -> Self {
        let mut d = GraphData::default();
        let mut at: HashMap<String, usize> = HashMap::new();
        for (k, _, _) in ix.versions() {
            if let Some(v) = ix.key_vector(k) {
                at.insert(k.to_string(), d.keys.len());
                d.keys.push(k.to_string());
                d.features.push(v);
            }
        }
        let mut pairs: HashSet<(usize, usize)> = HashSet::new();
        let mut hubs: HashMap<String, Vec<usize>> = HashMap::new();
        for (_, edges) in ix.graph().all() {
            for e in edges {
                let (Some(s), Some(t)) = (e.src.strip_prefix("o:"), Some(e.dst.as_str())) else {
                    continue;
                };
                let Some(&a) = at.get(s) else { continue };
                if let Some(o) = t.strip_prefix("o:") {
                    if let Some(&b) = at.get(o)
                        && a != b
                    {
                        pairs.insert((a.min(b), a.max(b)));
                    }
                } else if t.starts_with("t:") || t.starts_with("e:") {
                    hubs.entry(t.to_string()).or_default().push(a);
                }
            }
        }
        let mut hub_names: Vec<&String> = hubs.keys().collect();
        hub_names.sort();
        for h in hub_names {
            let mut members = hubs[h].clone();
            members.sort_unstable();
            members.dedup();
            // A star, not a clique, keeps big hubs sparse; chained so
            // members stay connected.
            for w in members.windows(2).take(fanout) {
                pairs.insert((w[0].min(w[1]), w[0].max(w[1])));
            }
        }
        let mut edges: Vec<(usize, usize)> = pairs.into_iter().collect();
        edges.sort_unstable();
        d.edges = edges;
        d
    }

    fn neighbours(&self) -> Vec<Vec<usize>> {
        let mut n = vec![Vec::new(); self.keys.len()];
        for &(a, b) in &self.edges {
            n[a].push(b);
            n[b].push(a);
        }
        n
    }
}

/// Training settings.
#[derive(Debug, Clone)]
pub struct Train {
    /// Embedding size.
    pub hidden: usize,
    /// Passes over the edges.
    pub epochs: usize,
    /// Most positive edges per epoch.
    pub max_edges: usize,
    /// Most positive edges in all (fewer epochs on big graphs).
    pub max_updates: usize,
    /// Learning rate.
    pub lr: f32,
    /// L2 weight decay.
    pub l2: f32,
    /// Seed.
    pub seed: u64,
}

impl Default for Train {
    fn default() -> Self {
        Self {
            hidden: 16,
            epochs: 200,
            max_edges: 20_000,
            max_updates: 200_000,
            lr: 0.01,
            l2: 1e-4,
            seed: 0x9e37_79b9_7f4a_7c15,
        }
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn unit(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1u64 << 24) as f32
    }
}

/// A trained model and the embeddings of the objects it was trained on.
#[derive(Debug, Clone)]
pub struct Gnn {
    dims: usize,
    /// Embeddings by key.
    z: HashMap<String, Vec<f32>>,
    /// Features by key.
    x: HashMap<String, Vec<f32>>,
    /// Weight of the features' own similarity in a pair's score.
    beta: f32,
    /// Bias of the score.
    bias: f32,
    /// Final training loss (mean BCE of the last epoch).
    pub loss: f32,
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

#[cfg(test)]
fn normalise(mut v: Vec<f32>) -> Vec<f32> {
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if n > 0.0 {
        for x in &mut v {
            *x /= n;
        }
    }
    v
}

impl Gnn {
    /// The `[x ; mean(neighbours)]` input of `u`, leaving `skip` out of
    /// the neighbours (the edge being learnt: otherwise the model learns
    /// to recognise its own training edges, and nothing about new ones).
    fn input(
        g: &GraphData,
        sums: &[Vec<f32>],
        nb: &[Vec<usize>],
        u: usize,
        skip: Option<usize>,
    ) -> Vec<f32> {
        let mut a = g.features[u].clone();
        let mut m = sums[u].clone();
        let mut deg = nb[u].len();
        if let Some(v) = skip.filter(|v| nb[u].contains(v)) {
            for (s, x) in m.iter_mut().zip(&g.features[v]) {
                *s -= x;
            }
            deg -= 1;
        }
        if deg > 0 {
            for s in &mut m {
                *s /= deg as f32;
            }
        } else {
            m.iter_mut().for_each(|s| *s = 0.0);
        }
        a.extend(m);
        a
    }

    fn embed(w: &[f32], hidden: usize, a: &[f32]) -> Vec<f32> {
        let n = a.len();
        (0..hidden)
            .map(|r| {
                w[r * n..(r + 1) * n]
                    .iter()
                    .zip(a)
                    .map(|(x, y)| x * y)
                    .sum()
            })
            .collect()
    }

    fn dot(a: &[f32], b: &[f32]) -> f32 {
        a.iter().zip(b).map(|(x, y)| x * y).sum()
    }

    /// Trains on `g` (no edges: the features' similarity alone).
    ///
    /// A pair's score is `β · x_u·x_v + z_u·z_v + b`: the learned part is a
    /// correction on the features' own similarity, so the model starts from
    /// the plain-embedding baseline and learns what the graph adds.
    pub fn train(g: &GraphData, t: &Train) -> Self {
        let dims = g.features.first().map_or(0, Vec::len);
        let n = 2 * dims;
        let mut rng = Rng(t.seed | 1);
        let scale = 0.1 * (1.0 / n.max(1) as f32).sqrt();
        let mut w: Vec<f32> = (0..t.hidden * n)
            .map(|_| (rng.unit() * 2.0 - 1.0) * scale)
            .collect();
        let (mut beta, mut bias) = (4.0f32, -2.0f32);
        let nb = g.neighbours();
        let sums: Vec<Vec<f32>> = (0..g.keys.len())
            .map(|u| {
                let mut m = vec![0.0f32; dims];
                for &v in &nb[u] {
                    for (s, x) in m.iter_mut().zip(&g.features[v]) {
                        *s += x;
                    }
                }
                m
            })
            .collect();
        let mut loss = 0.0;
        if !g.edges.is_empty() && g.keys.len() > 1 {
            let edge_set: HashSet<(usize, usize)> = g.edges.iter().copied().collect();
            let m = g.edges.len().min(t.max_edges);
            let epochs = t.epochs.min(t.max_updates / m.max(1)).max(1);
            for _ in 0..epochs {
                let mut total = 0.0;
                let mut count = 0;
                for _ in 0..m {
                    let (a, b) = g.edges[rng.below(g.edges.len())];
                    let mut c = rng.below(g.keys.len());
                    for _ in 0..8 {
                        if c != a && !edge_set.contains(&(a.min(c), a.max(c))) {
                            break;
                        }
                        c = rng.below(g.keys.len());
                    }
                    for (u, v, y) in [(a, b, 1.0f32), (a, c, 0.0)] {
                        let skip_uv = (y > 0.5).then_some(v);
                        let skip_vu = (y > 0.5).then_some(u);
                        let au = Self::input(g, &sums, &nb, u, skip_uv);
                        let av = Self::input(g, &sums, &nb, v, skip_vu);
                        let (zu, zv) = (
                            Self::embed(&w, t.hidden, &au),
                            Self::embed(&w, t.hidden, &av),
                        );
                        let fx = Self::dot(&g.features[u], &g.features[v]);
                        let s = beta * fx + Self::dot(&zu, &zv) + bias;
                        let p = sigmoid(s);
                        total += -(y * p.max(1e-7).ln() + (1.0 - y) * (1.0 - p).max(1e-7).ln());
                        count += 1;
                        let gr = p - y;
                        beta -= t.lr * gr * fx;
                        bias -= t.lr * gr;
                        for r in 0..t.hidden {
                            let row = &mut w[r * n..(r + 1) * n];
                            let (cu, cv) = (gr * zv[r], gr * zu[r]);
                            for ((wi, x), y2) in row.iter_mut().zip(&au).zip(&av) {
                                *wi -= t.lr * (cu * x + cv * y2 + t.l2 * *wi);
                            }
                        }
                    }
                }
                loss = total / count.max(1) as f32;
            }
        }
        let z = g
            .keys
            .iter()
            .enumerate()
            .map(|(u, k)| {
                (
                    k.clone(),
                    Self::embed(&w, t.hidden, &Self::input(g, &sums, &nb, u, None)),
                )
            })
            .collect();
        let x = g
            .keys
            .iter()
            .cloned()
            .zip(g.features.iter().cloned())
            .collect();
        Self {
            dims,
            z,
            x,
            beta,
            bias,
            loss,
        }
    }

    /// The input dimensions the model was trained for.
    pub fn dims(&self) -> usize {
        self.dims
    }

    /// Objects embedded.
    pub fn len(&self) -> usize {
        self.z.len()
    }

    /// Whether none were.
    pub fn is_empty(&self) -> bool {
        self.z.is_empty()
    }

    /// `key`'s embedding.
    pub fn embedding(&self, key: &str) -> Option<&[f32]> {
        self.z.get(key).map(Vec::as_slice)
    }

    /// The predicted probability of a link between two objects.
    pub fn affinity(&self, a: &str, b: &str) -> Option<f32> {
        let s = self.beta * Self::dot(self.x.get(a)?, self.x.get(b)?)
            + Self::dot(self.z.get(a)?, self.z.get(b)?)
            + self.bias;
        Some(sigmoid(s))
    }

    /// The objects most likely to be linked to `key`, best first,
    /// leaving out `skip` (its current neighbours, itself).
    pub fn predict(&self, key: &str, k: usize, skip: &HashSet<String>) -> Vec<(String, f32)> {
        if !self.z.contains_key(key) {
            return Vec::new();
        }
        let mut out: Vec<(String, f32)> = self
            .z
            .keys()
            .filter(|o| o.as_str() != key && !skip.contains(*o))
            .filter_map(|o| Some((o.clone(), self.affinity(key, o)?)))
            .collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        out.truncate(k);
        out
    }

    /// Reranks expanded objects: each one's score is scaled by the
    /// predicted probability of its link to the seed it came through,
    /// relative to the mean over the candidates (so the order among them
    /// changes, not their weight against the hits).
    pub fn rerank(&self, expanded: &mut [crate::graph::Expanded]) {
        let a: Vec<f32> = expanded
            .iter()
            .map(|e| self.affinity(&e.key, &e.via).unwrap_or(0.5))
            .collect();
        let mean = a.iter().sum::<f32>() / a.len().max(1) as f32;
        if mean <= 0.0 {
            return;
        }
        for (e, x) in expanded.iter_mut().zip(a) {
            e.score *= x / mean;
        }
        expanded.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.key.cmp(&b.key)));
    }
}

/// The area under the ROC curve of `score` separating `pos` from `neg`
/// pairs (ties count half).
pub fn auc(pos: &[f32], neg: &[f32]) -> f64 {
    if pos.is_empty() || neg.is_empty() {
        return 0.5;
    }
    let mut wins = 0.0;
    for p in pos {
        for n in neg {
            wins += if p > n {
                1.0
            } else if p == n {
                0.5
            } else {
                0.0
            };
        }
    }
    wins / (pos.len() * neg.len()) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two clusters with noisy features; edges mostly inside clusters.
    fn clusters(n: usize, seed: u64) -> GraphData {
        let mut rng = Rng(seed);
        let dims = 16;
        let mut g = GraphData::default();
        for i in 0..n {
            let c = i % 2;
            let f: Vec<f32> = (0..dims)
                .map(|d| {
                    let base = if d % 2 == c { 0.6 } else { 0.0 };
                    base + rng.unit() - 0.5
                })
                .collect();
            g.keys.push(format!("k{i}"));
            g.features.push(normalise(f));
        }
        let mut set = HashSet::new();
        while set.len() < n * 2 {
            let a = rng.below(n);
            let b = if rng.below(10) == 0 {
                rng.below(n)
            } else {
                (a + 2 * (1 + rng.below(n / 2 - 1))) % n
            };
            if a != b {
                set.insert((a.min(b), a.max(b)));
            }
        }
        g.edges = set.into_iter().collect();
        g.edges.sort_unstable();
        g
    }

    #[test]
    fn training_predicts_held_out_links_better_than_features() {
        let full = clusters(200, 7);
        let mut rng = Rng(11);
        let mut train = full.clone();
        let mut held = Vec::new();
        train.edges.retain(|e| {
            if rng.below(10) == 0 {
                held.push(*e);
                false
            } else {
                true
            }
        });
        let model = Gnn::train(&train, &Train::default());
        assert!(model.loss < 0.65, "loss {}", model.loss);
        let all: HashSet<(usize, usize)> = full.edges.iter().copied().collect();
        let mut neg = Vec::new();
        while neg.len() < held.len() {
            let (a, b) = (rng.below(200), rng.below(200));
            if a != b && !all.contains(&(a.min(b), a.max(b))) {
                neg.push((a, b));
            }
        }
        let cos = |a: usize, b: usize| -> f32 {
            full.features[a]
                .iter()
                .zip(&full.features[b])
                .map(|(x, y)| x * y)
                .sum()
        };
        let gnn = |a: usize, b: usize| model.affinity(&full.keys[a], &full.keys[b]).unwrap_or(0.0);
        let s = |f: &dyn Fn(usize, usize) -> f32, l: &[(usize, usize)]| -> Vec<f32> {
            l.iter().map(|&(a, b)| f(a, b)).collect()
        };
        let base = auc(&s(&cos, &held), &s(&cos, &neg));
        let learned = auc(&s(&gnn, &held), &s(&gnn, &neg));
        assert!(learned > base, "GNN AUC {learned:.3} vs features {base:.3}");
        // Deterministic.
        let again = Gnn::train(&train, &Train::default());
        assert_eq!(again.affinity("k0", "k2"), model.affinity("k0", "k2"));
        let p = model.predict("k0", 5, &HashSet::new());
        assert_eq!(p.len(), 5);
    }
}
