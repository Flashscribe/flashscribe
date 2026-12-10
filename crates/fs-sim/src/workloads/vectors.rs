//! S3 Vectors: queries on every node see every acknowledged write.
//!
//! Two nodes (two [`S3Service`]s over one [`ObjectStore`], each with its
//! own query cache and its own clock, skewed against the other's by up to
//! 30 s) serve one vector index. Random operations through either node:
//! batches of puts (new keys and overwrites, with metadata), batches of
//! deletes, queries (sometimes filtered on metadata), clock advances (some
//! past the change log's keep time, so a node must reload), and now and
//! then the index is deleted and re-created.
//!
//! Invariant, every query: the hits are exactly the true nearest
//! neighbours among the vectors live at that moment (brute force over the
//! model; the index is small enough to be searched exactly): each hit is
//! live, matches the filter, has its true distance, and the distances are
//! the true top-k distances. So a node never misses a write another node
//! acknowledged, nor returns a deleted or overwritten vector.
//!
//! `--bug frozen-cache` stops nodes refreshing their copy of the index,
//! proving the checker sees missed writes.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use fs_core_io::{EntropyExt, block_on};
use fs_s3::{S3Config, S3Service};
use fs_store::{ObjectStore, StoreConfig};
use serde_json::{Value, json};

use crate::clock::SimClock;
use crate::disk::{FaultConfig, SimDisk};
use crate::rng::SimRng;

const DIMS: usize = 6;

/// Workload parameters.
#[derive(Debug, Clone)]
pub struct VectorsOptions {
    /// Operations per seed.
    pub ops: u32,
    /// Distinct keys.
    pub keys: u32,
    /// Injected bug: nodes never refresh a loaded index.
    pub frozen_cache: bool,
}

impl Default for VectorsOptions {
    fn default() -> Self {
        Self {
            ops: 150,
            keys: 40,
            frozen_cache: false,
        }
    }
}

/// Bugs `--bug` can inject.
pub const BUGS: &[&str] = &["frozen-cache"];

/// What a seed did.
#[derive(Debug, Clone, Default)]
pub struct VectorsOutcome {
    /// Vectors written (overwrites included).
    pub puts: u64,
    /// Vectors deleted.
    pub deletes: u64,
    /// Queries checked.
    pub queries: u64,
    /// Queries on the other node than the last write.
    pub cross_node: u64,
    /// Hits checked.
    pub hits: u64,
    /// Index re-creations.
    pub recreated: u64,
    /// Clock jumps past the change log's keep time.
    pub long_gaps: u64,
}

struct Node {
    svc: S3Service<SimDisk>,
    clock: Arc<SimClock>,
}

fn call(n: &Node, op: &str, req: &Value) -> Result<Value, String> {
    block_on(n.svc.vectors_as("root", op, req)).map_err(|(c, m)| format!("{op}: {c}: {m}"))
}

fn distance(cosine: bool, a: &[f32], b: &[f32]) -> f64 {
    let dot: f64 = a
        .iter()
        .zip(b)
        .map(|(x, y)| f64::from(*x) * f64::from(*y))
        .sum();
    if cosine {
        let na: f64 = a.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
        let nb: f64 = b.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
        1.0 - dot / (na * nb)
    } else {
        a.iter()
            .zip(b)
            .map(|(x, y)| (f64::from(*x) - f64::from(*y)).powi(2))
            .sum::<f64>()
            .sqrt()
    }
}

/// Runs one seed.
pub fn run(seed: u64, opts: &VectorsOptions) -> Result<VectorsOutcome, String> {
    let rng = SimRng::new(seed);
    let disks: Vec<SimDisk> = (0..4)
        .map(|_| SimDisk::new(rng.fork(), FaultConfig::CRASH_ONLY))
        .collect();
    let store_clock = Arc::new(SimClock::new());
    let store = Arc::new(
        block_on(ObjectStore::open(
            disks,
            store_clock,
            Arc::new(rng.fork()),
            StoreConfig::default(),
        ))
        .map_err(|e| format!("open: {e}"))?
        .0,
    );
    let mut nodes = Vec::new();
    for i in 0..2u64 {
        let clock = Arc::new(SimClock::new());
        clock.advance(Duration::from_millis(i * rng.gen_range(0, 30_000)));
        let svc = S3Service::new(
            store.clone(),
            ("root".into(), "rootsecret1".into()),
            clock.clone(),
            Arc::new(rng.fork()),
            S3Config::default(),
        )
        .map_err(|e| format!("service: {}", e.message))?;
        svc.vectors_freeze_cache_for_testing(opts.frozen_cache);
        nodes.push(Node { svc, clock });
    }
    let cosine = rng.gen_range(0, 2) == 0;
    let metric = if cosine { "cosine" } else { "euclidean" };
    let create = |n: &Node| {
        call(
            n,
            "CreateIndex",
            &json!({"vectorBucketName": "vb1", "indexName": "ix1", "dataType": "float32",
                    "dimension": DIMS, "distanceMetric": metric}),
        )
    };
    call(
        &nodes[0],
        "CreateVectorBucket",
        &json!({"vectorBucketName": "vb1"}),
    )?;
    create(&nodes[0])?;

    let mut model: BTreeMap<String, (Vec<f32>, u64)> = BTreeMap::new();
    let mut out = VectorsOutcome::default();
    let mut last_writer = 0usize;
    let ix = json!({"vectorBucketName": "vb1", "indexName": "ix1"});
    let with = |extra: Value| {
        let mut r = ix.clone();
        if let (Some(a), Some(b)) = (r.as_object_mut(), extra.as_object()) {
            a.extend(b.clone());
        }
        r
    };
    let rand_vec = || -> Vec<f32> {
        loop {
            let v: Vec<f32> = (0..DIMS)
                .map(|_| (rng.gen_range(0, 2001) as f32 - 1000.0) / 500.0)
                .collect();
            if v.iter().any(|x| *x != 0.0) {
                return v;
            }
        }
    };
    let rng2 = rng.fork();
    for _ in 0..opts.ops {
        let ni = rng2.gen_range(0, 2) as usize;
        let n = &nodes[ni];
        match rng2.gen_range(0, 20) {
            0..=6 => {
                let count = rng2.gen_range(1, 8);
                let mut batch = Vec::new();
                for _ in 0..count {
                    let k = format!("k{}", rng2.gen_range(0, u64::from(opts.keys)));
                    let v = rand_vec();
                    let g = rng2.gen_range(0, 3);
                    batch.push(json!({"key": k, "data": {"float32": v}, "metadata": {"g": g}}));
                    model.insert(k, (v, g));
                }
                call(n, "PutVectors", &with(json!({"vectors": batch})))?;
                out.puts += count;
                last_writer = ni;
            }
            7..=8 => {
                let keys: Vec<String> = (0..rng2.gen_range(1, 5))
                    .map(|_| format!("k{}", rng2.gen_range(0, u64::from(opts.keys))))
                    .collect();
                for k in &keys {
                    if model.remove(k).is_some() {
                        out.deletes += 1;
                    }
                }
                call(n, "DeleteVectors", &with(json!({"keys": keys})))?;
                last_writer = ni;
            }
            9 => {
                for x in &nodes {
                    x.clock
                        .advance(Duration::from_millis(rng2.gen_range(0, 3000)));
                }
            }
            10 => {
                if rng2.gen_range(0, 4) == 0 {
                    // Past the log's keep time on one node only.
                    n.clock.advance(Duration::from_secs(11 * 60));
                    out.long_gaps += 1;
                } else if rng2.gen_range(0, 3) == 0 {
                    call(n, "DeleteIndex", &ix)?;
                    create(&nodes[1 - ni])?;
                    model.clear();
                    out.recreated += 1;
                }
            }
            _ => {
                let k = rng2.gen_range(1, 8) as usize;
                let q = rand_vec();
                let filter = (rng2.gen_range(0, 3) == 0).then(|| rng2.gen_range(0, 3));
                let mut req = with(json!({"queryVector": {"float32": q}, "topK": k,
                                          "returnDistance": true}));
                if let Some(g) = filter {
                    req["filter"] = json!({"g": g});
                }
                let r = call(n, "QueryVectors", &req)?;
                out.queries += 1;
                if ni != last_writer {
                    out.cross_node += 1;
                }
                let mut want: Vec<f64> = model
                    .values()
                    .filter(|(_, g)| filter.is_none_or(|f| *g == f))
                    .map(|(v, _)| distance(cosine, &q, v))
                    .collect();
                want.sort_by(f64::total_cmp);
                want.truncate(k);
                let hits = r["vectors"].as_array().cloned().unwrap_or_default();
                if hits.len() != want.len() {
                    return Err(format!(
                        "node {ni}: {} hits, {} expected ({req})",
                        hits.len(),
                        want.len()
                    ));
                }
                for (h, w) in hits.iter().zip(&want) {
                    out.hits += 1;
                    let key = h["key"].as_str().unwrap_or_default();
                    let Some((v, g)) = model.get(key) else {
                        return Err(format!("node {ni}: hit {key} is not live ({req})"));
                    };
                    if filter.is_some_and(|f| f != *g) {
                        return Err(format!("node {ni}: hit {key} fails the filter"));
                    }
                    let d = h["distance"].as_f64().unwrap_or(f64::NAN);
                    let truth = distance(cosine, &q, v);
                    if (d - truth).abs() > 1e-3 {
                        return Err(format!(
                            "node {ni}: {key} at distance {d}, its vector's is {truth} (stale?)"
                        ));
                    }
                    if (d - w).abs() > 1e-3 {
                        return Err(format!(
                            "node {ni}: distance {d} where the true top-{k} has {w}: a live vector was missed ({req})"
                        ));
                    }
                }
            }
        }
    }
    Ok(out)
}
