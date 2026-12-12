//! `admin speedtest/object`: how fast this node writes and reads objects
//! through the erasure-coded store (`fsc admin speedtest`).
//!
//! The test runs in a bucket of its own (a reserved, random name, removed
//! at the end): `concurrency` workers write objects of `size` bytes for
//! `duration`, then read them back for as long. Each worker does at least
//! one operation per phase. Encryption and compression are not involved:
//! the bytes go straight to the store, as they would for an object stored
//! without either.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use fs_core_io::{Clock, Disk};
use fs_store::{BodySource, ObjectStore, PutOptions};

use super::S3Service;
use crate::error::S3Error;

/// The largest object a speedtest writes.
pub const MAX_SIZE: u64 = 1 << 30;
/// The most concurrent workers.
pub const MAX_CONCURRENCY: usize = 256;
/// The longest phase.
pub const MAX_DURATION: Duration = Duration::from_secs(300);
/// Bytes handed to the store at a time.
const CHUNK: usize = 1 << 20;

/// What a speedtest does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Object size in bytes.
    pub size: u64,
    /// Concurrent workers.
    pub concurrency: usize,
    /// Length of each phase.
    pub duration: Duration,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            size: 64 << 20,
            concurrency: 32,
            duration: Duration::from_secs(10),
        }
    }
}

impl Params {
    /// Reads `size`, `concurrency` and `duration` (seconds) from a request,
    /// with defaults and limits.
    pub fn from_args(arg: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let d = Self::default();
        let num = |k: &str, def: u64| -> Result<u64, String> {
            match arg(k) {
                None => Ok(def),
                Some(v) => v
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("{k} must be a whole number, not {v:?}")),
            }
        };
        let size = num("size", d.size)?;
        let concurrency = num("concurrency", d.concurrency as u64)?;
        let millis = match arg("duration") {
            None => d.duration.as_millis() as f64,
            Some(v) => {
                v.trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|s| s.is_finite() && *s >= 0.0)
                    .ok_or_else(|| format!("duration must be a number of seconds, not {v:?}"))?
                    * 1000.0
            }
        };
        if size == 0 || size > MAX_SIZE {
            return Err(format!("size must be between 1 byte and {MAX_SIZE} bytes"));
        }
        if concurrency == 0 || concurrency > MAX_CONCURRENCY as u64 {
            return Err(format!(
                "concurrency must be between 1 and {MAX_CONCURRENCY}"
            ));
        }
        let duration = Duration::from_millis(millis as u64);
        if duration > MAX_DURATION {
            return Err(format!(
                "duration must be at most {} seconds",
                MAX_DURATION.as_secs()
            ));
        }
        Ok(Self {
            size,
            concurrency: concurrency as usize,
            duration,
        })
    }
}

/// `size` bytes, handed out a block at a time from one shared block.
struct Generated {
    block: Arc<Vec<u8>>,
    left: u64,
}

impl BodySource for Generated {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if self.left == 0 {
            return Ok(None);
        }
        let n = self.left.min(self.block.len() as u64) as usize;
        self.left -= n as u64;
        Ok(Some(self.block[..n].to_vec()))
    }
}

/// One phase's results.
#[derive(Debug, Default)]
struct Phase {
    ops: u64,
    bytes: u64,
    seconds: f64,
    latencies: Vec<f64>,
    errors: Vec<String>,
}

impl Phase {
    fn merge(&mut self, o: Phase) {
        self.ops += o.ops;
        self.bytes += o.bytes;
        self.latencies.extend(o.latencies);
        self.errors.extend(o.errors);
    }

    fn json(mut self) -> Value {
        self.latencies.sort_by(f64::total_cmp);
        let pct = |p: f64| -> f64 {
            if self.latencies.is_empty() {
                return 0.0;
            }
            let i = ((self.latencies.len() as f64 - 1.0) * p).round() as usize;
            self.latencies[i] * 1000.0
        };
        let per_sec = |n: f64| {
            if self.seconds > 0.0 {
                n / self.seconds
            } else {
                0.0
            }
        };
        json!({
            "objects": self.ops,
            "bytes": self.bytes,
            "seconds": self.seconds,
            "bytesPerSec": per_sec(self.bytes as f64),
            "objectsPerSec": per_sec(self.ops as f64),
            "latencyMs": {"p50": pct(0.5), "p99": pct(0.99), "max": pct(1.0)},
            "errors": self.errors.iter().take(5).collect::<Vec<_>>(),
            "errorCount": self.errors.len(),
        })
    }
}

/// Seconds between two clock readings.
fn secs(a: Duration, b: Duration) -> f64 {
    b.saturating_sub(a).as_secs_f64()
}

async fn put_worker<D>(
    store: Arc<ObjectStore<D>>,
    clock: Arc<dyn Clock>,
    bucket: String,
    worker: usize,
    block: Arc<Vec<u8>>,
    size: u64,
    deadline: Duration,
) -> (Phase, Vec<String>)
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    let mut phase = Phase::default();
    let mut keys = Vec::new();
    loop {
        let key = format!("w{worker}/{}", keys.len());
        let t0 = clock.now();
        let mut body = Generated {
            block: block.clone(),
            left: size,
        };
        match store
            .put_object(&bucket, &key, &mut body, PutOptions::default())
            .await
        {
            Ok(_) => {
                phase.ops += 1;
                phase.bytes += size;
                phase.latencies.push(secs(t0, clock.now()));
                keys.push(key);
            }
            Err(e) => {
                phase.errors.push(format!("PUT {key}: {e}"));
                break;
            }
        }
        if clock.now() >= deadline {
            break;
        }
    }
    (phase, keys)
}

async fn get_worker<D>(
    store: Arc<ObjectStore<D>>,
    clock: Arc<dyn Clock>,
    bucket: String,
    keys: Arc<Vec<String>>,
    first: usize,
    deadline: Duration,
) -> Phase
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    let mut phase = Phase::default();
    let mut i = first;
    loop {
        let key = &keys[i % keys.len()];
        i += 1;
        let t0 = clock.now();
        let read = async {
            let r = store.open_object(&bucket, key).await?;
            let size = r.record.size;
            let mut s = r.stream(0, size, CHUNK);
            let mut n = 0u64;
            while let Some(c) = s.next().await? {
                n += c.len() as u64;
            }
            Ok::<u64, fs_store::StoreError>(n)
        };
        match read.await {
            Ok(n) => {
                phase.ops += 1;
                phase.bytes += n;
                phase.latencies.push(secs(t0, clock.now()));
            }
            Err(e) => {
                phase.errors.push(format!("GET {key}: {e}"));
                break;
            }
        }
        if clock.now() >= deadline {
            break;
        }
    }
    phase
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Runs an object speedtest on this node.
    pub(super) async fn speedtest_object(&self, p: Params) -> Result<Value, S3Error> {
        let bucket = format!("flashscribe-speedtest-{:016x}", self.entropy());
        self.store.create_bucket(&bucket)?;
        let result = self.speedtest_run(&bucket, p).await;
        // Clean up whatever was written, even after a failure.
        let mut left = 0u64;
        let mut after = None;
        loop {
            let q = fs_store::ListQuery {
                start_after: after.clone(),
                max_keys: 1000,
                ..fs_store::ListQuery::default()
            };
            let Ok(page) = self.store.list_objects(&bucket, &q) else {
                left += 1;
                break;
            };
            for e in &page.entries {
                if let fs_store::ListEntry::Object(key, _) = e {
                    if self.store.delete_object(&bucket, key).await.is_err() {
                        left += 1;
                    }
                    after = Some(key.clone());
                }
            }
            if !page.is_truncated {
                break;
            }
        }
        let removed = left == 0 && self.store.delete_bucket(&bucket).await.is_ok();
        let mut v = result?;
        if !removed {
            v["cleanup"] = json!(format!(
                "bucket {bucket} could not be removed; delete it by hand"
            ));
        }
        Ok(v)
    }

    async fn speedtest_run(&self, bucket: &str, p: Params) -> Result<Value, S3Error> {
        let mut block = vec![0u8; CHUNK.min(p.size as usize).max(1)];
        let mut x = self.entropy() | 1;
        for b in &mut block {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        let block = Arc::new(block);

        let start = self.clock.now();
        let deadline = start + p.duration;
        let mut tasks = tokio::task::JoinSet::new();
        for w in 0..p.concurrency {
            tasks.spawn(put_worker(
                self.store.clone(),
                self.clock.clone(),
                bucket.to_string(),
                w,
                block.clone(),
                p.size,
                deadline,
            ));
        }
        let mut put = Phase::default();
        let mut keys = Vec::new();
        while let Some(r) = tasks.join_next().await {
            let (phase, k) =
                r.map_err(|e| S3Error::internal().with_message(format!("speedtest: {e}")))?;
            put.merge(phase);
            keys.extend(k);
        }
        put.seconds = secs(start, self.clock.now());
        if keys.is_empty() {
            return Err(S3Error::internal().with_message(format!(
                "speedtest: no object could be written: {}",
                put.errors.first().map_or("", String::as_str)
            )));
        }

        let keys = Arc::new(keys);
        let start = self.clock.now();
        let deadline = start + p.duration;
        let mut tasks = tokio::task::JoinSet::new();
        for w in 0..p.concurrency {
            tasks.spawn(get_worker(
                self.store.clone(),
                self.clock.clone(),
                bucket.to_string(),
                keys.clone(),
                w * keys.len() / p.concurrency,
                deadline,
            ));
        }
        let mut get = Phase::default();
        while let Some(r) = tasks.join_next().await {
            get.merge(r.map_err(|e| S3Error::internal().with_message(format!("speedtest: {e}")))?);
        }
        get.seconds = secs(start, self.clock.now());

        let layout = self.store.layout();
        Ok(json!({
            "node": self.cfg.node,
            "size": p.size,
            "concurrency": p.concurrency,
            "durationSecs": p.duration.as_secs_f64(),
            "dataShards": layout.k,
            "parityShards": layout.m,
            "put": put.json(),
            "get": get.json(),
        }))
    }
}
