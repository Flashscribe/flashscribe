//! `fsc bench`: a mixed-load benchmark in the style of MinIO's warp.
//!
//! Prepares a set of objects, then for `--duration` runs `--concurrency`
//! workers doing a mix of GET (verified against the object's MD5), STAT,
//! PUT (new keys) and DELETE (of the worker's own new keys), spread over
//! one or more endpoints. Reports per operation: count, ops/s, MiB/s,
//! latency percentiles and errors. With `--retry-hosts`, a request that
//! cannot reach a node (connection refused or reset, 503) is retried on the
//! next endpoint, as a load balancer would; those count as `retried`, not
//! errors.

use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fs_client::{Body, Client};
use md5::{Digest, Md5};
use serde_json::{Value, json};

const USAGE: &str = "usage: fsc bench ALIAS[,ALIAS...]/BUCKET [--duration 30s] [--concurrency 16] [--size 1MiB] [--objects 100] [--mix get=60,stat=15,put=20,delete=5] [--retry-hosts] [--keep] [--stop-after N]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Get,
    Stat,
    Put,
    Delete,
}

const OPS: [Op; 4] = [Op::Get, Op::Stat, Op::Put, Op::Delete];

impl Op {
    fn name(self) -> &'static str {
        match self {
            Op::Get => "get",
            Op::Stat => "stat",
            Op::Put => "put",
            Op::Delete => "delete",
        }
    }
}

#[derive(Debug, Default)]
struct Stats {
    latencies_us: Vec<u64>,
    bytes: u64,
    errors: u64,
    retried: u64,
    first_error: Option<String>,
}

/// A small xorshift for picking ops and keys (no need for crypto here).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn payload(seed: u64, size: usize) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(size + 8);
    while v.len() < size {
        v.extend_from_slice(&r.next().to_le_bytes());
    }
    v.truncate(size);
    v
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Whether an error means "this node is not reachable" (worth another node).
fn unreachable(e: &fs_client::S3Error) -> bool {
    e.status == 0 || e.status == 503 || e.status == 502
}

pub fn run(args: &[&str], json_out: bool) -> Result<(), String> {
    let mut target = None;
    let mut duration = Duration::from_secs(30);
    let mut concurrency = 16usize;
    let mut size = 1usize << 20;
    let mut objects = 100usize;
    let mut mix = [60u64, 15, 20, 5];
    let mut retry_hosts = false;
    let mut keep = false;
    let mut stop_after: Option<u64> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match *a {
            "--duration" => {
                duration =
                    Duration::from_secs(crate::cmds::duration_secs(it.next().ok_or(USAGE)?)?);
            }
            "--concurrency" => concurrency = it.next().ok_or(USAGE)?.parse().map_err(|_| USAGE)?,
            "--size" => {
                size = usize::try_from(crate::cmds::parse_size(it.next().ok_or(USAGE)?)?)
                    .map_err(|_| "size too large")?;
            }
            "--objects" => objects = it.next().ok_or(USAGE)?.parse().map_err(|_| USAGE)?,
            "--mix" => {
                mix = [0; 4];
                for part in it.next().ok_or(USAGE)?.split(',') {
                    let (k, v) = part.split_once('=').ok_or(USAGE)?;
                    let i = OPS
                        .iter()
                        .position(|o| o.name() == k)
                        .ok_or_else(|| format!("unknown op {k} (get, stat, put, delete)"))?;
                    mix[i] = v.parse().map_err(|_| USAGE)?;
                }
            }
            "--retry-hosts" => retry_hosts = true,
            "--keep" => keep = true,
            "--stop-after" => {
                stop_after = Some(it.next().ok_or(USAGE)?.parse().map_err(|_| USAGE)?);
            }
            t if !t.starts_with('-') && target.is_none() => target = Some(t.to_string()),
            _ => return Err(USAGE.into()),
        }
    }
    let target = target.ok_or(USAGE)?;
    let (hosts, bucket) = target.split_once('/').ok_or(USAGE)?;
    let clients: Vec<Client> = hosts
        .split(',')
        .map(crate::cmds::client)
        .collect::<Result<_, _>>()?;
    if mix.iter().sum::<u64>() == 0 || concurrency == 0 || objects == 0 {
        return Err(USAGE.into());
    }
    let clients = Arc::new(clients);
    for (attempt, c) in clients.iter().enumerate() {
        match c.call("PUT", bucket, "", &[], &[], Body::Empty) {
            Ok(_) => break,
            Err(e) if e.code == "BucketAlreadyOwnedByYou" || e.code == "BucketAlreadyExists" => {
                break;
            }
            Err(e) if retry_hosts && unreachable(&e) && attempt + 1 < clients.len() => {}
            Err(e) => return Err(format!("bucket {bucket}: {e}")),
        }
    }

    // Prepare: objects every GET/STAT reads; their MD5s verify GETs.
    let run_id = format!(
        "{:x}",
        Instant::now().elapsed().as_nanos() ^ u128::from(std::process::id())
    );
    let prefix = format!("fsc-bench-{run_id}/");
    let mut md5s = Vec::with_capacity(objects);
    for i in 0..objects {
        let data = payload(i as u64 + 1, size);
        md5s.push(hex(&Md5::digest(&data)));
        let key = format!("{prefix}obj{i}");
        let mut last = None;
        for attempt in 0..clients.len() {
            let c = &clients[(i + attempt) % clients.len()];
            match c.call("PUT", bucket, &key, &[], &[], Body::Bytes(data.clone())) {
                Ok(_) => {
                    last = None;
                    break;
                }
                Err(e) if retry_hosts && unreachable(&e) => last = Some(e),
                Err(e) => {
                    last = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = last {
            return Err(format!("preparing {key}: {e}"));
        }
    }
    let md5s = Arc::new(md5s);

    let stop = Arc::new(AtomicBool::new(false));
    let stats: Arc<Vec<Mutex<Stats>>> =
        Arc::new((0..4).map(|_| Mutex::new(Stats::default())).collect());
    let next_host = Arc::new(AtomicU64::new(0));
    let started = Instant::now();
    let done = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let workers: Vec<_> = (0..concurrency)
        .map(|w| {
            let (clients, md5s, stop, stats, next_host, done) = (
                clients.clone(),
                md5s.clone(),
                stop.clone(),
                stats.clone(),
                next_host.clone(),
                done.clone(),
            );
            let (bucket, prefix) = (bucket.to_string(), prefix.clone());
            std::thread::spawn(move || {
                let mut rng = Rng((w as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut mine: Vec<String> = Vec::new();
                let mut n = 0u64;
                let total: u64 = mix.iter().sum();
                while !stop.load(Ordering::Relaxed) {
                    // With --stop-after, the operations so far across workers.
                    if let Some(limit) = stop_after
                        && done.fetch_add(1, Ordering::Relaxed) >= limit
                    {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    let mut pick = rng.next() % total;
                    let mut op = Op::Get;
                    for (i, &m) in mix.iter().enumerate() {
                        if pick < m {
                            op = OPS[i];
                            break;
                        }
                        pick -= m;
                    }
                    if op == Op::Delete && mine.is_empty() {
                        op = Op::Put;
                    }
                    let obj = (rng.next() % md5s.len() as u64) as usize;
                    let (key, data) = match op {
                        Op::Get | Op::Stat => (format!("{prefix}obj{obj}"), None),
                        Op::Put => {
                            n += 1;
                            let k = format!("{prefix}w{w}-{n}");
                            (k, Some(payload(rng.next(), size)))
                        }
                        Op::Delete => {
                            let i = (rng.next() % mine.len() as u64) as usize;
                            (mine.swap_remove(i), None)
                        }
                    };
                    let tries = if retry_hosts { clients.len() } else { 1 };
                    let first = next_host.fetch_add(1, Ordering::Relaxed) as usize;
                    let t0 = Instant::now();
                    let mut outcome: Result<u64, String> = Err("no attempt".into());
                    let mut retried = false;
                    for attempt in 0..tries {
                        let c = &clients[(first + attempt) % clients.len()];
                        let r: Result<u64, fs_client::S3Error> = match op {
                            Op::Get => c
                                .call("GET", &bucket, &key, &[], &[], Body::Empty)
                                .and_then(|resp| {
                                    let mut body = Vec::new();
                                    resp.into_reader().read_to_end(&mut body).map_err(|e| {
                                        fs_client::S3Error {
                                            status: 0,
                                            code: "ReadError".into(),
                                            message: e.to_string(),
                                        }
                                    })?;
                                    if hex(&Md5::digest(&body)) != md5s[obj] {
                                        return Err(fs_client::S3Error {
                                            status: 200,
                                            code: "BadContent".into(),
                                            message: format!("{key}: content differs"),
                                        });
                                    }
                                    Ok(body.len() as u64)
                                }),
                            Op::Stat => c
                                .call("HEAD", &bucket, &key, &[], &[], Body::Empty)
                                .map(|_| 0),
                            Op::Put => {
                                let d = data.clone().unwrap_or_default();
                                let len = d.len() as u64;
                                c.call("PUT", &bucket, &key, &[], &[], Body::Bytes(d))
                                    .map(|_| len)
                            }
                            Op::Delete => c
                                .call("DELETE", &bucket, &key, &[], &[], Body::Empty)
                                .map(|_| 0),
                        };
                        match r {
                            Ok(b) => {
                                outcome = Ok(b);
                                break;
                            }
                            Err(e) if unreachable(&e) && attempt + 1 < tries => retried = true,
                            Err(e) => {
                                outcome = Err(format!("{} {key}: {e}", op.name()));
                                break;
                            }
                        }
                    }
                    let us = t0.elapsed().as_micros() as u64;
                    let idx = OPS.iter().position(|o| *o == op).unwrap_or(0);
                    let mut s = stats[idx].lock().unwrap_or_else(|e| e.into_inner());
                    s.retried += u64::from(retried);
                    match outcome {
                        Ok(b) => {
                            s.latencies_us.push(us);
                            s.bytes += b;
                            if op == Op::Put {
                                mine.push(key);
                            }
                        }
                        Err(e) => {
                            s.errors += 1;
                            s.first_error.get_or_insert(e);
                        }
                    }
                }
                mine
            })
        })
        .collect();
    // Until the duration is up, or the workers stopped (--stop-after).
    let until = Instant::now() + duration;
    while Instant::now() < until && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(
            Duration::from_millis(50).min(until.saturating_duration_since(Instant::now())),
        );
    }
    stop.store(true, Ordering::Relaxed);
    let leftovers: Vec<String> = workers
        .into_iter()
        .flat_map(|h| h.join().unwrap_or_default())
        .collect();
    let secs = started.elapsed().as_secs_f64();

    if !keep {
        let c = &clients[0];
        for k in leftovers
            .iter()
            .cloned()
            .chain((0..objects).map(|i| format!("{prefix}obj{i}")))
        {
            let _ = c.call("DELETE", bucket, &k, &[], &[], Body::Empty);
        }
    }

    let mut report = serde_json::Map::new();
    let mut total_errors = 0;
    for (i, op) in OPS.iter().enumerate() {
        let mut s = stats[i].lock().unwrap_or_else(|e| e.into_inner());
        if s.latencies_us.is_empty() && s.errors == 0 {
            continue;
        }
        s.latencies_us.sort_unstable();
        let pct = |p: f64| -> f64 {
            let l = &s.latencies_us;
            if l.is_empty() {
                return 0.0;
            }
            let i = ((l.len() as f64 - 1.0) * p).round() as usize;
            l[i.min(l.len() - 1)] as f64 / 1000.0
        };
        total_errors += s.errors;
        report.insert(
            op.name().into(),
            json!({
                "ops": s.latencies_us.len(),
                "opsPerSec": s.latencies_us.len() as f64 / secs,
                "mibPerSec": s.bytes as f64 / secs / (1 << 20) as f64,
                "p50Ms": pct(0.50), "p90Ms": pct(0.90), "p99Ms": pct(0.99), "maxMs": pct(1.0),
                "errors": s.errors,
                "retried": s.retried,
                "firstError": s.first_error,
            }),
        );
    }
    let out = json!({
        "seconds": secs,
        "concurrency": concurrency,
        "objectSize": size,
        "hosts": clients.len(),
        "ops": Value::Object(report),
        "errors": total_errors,
    });
    if json_out {
        println!("{out}");
    } else {
        println!(
            "fsc bench: {:.1} s, {} workers, {} objects, {} host(s)",
            secs,
            concurrency,
            crate::cmds::size(size as u64),
            clients.len()
        );
        println!(
            "{:<7} {:>8} {:>9} {:>9} {:>8} {:>8} {:>8} {:>7} {:>7}",
            "op", "ops", "ops/s", "MiB/s", "p50 ms", "p90 ms", "p99 ms", "errors", "retried"
        );
        for op in OPS {
            if let Some(r) = out["ops"].get(op.name()) {
                println!(
                    "{:<7} {:>8} {:>9.1} {:>9.1} {:>8.1} {:>8.1} {:>8.1} {:>7} {:>7}",
                    op.name(),
                    r["ops"].as_u64().unwrap_or(0),
                    r["opsPerSec"].as_f64().unwrap_or(0.0),
                    r["mibPerSec"].as_f64().unwrap_or(0.0),
                    r["p50Ms"].as_f64().unwrap_or(0.0),
                    r["p90Ms"].as_f64().unwrap_or(0.0),
                    r["p99Ms"].as_f64().unwrap_or(0.0),
                    r["errors"].as_u64().unwrap_or(0),
                    r["retried"].as_u64().unwrap_or(0),
                );
                if let Some(e) = r["firstError"].as_str() {
                    println!("        first error: {e}");
                }
            }
        }
    }
    if total_errors > 0 {
        return Err(format!("{total_errors} request(s) failed"));
    }
    Ok(())
}
