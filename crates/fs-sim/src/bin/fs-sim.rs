//! `fs-sim`: run deterministic simulation workloads from the command line.
//!
//! ```text
//! fs-sim kv    [--seeds N] [--start S] [--seed S] [--epochs E] [--threads T]
//!              [--bug NAME]... [--bitrot] [--expect-failures]
//! fs-sim store [--seeds N] [--start S] [--seed S] [--epochs E] [--threads T]
//!              [--clients C] [--ops O] [--bitrot]
//! fs-sim raft  [--seeds N] [--start S] [--seed S] [--threads T] [--nodes V]
//!              [--duration MS] [--no-membership] [--disk] [--no-evict] [--no-quiesce] [--bug NAME]... [--expect-failures]
//! fs-sim cluster [--seeds N] [--start S] [--seed S] [--threads T] [--duration MS]
//!              [--loss none|node|rack|random] [--disk]
//! fs-sim repl  [--seeds N] [--start S] [--seed S] [--threads T] [--ops O]
//! fs-sim search [--seeds N] [--start S] [--seed S] [--threads T] [--ops O] [--keys K]
//! fs-sim vectors [--seeds N] [--start S] [--seed S] [--threads T] [--ops O] [--keys K]
//! ```
//!
//! Exit code 0 when every seed passes (or, with `--expect-failures`, when at
//! least one seed fails, which proves the checker catches the bug), 1
//! otherwise, 2 on usage errors.

use std::process::ExitCode;
use std::time::Instant;

use fs_sim::runner::{SeedResult, default_threads, run_seeds};
use fs_sim::subjects::logkv::Bugs;
use fs_sim::workloads::{cluster, kv, raft, repl, search, store, vectors};

const USAGE: &str = "usage:
  fs-sim kv    [--seeds N] [--start S] [--seed S] [--epochs E] [--threads T] [--bug NAME]... [--bitrot] [--expect-failures]
  fs-sim store [--seeds N] [--start S] [--seed S] [--epochs E] [--threads T] [--clients C] [--ops O]
               [--drives D] [--no-drive-failures] [--bitrot]
  fs-sim raft  [--seeds N] [--start S] [--seed S] [--threads T] [--nodes V] [--duration MS]
               [--no-membership] [--disk] [--bug NAME]... [--expect-failures]
  fs-sim cluster [--seeds N] [--start S] [--seed S] [--threads T] [--duration MS]
               [--racks R --per-rack N] [--replicas V] [--loss none|node|two|rack|random|late]
               [--disk] [--bug NAME]... [--expect-failures]
  fs-sim repl  [--seeds N] [--start S] [--seed S] [--threads T] [--ops O] [--keys K] [--bug NAME]... [--expect-failures]
  fs-sim search [--seeds N] [--start S] [--seed S] [--threads T] [--ops O] [--keys K] [--bug NAME]... [--expect-failures]
  fs-sim vectors [--seeds N] [--start S] [--seed S] [--threads T] [--ops O] [--keys K] [--bug NAME]... [--expect-failures]

kv bugs: skip-fsync, skip-dir-sync, no-checksum, ignore-fsync-error
raft bugs: stale-read, early-ack, forget-vote, commit-old-terms
repl bugs: same-salt
search bugs: skip-recheck
vectors bugs: frozen-cache
cluster bugs: follower-reads, reuse-replica-ids, merge-skip-freeze, evict-stale, quiet-deaf
env: FS_SIM_SEEDS overrides the default seed count (1000); FS_SIM_VERBOSE=1 prints panics";

struct Args {
    workload: String,
    start: u64,
    count: u64,
    threads: usize,
    kv: kv::KvOptions,
    store: store::StoreOptions,
    raft: raft::RaftParams,
    cluster: cluster::ClusterParams,
    repl: repl::ReplOptions,
    search: search::SearchOptions,
    vectors: vectors::VectorsOptions,
    expect_failures: bool,
    flags: String,
}

fn parse() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let workload = match it.next().as_deref() {
        Some(w @ ("kv" | "store" | "raft" | "cluster" | "repl" | "search" | "vectors")) => {
            w.to_string()
        }
        Some("-h" | "--help") | None => return Err(String::new()),
        Some(other) => return Err(format!("unknown workload {other:?}")),
    };
    let default_count = std::env::var("FS_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let mut a = Args {
        workload,
        start: 0,
        count: default_count,
        threads: default_threads(),
        kv: kv::KvOptions::default(),
        store: store::StoreOptions::default(),
        repl: repl::ReplOptions::default(),
        search: search::SearchOptions::default(),
        vectors: vectors::VectorsOptions::default(),
        raft: raft::RaftParams::default(),
        cluster: cluster::ClusterParams::default(),
        expect_failures: false,
        flags: String::new(),
    };
    let mut bugs = Bugs::default();
    while let Some(flag) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        let num = |s: String| {
            s.parse::<u64>()
                .map_err(|e| format!("bad number {s:?}: {e}"))
        };
        let small = |v: u64| u32::try_from(v).map_err(|e| e.to_string());
        match flag.as_str() {
            "--seeds" => a.count = num(value("--seeds")?)?,
            "--start" => a.start = num(value("--start")?)?,
            "--seed" => {
                a.start = num(value("--seed")?)?;
                a.count = 1;
            }
            "--epochs" => {
                let e = small(num(value("--epochs")?)?)?;
                a.kv.epochs = e;
                a.store.epochs = e;
                a.flags.push_str(&format!(" --epochs {e}"));
            }
            "--clients" => {
                a.store.clients = small(num(value("--clients")?)?)?;
                a.flags.push_str(&format!(" --clients {}", a.store.clients));
            }
            "--drives" => {
                a.store.drives =
                    usize::try_from(num(value("--drives")?)?).map_err(|e| e.to_string())?;
                a.flags.push_str(&format!(" --drives {}", a.store.drives));
            }
            "--no-drive-failures" => {
                a.store.drive_failures = false;
                a.flags.push_str(" --no-drive-failures");
            }
            "--ops" => {
                a.store.ops = small(num(value("--ops")?)?)?;
                a.repl.ops = a.store.ops;
                a.search.ops = a.store.ops;
                a.vectors.ops = a.store.ops;
                a.flags.push_str(&format!(" --ops {}", a.store.ops));
            }
            "--keys" => {
                a.repl.keys = small(num(value("--keys")?)?)?.max(1);
                a.search.keys = a.repl.keys;
                a.vectors.keys = a.repl.keys;
                a.flags.push_str(&format!(" --keys {}", a.repl.keys));
            }
            "--threads" => {
                a.threads = usize::try_from(num(value("--threads")?)?).map_err(|e| e.to_string())?
            }
            "--nodes" => {
                a.raft.voters = num(value("--nodes")?)?;
                a.flags.push_str(&format!(" --nodes {}", a.raft.voters));
            }
            "--duration" => {
                a.raft.duration_ms = num(value("--duration")?)?;
                a.cluster.duration_ms = a.raft.duration_ms;
                a.flags
                    .push_str(&format!(" --duration {}", a.raft.duration_ms));
            }
            "--replicas" => {
                a.cluster.replicas = usize::try_from(num(value("--replicas")?)?)
                    .map_err(|e| e.to_string())?
                    .max(1);
                a.flags
                    .push_str(&format!(" --replicas {}", a.cluster.replicas));
            }
            "--no-quiesce" => {
                a.cluster.no_quiesce = true;
                a.flags.push_str(" --no-quiesce");
            }
            "--no-evict" => {
                a.cluster.no_evict = true;
                a.flags.push_str(" --no-evict");
            }
            "--racks" => {
                a.cluster.racks = num(value("--racks")?)?.max(1);
                a.flags.push_str(&format!(" --racks {}", a.cluster.racks));
            }
            "--per-rack" => {
                a.cluster.per_rack = num(value("--per-rack")?)?.max(1);
                a.flags
                    .push_str(&format!(" --per-rack {}", a.cluster.per_rack));
            }
            "--loss" => {
                let l = value("--loss")?;
                if !["none", "node", "two", "rack", "random", "late"].contains(&l.as_str()) {
                    return Err(format!("unknown loss {l:?}"));
                }
                a.flags.push_str(&format!(" --loss {l}"));
                a.cluster.loss = l;
            }
            "--disk" => {
                a.raft.disk = true;
                a.cluster.disk = true;
                a.flags.push_str(" --disk");
            }
            "--no-membership" => {
                a.raft.membership = false;
                a.flags.push_str(" --no-membership");
            }
            "--bug" => {
                let b = value("--bug")?;
                if a.workload == "raft" {
                    if !raft::BUGS.contains(&b.as_str()) {
                        return Err(format!("unknown raft bug {b:?}"));
                    }
                    a.raft.bugs.push(b.clone());
                } else if a.workload == "repl" {
                    if !repl::BUGS.contains(&b.as_str()) {
                        return Err(format!("unknown repl bug {b:?}"));
                    }
                    a.repl.same_salt = true;
                } else if a.workload == "search" {
                    if !search::BUGS.contains(&b.as_str()) {
                        return Err(format!("unknown search bug {b:?}"));
                    }
                    a.search.skip_recheck = true;
                } else if a.workload == "vectors" {
                    if !vectors::BUGS.contains(&b.as_str()) {
                        return Err(format!("unknown vectors bug {b:?}"));
                    }
                    a.vectors.frozen_cache = true;
                } else if a.workload == "cluster" {
                    if !cluster::BUGS.contains(&b.as_str()) {
                        return Err(format!("unknown cluster bug {b:?}"));
                    }
                    a.cluster.bugs.push(b.clone());
                } else {
                    bugs.enable(&b)?;
                }
                a.flags.push_str(&format!(" --bug {b}"));
            }
            "--bitrot" => {
                a.kv.bitrot = true;
                a.store.bitrot = true;
                a.flags.push_str(" --bitrot");
            }
            "--expect-failures" => a.expect_failures = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown flag {other:?}")),
        }
    }
    a.kv.bugs = bugs;
    Ok(a)
}

fn report<T>(results: &[SeedResult<T>]) -> Vec<(u64, String)> {
    results
        .iter()
        .filter_map(|r| r.outcome.as_ref().err().map(|e| (r.seed, e.clone())))
        .collect()
}

fn main() -> ExitCode {
    let args = match parse() {
        Ok(a) => a,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("error: {msg}\n");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    // Panics are caught per seed and reported as failures (or, inside redb,
    // contained by fs-meta and turned into errors). The default hook would
    // print every contained panic; keep output readable unless asked.
    if std::env::var_os("FS_SIM_VERBOSE").is_none() {
        std::panic::set_hook(Box::new(|_| {}));
    }

    let t0 = Instant::now();
    let (failures, lines) = if args.workload == "kv" {
        let results = run_seeds(args.start, args.count, args.threads, |seed| {
            kv::run(seed, &args.kv)
        });
        let ok: Vec<&kv::KvOutcome> = results
            .iter()
            .filter_map(|r| r.outcome.as_ref().ok())
            .collect();
        let sum = |f: fn(&kv::KvOutcome) -> u64| ok.iter().map(|o| f(o)).sum::<u64>();
        (
            report(&results),
            vec![
                format!(
                    "puts acked {} / in-flight {}, recoveries {}, gets {}, disk ops {}",
                    sum(|o| o.puts_acked),
                    sum(|o| o.puts_failed),
                    sum(|o| o.recoveries),
                    sum(|o| o.gets),
                    sum(|o| o.disk.ops)
                ),
                format!(
                    "faults: power cycles {}, fsync EIO {}, sectors lost {}, namespace ops lost {}, bit flips {}",
                    sum(|o| o.disk.power_cycles),
                    sum(|o| o.disk.fsync_failures),
                    sum(|o| o.disk.sectors_lost),
                    sum(|o| o.disk.ns_ops_lost),
                    sum(|o| o.disk.bitflips)
                ),
            ],
        )
    } else if args.workload == "cluster" {
        let results = run_seeds(args.start, args.count, args.threads, |seed| {
            cluster::run(seed, &args.cluster)
        });
        let ok: Vec<&cluster::ClusterOutcome> = results
            .iter()
            .filter_map(|r| r.outcome.as_ref().ok())
            .collect();
        let sum = |f: fn(&cluster::ClusterOutcome) -> u64| ok.iter().map(|o| f(o)).sum::<u64>();
        (
            report(&results),
            vec![
                format!(
                    "acknowledged: writes {}, reads {}, full LISTs {}, lock grants {}; unknown outcome {} (linearizability checked)",
                    sum(|o| o.writes),
                    sum(|o| o.reads),
                    sum(|o| o.lists),
                    sum(|o| o.lock_grants),
                    sum(|o| o.unknown)
                ),
                format!(
                    "ranges at the end {} (max {}), ranges merged {} (in {} of {} seeds), nodes joined {}, nodes lost for good {} (whole racks {})",
                    sum(|o| o.ranges),
                    ok.iter().map(|o| o.ranges).max().unwrap_or(0),
                    sum(|o| o.merged),
                    ok.iter().filter(|o| o.merged > 0).count(),
                    ok.len(),
                    sum(|o| o.joined),
                    sum(|o| o.nodes_lost),
                    sum(|o| o.rack_lost)
                ),
                format!(
                    "quiet ranges: up to {} leaders and {} followers at once on a node (in {} of {} seeds)",
                    ok.iter().map(|o| o.quiet).max().unwrap_or(0),
                    ok.iter().map(|o| o.quiet_followers).max().unwrap_or(0),
                    ok.iter().filter(|o| o.quiet > 0).count(),
                    ok.len()
                ),
                format!(
                    "range state evicted from memory: up to {} replicas at once on a node (in {} of {} seeds)",
                    ok.iter().map(|o| o.evicted).max().unwrap_or(0),
                    ok.iter().filter(|o| o.evicted > 0).count(),
                    ok.len()
                ),
                format!(
                    "longest merge freeze {} ms (p99 of seeds {} ms)",
                    ok.iter().map(|o| o.max_freeze_ms).max().unwrap_or(0),
                    {
                        let mut v: Vec<u64> = ok.iter().map(|o| o.max_freeze_ms).collect();
                        v.sort_unstable();
                        v.get(v.len().saturating_sub(1) * 99 / 100)
                            .copied()
                            .unwrap_or(0)
                    }
                ),
                format!(
                    "faults: crashes {} ({} announced), storage fail-stops {}, partitions {}; messages delivered {}",
                    sum(|o| o.crashes),
                    sum(|o| o.announced),
                    sum(|o| o.storage_failures),
                    sum(|o| o.partitions),
                    sum(|o| o.delivered)
                ),
            ],
        )
    } else if args.workload == "repl" {
        let results = run_seeds(args.start, args.count, args.threads, |seed| {
            repl::run(seed, &args.repl)
        });
        let ok: Vec<&repl::ReplOutcome> = results
            .iter()
            .filter_map(|r| r.outcome.as_ref().ok())
            .collect();
        let sum = |f: fn(&repl::ReplOutcome) -> u64| ok.iter().map(|o| f(o)).sum::<u64>();
        (
            report(&results),
            vec![
                format!(
                    "writes: versions {} ({} while the other site had the key's changes queued), delete markers {}, removals {}, tag changes {}",
                    sum(|o| o.puts),
                    sum(|o| o.concurrent),
                    sum(|o| o.markers),
                    sum(|o| o.removed),
                    sum(|o| o.tag_edits)
                ),
                format!(
                    "deliveries: {} done, {} lost before arriving (retried), {} applied with the reply lost (sent again); {} versions and markers identical on both sites at the end",
                    sum(|o| o.delivered),
                    sum(|o| o.lost),
                    sum(|o| o.resent),
                    sum(|o| o.versions)
                ),
            ],
        )
    } else if args.workload == "vectors" {
        let results = run_seeds(args.start, args.count, args.threads, |seed| {
            vectors::run(seed, &args.vectors)
        });
        let ok: Vec<&vectors::VectorsOutcome> = results
            .iter()
            .filter_map(|r| r.outcome.as_ref().ok())
            .collect();
        let sum = |f: fn(&vectors::VectorsOutcome) -> u64| ok.iter().map(|o| f(o)).sum::<u64>();
        (
            report(&results),
            vec![
                format!(
                    "writes: vectors put {}, deleted {}; index re-created {} times; clock gaps past the change log {}",
                    sum(|o| o.puts),
                    sum(|o| o.deletes),
                    sum(|o| o.recreated),
                    sum(|o| o.long_gaps)
                ),
                format!(
                    "queries: {} ({} on the other node than the last write), {} hits: all exactly the true nearest live vectors",
                    sum(|o| o.queries),
                    sum(|o| o.cross_node),
                    sum(|o| o.hits)
                ),
            ],
        )
    } else if args.workload == "search" {
        let results = run_seeds(args.start, args.count, args.threads, |seed| {
            search::run(seed, &args.search)
        });
        let ok: Vec<&search::SearchOutcome> = results
            .iter()
            .filter_map(|r| r.outcome.as_ref().ok())
            .collect();
        let sum = |f: fn(&search::SearchOutcome) -> u64| ok.iter().map(|o| f(o)).sum::<u64>();
        (
            report(&results),
            vec![
                format!(
                    "changes: versions {}, deletes {}, versions removed {}, policy attach/detach {}; index passes {}",
                    sum(|o| o.puts),
                    sum(|o| o.deletes),
                    sum(|o| o.removed),
                    sum(|o| o.policy_changes),
                    sum(|o| o.passes)
                ),
                format!(
                    "queries: {} ({} while the index lagged), {} candidates examined, {} hits checked: 0 deleted, stale or unauthorised",
                    sum(|o| o.queries),
                    sum(|o| o.lagging),
                    sum(|o| o.examined),
                    sum(|o| o.hits)
                ),
                format!(
                    "graph: {} requests, {} nodes and edges checked ({} LLM mentions): 0 hidden, stale or unlinked",
                    sum(|o| o.graph),
                    sum(|o| o.graph_items),
                    sum(|o| o.mentions)
                ),
            ],
        )
    } else if args.workload == "raft" {
        let results = run_seeds(args.start, args.count, args.threads, |seed| {
            raft::run(seed, &args.raft)
        });
        let ok: Vec<&raft::RaftOutcome> = results
            .iter()
            .filter_map(|r| r.outcome.as_ref().ok())
            .collect();
        let sum = |f: fn(&raft::RaftOutcome) -> u64| ok.iter().map(|o| f(o)).sum::<u64>();
        (
            report(&results),
            vec![
                format!(
                    "acknowledged: writes {}, reads {}, compare-and-sets {}; unknown outcome {} (history checked for linearizability)",
                    sum(|o| o.writes),
                    sum(|o| o.reads),
                    sum(|o| o.cas),
                    sum(|o| o.unknown)
                ),
                format!(
                    "leaders elected {}, highest term {}, membership changes {} (joint {}), snapshots installed {}",
                    sum(|o| o.elections),
                    ok.iter().map(|o| o.max_term).max().unwrap_or(0),
                    sum(|o| o.conf_changes),
                    sum(|o| o.joint_changes),
                    sum(|o| o.snapshots_installed)
                ),
                format!(
                    "faults: crashes {}, storage fail-stops {}, disks lost to detected corruption {}, partitions {}; messages delivered {}, dropped {}",
                    sum(|o| o.crashes),
                    sum(|o| o.storage_failures),
                    sum(|o| o.disks_lost),
                    sum(|o| o.partitions),
                    sum(|o| o.delivered),
                    sum(|o| o.dropped)
                ),
            ],
        )
    } else {
        let results = run_seeds(args.start, args.count, args.threads, |seed| {
            store::run(seed, &args.store)
        });
        let ok: Vec<&store::StoreOutcome> = results
            .iter()
            .filter_map(|r| r.outcome.as_ref().ok())
            .collect();
        let sum = |f: fn(&store::StoreOutcome) -> u64| ok.iter().map(|o| f(o)).sum::<u64>();
        (
            report(&results),
            vec![
                format!(
                    "puts acked {}, deletes acked {}, in-flight {}, reads checked {}, recoveries {}, orphans removed {}",
                    sum(|o| o.puts_acked),
                    sum(|o| o.deletes_acked),
                    sum(|o| o.in_flight),
                    sum(|o| o.reads_checked),
                    sum(|o| o.recoveries),
                    sum(|o| o.orphans_removed)
                ),
                format!(
                    "drives: killed {}, replaced {}; shards healed {}, metadata replicas rebuilt {}",
                    sum(|o| o.drives_killed),
                    sum(|o| o.drives_replaced),
                    sum(|o| o.shards_healed),
                    sum(|o| o.meta_rebuilt)
                ),
                format!(
                    "faults: power cycles {}, fsync EIO {}, sectors lost {}, namespace ops lost {}, bit flips {}; \
                     disk ops {}, interleaving steps {}",
                    sum(|o| o.disk.power_cycles),
                    sum(|o| o.disk.fsync_failures),
                    sum(|o| o.disk.sectors_lost),
                    sum(|o| o.disk.ns_ops_lost),
                    sum(|o| o.disk.bitflips),
                    sum(|o| o.disk.ops),
                    sum(|o| o.steps)
                ),
            ],
        )
    };
    let elapsed = t0.elapsed();

    println!(
        "{}: {} seeds from {} in {:.2?} on {} threads: {} passed, {} failed",
        args.workload,
        args.count,
        args.start,
        elapsed,
        args.threads,
        args.count as usize - failures.len(),
        failures.len()
    );
    for l in lines {
        println!("    {l}");
    }
    for (seed, msg) in failures.iter().take(10) {
        println!("FAIL seed {seed}: {msg}");
        println!(
            "     repro: cargo run -p fs-sim --release -- {} --seed {seed}{}",
            args.workload, args.flags
        );
    }
    if failures.len() > 10 {
        println!("... and {} more", failures.len() - 10);
    }

    let ok = if args.expect_failures {
        !failures.is_empty()
    } else {
        failures.is_empty()
    };
    if args.expect_failures {
        println!(
            "expect-failures: {}",
            if ok {
                "checker caught the injected bug"
            } else {
                "NO FAILURES FOUND: checker is blind to this bug"
            }
        );
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
