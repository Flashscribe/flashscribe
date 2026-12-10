//! End-to-end checks of the simulator itself.
//!
//! Seed counts are kept modest for `cargo test`; CI's `sim` job runs far more
//! via the `fs-sim` binary. Override with `FS_SIM_SEEDS`.

use fs_core_io::real::StdDisk;
use fs_sim::block_on;
use fs_sim::runner::{default_threads, run_seeds};
use fs_sim::subjects::logkv::{Bugs, LogKv};
use fs_sim::workloads::kv::{self, KvOptions};

fn seeds(default: u64) -> u64 {
    std::env::var("FS_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn failures(opts: &KvOptions, count: u64) -> Vec<(u64, String)> {
    run_seeds(0, count, default_threads(), |seed| kv::run(seed, opts))
        .into_iter()
        .filter_map(|r| r.outcome.err().map(|e| (r.seed, e)))
        .collect()
}

#[test]
fn correct_subject_survives_crashes_and_fsync_errors() {
    let f = failures(&KvOptions::default(), seeds(300));
    assert!(f.is_empty(), "violations: {f:#?}");
}

#[test]
fn bitrot_is_detected_never_served() {
    let f = failures(
        &KvOptions {
            bitrot: true,
            ..KvOptions::default()
        },
        seeds(300),
    );
    assert!(f.is_empty(), "violations: {f:#?}");
}

#[test]
fn runs_are_deterministic() {
    let opts = KvOptions::default();
    for seed in [0, 1, 42, 9_999] {
        let a = kv::run(seed, &opts).expect("seed passes");
        let b = kv::run(seed, &opts).expect("seed passes");
        assert_eq!(a, b, "seed {seed} is not reproducible");
    }
    let a = kv::run(1, &opts).expect("seed passes");
    let b = kv::run(2, &opts).expect("seed passes");
    assert_ne!(
        a.trace_hash, b.trace_hash,
        "different seeds should explore different histories"
    );
}

#[test]
fn faults_are_actually_injected() {
    let results = run_seeds(0, 200, default_threads(), |seed| {
        kv::run(seed, &KvOptions::default())
    });
    let (mut eio, mut lost, mut crashes) = (0, 0, 0);
    for r in results {
        let o = r.outcome.expect("passes");
        eio += o.disk.fsync_failures;
        lost += o.disk.sectors_lost;
        crashes += o.disk.scheduled_crashes;
    }
    assert!(
        eio > 0 && lost > 0 && crashes > 0,
        "eio={eio} lost={lost} crashes={crashes}"
    );
}

/// The simulator must catch every known durability bug. If one of these
/// starts passing, the checker has gone blind.
fn assert_caught(bug: &str, bitrot: bool) {
    let mut bugs = Bugs::default();
    bugs.enable(bug).expect("known bug");
    let f = failures(
        &KvOptions {
            bugs,
            bitrot,
            ..KvOptions::default()
        },
        300,
    );
    assert!(
        !f.is_empty(),
        "simulator failed to detect bug {bug:?} (bitrot={bitrot}) in 300 seeds"
    );
}

#[test]
fn catches_missing_fsync() {
    assert_caught("skip-fsync", false);
}

#[test]
fn catches_missing_directory_fsync() {
    assert_caught("skip-dir-sync", false);
}

#[test]
fn catches_missing_checksum_on_torn_writes() {
    assert_caught("no-checksum", false);
}

#[test]
fn catches_missing_checksum_on_bitrot() {
    assert_caught("no-checksum", true);
}

#[test]
fn catches_ignored_fsync_errors() {
    assert_caught("ignore-fsync-error", false);
}

#[test]
fn same_engine_runs_on_a_real_disk() {
    let dir = std::env::temp_dir().join(format!("fs-sim-stddisk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let disk = StdDisk::open(&dir).expect("temp dir");
    block_on(async {
        let mut kv = LogKv::open(&disk, Bugs::default()).await?;
        kv.put(b"bucket/key", b"hello").await?;
        kv.put(b"bucket/key", b"world").await?;
        drop(kv);
        let kv = LogKv::open(&disk, Bugs::default()).await?;
        assert_eq!(kv.get(b"bucket/key"), Some(&b"world"[..]));
        Ok::<_, std::io::Error>(())
    })
    .expect("real disk I/O");
    let _ = std::fs::remove_dir_all(&dir);
}
