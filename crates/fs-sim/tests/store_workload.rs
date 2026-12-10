//! The M1 object store under crashes, fsync errors, bit rot and concurrency.

use fs_sim::FaultConfig;
use fs_sim::runner::{default_threads, run_seeds};
use fs_sim::workloads::store::{self, StoreOptions};

fn seeds(default: u64) -> u64 {
    std::env::var("FS_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn failures(opts: &StoreOptions, count: u64) -> Vec<(u64, String)> {
    run_seeds(0, count, default_threads(), |seed| store::run(seed, opts))
        .into_iter()
        .filter_map(|r| r.outcome.err().map(|e| (r.seed, e)))
        .collect()
}

#[test]
fn store_is_durable_under_crashes_fsync_errors_and_races() {
    let f = failures(&StoreOptions::default(), seeds(400));
    assert!(f.is_empty(), "violations: {f:#?}");
}

#[test]
fn store_never_serves_bit_rot() {
    let f = failures(
        &StoreOptions {
            bitrot: true,
            ..StoreOptions::default()
        },
        seeds(300),
    );
    assert!(f.is_empty(), "violations: {f:#?}");
}

#[test]
fn crashes_during_recovery_are_survivable() {
    // Recovery itself must be crash-safe (redb 2.x was not; see fs-meta's Cargo.toml).
    let opts = StoreOptions {
        faults: Some(FaultConfig {
            fsync_fail: 0.0,
            sector_persist: 1.0,
            ns_persist: 1.0,
            bitrot: 0.0,
        }),
        ..StoreOptions::default()
    };
    let f = failures(&opts, seeds(300));
    assert!(f.is_empty(), "violations: {f:#?}");
}

#[test]
fn store_runs_are_deterministic() {
    let opts = StoreOptions::default();
    // Fixed seeds that make progress; any change to the ops the code issues
    // moves every trajectory, so one may need replacing (1423 did when
    // metadata store creation became atomic).
    for seed in [3, 15, 77, 1424] {
        let a = store::run(seed, &opts).expect("passes");
        let b = store::run(seed, &opts).expect("passes");
        assert_eq!(a, b, "seed {seed} is not reproducible");
        assert!(
            a.steps > 0 && a.puts_acked > 0,
            "workload did nothing: {a:?}"
        );
    }
}
