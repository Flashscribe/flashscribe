//! Memory and opening time of Raft replica stores on a real disk.
//!
//!   cargo run --release -p fs-meta --example replica_memory -- stores
//!       200 replica stores, each with FS_MEM_ENTRIES (64) entries of
//!       1.5 KiB after a 200 KB snapshot: RSS per store.
//!   cargo run --release -p fs-meta --example replica_memory -- open DIR
//!       opens a node's replica file in DIR (a node's `<drive>.cluster`
//!       directory) and attaches every replica: time and RSS.

use fs_core_io::real::StdDisk;
use fs_meta::cluster_engine::RedbEngine;
use fs_meta::raft_store::RaftStore;
use fs_raft::{Entry, Membership, Payload, Snapshot, SnapshotMeta, Storage};

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

fn stores() {
    let dir = std::env::temp_dir().join(format!("fs-rs-mem-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let disk = StdDisk::open(&dir).expect("disk");
    let initial = Snapshot {
        meta: SnapshotMeta {
            index: 5,
            term: 1,
            membership: Membership {
                voters: [1, 2, 3].into(),
                ..Membership::default()
            },
        },
        data: vec![7; 200_000],
    };
    let n: u64 = std::env::var("FS_MEM_ENTRIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    let before = rss_kib();
    let mut stores = Vec::new();
    for i in 0..200 {
        let mut st = RaftStore::open(&disk, &format!("r-{i}"), initial.clone()).expect("open");
        let entries: Vec<Entry> = (6..6 + n)
            .map(|ix| Entry {
                index: ix,
                term: 1,
                payload: Payload::Command(vec![1; 1500]),
            })
            .collect();
        st.append(&entries).expect("append");
        stores.push(st);
    }
    let after = rss_kib();
    println!(
        "200 stores: {} KiB, {} KiB each",
        after - before,
        (after - before) / 200
    );
    drop(stores);
    let _ = std::fs::remove_dir_all(&dir);
}

fn open(dir: &str) {
    let disk = StdDisk::open(dir).expect("disk");
    let (m0, t0) = (rss_kib(), std::time::Instant::now());
    let mut e = RedbEngine::open(disk).expect("open");
    let ranges = fs_cluster::Engine::ranges(&e);
    println!(
        "engine open: {:?}, {} replicas, +{} KiB",
        t0.elapsed(),
        ranges.len(),
        rss_kib() - m0
    );
    let m1 = rss_kib();
    let mut stores = Vec::new();
    for (r, rid) in ranges {
        stores
            .push(fs_cluster::Engine::open(&mut e, r, rid, Snapshot::default()).expect("replica"));
    }
    println!("replicas attached: +{} KiB", rss_kib() - m1);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["stores"] => stores(),
        ["open", dir] => open(dir),
        _ => eprintln!("usage: replica_memory stores | open DIR"),
    }
}
