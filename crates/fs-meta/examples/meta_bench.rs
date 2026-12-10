//! Metadata write throughput: `cargo run --release -p fs-meta --example meta_bench -- DIR [THREADS] [OPS]`.
//!
//! Three replicas on real disks under DIR; THREADS writers each insert OPS
//! object records. Prints acknowledged writes per second.

use std::sync::Arc;
use std::time::Instant;

use fs_core_io::real::StdDisk;
use fs_meta::{BucketRecord, ObjectRecord, PutCondition, ReplicatedMeta};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = args.get(1).expect("DIR");
    let threads: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(16);
    let ops: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(500);
    let disks: Vec<StdDisk> = (0..3)
        .map(|i| StdDisk::open(format!("{dir}/d{i}")).expect("disk"))
        .collect();
    let (meta, _) = ReplicatedMeta::open(disks, "meta").expect("open");
    let meta = Arc::new(meta);
    let _ = meta.create_bucket("b", &BucketRecord::default());
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads {
            let meta = meta.clone();
            s.spawn(move || {
                for i in 0..ops {
                    let rec = ObjectRecord {
                        size: i as u64,
                        etag: format!("{t}-{i}"),
                        ..ObjectRecord::default()
                    };
                    meta.put_object_if("b", &format!("k{t}/{i}"), &rec, &PutCondition::Always)
                        .expect("put");
                }
            });
        }
    });
    let n = threads * ops;
    let secs = t0.elapsed().as_secs_f64();
    println!(
        "{n} writes by {threads} threads in {secs:.2}s: {:.0}/s",
        n as f64 / secs
    );
}
