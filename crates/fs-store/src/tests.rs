//! Unit tests over simulated drives (deterministic, no faults unless injected).

use std::sync::Arc;

use fs_core_io::{Disk, DiskFile, block_on};
use fs_sim::{FaultConfig, SimClock, SimDisk, SimRng};

use crate::*;

fn drives(n: u64) -> Vec<SimDisk> {
    (0..n)
        .map(|i| SimDisk::new(SimRng::new(100 + i), FaultConfig::CRASH_ONLY))
        .collect()
}

fn cfg() -> StoreConfig {
    StoreConfig {
        inline_max: 16,
        block_size: 64,
        parity: None,
        min_part_size: 100,
        topology: None,
        meta_drives: None,
    }
}

fn open(d: &[SimDisk]) -> ObjectStore<SimDisk> {
    block_on(ObjectStore::open(
        d.to_vec(),
        Arc::new(SimClock::new()),
        Arc::new(SimRng::new(7)),
        cfg(),
    ))
    .expect("open")
    .0
}

fn put(s: &ObjectStore<SimDisk>, key: &str, data: &[u8]) -> PutResult {
    let mut body = ChunkedBody(data.chunks(23).map(<[u8]>::to_vec).collect());
    block_on(s.put_object("bkt", key, &mut body, PutOptions::default())).expect("put")
}

fn get(s: &ObjectStore<SimDisk>, key: &str) -> Result<Vec<u8>> {
    block_on(async {
        let r = s.open_object("bkt", key).await?;
        let size = r.record.size;
        r.stream(0, size, 0).read_to_end().await
    })
}

fn range(s: &ObjectStore<SimDisk>, key: &str, a: u64, b: u64) -> Result<Vec<u8>> {
    block_on(async {
        s.open_object("bkt", key)
            .await?
            .stream(a, b, 0)
            .read_to_end()
            .await
    })
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + i / 13) as u8).collect()
}

fn shard_files(d: &SimDisk) -> Vec<String> {
    block_on(d.list())
        .expect("list")
        .into_iter()
        .filter(|f| f.starts_with("s-"))
        .collect()
}

#[test]
fn metadata_on_drives_other_than_the_first() {
    // Two pools of four; the metadata on pool 1's first three drives.
    let d = drives(8);
    let c = || StoreConfig {
        topology: Some(vec![vec![(0..4).collect()], vec![(4..8).collect()]]),
        meta_drives: Some(vec![4, 5, 6]),
        ..cfg()
    };
    let open = || {
        block_on(ObjectStore::open(
            d.clone(),
            Arc::new(SimClock::new()),
            Arc::new(SimRng::new(7)),
            c(),
        ))
        .expect("open")
        .0
    };
    let s = open();
    s.create_bucket("bkt").expect("bucket");
    put(&s, "k", &data(300));
    drop(s);
    for (i, disk) in d.iter().enumerate().take(4) {
        let names = block_on(disk.list()).expect("list");
        assert!(
            !names.iter().any(|n| n == META_FILE),
            "drive {i} has no metadata"
        );
    }
    for (i, disk) in d.iter().enumerate().take(7).skip(4) {
        let names = block_on(disk.list()).expect("list");
        assert!(
            names.iter().any(|n| n == META_FILE),
            "drive {i} has the metadata"
        );
    }
    assert_eq!(get(&open(), "k").expect("get"), data(300));
}

#[test]
fn roundtrip_across_set_sizes() {
    for n in [1, 2, 3, 4, 6] {
        let d = drives(n);
        let s = open(&d);
        s.create_bucket("bkt").expect("bucket");
        for (i, len) in [0usize, 5, 16, 17, 64, 65, 300, 1000]
            .into_iter()
            .enumerate()
        {
            let key = format!("k{i}");
            let v = data(len);
            let r = put(&s, &key, &v);
            assert_eq!(r.record.etag.len(), 32);
            assert_eq!(get(&s, &key).expect("get"), v, "n={n} len={len}");
            if len > 10 {
                assert_eq!(
                    range(&s, &key, 3, (len - 2) as u64).expect("range"),
                    v[3..len - 2],
                    "n={n} len={len}"
                );
            }
        }
    }
}

#[test]
fn survives_losing_parity_drives() {
    let d = drives(6); // 3 data + 3 parity
    let v = data(1000);
    {
        let s = open(&d);
        assert_eq!((s.layout().k, s.layout().m), (3, 3));
        s.create_bucket("bkt").expect("bucket");
        let r = put(&s, "big", &v);
        assert_eq!(r.shards_written, 6);
        put(&s, "small", b"tiny");
    }
    // Kill three drives, including two metadata replicas' drives? Only one of
    // them may hold metadata, or metadata quorum is lost: kill 0, 3, 4.
    for i in [0, 3, 4] {
        d[i].kill();
    }
    let s = open(&d);
    assert_eq!(get(&s, "big").expect("readable with 3 of 6 drives"), v);
    assert_eq!(get(&s, "small").expect("inline"), b"tiny");
    // Writes need k+1 = 4 shards: refused with only 3 drives.
    let mut body = ChunkedBody::whole(data(500));
    assert!(matches!(
        block_on(s.put_object("bkt", "x", &mut body, PutOptions::default())),
        Err(StoreError::InsufficientDrives { have: 3, need: 4 })
    ));
}

#[test]
fn bit_rot_is_detected_and_reconstructed() {
    let d = drives(4);
    let s = open(&d);
    s.create_bucket("bkt").expect("bucket");
    let v = data(500);
    let rec = put(&s, "k", &v).record;
    let Storage::Erasure(info) = &rec.storage else {
        panic!("expected erasure")
    };
    let name = info.parts[0].file_name();
    // Corrupt shard 0 (a data shard) inside its second block.
    let drive = usize::from(info.distribution[0]);
    block_on(async {
        let f = d[drive].open(&name).await?;
        let off = fs_ec::HEADER_LEN as u64 + 40 + 40;
        f.write_at(off, b"\xff\xff\xff").await
    })
    .expect("corrupt");
    let stream_degraded = block_on(async {
        let r = s.open_object("bkt", "k").await?;
        let mut st = r.stream(0, v.len() as u64, 0);
        let mut out = Vec::new();
        while let Some(c) = st.next().await? {
            out.extend(c);
        }
        Ok::<_, StoreError>((out, st.degraded()))
    })
    .expect("read");
    assert_eq!(stream_degraded.0, v, "content reconstructed from parity");
    assert!(stream_degraded.1, "read reports it needed parity");
    let report = block_on(s.heal(true)).expect("heal");
    assert_eq!(report.shards_rebuilt, 1, "{report:?}");
    let again = block_on(s.heal(true)).expect("heal again");
    assert_eq!(again.shards_rebuilt, 0, "heal is idempotent: {again:?}");
}

#[test]
fn replaced_drive_is_rebuilt_by_heal() {
    let mut d = drives(4); // 2+2
    let v = data(900);
    {
        let s = open(&d);
        s.create_bucket("bkt").expect("bucket");
        put(&s, "a", &v);
        put(&s, "b", &data(100));
    }
    // Drive 1 (also a metadata replica) is replaced by an empty one.
    d[1] = SimDisk::new(SimRng::new(999), FaultConfig::CRASH_ONLY);
    let (s, report) = block_on(ObjectStore::open(
        d.clone(),
        Arc::new(SimClock::new()),
        Arc::new(SimRng::new(7)),
        cfg(),
    ))
    .expect("open");
    assert_eq!(
        report.meta.rebuilt, 1,
        "metadata replica rebuilt on the new drive"
    );
    let healed = block_on(s.heal(false)).expect("heal");
    assert!(
        healed.shards_rebuilt >= 2 && healed.is_clean(),
        "{healed:?}"
    );
    assert!(!shard_files(&d[1]).is_empty());
    drop(s);
    // After healing, the set again tolerates losing two drives (0 and 3; 1 and 2 keep metadata).
    d[0].kill();
    d[3].kill();
    let s = open(&d);
    assert_eq!(get(&s, "a").expect("still readable"), v);
}

#[test]
fn overwrite_and_delete_remove_shards_everywhere() {
    let d = drives(3);
    let s = open(&d);
    s.create_bucket("bkt").expect("bucket");
    put(&s, "k", &data(200));
    put(&s, "k", &data(300));
    for x in &d {
        assert_eq!(
            shard_files(x).len(),
            1,
            "only the current version's shard remains"
        );
    }
    assert!(block_on(s.delete_object("bkt", "k")).expect("delete"));
    for x in &d {
        assert!(shard_files(x).is_empty());
    }
}

#[test]
fn orphans_from_interrupted_writes_are_removed() {
    let d = drives(3);
    {
        let s = open(&d);
        s.create_bucket("bkt").expect("bucket");
        // Simulate a crash mid-write: shard files exist, no metadata.
        block_on(async {
            for x in &d {
                x.create("s-00000000000000000000000000000001").await?;
                x.sync_dir().await?;
            }
            Ok::<_, std::io::Error>(())
        })
        .expect("orphans");
    }
    let (_s, report) = block_on(ObjectStore::open(
        d.clone(),
        Arc::new(SimClock::new()),
        Arc::new(SimRng::new(7)),
        cfg(),
    ))
    .expect("open");
    assert_eq!(report.orphans_removed, 3);
}

#[test]
fn multipart_upload() {
    let d = drives(4);
    let s = open(&d);
    s.create_bucket("bkt").expect("bucket");
    let id = s
        .create_multipart(
            "bkt",
            "mp",
            PutOptions {
                content_type: Some("text/x".into()),
                ..PutOptions::default()
            },
        )
        .expect("create");
    let p1 = data(150);
    let p2: Vec<u8> = data(120).iter().map(|b| b ^ 0x55).collect();
    let p3 = b"tail".to_vec();
    let up = |n, v: &[u8]| {
        block_on(s.upload_part(
            "bkt",
            "mp",
            &id,
            n,
            &mut ChunkedBody::whole(v.to_vec()),
            None,
        ))
        .expect("part")
    };
    let e1 = up(1, &p1);
    let _stale = up(2, &data(130)); // replaced below
    let e2 = up(2, &p2);
    let e3 = up(3, &p3);
    assert_eq!(s.list_parts("bkt", "mp", &id).expect("list").parts.len(), 3);
    // Validation.
    let bad_order = [(2, e2.etag.clone()), (1, e1.etag.clone())];
    assert!(matches!(
        block_on(s.complete_multipart("bkt", "mp", &id, &bad_order, PutCondition::Always, vec![])),
        Err(StoreError::InvalidPartOrder)
    ));
    let bad_etag = [(1, "nope".to_string())];
    assert!(matches!(
        block_on(s.complete_multipart("bkt", "mp", &id, &bad_etag, PutCondition::Always, vec![])),
        Err(StoreError::InvalidPart(1))
    ));
    let small_first = [(3, e3.etag.clone()), (4, "x".into())];
    assert!(
        block_on(s.complete_multipart(
            "bkt",
            "mp",
            &id,
            &small_first,
            PutCondition::Always,
            vec![]
        ))
        .is_err()
    );
    // Complete with all three.
    let list = [
        (1, format!("\"{}\"", e1.etag)),
        (2, e2.etag.clone()),
        (3, e3.etag.clone()),
    ];
    let rec = block_on(s.complete_multipart("bkt", "mp", &id, &list, PutCondition::Always, vec![]))
        .expect("complete");
    assert!(rec.etag.ends_with("-3"), "{}", rec.etag);
    let whole: Vec<u8> = [p1.clone(), p2.clone(), p3.clone()].concat();
    assert_eq!(get(&s, "mp").expect("get"), whole);
    assert_eq!(
        range(&s, "mp", 140, 160).expect("across parts"),
        whole[140..160]
    );
    assert_eq!(
        s.head_object("bkt", "mp").expect("head").content_type,
        "text/x"
    );
    assert!(matches!(
        s.list_parts("bkt", "mp", &id),
        Err(StoreError::NoSuchUpload)
    ));
    // Every drive holds exactly the three used parts (the replaced part 2 is gone).
    for x in &d {
        assert_eq!(shard_files(x).len(), 3);
    }
    // Abort removes everything.
    let id2 = s
        .create_multipart("bkt", "mp2", PutOptions::default())
        .expect("create");
    block_on(s.upload_part(
        "bkt",
        "mp2",
        &id2,
        1,
        &mut ChunkedBody::whole(data(200)),
        None,
    ))
    .expect("part");
    block_on(s.abort_multipart("bkt", "mp2", &id2)).expect("abort");
    for x in &d {
        assert_eq!(shard_files(x).len(), 3);
    }
    assert!(
        matches!(
            block_on(s.delete_bucket("bkt")),
            Err(StoreError::BucketNotEmpty)
        ),
        "objects block deletion"
    );
    // Only pending uploads: deletion aborts them and removes their parts.
    s.create_bucket("bkt2").expect("bucket");
    let id3 = s
        .create_multipart("bkt2", "x", PutOptions::default())
        .expect("create");
    block_on(s.upload_part(
        "bkt2",
        "x",
        &id3,
        1,
        &mut ChunkedBody::whole(data(200)),
        None,
    ))
    .expect("part");
    block_on(s.delete_bucket("bkt2")).expect("pending uploads do not block deletion");
    for x in &d {
        assert_eq!(shard_files(x).len(), 3, "the aborted upload's part is gone");
    }
}

#[test]
fn bucket_names() {
    for good in ["abc", "my-bucket.v2", "a1b", &"a".repeat(63)] {
        assert!(valid_bucket_name(good), "{good}");
    }
    for bad in [
        "ab",
        "Abc",
        "a_b",
        "-ab",
        "ab-",
        "a..b",
        "a.-b",
        "192.168.1.1",
        "xn--abc",
        &"a".repeat(64),
    ] {
        assert!(!valid_bucket_name(bad), "{bad}");
    }
}

#[test]
fn pools_place_by_set_and_drain_moves_everything() {
    let d = drives(8);
    let topo = vec![vec![vec![0, 1], vec![2, 3]], vec![vec![4, 5], vec![6, 7]]];
    let s = block_on(ObjectStore::open(
        d.clone(),
        Arc::new(SimClock::new()),
        Arc::new(SimRng::new(7)),
        StoreConfig {
            topology: Some(topo),
            ..cfg()
        },
    ))
    .expect("open")
    .0;
    assert_eq!(s.sets().len(), 4);
    s.create_bucket("bkt").expect("bucket");
    let mut sets_used = std::collections::BTreeSet::new();
    for i in 0..60 {
        let r = put(&s, &format!("k{i}"), &data(100 + i));
        let Storage::Erasure(info) = &r.record.storage else {
            panic!("erasure-coded")
        };
        let mut dist: Vec<u16> = info.distribution.clone();
        dist.sort_unstable();
        sets_used.insert(dist);
    }
    assert_eq!(sets_used.len(), 4, "every set takes objects: {sets_used:?}");
    // A multipart object too.
    let id = s
        .create_multipart("bkt", "mp", PutOptions::default())
        .expect("create");
    let mut etags = Vec::new();
    for n in 1..=3u32 {
        let mut b = ChunkedBody::whole(data(150 + n as usize));
        let p = block_on(s.upload_part("bkt", "mp", &id, n, &mut b, None)).expect("part");
        etags.push((n, p.etag));
    }
    let mp =
        block_on(s.complete_multipart("bkt", "mp", &id, &etags, PutCondition::Always, Vec::new()))
            .expect("complete");
    let before: Vec<(String, String)> = (0..60)
        .map(|i| format!("k{i}"))
        .chain(["mp".to_string()])
        .map(|k| {
            let r = s.head_object("bkt", &k).expect("head");
            (k, r.etag)
        })
        .collect();

    s.set_pool_state(0, PoolState::Draining).expect("drain");
    for i in 0..20 {
        let r = put(&s, &format!("new{i}"), &data(90));
        assert_eq!(
            s.pool_of(&r.record),
            Some(1),
            "no new data in a draining pool"
        );
    }
    let report = block_on(s.drain_pass()).expect("pass");
    assert!(report.moved > 0 && report.remaining == 0, "{report:?}");
    assert_eq!(s.pools()[0].state, PoolState::Retired);
    for (k, etag) in &before {
        let r = s.head_object("bkt", k).expect("head");
        assert_eq!(&r.etag, etag, "{k}");
        assert_eq!(s.pool_of(&r), Some(1), "{k} moved");
    }
    for i in 0..60 {
        assert_eq!(get(&s, &format!("k{i}")).expect("get"), data(100 + i));
    }
    let mut want = Vec::new();
    for n in 1..=3 {
        want.extend(data(150 + n));
    }
    assert_eq!(get(&s, "mp").expect("get mp"), want);
    assert_eq!(s.head_object("bkt", "mp").expect("head").etag, mp.etag);
    // Pool 0's drives hold no shard files any more.
    for drive in &d[..4] {
        let files = block_on(drive.list()).expect("list");
        assert!(
            files.iter().all(|f| !f.starts_with("s-")),
            "left on a retired pool: {files:?}"
        );
    }
    // The state survives a restart.
    drop(s);
    let s = block_on(ObjectStore::open(
        d,
        Arc::new(SimClock::new()),
        Arc::new(SimRng::new(8)),
        StoreConfig {
            topology: Some(vec![
                vec![vec![0, 1], vec![2, 3]],
                vec![vec![4, 5], vec![6, 7]],
            ]),
            ..cfg()
        },
    ))
    .expect("reopen")
    .0;
    assert_eq!(s.pools()[0].state, PoolState::Retired);
    assert_eq!(get(&s, "k7").expect("get"), data(107));
}

#[test]
fn set_sizes_like_minio() {
    use crate::pools::{plan_pool, set_size};
    assert_eq!(set_size(16, 4), 16);
    assert_eq!(set_size(32, 4), 16);
    assert_eq!(set_size(24, 4), 12);
    assert_eq!(set_size(12, 3), 12);
    assert_eq!(set_size(3, 3), 3);
    assert_eq!(set_size(10, 1), 10);
    // 4 nodes x 8 drives: 2 sets of 16, 4 drives of every node in each.
    let nodes: Vec<u64> = (0..32).map(|i| (i / 8) as u64).collect();
    let sets = plan_pool(0, &nodes);
    assert_eq!(sets.len(), 2);
    for set in &sets {
        for n in 0..4u64 {
            assert_eq!(set.iter().filter(|&&d| nodes[d] == n).count(), 4);
        }
    }
}

#[test]
fn rebalance_moves_from_the_fullest_pool() {
    let d = drives(8);
    let topo = vec![vec![vec![0, 1, 2, 3]], vec![vec![4, 5, 6, 7]]];
    let s = block_on(ObjectStore::open(
        d,
        Arc::new(SimClock::new()),
        Arc::new(SimRng::new(7)),
        StoreConfig {
            topology: Some(topo),
            ..cfg()
        },
    ))
    .expect("open")
    .0;
    s.create_bucket("bkt").expect("bucket");
    // Everything lands in pool 0 while pool 1 is being emptied.
    s.set_pool_state(1, PoolState::Draining).expect("drain");
    for i in 0..30 {
        put(&s, &format!("k{i}"), &data(200));
    }
    s.set_pool_state(1, PoolState::Active).expect("activate");
    // Raw bytes: pool 0 has 2000 of 10000 free, pool 1 6000. Even at 4000
    // each: 2000 raw bytes, 1000 object bytes (2+2 sets), five objects.
    s.set_capacity(0, 2000, 10000);
    s.set_capacity(1, 6000, 10000);
    // Nothing to do within tolerance.
    let none = block_on(s.rebalance_pass(0.9, u64::MAX)).expect("pass");
    assert_eq!(none.moved, 0);
    // A budget below the even point: three objects.
    let r = block_on(s.rebalance_pass(0.1, 600)).expect("pass");
    assert_eq!(r.moved, 3, "{r:?}");
    // Any budget: no further than the even point (the capacities are
    // fixed here, so five again), not everything across.
    let r = block_on(s.rebalance_pass(0.1, u64::MAX)).expect("pass");
    assert_eq!(r.moved, 5, "{r:?}");
    let in_pool1 = (0..30)
        .filter(|i| s.pool_of(&s.head_object("bkt", &format!("k{i}")).expect("head")) == Some(1))
        .count();
    assert_eq!(in_pool1, 8);
    for i in 0..30 {
        assert_eq!(get(&s, &format!("k{i}")).expect("get"), data(200));
    }
}

#[test]
fn pools_are_added_to_a_running_store() {
    use fs_meta::kvmeta::{KvMeta, MemKv, wall_vseq};
    let d = drives(8);
    let clock = Arc::new(SimClock::new());
    let meta = Arc::new(KvMeta::new(MemKv::default(), wall_vseq(clock.clone())));
    let s = block_on(ObjectStore::open_with_meta(
        d[..4].to_vec(),
        meta,
        clock,
        Arc::new(SimRng::new(3)),
        StoreConfig {
            topology: Some(vec![vec![vec![0, 1, 2, 3]]]),
            ..cfg()
        },
    ))
    .expect("open")
    .0;
    s.create_bucket("bkt").expect("bucket");
    put(&s, "old", &data(5000));
    let grown = vec![vec![vec![0, 1, 2, 3]], vec![vec![4, 5, 6, 7]]];
    // A layout that changes an existing pool is refused.
    let changed = vec![vec![vec![0, 1, 2, 4]], vec![vec![3, 5, 6, 7]]];
    assert!(block_on(s.add_pools(d.clone(), &changed)).is_err());
    assert_eq!(block_on(s.add_pools(d.clone(), &grown)).expect("add"), 1);
    assert_eq!(s.pools().len(), 2);
    assert_eq!(s.drive_count(), 8);
    // Again: nothing to add.
    assert_eq!(block_on(s.add_pools(d.clone(), &grown)).expect("again"), 0);
    // Everything new goes to pool 1 while pool 0 drains; the old object
    // reads as before.
    s.set_pool_state(0, PoolState::Draining).expect("drain");
    put(&s, "new", &data(5000));
    let rec = s.head_object("bkt", "new").expect("head");
    assert_eq!(s.pool_of(&rec), Some(1));
    assert_eq!(get(&s, "old").expect("old"), data(5000));
    assert_eq!(get(&s, "new").expect("new"), data(5000));
    // And the drain moves the old one across.
    block_on(s.drain_pass()).expect("drain pass");
    let rec = s.head_object("bkt", "old").expect("head");
    assert_eq!(s.pool_of(&rec), Some(1));
    assert_eq!(get(&s, "old").expect("old"), data(5000));
}

/// A remote tier in memory.
#[derive(Default)]
struct MemTier(std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>);

struct MemRead(Vec<u8>);

impl TierRead for MemRead {
    fn read(&self, start: u64, end: u64) -> ReadFuture {
        let r = self.0[start as usize..(end as usize).min(self.0.len())].to_vec();
        Box::pin(async move { Ok(r) })
    }
}

impl TierBackend for MemTier {
    fn open(&self, tier: &str, key: &str, _size: u64) -> io::Result<Arc<dyn TierRead>> {
        let m = self.0.lock().expect("lock");
        let d = m
            .get(&format!("{tier}/{key}"))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such remote object"))?;
        Ok(Arc::new(MemRead(d)))
    }
}

#[test]
fn transitioned_versions_read_through_the_tier_restore_and_expire() {
    let d = drives(4);
    let s = open(&d);
    s.create_bucket("bkt").expect("bucket");
    s.set_versioning("bkt", Versioning::Enabled)
        .expect("versioning");
    let tier = Arc::new(MemTier::default());
    s.set_tier_backend(tier.clone());
    let content = data(1000);
    let v1 = put(&s, "k", &content).record;
    let shards_before = shard_files(&d[0]).len();
    assert!(shards_before > 0);

    // A stale ETag is refused.
    assert!(matches!(
        block_on(s.transition_version("bkt", "k", &v1.version_id, "nope", "COLD", "r/1")),
        Err(StoreError::PreconditionFailed)
    ));
    tier.0
        .lock()
        .expect("lock")
        .insert("COLD/r/1".into(), content.clone());
    let t = block_on(s.transition_version("bkt", "k", &v1.version_id, &v1.etag, "COLD", "r/1"))
        .expect("transition");
    assert!(t.content_remote());
    assert_eq!(t.parts().len(), 1, "the part layout is kept");
    assert_eq!(
        shard_files(&d[0]).len(),
        shards_before - 1,
        "local data freed"
    );
    assert_eq!(get(&s, "k").expect("read"), content);
    assert_eq!(range(&s, "k", 100, 300).expect("range"), content[100..300]);
    // A second transition is refused.
    assert!(
        block_on(s.transition_version("bkt", "k", &v1.version_id, &v1.etag, "COLD", "r/2"))
            .is_err()
    );

    // A wrong copy on the tier fails the full read's CRC.
    tier.0.lock().expect("lock").insert(
        "COLD/r/1".into(),
        data(1000).iter().map(|b| b ^ 1).collect(),
    );
    assert!(matches!(get(&s, "k"), Err(StoreError::Corrupt(_))));
    tier.0
        .lock()
        .expect("lock")
        .insert("COLD/r/1".into(), content.clone());

    // Restore: a local copy until t=…; reads no longer need the tier.
    let mut body = ChunkedBody(content.chunks(100).map(<[u8]>::to_vec).collect());
    let r =
        block_on(s.restore_version("bkt", "k", &v1.version_id, &mut body, 5_000)).expect("restore");
    assert!(!r.content_remote());
    tier.0.lock().expect("lock").clear();
    assert_eq!(get(&s, "k").expect("restored read"), content);
    // Not yet due; then due.
    assert!(!block_on(s.expire_restored("bkt", "k", &v1.version_id, 4_999)).expect("expire"));
    assert!(block_on(s.expire_restored("bkt", "k", &v1.version_id, 5_000)).expect("expire"));
    assert!(get(&s, "k").is_err(), "remote again, and the tier lost it");

    // Removing the version queues its remote copy.
    block_on(s.delete_version("bkt", "k", Some(&v1.version_id), false)).expect("delete");
    let pending = s.tier_gc_pending(None, 10).expect("pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (pending[0].1.as_str(), pending[0].2.as_str()),
        ("COLD", "r/1")
    );
    s.tier_gc_done(&pending[0].0).expect("done");
    assert!(s.tier_gc_pending(None, 10).expect("pending").is_empty());
    // A transitioned record decodes after a reopen.
    let v2 = put(&s, "k2", &content).record;
    tier.0
        .lock()
        .expect("lock")
        .insert("COLD/r/3".into(), content.clone());
    block_on(s.transition_version("bkt", "k2", &v2.version_id, &v2.etag, "COLD", "r/3"))
        .expect("transition");
    drop(s);
    let s = open(&d);
    s.set_tier_backend(tier);
    assert_eq!(get(&s, "k2").expect("after reopen"), content);
}
