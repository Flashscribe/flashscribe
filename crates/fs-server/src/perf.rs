//! Node performance tooling behind the admin API (`server/...` node
//! operations): the drive speedtest (`fsc admin speedtest drive`) and CPU
//! profiles (`fsc admin profile`).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Value, json};

/// Largest file a drive speedtest writes per drive.
pub const MAX_DRIVE_BYTES: u64 = 16 << 30;
/// Largest block.
pub const MAX_BLOCK: u64 = 64 << 20;

/// What a drive speedtest does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriveParams {
    /// Bytes written to and read from each drive.
    pub size: u64,
    /// Bytes per write and read call.
    pub block: u64,
    /// One drive at a time (otherwise all at once).
    pub serial: bool,
}

impl DriveParams {
    /// Reads `size`, `block` and `serial` from the request.
    pub fn from_args(args: &Value) -> Result<Self, String> {
        let num = |k: &str, def: u64| -> Result<u64, String> {
            match &args[k] {
                Value::Null => Ok(def),
                Value::Number(n) => n
                    .as_u64()
                    .ok_or_else(|| format!("{k} must be a whole number")),
                Value::String(s) => s
                    .trim()
                    .parse()
                    .map_err(|_| format!("{k} must be a whole number, not {s:?}")),
                _ => Err(format!("{k} must be a whole number")),
            }
        };
        let size = num("size", 1 << 30)?;
        let block = num("block", 4 << 20)?;
        if size == 0 || size > MAX_DRIVE_BYTES {
            return Err(format!(
                "size must be between 1 byte and {MAX_DRIVE_BYTES} bytes"
            ));
        }
        if block == 0 || block > MAX_BLOCK {
            return Err(format!(
                "block must be between 1 byte and {MAX_BLOCK} bytes"
            ));
        }
        let serial = match &args["serial"] {
            Value::Bool(b) => *b,
            Value::String(s) => matches!(s.as_str(), "true" | "1" | "on" | "yes"),
            _ => false,
        };
        Ok(Self {
            size,
            block,
            serial,
        })
    }
}

/// Free bytes on the filesystem holding `p`.
fn free_bytes(p: &Path) -> Option<u64> {
    let st = rustix::fs::statvfs(p).ok()?;
    Some(st.f_bavail.saturating_mul(st.f_frsize))
}

/// Asks the kernel to drop `f`'s cached pages (they are clean after a
/// sync), so the read that follows comes from the drive. Whether it could.
fn drop_cache(f: &std::fs::File) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    {
        rustix::fs::fadvise(f, 0, None, rustix::fs::Advice::DontNeed).is_ok()
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        rustix::fs::fcntl_nocache(f, true).is_ok()
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = f;
        false
    }
}

/// Writes `size` bytes to a temporary file on `drive`, syncs it, drops it
/// from the page cache and reads it back. The file is removed afterwards.
fn one_drive(drive: &Path, p: DriveParams, tag: u64) -> Value {
    let path = drive.join(format!(".flashscribe-speedtest-{tag:016x}"));
    let result = (|| -> Result<Value, String> {
        if let Some(free) = free_bytes(drive)
            && free < p.size.saturating_mul(2)
        {
            return Err(format!(
                "only {free} bytes free; the test needs twice its size ({} bytes)",
                p.size
            ));
        }
        let mut block = vec![0u8; p.block as usize];
        let mut x = tag | 1;
        for b in &mut block {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        let t0 = Instant::now();
        let mut left = p.size;
        while left > 0 {
            let n = left.min(p.block) as usize;
            f.write_all(&block[..n])
                .map_err(|e| format!("write: {e}"))?;
            left -= n as u64;
        }
        f.sync_data().map_err(|e| format!("sync: {e}"))?;
        let write_secs = t0.elapsed().as_secs_f64();
        drop(f);

        let mut f = std::fs::File::open(&path).map_err(|e| format!("open: {e}"))?;
        let uncached = drop_cache(&f);
        let t0 = Instant::now();
        let mut read = 0u64;
        loop {
            let n = f.read(&mut block).map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                break;
            }
            read += n as u64;
        }
        let read_secs = t0.elapsed().as_secs_f64();
        if read != p.size {
            return Err(format!("read back {read} of {} bytes", p.size));
        }
        let rate = |s: f64| if s > 0.0 { p.size as f64 / s } else { 0.0 };
        Ok(json!({
            "writeBytesPerSec": rate(write_secs),
            "readBytesPerSec": rate(read_secs),
            "writeSeconds": write_secs,
            "readSeconds": read_secs,
            "readFromDrive": uncached,
        }))
    })();
    let _ = std::fs::remove_file(&path);
    let mut v = result.unwrap_or_else(|e| json!({ "error": e }));
    v["path"] = json!(drive.display().to_string());
    v
}

/// Runs the drive speedtest on `drives` (all at once, or one by one).
pub fn drive_speedtest(drives: &[PathBuf], p: DriveParams, tag: u64) -> Value {
    let results: Vec<Value> = if p.serial {
        drives
            .iter()
            .enumerate()
            .map(|(i, d)| one_drive(d, p, tag ^ i as u64))
            .collect()
    } else {
        std::thread::scope(|s| {
            let handles: Vec<_> = drives
                .iter()
                .enumerate()
                .map(|(i, d)| s.spawn(move || one_drive(d, p, tag ^ i as u64)))
                .collect();
            handles
                .into_iter()
                .zip(drives)
                .map(|(h, d)| {
                    h.join().unwrap_or_else(|_| {
                        json!({"path": d.display().to_string(), "error": "the test thread panicked"})
                    })
                })
                .collect()
        })
    };
    json!({
        "size": p.size,
        "block": p.block,
        "serial": p.serial,
        "drives": results,
    })
}

// ---- CPU profiles -------------------------------------------------------

/// The longest profile.
pub const MAX_PROFILE_SECS: f64 = 300.0;

/// What a profile does.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProfileParams {
    /// How long to sample.
    pub seconds: f64,
    /// Samples per second.
    pub frequency: i32,
}

impl ProfileParams {
    /// Reads `seconds` and `frequency` from the request.
    pub fn from_args(args: &Value) -> Result<Self, String> {
        let num = |k: &str, def: f64| -> Result<f64, String> {
            match &args[k] {
                Value::Null => Ok(def),
                Value::Number(n) => n.as_f64().ok_or_else(|| format!("{k} must be a number")),
                Value::String(s) => s
                    .trim()
                    .parse()
                    .map_err(|_| format!("{k} must be a number, not {s:?}")),
                _ => Err(format!("{k} must be a number")),
            }
        };
        let seconds = num("seconds", 10.0)?;
        let frequency = num("frequency", 99.0)?;
        if !(seconds > 0.0 && seconds <= MAX_PROFILE_SECS) {
            return Err(format!(
                "seconds must be more than 0 and at most {MAX_PROFILE_SECS}"
            ));
        }
        if !(1.0..=1000.0).contains(&frequency) || frequency.fract() != 0.0 {
            return Err("frequency must be a whole number of samples per second, 1 to 1000".into());
        }
        Ok(Self {
            seconds,
            frequency: frequency as i32,
        })
    }
}

/// One frame: function, file and line (inlined calls give several per
/// address, innermost first).
type Frame = (String, String, i64);

/// A sampled stack (leaf first), its thread and how often it was seen.
#[derive(Debug, Clone, PartialEq)]
pub struct Stack {
    /// Thread name.
    pub thread: String,
    /// Addresses, leaf first; each the frames at that address.
    pub frames: Vec<Vec<Frame>>,
    /// Samples.
    pub count: i64,
}

/// Profiles this process's CPU for `p.seconds`. Only one profile runs at a
/// time.
pub async fn cpu_profile(p: ProfileParams) -> Result<Vec<Stack>, String> {
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(p.frequency)
        // Unwinding inside these while a signal interrupts them can deadlock.
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .map_err(|e| format!("cannot start the profiler (is another profile running?): {e}"))?;
    tokio::time::sleep(std::time::Duration::from_secs_f64(p.seconds)).await;
    let report = guard
        .report()
        .build()
        .map_err(|e| format!("cannot build the profile: {e}"))?;
    drop(guard);
    Ok(report
        .data
        .iter()
        .map(|(frames, count)| Stack {
            thread: frames.thread_name.clone(),
            frames: frames
                .frames
                .iter()
                .map(|syms| {
                    syms.iter()
                        .map(|s| {
                            (
                                s.name(),
                                s.filename
                                    .as_ref()
                                    .map(|f| f.display().to_string())
                                    .unwrap_or_default(),
                                i64::from(s.lineno.unwrap_or(0)),
                            )
                        })
                        .collect()
                })
                .collect(),
            count: *count as i64,
        })
        .collect())
}

/// Protocol Buffers encoding, just what the pprof format needs.
#[derive(Default)]
struct Pb(Vec<u8>);

impl Pb {
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }

    /// A varint field (omitted when zero, as proto3 does).
    fn uint(&mut self, field: u32, v: u64) -> &mut Self {
        if v != 0 {
            self.varint(u64::from(field) << 3);
            self.varint(v);
        }
        self
    }

    fn int(&mut self, field: u32, v: i64) -> &mut Self {
        self.uint(field, v as u64)
    }

    /// A length-delimited field.
    fn bytes(&mut self, field: u32, b: &[u8]) -> &mut Self {
        self.varint((u64::from(field) << 3) | 2);
        self.varint(b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }

    /// A packed repeated varint field.
    fn packed(&mut self, field: u32, vs: impl IntoIterator<Item = u64>) -> &mut Self {
        let mut inner = Pb::default();
        for v in vs {
            inner.varint(v);
        }
        if !inner.0.is_empty() {
            self.bytes(field, &inner.0);
        }
        self
    }
}

/// Interned strings (index 0 is the empty string).
#[derive(Default)]
struct Strings {
    list: Vec<String>,
    index: std::collections::HashMap<String, i64>,
}

impl Strings {
    fn id(&mut self, s: &str) -> i64 {
        if self.list.is_empty() {
            self.list.push(String::new());
            self.index.insert(String::new(), 0);
        }
        if let Some(i) = self.index.get(s) {
            return *i;
        }
        let i = self.list.len() as i64;
        self.list.push(s.to_string());
        self.index.insert(s.to_string(), i);
        i
    }
}

/// Encodes stacks in the pprof format (`perftools.profiles.Profile`,
/// gzipped), as `go tool pprof` and other tools read it. Each sample
/// counts its samples and the CPU time they stand for.
pub fn encode_pprof(
    stacks: &[Stack],
    frequency: i32,
    start_unix_nanos: i64,
    duration_nanos: i64,
) -> Vec<u8> {
    let period = 1_000_000_000 / i64::from(frequency.max(1));
    let mut strings = Strings::default();
    strings.id("");
    let mut functions: std::collections::HashMap<(String, String), u64> =
        std::collections::HashMap::new();
    let mut function_list: Vec<(u64, i64, i64)> = Vec::new();
    let mut locations: std::collections::HashMap<Vec<Frame>, u64> =
        std::collections::HashMap::new();
    let mut location_list: Vec<(u64, Vec<(u64, i64)>)> = Vec::new();
    let mut out = Pb::default();

    let value_type = |strings: &mut Strings, t: &str, u: &str| {
        let mut v = Pb::default();
        v.int(1, strings.id(t)).int(2, strings.id(u));
        v.0
    };
    let samples_t = value_type(&mut strings, "samples", "count");
    let cpu_t = value_type(&mut strings, "cpu", "nanoseconds");
    out.bytes(1, &samples_t).bytes(1, &cpu_t);

    let thread_key = strings.id("thread");
    for st in stacks {
        let mut ids = Vec::with_capacity(st.frames.len());
        for frame in &st.frames {
            let next = location_list.len() as u64 + 1;
            let id = *locations.entry(frame.clone()).or_insert_with(|| {
                let lines = frame
                    .iter()
                    .map(|(name, file, line)| {
                        let next_fn = function_list.len() as u64 + 1;
                        let f = *functions
                            .entry((name.clone(), file.clone()))
                            .or_insert_with(|| {
                                function_list.push((next_fn, strings.id(name), strings.id(file)));
                                next_fn
                            });
                        (f, *line)
                    })
                    .collect();
                location_list.push((next, lines));
                next
            });
            ids.push(id);
        }
        let mut label = Pb::default();
        label.int(1, thread_key).int(2, strings.id(&st.thread));
        let mut sample = Pb::default();
        sample
            .packed(1, ids)
            .packed(2, [st.count as u64, (st.count * period) as u64])
            .bytes(3, &label.0);
        out.bytes(2, &sample.0);
    }
    for (id, lines) in &location_list {
        let mut loc = Pb::default();
        loc.uint(1, *id);
        for (f, line) in lines {
            let mut l = Pb::default();
            l.uint(1, *f).int(2, *line);
            loc.bytes(4, &l.0);
        }
        out.bytes(4, &loc.0);
    }
    for (id, name, file) in &function_list {
        let mut f = Pb::default();
        f.uint(1, *id).int(2, *name).int(3, *name).int(4, *file);
        out.bytes(5, &f.0);
    }
    for s in &strings.list {
        out.bytes(6, s.as_bytes());
    }
    out.int(9, start_unix_nanos).int(10, duration_nanos);
    out.bytes(11, &cpu_t);
    out.int(12, period);

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = gz.write_all(&out.0);
    gz.finish().unwrap_or_default()
}

/// The functions using the most CPU: (function, self samples, samples
/// with it anywhere on the stack), most self samples first.
pub fn top_functions(stacks: &[Stack], n: usize) -> Vec<(String, i64, i64)> {
    let mut own: std::collections::HashMap<&str, i64> = std::collections::HashMap::new();
    let mut total: std::collections::HashMap<&str, i64> = std::collections::HashMap::new();
    for st in stacks {
        if let Some((name, ..)) = st.frames.first().and_then(|f| f.first()) {
            *own.entry(name).or_default() += st.count;
        }
        let mut seen = std::collections::HashSet::new();
        for (name, ..) in st.frames.iter().flatten() {
            if seen.insert(name.as_str()) {
                *total.entry(name).or_default() += st.count;
            }
        }
    }
    let mut v: Vec<(String, i64, i64)> = total
        .iter()
        .map(|(name, t)| (name.to_string(), own.get(name).copied().unwrap_or(0), *t))
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// This process's resource use (Linux: from /proc; elsewhere empty).
pub fn process_stats() -> Value {
    let mut v = serde_json::Map::new();
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            let Some((k, rest)) = line.split_once(':') else {
                continue;
            };
            let key = match k {
                "VmRSS" => "rssBytes",
                "VmHWM" => "peakRssBytes",
                "Threads" => "threads",
                _ => continue,
            };
            let mut parts = rest.split_whitespace();
            let n: u64 = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
            let n = if parts.next() == Some("kB") {
                n * 1024
            } else {
                n
            };
            v.insert(key.into(), json!(n));
        }
    }
    if let Ok(fds) = std::fs::read_dir("/proc/self/fd") {
        v.insert("openFiles".into(), json!(fds.count()));
    }
    if let Ok(h) = tokio::runtime::Handle::try_current() {
        let m = h.metrics();
        v.insert("runtimeWorkers".into(), json!(m.num_workers()));
        v.insert("runtimeTasks".into(), json!(m.num_alive_tasks()));
        v.insert("runtimeQueueDepth".into(), json!(m.global_queue_depth()));
    }
    Value::Object(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params() {
        let d = DriveParams::from_args(&Value::Null).expect("defaults");
        assert_eq!((d.size, d.block, d.serial), (1 << 30, 4 << 20, false));
        let p = DriveParams::from_args(&json!({"size": "4096", "block": 1000, "serial": "true"}))
            .expect("given");
        assert_eq!((p.size, p.block, p.serial), (4096, 1000, true));
        assert!(DriveParams::from_args(&json!({"size": 0})).is_err());
        assert!(DriveParams::from_args(&json!({"block": "x"})).is_err());
        assert!(DriveParams::from_args(&json!({"size": MAX_DRIVE_BYTES + 1})).is_err());
    }

    #[test]
    fn measures_each_drive_and_leaves_nothing_behind() {
        let root = std::env::temp_dir().join(format!("fs-perf-test-{}", std::process::id()));
        let drives: Vec<PathBuf> = (0..3).map(|i| root.join(format!("d{i}"))).collect();
        for d in &drives {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        let missing = root.join("missing");
        let mut all = drives.clone();
        all.push(missing);
        for serial in [false, true] {
            let p = DriveParams {
                size: (1 << 20) + 5,
                block: 64 << 10,
                serial,
            };
            let v = drive_speedtest(&all, p, 42);
            let rs = v["drives"].as_array().expect("drives");
            assert_eq!(rs.len(), 4);
            for r in &rs[..3] {
                assert!(r.get("error").is_none(), "{r}");
                assert!(
                    r["writeBytesPerSec"].as_f64().is_some_and(|x| x > 0.0),
                    "{r}"
                );
                assert!(
                    r["readBytesPerSec"].as_f64().is_some_and(|x| x > 0.0),
                    "{r}"
                );
            }
            assert!(
                rs[3]["error"].as_str().is_some(),
                "a missing drive is reported"
            );
        }
        for d in &drives {
            assert_eq!(
                std::fs::read_dir(d).expect("list").count(),
                0,
                "file removed"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn profile_params() {
        let d = ProfileParams::from_args(&Value::Null).expect("defaults");
        assert_eq!((d.seconds, d.frequency), (10.0, 99));
        let p =
            ProfileParams::from_args(&json!({"seconds": "2.5", "frequency": 250})).expect("given");
        assert_eq!((p.seconds, p.frequency), (2.5, 250));
        for bad in [
            json!({"seconds": 0}),
            json!({"seconds": 301}),
            json!({"frequency": 0}),
            json!({"frequency": 1001}),
            json!({"frequency": 9.5}),
            json!({"seconds": "x"}),
        ] {
            assert!(ProfileParams::from_args(&bad).is_err(), "{bad}");
        }
    }

    fn stacks() -> Vec<Stack> {
        let f = |n: &str| vec![(n.to_string(), "src/x.rs".to_string(), 7)];
        vec![
            Stack {
                thread: "w1".into(),
                frames: vec![f("leaf_a"), f("mid"), f("main")],
                count: 5,
            },
            Stack {
                thread: "w2".into(),
                frames: vec![f("leaf_b"), f("mid"), f("main")],
                count: 3,
            },
            Stack {
                thread: "w1".into(),
                frames: vec![f("mid"), f("main")],
                count: 1,
            },
        ]
    }

    #[test]
    fn top_functions_count_self_and_total() {
        let t = top_functions(&stacks(), 10);
        assert_eq!(t[0], ("leaf_a".into(), 5, 5));
        assert_eq!(t[1], ("leaf_b".into(), 3, 3));
        assert_eq!(t[2], ("mid".into(), 1, 9));
        assert_eq!(t[3], ("main".into(), 0, 9));
        assert_eq!(top_functions(&stacks(), 2).len(), 2);
    }

    #[test]
    fn pprof_encoding_is_a_gzipped_profile() {
        use std::io::Read as _;
        let gz = encode_pprof(&stacks(), 100, 1_700_000_000_000_000_000, 2_000_000_000);
        assert_eq!(&gz[..2], &[0x1f, 0x8b], "gzip");
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut raw)
            .expect("gunzip");
        // Field 1 (sample_type) first; every name in the string table.
        assert_eq!(raw[0], 0x0a);
        let text = String::from_utf8_lossy(&raw);
        for s in [
            "samples",
            "count",
            "cpu",
            "nanoseconds",
            "leaf_a",
            "leaf_b",
            "mid",
            "main",
            "src/x.rs",
            "thread",
            "w1",
            "w2",
        ] {
            assert!(text.contains(s), "{s}");
        }
        // Functions and locations are shared between stacks: 4 functions.
        let fn_records = raw.windows(2).filter(|w| w == &[0x2a, 0x08]).count();
        assert!(fn_records >= 4);
    }

    #[test]
    fn cpu_profile_samples_whole_stacks() {
        // A thread busy for the whole profile.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let busy = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut x = 1u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    for _ in 0..10_000 {
                        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    }
                    std::hint::black_box(x);
                }
            })
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let stacks = rt
            .block_on(cpu_profile(ProfileParams {
                seconds: 0.5,
                frequency: 400,
            }))
            .expect("profile");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = busy.join();
        let samples: i64 = stacks.iter().map(|s| s.count).sum();
        assert!(samples > 20, "{samples} samples");
        let deepest = stacks.iter().map(|s| s.frames.len()).max().unwrap_or(0);
        assert!(deepest >= 3, "stacks are unwound (deepest {deepest})");
        // A second profile can run once the first is done.
        assert!(
            rt.block_on(cpu_profile(ProfileParams {
                seconds: 0.05,
                frequency: 100
            }))
            .is_ok()
        );
    }
}
