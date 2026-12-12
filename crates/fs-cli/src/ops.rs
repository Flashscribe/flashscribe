//! Operations tooling: `fsc admin trace` (live requests on every node) and
//! `fsc admin speedtest` (object and drive throughput, every node at once)
//! and `fsc admin profile` (CPU profiles in the pprof format).

use std::io::{BufRead, BufReader, Write};

use serde_json::Value;
#[cfg(test)]
use serde_json::json;

use crate::{Alias, admin, admin_response, alias};

const TRACE_USAGE: &str = "usage: fsc admin trace ALIAS [--errors] [--api NAME[,NAME]] [--bucket B] [--prefix P]\n                       [--method M] [--min DURATION] [--internal] [--node URL]";

/// Positional arguments and `(option, value)` pairs.
type Split<'a> = (Vec<&'a str>, Vec<(String, String)>);

/// Splits `--flag value` options (and bare switches) from positionals.
fn options<'a>(
    args: &[&'a str],
    with_value: &[&str],
    switches: &[&str],
) -> Result<Split<'a>, String> {
    let (mut pos, mut opts) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            let (name, inline) = match name.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (name, None),
            };
            if switches.contains(&name) {
                opts.push((name.to_string(), inline.unwrap_or_default()));
            } else if with_value.contains(&name) {
                let v = match inline {
                    Some(v) => v,
                    None => it
                        .next()
                        .ok_or_else(|| format!("--{name} needs a value"))?
                        .to_string(),
                };
                opts.push((name.to_string(), v));
            } else {
                return Err(format!("unknown option --{name}"));
            }
        } else {
            pos.push(*a);
        }
    }
    Ok((pos, opts))
}

fn opt<'a>(opts: &'a [(String, String)], k: &str) -> Option<&'a str> {
    opts.iter()
        .rev()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.as_str())
}

/// A duration like `250ms`, `2s`, `1.5s` or a bare number of milliseconds,
/// in milliseconds.
pub fn millis(s: &str) -> Result<f64, String> {
    let s = s.trim();
    let (num, scale) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1.0)
    } else if let Some(n) = s.strip_suffix("us").or_else(|| s.strip_suffix("µs")) {
        (n, 0.001)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1000.0)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000.0)
    } else {
        (s, 1.0)
    };
    num.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v * scale)
        .ok_or_else(|| format!("not a duration: {s:?} (try 100ms or 2s)"))
}

/// The nodes to talk to: one given by `--node`, else every node of the
/// cluster behind `a` (just `a` outside a cluster).
fn targets(a: &Alias, node: Option<&str>) -> Vec<Alias> {
    match node {
        Some(url) => vec![Alias {
            url: url.trim_end_matches('/').to_string(),
            ..a.clone()
        }],
        None => crate::update::nodes(a),
    }
}

/// One trace line as text.
pub fn trace_line(e: &Value, nodes: usize) -> String {
    let s = |k: &str| e[k].as_str().unwrap_or("");
    let time = s("time");
    let time = time.get(11..23).unwrap_or(time);
    let status = e["status"].as_u64().unwrap_or(0);
    let mut path = s("path").to_string();
    if !s("query").is_empty() {
        path = format!("{path}?{}", s("query"));
    }
    let node = if nodes > 1 {
        format!(" {}", s("node"))
    } else {
        String::new()
    };
    let error = if s("error").is_empty() {
        String::new()
    } else {
        format!(" {}", s("error"))
    };
    format!(
        "{time}{node} [{status}{error}] {api} {method} {path} {remote} {ms:.1}ms ↑{rx} ↓{tx}",
        api = s("api"),
        method = s("method"),
        remote = s("remote"),
        ms = e["durationMs"].as_f64().unwrap_or(0.0),
        rx = crate::cmds::size(e["rx"].as_u64().unwrap_or(0)),
        tx = crate::cmds::size(e["tx"].as_u64().unwrap_or(0)),
    )
}

/// `fsc admin trace`: streams the requests every node finishes, until
/// interrupted.
pub fn trace(args: &[&str], json_out: bool) -> Result<(), String> {
    let (pos, opts) = options(
        args,
        &["api", "bucket", "prefix", "method", "min", "node"],
        &["errors", "internal"],
    )?;
    let [name] = pos.as_slice() else {
        return Err(TRACE_USAGE.into());
    };
    let a = alias(name)?;
    let mut q: Vec<(&str, String)> = Vec::new();
    for k in ["api", "bucket", "prefix", "method"] {
        if let Some(v) = opt(&opts, k) {
            q.push((k, v.to_string()));
        }
    }
    if let Some(m) = opt(&opts, "min") {
        q.push(("min-ms", millis(m)?.to_string()));
    }
    for k in ["errors", "internal"] {
        if opt(&opts, k).is_some() {
            q.push((k, "true".into()));
        }
    }
    let nodes = targets(&a, opt(&opts, "node"));
    let count = nodes.len();
    let (tx, rx) = std::sync::mpsc::channel::<Result<Value, String>>();
    for n in nodes {
        let tx = tx.clone();
        let q = q.clone();
        std::thread::spawn(move || {
            let qr: Vec<(&str, &str)> = q.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let r = match admin_response(&n, "GET", "trace", &qr, None) {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.send(Err(format!("{}: {e}", n.url)));
                    return;
                }
            };
            for line in BufReader::new(r.into_reader()).lines() {
                let Ok(line) = line else { break };
                if line.trim().is_empty() {
                    continue; // keep-alive
                }
                let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                if let Some(d) = v["dropped"].as_u64() {
                    let _ = tx.send(Err(format!(
                        "{}: {d} request(s) not shown (the trace was read too slowly)",
                        n.url
                    )));
                    continue;
                }
                if tx.send(Ok(v)).is_err() {
                    return;
                }
            }
            let _ = tx.send(Err(format!("{}: the trace stream ended", n.url)));
        });
    }
    drop(tx);
    let mut out = std::io::stdout();
    for item in rx {
        match item {
            Ok(v) if json_out => {
                let _ = writeln!(out, "{v}");
            }
            Ok(v) => {
                let _ = writeln!(out, "{}", trace_line(&v, count));
            }
            Err(e) => eprintln!("{e}"),
        }
        let _ = out.flush();
    }
    Err("every trace stream ended".into())
}

const SPEEDTEST_USAGE: &str = "usage: fsc admin speedtest [object] ALIAS [--size 64MiB] [--concurrent 32] [--duration 10s] [--node URL]\n       fsc admin speedtest drive ALIAS [--size 1GiB] [--block 4MiB] [--serial] [--node URL]";

/// Bytes per second as text.
fn rate(bps: f64) -> String {
    format!("{}/s", crate::cmds::size(bps.max(0.0) as u64))
}

/// Runs `call` against every node at once; results in node order.
fn on_every_node(
    nodes: &[Alias],
    call: impl Fn(&Alias) -> Result<Value, String> + Sync,
) -> Vec<(String, Result<Value, String>)> {
    std::thread::scope(|s| {
        let hs: Vec<_> = nodes
            .iter()
            .map(|n| (n.url.clone(), s.spawn(|| call(n))))
            .collect();
        hs.into_iter()
            .map(|(u, h)| {
                (
                    u,
                    h.join()
                        .unwrap_or_else(|_| Err("the request thread panicked".into())),
                )
            })
            .collect()
    })
}

/// Sums the nodes' object speedtest results: throughput adds up (the nodes
/// ran at the same time), latency is the worst node's.
pub fn object_totals(results: &[Value]) -> Value {
    let phase = |k: &str| {
        let sum = |f: &str| {
            results
                .iter()
                .map(|r| r[k][f].as_f64().unwrap_or(0.0))
                .sum::<f64>()
        };
        let worst = |f: &str| {
            results
                .iter()
                .map(|r| r[k]["latencyMs"][f].as_f64().unwrap_or(0.0))
                .fold(0.0, f64::max)
        };
        serde_json::json!({
            "objects": sum("objects"),
            "bytes": sum("bytes"),
            "bytesPerSec": sum("bytesPerSec"),
            "objectsPerSec": sum("objectsPerSec"),
            "latencyMs": {"p50": worst("p50"), "p99": worst("p99"), "max": worst("max")},
            "errorCount": sum("errorCount"),
        })
    };
    serde_json::json!({"put": phase("put"), "get": phase("get"), "nodes": results.len()})
}

/// `fsc admin speedtest`: object (default) or drive throughput.
pub fn speedtest(args: &[&str], json_out: bool) -> Result<(), String> {
    let (kind, args) = match args.first() {
        Some(&"drive") => ("drive", &args[1..]),
        Some(&"object") => ("object", &args[1..]),
        _ => ("object", args),
    };
    let (pos, opts) = options(
        args,
        &["size", "concurrent", "duration", "block", "node"],
        &["serial"],
    )?;
    let [name] = pos.as_slice() else {
        return Err(SPEEDTEST_USAGE.into());
    };
    let a = alias(name)?;
    let nodes = targets(&a, opt(&opts, "node"));
    let mut body = serde_json::Map::new();
    if let Some(v) = opt(&opts, "size") {
        body.insert(
            "size".into(),
            crate::cmds::parse_size(v)?.to_string().into(),
        );
    }
    if kind == "drive" {
        if let Some(v) = opt(&opts, "block") {
            body.insert(
                "block".into(),
                crate::cmds::parse_size(v)?.to_string().into(),
            );
        }
        if opt(&opts, "serial").is_some() {
            body.insert("serial".into(), true.into());
        }
        if opt(&opts, "concurrent").is_some() || opt(&opts, "duration").is_some() {
            return Err("--concurrent and --duration apply to the object speedtest".into());
        }
    } else {
        if let Some(v) = opt(&opts, "concurrent") {
            body.insert("concurrency".into(), v.to_string().into());
        }
        if let Some(v) = opt(&opts, "duration") {
            body.insert("duration".into(), (millis(v)? / 1000.0).to_string().into());
        }
        if opt(&opts, "block").is_some() || opt(&opts, "serial").is_some() {
            return Err("--block and --serial apply to the drive speedtest".into());
        }
    }
    let body = Value::Object(body);
    let op = if kind == "drive" {
        "server/drive-speedtest"
    } else {
        "speedtest/object"
    };
    if !json_out {
        eprintln!("running the {kind} speedtest on {} node(s)...", nodes.len());
    }
    let results = on_every_node(&nodes, |n| admin(n, "POST", op, &[], Some(&body)));
    let failed: Vec<String> = results
        .iter()
        .filter_map(|(u, r)| r.as_ref().err().map(|e| format!("{u}: {e}")))
        .collect();
    let ok: Vec<Value> = results.into_iter().filter_map(|(_, r)| r.ok()).collect();
    if json_out {
        let mut v = serde_json::json!({"kind": kind, "nodes": ok, "errors": failed});
        if kind == "object" {
            v["total"] = object_totals(&ok);
        }
        println!("{v}");
    } else if kind == "object" {
        for r in &ok {
            println!("{}", object_text(r));
        }
        if ok.len() > 1 {
            let t = object_totals(&ok);
            println!(
                "total ({} nodes): PUT {} ({:.1} obj/s)  GET {} ({:.1} obj/s)",
                ok.len(),
                rate(t["put"]["bytesPerSec"].as_f64().unwrap_or(0.0)),
                t["put"]["objectsPerSec"].as_f64().unwrap_or(0.0),
                rate(t["get"]["bytesPerSec"].as_f64().unwrap_or(0.0)),
                t["get"]["objectsPerSec"].as_f64().unwrap_or(0.0),
            );
        }
    } else {
        for r in &ok {
            println!("{}", drive_text(r));
        }
    }
    for e in &failed {
        eprintln!("{e}");
    }
    if ok.is_empty() || !failed.is_empty() {
        return Err(format!("the speedtest failed on {} node(s)", failed.len()));
    }
    Ok(())
}

/// One node's object speedtest as text.
pub fn object_text(r: &Value) -> String {
    let phase = |k: &str| {
        let p = &r[k];
        let mut line = format!(
            "  {k:<3} {:>12}  {:>8.1} obj/s  latency p50 {:.1}ms p99 {:.1}ms max {:.1}ms",
            rate(p["bytesPerSec"].as_f64().unwrap_or(0.0)),
            p["objectsPerSec"].as_f64().unwrap_or(0.0),
            p["latencyMs"]["p50"].as_f64().unwrap_or(0.0),
            p["latencyMs"]["p99"].as_f64().unwrap_or(0.0),
            p["latencyMs"]["max"].as_f64().unwrap_or(0.0),
        );
        let errors = p["errorCount"].as_u64().unwrap_or(0);
        if errors > 0 {
            line.push_str(&format!(
                "  {errors} error(s), first: {}",
                p["errors"][0].as_str().unwrap_or("")
            ));
        }
        line
    };
    let mut out = format!(
        "{}: {} objects, {} concurrent, {}+{} erasure",
        r["node"].as_str().unwrap_or(""),
        crate::cmds::size(r["size"].as_u64().unwrap_or(0)),
        r["concurrency"].as_u64().unwrap_or(0),
        r["dataShards"].as_u64().unwrap_or(0),
        r["parityShards"].as_u64().unwrap_or(0),
    );
    out.push('\n');
    out.push_str(&phase("put"));
    out.push('\n');
    out.push_str(&phase("get"));
    if let Some(c) = r["cleanup"].as_str() {
        out.push_str(&format!("\n  note: {c}"));
    }
    out
}

/// One node's drive speedtest as text.
pub fn drive_text(r: &Value) -> String {
    let mut out = format!(
        "{}: {} per drive in {} blocks{}",
        r["node"].as_str().unwrap_or(""),
        crate::cmds::size(r["size"].as_u64().unwrap_or(0)),
        crate::cmds::size(r["block"].as_u64().unwrap_or(0)),
        if r["serial"].as_bool() == Some(true) {
            ", one drive at a time"
        } else {
            ""
        }
    );
    for d in r["drives"].as_array().into_iter().flatten() {
        let path = d["path"].as_str().unwrap_or("");
        out.push('\n');
        match d["error"].as_str() {
            Some(e) => out.push_str(&format!("  {path}: error: {e}")),
            None => out.push_str(&format!(
                "  {path}: write {}  read {}{}",
                rate(d["writeBytesPerSec"].as_f64().unwrap_or(0.0)),
                rate(d["readBytesPerSec"].as_f64().unwrap_or(0.0)),
                if d["readFromDrive"].as_bool() == Some(false) {
                    " (read may come from the page cache)"
                } else {
                    ""
                }
            )),
        }
    }
    out
}

const PROFILE_USAGE: &str =
    "usage: fsc admin profile ALIAS [--duration 10s] [--frequency 99] [--out DIR] [--node URL]";

/// A file name for a node's profile: its host and port, made safe.
pub fn profile_file(node_url: &str) -> String {
    let host = node_url
        .split_once("://")
        .map_or(node_url, |(_, h)| h)
        .trim_end_matches('/');
    let safe: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("profile-{safe}.pb.gz")
}

/// `fsc admin profile`: profiles the CPU of every node at once and saves
/// each node's profile (pprof format, for `go tool pprof` and other
/// viewers).
pub fn profile(args: &[&str], json_out: bool) -> Result<(), String> {
    let (pos, opts) = options(args, &["duration", "frequency", "out", "node"], &[])?;
    let [name] = pos.as_slice() else {
        return Err(PROFILE_USAGE.into());
    };
    let a = alias(name)?;
    let nodes = targets(&a, opt(&opts, "node"));
    let seconds = millis(opt(&opts, "duration").unwrap_or("10s"))? / 1000.0;
    let mut body = serde_json::json!({ "seconds": seconds });
    if let Some(f) = opt(&opts, "frequency") {
        body["frequency"] = Value::String(f.to_string());
    }
    let dir = std::path::PathBuf::from(opt(&opts, "out").unwrap_or("."));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !json_out {
        eprintln!("profiling {} node(s) for {seconds}s...", nodes.len());
    }
    let results = on_every_node(&nodes, |n| {
        admin(n, "POST", "server/profile", &[], Some(&body))
    });
    let mut failed = 0;
    let mut out = Vec::new();
    for (url, r) in results {
        let mut v = match r {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{url}: {e}");
                failed += 1;
                continue;
            }
        };
        let gz = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            v["pprof"].as_str().unwrap_or(""),
        )
        .map_err(|e| format!("{url}: bad profile: {e}"))?;
        let path = dir.join(profile_file(&url));
        std::fs::write(&path, &gz).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(o) = v.as_object_mut() {
            o.remove("pprof");
            o.insert("file".into(), Value::String(path.display().to_string()));
        }
        if !json_out {
            println!("{}", profile_text(&v));
        }
        out.push(v);
    }
    if json_out {
        println!("{}", serde_json::json!({ "nodes": out }));
    }
    if failed > 0 || out.is_empty() {
        return Err(format!("profiling failed on {failed} node(s)"));
    }
    Ok(())
}

/// One node's profile summary as text.
pub fn profile_text(v: &Value) -> String {
    let samples = v["samples"].as_i64().unwrap_or(0).max(0);
    let pct = |n: i64| {
        if samples > 0 {
            n as f64 * 100.0 / samples as f64
        } else {
            0.0
        }
    };
    let mut out = format!(
        "{}: {samples} samples in {}s at {} Hz -> {}",
        v["node"].as_str().unwrap_or(""),
        v["seconds"].as_f64().unwrap_or(0.0),
        v["frequency"].as_i64().unwrap_or(0),
        v["file"].as_str().unwrap_or(""),
    );
    let p = &v["process"];
    if p.as_object().is_some_and(|o| !o.is_empty()) {
        out.push_str(&format!(
            "\n  rss {} (peak {}), {} threads, {} open files, {} runtime tasks",
            crate::cmds::size(p["rssBytes"].as_u64().unwrap_or(0)),
            crate::cmds::size(p["peakRssBytes"].as_u64().unwrap_or(0)),
            p["threads"].as_u64().unwrap_or(0),
            p["openFiles"].as_u64().unwrap_or(0),
            p["runtimeTasks"].as_u64().unwrap_or(0),
        ));
    }
    out.push_str("\n     self   total  function");
    for t in v["top"].as_array().into_iter().flatten().take(10) {
        out.push_str(&format!(
            "\n  {:>6.1}% {:>6.1}%  {}",
            pct(t["self"].as_i64().unwrap_or(0)),
            pct(t["total"].as_i64().unwrap_or(0)),
            t["function"].as_str().unwrap_or("")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(millis("250ms").expect("ok"), 250.0);
        assert_eq!(millis("2s").expect("ok"), 2000.0);
        assert_eq!(millis("1.5s").expect("ok"), 1500.0);
        assert_eq!(millis("40").expect("ok"), 40.0);
        assert_eq!(millis("1m").expect("ok"), 60_000.0);
        assert!(millis("soon").is_err());
        assert!(millis("-3s").is_err());
    }

    #[test]
    fn options_and_switches() {
        let (pos, o) = options(
            &["a", "--errors", "--api", "getobject", "--min=2s"],
            &["api", "min"],
            &["errors"],
        )
        .expect("ok");
        assert_eq!(pos, vec!["a"]);
        assert_eq!(opt(&o, "api"), Some("getobject"));
        assert_eq!(opt(&o, "min"), Some("2s"));
        assert!(opt(&o, "errors").is_some());
        assert!(options(&["--what"], &[], &[]).is_err());
        assert!(options(&["--api"], &["api"], &[]).is_err());
    }

    #[test]
    fn renders_a_line() {
        let e = json!({
            "time": "2026-01-02T03:04:05.678Z", "node": "https://n2:9000", "api": "getobject",
            "method": "GET", "path": "/b/k", "query": "versionId=1", "status": 404,
            "error": "NoSuchKey", "remote": "10.0.0.9", "durationMs": 1.25, "rx": 0, "tx": 2048,
        });
        let one = trace_line(&e, 1);
        assert!(
            one.starts_with(
                "03:04:05.678 [404 NoSuchKey] getobject GET /b/k?versionId=1 10.0.0.9 1.2ms"
            ),
            "{one}"
        );
        assert!(!one.contains("n2"));
        assert!(trace_line(&e, 3).contains(" https://n2:9000 [404"));
    }

    #[test]
    fn object_totals_add_throughput_and_keep_the_worst_latency() {
        let node = |bps: f64, p99: f64| {
            json!({
                "put": {"objects": 2, "bytes": 10, "bytesPerSec": bps, "objectsPerSec": 1.0,
                        "latencyMs": {"p50": 1.0, "p99": p99, "max": p99}, "errorCount": 0},
                "get": {"objects": 4, "bytes": 20, "bytesPerSec": bps * 2.0, "objectsPerSec": 2.0,
                        "latencyMs": {"p50": 1.0, "p99": p99, "max": p99}, "errorCount": 1},
            })
        };
        let t = object_totals(&[node(100.0, 5.0), node(50.0, 9.0)]);
        assert_eq!(t["put"]["bytesPerSec"], 150.0);
        assert_eq!(t["get"]["bytesPerSec"], 300.0);
        assert_eq!(t["put"]["latencyMs"]["p99"], 9.0);
        assert_eq!(t["get"]["errorCount"], 2.0);
        assert_eq!(t["nodes"], 2);
        let text = object_text(&json!({"node": "n1", "size": 1048576, "concurrency": 4,
            "dataShards": 2, "parityShards": 2, "put": node(1.0, 1.0)["put"], "get": node(1.0, 1.0)["get"]}));
        assert!(
            text.starts_with("n1: 1.0MiB objects, 4 concurrent, 2+2 erasure"),
            "{text}"
        );
        assert!(text.contains("1 error(s)"), "{text}");
    }

    #[test]
    fn drive_text_shows_errors_and_cache() {
        let r = json!({"node": "n1", "size": 1024, "block": 512, "serial": true, "drives": [
            {"path": "/d1", "writeBytesPerSec": 2048.0, "readBytesPerSec": 4096.0, "readFromDrive": false},
            {"path": "/d2", "error": "full"},
        ]});
        let t = drive_text(&r);
        assert!(t.contains("one drive at a time"), "{t}");
        assert!(
            t.contains("/d1: write 2.0KiB/s  read 4.0KiB/s (read may come from the page cache)"),
            "{t}"
        );
        assert!(t.contains("/d2: error: full"), "{t}");
    }

    #[test]
    fn profile_files_and_text() {
        assert_eq!(
            profile_file("https://node-1.example:9000/"),
            "profile-node-1.example_9000.pb.gz"
        );
        assert_eq!(
            profile_file("127.0.0.1:9000"),
            "profile-127.0.0.1_9000.pb.gz"
        );
        let v = json!({"node": "n1", "samples": 200, "seconds": 2.0, "frequency": 100, "file": "p.pb.gz",
            "process": {"rssBytes": 1048576, "threads": 9},
            "top": [{"function": "hot", "self": 50, "total": 120}]});
        let t = profile_text(&v);
        assert!(
            t.starts_with("n1: 200 samples in 2s at 100 Hz -> p.pb.gz"),
            "{t}"
        );
        assert!(t.contains("rss 1.0MiB"), "{t}");
        assert!(t.contains("  25.0%   60.0%  hot"), "{t}");
    }
}
