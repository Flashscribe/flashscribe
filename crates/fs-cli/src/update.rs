//! `fsc admin update`: a rolling upgrade, one node at a time.
//!
//! Every node must be healthy before a node is touched; the node fetches,
//! verifies, self-tests and installs the new binary and restarts into it
//! (rolling itself back if it fails to start); the rollout waits until the
//! node serves with the new build before moving on, and stops at the first
//! node that does not come back.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::{Alias, admin, agent, alias};

const USAGE: &str = "usage: fsc admin update ALIAS [--url URL --sha256 HEX | --base RELEASE-URL] [--timeout 300s]\n       fsc admin update rollback ALIAS";
const LATEST: &str = "https://github.com/flashscribe/flashscribe/releases/latest/download";

/// Every node of the cluster behind `a` (just `a` without a cluster),
/// the node `a` points at last.
pub(crate) fn nodes(a: &Alias) -> Vec<Alias> {
    let Ok(status) = admin(a, "GET", "cluster/status", &[], None) else {
        return vec![a.clone()];
    };
    let me = status["node"].as_u64();
    let mut out: Vec<(bool, Alias)> = status["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            let addr = n["addr"].as_str()?;
            Some((
                n["node"].as_u64() == me,
                Alias {
                    url: addr.trim_end_matches('/').to_string(),
                    ..a.clone()
                },
            ))
        })
        .collect();
    if out.is_empty() {
        return vec![a.clone()];
    }
    out.sort_by_key(|(last, n)| (*last, n.url.clone()));
    out.into_iter().map(|(_, n)| n).collect()
}

fn healthy(a: &Alias) -> bool {
    agent(a).is_ok_and(|ag| {
        ag.get(&format!("{}/health/live", a.url))
            .timeout(Duration::from_secs(5))
            .call()
            .is_ok()
    })
}

fn build_of(a: &Alias) -> Option<String> {
    admin(a, "GET", "info", &[], None)
        .ok()
        .and_then(|v| v["build"].as_str().map(str::to_string))
}

fn wait(what: &str, timeout: Duration, mut ok: impl FnMut() -> bool) -> Result<(), String> {
    let t0 = Instant::now();
    while t0.elapsed() < timeout {
        if ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!("timed out waiting for {what}"))
}

pub fn run(args: &[&str], json_out: bool) -> Result<(), String> {
    let (rollback, rest) = match args {
        ["rollback", rest @ ..] => (true, rest),
        rest => (false, rest),
    };
    let mut name = None;
    let mut req = json!({});
    let mut timeout = Duration::from_secs(300);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match *a {
            "--url" => req["url"] = json!(it.next().ok_or(USAGE)?),
            "--sha256" => req["sha256"] = json!(it.next().ok_or(USAGE)?),
            "--base" => req["base"] = json!(it.next().ok_or(USAGE)?),
            "--timeout" => {
                timeout = Duration::from_secs(crate::cmds::duration_secs(it.next().ok_or(USAGE)?)?);
            }
            n if !n.starts_with('-') && name.is_none() => name = Some(n),
            _ => return Err(USAGE.into()),
        }
    }
    let a = alias(name.ok_or(USAGE)?)?;
    if !rollback && req.get("url").is_none() && req.get("base").is_none() {
        req["base"] = json!(LATEST);
    }
    if req.get("url").is_some() && req.get("sha256").is_none() {
        return Err("--url needs --sha256 (the download's checksum)".into());
    }
    let all = nodes(&a);
    let mut done: Vec<Value> = Vec::new();
    for (i, node) in all.iter().enumerate() {
        // Every node healthy before this one goes down.
        for n in &all {
            wait(&format!("{} to be healthy", n.url), timeout, || healthy(n))
                .map_err(|e| format!("{e}; stopping ({i} of {} node(s) done)", all.len()))?;
        }
        let before = build_of(node).unwrap_or_default();
        let op = if rollback {
            "server/rollback"
        } else {
            "server/update"
        };
        let r = admin(node, "POST", op, &[], Some(&req)).map_err(|e| {
            format!(
                "{}: {e}; stopping ({i} of {} node(s) done)",
                node.url,
                all.len()
            )
        })?;
        let want = r["build"].as_str().unwrap_or_default().to_string();
        if !json_out {
            eprintln!(
                "{}: {} -> {}, restarting",
                node.url,
                if before.is_empty() { "?" } else { &before },
                want
            );
        }
        wait(
            &format!("{} to serve build {want}", node.url),
            timeout,
            || healthy(node) && build_of(node).as_deref() == Some(want.as_str()),
        )
        .map_err(|e| {
            format!(
                "{e} (it may have rolled itself back); stopping ({i} of {} node(s) done)",
                all.len()
            )
        })?;
        done.push(json!({"node": node.url, "from": before, "to": want}));
        // A moment for drives to come back into service and healing.
        std::thread::sleep(Duration::from_secs(3));
    }
    let out = json!({"nodes": done});
    if json_out {
        println!("{out}");
    } else {
        println!(
            "{} {} node(s), one at a time.",
            if rollback { "Rolled back" } else { "Upgraded" },
            done.len()
        );
    }
    Ok(())
}
