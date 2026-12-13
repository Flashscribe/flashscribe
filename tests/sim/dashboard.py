#!/usr/bin/env python3
"""The public deterministic-simulation dashboard.

Runs every fs-sim workload on a fresh window of seeds and every bug canary,
and writes OUT/dst.json and OUT/index.html: seeds run, how many passed,
the faults injected and invariants checked (the workloads' own summary
lines), and whether each canary's injected bug was caught.

  tests/sim/dashboard.py OUT [--fs-sim target/release/fs-sim] [--scale 1.0]
         [--start N] [--previous dst.json] [--commit SHA] [--run-url URL]

--scale multiplies every seed count (the nightly run uses 10). --previous
is the last published dst.json: its totals are carried forward, so the page
shows seeds run since the dashboard began as well as tonight's.
"""
import argparse
import datetime
import html
import json
import os
import re
import subprocess
import sys
import time

# name, arguments, seeds at scale 1, what it checks
WORKLOADS = [
    ("kv: crash and fsync faults", ["kv"], 20000, "acknowledged writes survive power loss, torn sectors and fsync EIO"),
    ("kv: bit rot", ["kv", "--bitrot"], 5000, "corruption is detected, never served"),
    ("object store, 2+2", ["store"], 10000, "durability under drive loss, integrity, read-your-writes, listing, no orphans, healing"),
    ("object store, 3+3", ["store", "--drives", "6"], 3000, "the same, on six drives"),
    ("object store, one drive", ["store", "--drives", "1"], 2000, "the same, on one drive"),
    ("object store: bit rot", ["store", "--bitrot"], 3000, "only values ever written are served"),
    ("raft, 5 voters", ["raft"], 5000, "election safety, state-machine safety, linearizability, liveness after faults"),
    ("raft, 3 voters", ["raft", "--nodes", "3"], 5000, "the same, three voters"),
    ("raft on faulty disks", ["raft", "--disk"], 1000, "the same, with each log on a faulty simulated disk"),
    ("cluster: random loss", ["cluster"], 200, "per-range safety, linearizable LIST, lock exclusivity, full replication across racks"),
    ("cluster: a node lost", ["cluster", "--loss", "node"], 100, "the same, after losing a node for good"),
    ("cluster: a rack lost", ["cluster", "--loss", "rack"], 100, "the same, after losing a rack for good"),
    ("cluster on faulty disks", ["cluster", "--disk"], 100, "the same, on simulated disks"),
    ("replication, two sites", ["repl"], 4000, "active-active sites converge under lossy at-least-once delivery"),
    ("search", ["search"], 2000, "no deleted, stale or unauthorised hit, however far the index lags"),
    ("S3 Vectors queries", ["vectors"], 4000, "queries on any node see every acknowledged write"),
]

# Each canary injects a known bug; the checker must catch it.
CANARIES = [
    ("kv", "skip-fsync", ["kv", "--seeds", "1000"]),
    ("kv", "skip-dir-sync", ["kv", "--seeds", "1000"]),
    ("kv", "no-checksum", ["kv", "--seeds", "1000", "--bitrot"]),
    ("kv", "ignore-fsync-error", ["kv", "--seeds", "1000"]),
    ("raft", "stale-read", ["raft", "--seeds", "40"]),
    ("raft", "early-ack", ["raft", "--seeds", "40"]),
    ("raft", "forget-vote", ["raft", "--seeds", "300", "--nodes", "3"]),
    ("cluster", "follower-reads", ["cluster", "--seeds", "20"]),
    ("cluster", "reuse-replica-ids", ["cluster", "--seeds", "10"]),
    ("cluster", "merge-skip-freeze", ["cluster", "--seeds", "60"]),
    ("repl", "same-salt", ["repl", "--seeds", "100"]),
    ("search", "skip-recheck", ["search", "--seeds", "50"]),
    ("vectors", "frozen-cache", ["vectors", "--seeds", "50"]),
]

SUMMARY = re.compile(r"^(\w+): (\d+) seeds from (\d+) in ([\d.]+)(ms|s) on \d+ threads: (\d+) passed, (\d+) failed")


def run(fs_sim, args):
    t = time.monotonic()
    p = subprocess.run([fs_sim, *args], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr, time.monotonic() - t


def parse(out):
    lines = out.splitlines()
    for i, line in enumerate(lines):
        m = SUMMARY.match(line)
        if m:
            details = []
            for d in lines[i + 1:]:
                if not d.startswith("    "):
                    break
                details.append(d.strip())
            return {"seeds": int(m[2]), "passed": int(m[6]), "failed": int(m[7]), "details": details}
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--fs-sim", default="target/release/fs-sim")
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--start", type=int, default=int(time.time()) // 86400 * 1_000_000)
    ap.add_argument("--previous")
    ap.add_argument("--commit", default="")
    ap.add_argument("--run-url", default="")
    a = ap.parse_args()

    workloads, canaries, ok = [], [], True
    for name, args, seeds, checks in WORKLOADS:
        n = max(1, int(seeds * a.scale))
        code, out, secs = run(a.fs_sim, [*args, "--seeds", str(n), "--start", str(a.start)])
        s = parse(out) or {"seeds": n, "passed": 0, "failed": n, "details": ["no summary: " + out[-300:]]}
        repro = [l.strip() for l in out.splitlines() if "--seed" in l][:3]
        workloads.append({"name": name, "command": "fs-sim " + " ".join(args), "checks": checks,
                          "start": a.start, "seconds": round(secs, 1), "repro": repro, **s})
        ok &= code == 0 and s["failed"] == 0
        print(f"{name}: {s['passed']}/{s['seeds']} passed", file=sys.stderr)
    for workload, bug, args in CANARIES:
        code, out, secs = run(a.fs_sim, [*args, "--bug", bug, "--expect-failures"])
        s = parse(out) or {}
        caught = code == 0 and "checker caught the injected bug" in out
        canaries.append({"workload": workload, "bug": bug, "caught": caught,
                         "seeds": s.get("seeds"), "failing_seeds": s.get("failed")})
        ok &= caught
        print(f"canary {workload}/{bug}: {'caught' if caught else 'MISSED'}", file=sys.stderr)

    tonight = sum(w["seeds"] for w in workloads)
    total = tonight
    if a.previous and os.path.exists(a.previous):
        try:
            total += json.load(open(a.previous)).get("total_seeds", 0)
        except (ValueError, OSError):
            pass
    report = {"generated": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
              "commit": a.commit, "run_url": a.run_url, "ok": ok,
              "seeds_this_run": tonight, "total_seeds": total,
              "workloads": workloads, "canaries": canaries}
    os.makedirs(a.out, exist_ok=True)
    json.dump(report, open(os.path.join(a.out, "dst.json"), "w"), indent=1)
    open(os.path.join(a.out, "index.html"), "w").write(page(report))
    print(f"{tonight} seeds this run, {total} in total; {'all passed' if ok else 'FAILURES'}", file=sys.stderr)
    return 0 if ok else 1


def page(r):
    e = html.escape
    rows = "".join(
        f"<tr><td>{e(w['name'])}<div class=c>{e(w['checks'])}</div></td>"
        f"<td class=n>{w['seeds']:,}</td><td class='n {'ok' if not w['failed'] else 'bad'}'>{w['passed']:,}</td>"
        f"<td class=n>{w['failed']:,}</td><td class=d>{'<br>'.join(e(d) for d in w['details'])}"
        f"{'<br><b>repro:</b> ' + '<br>'.join(e(x) for x in w['repro']) if w['failed'] else ''}</td></tr>"
        for w in r["workloads"])
    canaries = "".join(
        f"<tr><td>{e(c['workload'])}</td><td><code>{e(c['bug'])}</code></td>"
        f"<td class='{'ok' if c['caught'] else 'bad'}'>{'caught' if c['caught'] else 'missed'}"
        f"{' (' + str(c['failing_seeds']) + ' of ' + str(c['seeds']) + ' seeds failed)' if c.get('seeds') else ''}</td></tr>"
        for c in r["canaries"])
    caught = sum(c["caught"] for c in r["canaries"])
    failed = sum(w["failed"] for w in r["workloads"])
    commit = f" at commit <code>{e(r['commit'][:12])}</code>" if r["commit"] else ""
    run = f' (<a href="{e(r["run_url"])}">run</a>)' if r["run_url"] else ""
    return f"""<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Flashscribe deterministic simulation</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}}
table{{border-collapse:collapse;width:100%;margin:1rem 0 2rem}}th,td{{border-bottom:1px solid #ddd;padding:.45rem;text-align:left;vertical-align:top}}
th{{background:#f5f5f5}}.n{{text-align:right;white-space:nowrap}}.ok{{color:#0a7a3b}}.bad{{color:#b3261e;font-weight:600}}
.c{{color:#666;font-size:13px}}.d{{font-size:12px;color:#444}}.big{{font-size:2rem;font-weight:600}}
.tiles{{display:flex;gap:2rem;flex-wrap:wrap;margin:1rem 0}}@media(prefers-color-scheme:dark){{body{{background:#111;color:#eee}}th{{background:#222}}td,th{{border-color:#333}}.c,.d{{color:#aaa}}}}
</style>
<h1>Deterministic simulation</h1>
<p>Flashscribe's storage, consensus, replication and search code runs against simulated disks, networks and clocks
with injected faults; each run is a pure function of its seed, so every failure reproduces exactly.
This page is rebuilt nightly on a fresh window of seeds{commit}, generated {e(r['generated'])}{run}.
How it works: <a href="https://github.com/flashscribe/flashscribe/blob/master/docs/simulation.md">docs/simulation.md</a>.</p>
<div class=tiles>
<div><div class=big>{r['seeds_this_run']:,}</div>seeds tonight</div>
<div><div class=big>{r['total_seeds']:,}</div>seeds since the dashboard began</div>
<div><div class='big {'ok' if not failed else 'bad'}'>{failed:,}</div>invariant violations tonight</div>
<div><div class=big>{caught}/{len(r['canaries'])}</div>canaries caught</div>
</div>
<h2>Workloads</h2>
<table><tr><th>Workload and invariants</th><th class=n>Seeds</th><th class=n>Passed</th><th class=n>Failed</th><th>Faults injected and operations checked</th></tr>{rows}</table>
<h2>Canaries</h2>
<p>Each canary re-introduces a known bug into the code under test; the checker has to catch it, or the checker itself is broken.</p>
<table><tr><th>Workload</th><th>Injected bug</th><th>Result</th></tr>{canaries}</table>
<p>Raw data: <a href="dst.json">dst.json</a>.</p>
</html>
"""


if __name__ == "__main__":
    sys.exit(main())
