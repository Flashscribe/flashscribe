#!/usr/bin/env python3
"""Builds the public S3 compatibility scoreboard from scoreboard results.

    build_page.py RESULTS_DIR OUT_DIR [--commit SHA] [--run-url URL]

RESULTS_DIR holds one directory per server (as tests/s3-compat/scoreboard/
run.sh writes them: summary.json, meta.json). OUT_DIR gets index.html
(a static page, no scripts) and scoreboard.json (the same numbers plus
every test's outcome per server).
"""
import argparse
import html
import json
import os
import sys

ORDER = ["flashscribe", "minio", "rustfs", "seaweedfs", "garage"]
NAMES = {"flashscribe": "Flashscribe", "minio": "MinIO (last community release)",
         "rustfs": "RustFS", "seaweedfs": "SeaweedFS", "garage": "Garage"}
S3TESTS = "https://github.com/ceph/s3-tests"
# Tests that a server matching AWS cannot pass, and why (shown where they
# appear in "Where Flashscribe is behind").
TEST_DEFECTS = {
    "test_get_object_torrent": "the test decodes the response as UTF-8 text, which a real torrent "
                               "(binary SHA-1 hashes, as AWS serves) never is; it passes only on a 404",
}
REPO = "https://github.com/flashscribe/flashscribe"


def load(results):
    rows = []
    for name in sorted(os.listdir(results), key=lambda n: (ORDER.index(n) if n in ORDER else 99, n)):
        d = os.path.join(results, name)
        try:
            with open(os.path.join(d, "summary.json")) as f:
                s = json.load(f)
        except (OSError, ValueError):
            rows.append({"server": name, "missing": True})
            continue
        meta = {}
        try:
            with open(os.path.join(d, "meta.json")) as f:
                meta = json.load(f)
        except (OSError, ValueError):
            pass
        applicable = s.get("passed", 0) + s.get("failure", 0) + s.get("error", 0)
        rows.append({"server": name, "version": meta.get("version", ""), "setup": meta.get("setup", ""),
                     "date": meta.get("date", ""), "passed": s.get("passed", 0), "applicable": applicable,
                     "rate": round(s.get("pass_rate", 0.0), 1), "features": s.get("features", {}),
                     "tests": s.get("tests", {})})
    return rows


def pct(p, n):
    return f"{100.0 * p / n:.0f}%" if n else "–"


def cell_class(p, n):
    if not n:
        return "na"
    r = p / n
    return "hi" if r >= 0.9 else "mid" if r >= 0.6 else "lo"


# The page is served at flashscribe.dev/scoreboard/ next to the landing page
# (the website repository), so it takes its fonts and logo from the site
# root and follows the same design system: dark ground, Sora / Geist /
# Geist Mono, flash amber for fills only, no gradients or shadows, radii
# 2/4/8. Opened anywhere else it falls back to system fonts and stays usable.
SITE = "https://flashscribe.dev"
STYLE = """
@font-face{font-family:"Sora";src:url(/fonts/sora-latin-600-normal.woff2) format("woff2");font-weight:600;font-display:swap}
@font-face{font-family:"Geist";src:url(/fonts/geist-sans-latin-400-normal.woff2) format("woff2");font-weight:400;font-display:swap}
@font-face{font-family:"Geist";src:url(/fonts/geist-sans-latin-500-normal.woff2) format("woff2");font-weight:500;font-display:swap}
@font-face{font-family:"Geist Mono";src:url(/fonts/geist-mono-latin-400-normal.woff2) format("woff2");font-weight:400;font-display:swap}
@font-face{font-family:"Geist Mono";src:url(/fonts/geist-mono-latin-500-normal.woff2) format("woff2");font-weight:500;font-display:swap}
:root{color-scheme:dark;--surface-100:#0e1013;--surface-000:#171a1f;--surface-200:#08090b;--line:#2c3038;--line-strong:#6a707c;--ink:#eeede8;--ink-muted:#9da1a9;--flash:#ffb800;--flash-ink:#ffc83d;--success:#4cc38a;--danger:#ff7d6b;--focus:#ffb800;--display:"Sora","Geist",system-ui,sans-serif;--sans:"Geist",system-ui,sans-serif;--mono:"Geist Mono",ui-monospace,monospace}
@media (prefers-color-scheme:light){:root{color-scheme:light;--surface-100:#f6f5f1;--surface-000:#ffffff;--surface-200:#eae8e2;--line:#d6d3ca;--line-strong:#7b7972;--ink:#15171c;--ink-muted:#575b63;--flash-ink:#8a5300;--success:#1d6b43;--danger:#b0301d;--focus:#15171c}}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--surface-100);color:var(--ink);font:16px/1.6 var(--sans);overflow-x:clip;-webkit-font-smoothing:antialiased}
a{color:var(--flash-ink);text-underline-offset:3px}
a:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
code{font-family:var(--mono)}
.wrap{max-width:1200px;margin:0 auto;padding-left:max(5vw,16px);padding-right:max(5vw,16px)}
header{border-bottom:1px solid var(--line)}
.nav{display:flex;align-items:center;gap:24px;height:60px}
.nav .brand{display:flex;margin-right:auto;color:var(--ink);text-decoration:none;font:600 18px var(--display);letter-spacing:-.02em}
.nav .brand img{height:24px;width:auto}
.nav nav{display:flex;gap:22px;font-size:14px;font-weight:500}
.nav nav a{color:var(--ink-muted);text-decoration:none}
.nav nav a:hover,.nav nav a[aria-current]{color:var(--ink)}
.light-only{display:none}
@media (prefers-color-scheme:light){.light-only{display:block}.dark-only{display:none}}
h1,h2{font-family:var(--display);font-weight:600;margin:0;line-height:1.08}
h1{font-size:clamp(34px,4.6vw,54px);letter-spacing:-.03em;max-width:18ch}
h2{font-size:clamp(24px,2.6vw,30px);letter-spacing:-.02em}
p{margin:0}
.hero{padding-block:clamp(40px,6vw,72px) clamp(28px,4vw,44px)}
.lede{font-size:clamp(17px,1.6vw,19px);color:var(--ink-muted);max-width:62ch;margin-top:18px}
.meta{display:flex;flex-wrap:wrap;gap:8px 20px;margin-top:20px;font:400 13px var(--mono);color:var(--ink-muted)}
.meta b{color:var(--ink);font-weight:500}
section{padding-block:clamp(32px,5vw,56px);border-top:1px solid var(--line)}
.sec-head{display:grid;gap:10px;margin-bottom:24px}
.sec-head p{color:var(--ink-muted);max-width:66ch}
.scroll{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--surface-000)}
table{border-collapse:collapse;width:100%;font-size:15px}
th,td{padding:12px 16px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
tbody tr:last-child th,tbody tr:last-child td{border-bottom:0}
thead th{font:500 12px var(--sans);color:var(--ink-muted);white-space:nowrap;background:var(--surface-200)}
tbody th{font-weight:500;white-space:nowrap}
.r{text-align:right}
.num{font-family:var(--mono);font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}
.muted{color:var(--ink-muted)}
.ver{font:400 13px var(--mono);color:var(--ink-muted);white-space:nowrap}
.setup{color:var(--ink-muted);font-size:13px;min-width:260px;line-height:1.5}
.rate{display:grid;grid-template-columns:minmax(120px,1fr) auto;gap:14px;align-items:center;min-width:240px}
.bar{height:8px;background:var(--surface-200);border:1px solid var(--line);border-radius:2px;overflow:hidden}
.bar i{display:block;height:100%;background:var(--line-strong)}
tr.ours .bar i{background:var(--flash)}
tr.ours th span{font:500 12px var(--sans);color:var(--flash-ink);margin-left:8px}
.rate b{font:500 16px var(--mono);min-width:6ch;text-align:right}
td.hi,td.mid,td.lo{position:relative}
td.hi{background:color-mix(in srgb,var(--success) 14%,transparent)}
td.mid{background:color-mix(in srgb,var(--flash) 14%,transparent)}
td.lo{background:color-mix(in srgb,var(--danger) 16%,transparent)}
td.na{color:var(--ink-muted)}
td small{display:block;font-size:11px;color:var(--ink-muted)}
.legend{display:flex;flex-wrap:wrap;gap:16px;margin-top:12px;font-size:13px;color:var(--ink-muted)}
.legend span{display:inline-flex;align-items:center;gap:8px}
.legend i{width:12px;height:12px;border-radius:2px;border:1px solid var(--line)}
.legend .hi{background:color-mix(in srgb,var(--success) 30%,transparent)}
.legend .mid{background:color-mix(in srgb,var(--flash) 30%,transparent)}
.legend .lo{background:color-mix(in srgb,var(--danger) 32%,transparent)}
ul.tests{columns:2 340px;column-gap:32px;list-style:none;padding:0;margin:0;font-size:14px}
ul.tests li{break-inside:avoid;padding:10px 0;border-top:1px solid var(--line);color:var(--ink-muted)}
ul.tests code{display:block;color:var(--ink);font-size:13px;overflow-wrap:anywhere}
ul.tests small{display:block;font-size:12.5px;margin-top:4px}
.method{max-width:78ch;color:var(--ink-muted)}
.method p{margin-bottom:18px}
.method ul{margin:0;padding-left:20px;display:grid;gap:12px}
.method code{font-size:13px;color:var(--ink);background:var(--surface-200);border-radius:2px;padding:1px 5px}
footer{border-top:1px solid var(--line);padding-block:28px 40px;font-size:14px;color:var(--ink-muted)}
footer .wrap{display:flex;flex-wrap:wrap;gap:8px 24px;justify-content:space-between}
@media (max-width:720px){.nav nav a:not(.keep){display:none}}
"""


def page(rows, commit, run_url):
    e = html.escape
    ok = [r for r in rows if not r.get("missing")]
    groups = sorted({g for r in ok for g in r["features"]}, key=str.lower)
    date = max((r["date"] for r in ok), default="")

    def name(r):
        return e(NAMES.get(r["server"], r["server"]))

    head = "".join(f"<th scope=col class=r>{name(r)}</th>" for r in ok)

    summary = []
    for r in rows:
        ours = r["server"] == "flashscribe"
        cls = " class=ours" if ours else ""
        tag = "<span>this project</span>" if ours else ""
        if r.get("missing"):
            summary.append(f"<tr{cls}><th scope=row>{name(r)}{tag}</th>"
                           "<td colspan=4 class=na>No result this run: the job failed. See the run log.</td></tr>")
            continue
        width = 100.0 * r["passed"] / r["applicable"] if r["applicable"] else 0
        summary.append(
            f"<tr{cls}><th scope=row>{name(r)}{tag}</th><td class=ver>{e(r['version'])}</td>"
            f"<td><div class=rate><div class=bar><i style=\"width:{width:.1f}%\"></i></div>"
            f"<b>{r['rate']:.1f}%</b></div></td>"
            f"<td class=num>{r['passed']} / {r['applicable']}</td><td class=setup>{e(r['setup'])}</td></tr>")

    feat = []
    for g in groups:
        cells = []
        for r in ok:
            c = r["features"].get(g)
            if c:
                cells.append(f"<td class='num {cell_class(c['passed'], c['applicable'])}'>"
                             f"{pct(c['passed'], c['applicable'])}<small>{c['passed']}/{c['applicable']}</small></td>")
            else:
                cells.append("<td class='num na'>–</td>")
        feat.append(f"<tr><th scope=row>{e(g)}</th>{''.join(cells)}</tr>")

    # Where Flashscribe fails and another server passes: our own to-do list, in public.
    ours = next((r for r in ok if r["server"] == "flashscribe"), None)
    behind = []
    if ours:
        for t, o in sorted(ours["tests"].items()):
            if o in ("failure", "error"):
                others = [NAMES.get(r["server"], r["server"]) for r in ok
                          if r is not ours and r["tests"].get(t) == "passed"]
                if others:
                    why = TEST_DEFECTS.get(t)
                    note = f"<small>Test defect: {e(why)}.</small>" if why else ""
                    behind.append(f"<li><code>{e(t)}</code>Passes on {e(', '.join(others))}.{note}</li>")
    behind_html = (f"<ul class=tests>{''.join(behind)}</ul>" if behind
                   else "<p class=muted>None this run: every test Flashscribe fails also fails on every other server.</p>")

    src = f'<a href="{REPO}/commit/{e(commit)}">{e(commit[:12])}</a>' if commit else "this repository"
    run = f' · <a href="{e(run_url)}">run log</a>' if run_url else ""
    return f"""<!doctype html>
<html lang=en>
<head>
<meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title>S3 Compatibility Scoreboard</title>
<meta name=description content="Ceph's s3-tests run nightly, the same way, against Flashscribe, MinIO, RustFS, SeaweedFS and Garage.">
<meta name=theme-color content="#0e1013">
<link rel=icon href="/img/app-icon.svg" type="image/svg+xml">
<style>{STYLE}</style>
</head>
<body>
<header><div class="wrap nav">
  <a class=brand href="{SITE}/" aria-label="Flashscribe home">
    <img class=dark-only src="/img/wordmark-reversed.svg" alt="Flashscribe" width=160 height=24>
    <img class=light-only src="/img/wordmark.svg" alt="Flashscribe" width=160 height=24>
  </a>
  <nav aria-label=Main>
    <a href="{SITE}/#migrate">Migrate</a>
    <a href="{SITE}/#features">Features</a>
    <a href="{SITE}/#deploy">Deploy</a>
    <a class=keep href="{SITE}/scoreboard/" aria-current=page>Scoreboard</a>
    <a class=keep href="{REPO}">GitHub</a>
  </nav>
</div></header>

<main>
<div class="wrap hero">
  <h1>S3 compatibility scoreboard</h1>
  <p class=lede>Ceph's <a href="{S3TESTS}">s3-tests</a>, pinned, run every night in the same way against five
  S3 servers. Higher means closer to how AWS behaves on these tests.</p>
  <p class=meta><span>Last run <b>{e(date)}</b></span><span>from {src}{run}</span>
  <span><a href="scoreboard.json">scoreboard.json</a></span></p>
</div>

<section><div class=wrap>
  <div class=scroll><table>
  <thead><tr><th scope=col>Server</th><th scope=col>Version</th><th scope=col>Pass rate</th>
  <th scope=col class=r>Passed / applicable</th><th scope=col>How it was run</th></tr></thead>
  <tbody>{''.join(summary)}</tbody></table></div>
</div></section>

<section><div class=wrap>
  <div class=sec-head><h2>By feature</h2>
  <p>Pass rate per group of tests. Small numbers are passed / applicable.</p></div>
  <div class=scroll><table>
  <thead><tr><th scope=col>Feature</th>{head}</tr></thead>
  <tbody>{''.join(feat)}</tbody></table></div>
  <p class=legend><span><i class=hi></i>90% or more</span><span><i class=mid></i>60 to 89%</span>
  <span><i class=lo></i>below 60%</span></p>
</div></section>

<section><div class=wrap>
  <div class=sec-head><h2>Where Flashscribe is behind</h2>
  <p>Tests Flashscribe fails that at least one other server passes: our to-do list, in public.</p></div>
  {behind_html}
</div></section>

<section><div class=wrap><div class=method>
  <div class=sec-head><h2>Method</h2></div>
<p>Two caveats first. s3-tests was written for Ceph's RADOS Gateway and checks AWS behaviour closely,
ACLs and per-user bucket ownership included; some servers leave those out on purpose, and score lower for
it. And Flashscribe is developed against this suite (its CI fails below 95%), so it is tuned to it;
a high score here says it follows AWS closely on these tests, not that it is better at everything.</p>
<ul>
<li>One s3-tests commit for every server; the test files <code>test_s3.py</code>, <code>test_headers.py</code>
and <code>test_s3select.py</code>. Each server runs on one machine with its default settings, from its own
image or release; how each was started is in the table above and in
<a href="{REPO}/blob/master/tests/s3-compat/scoreboard/run.sh">run.sh</a>.</li>
<li>Left out for every server: tests marked as RGW-specific or failing on AWS itself, IAM/STS/S3 Control
tests (outside the S3 API), bucket logging, transitions to cloud tiers, lifecycle expiration (needs a
test-only accelerated day) and SSE-C (s3-tests runs over plain HTTP, which SSE-C rightly refuses).</li>
<li>Three users from the s3-tests fixtures. Owner IDs and display names are read back from each server.
Servers without per-user bucket ownership give every user access to every bucket, so the tests that keep
one user out of another's buckets fail there.</li>
<li>When a server does not implement ListObjectVersions, the test fixture's cleanup lists plain objects
instead, so that every test is not failed by cleanup alone. Versioning tests still fail there. A bucket the
cleanup cannot delete is left behind rather than failing every later test's setup; the test that left it
counts as failed.</li>
<li>The pass rate is passed / (passed + failed + errors). The full outcome of every test for every server is
in <a href="scoreboard.json">scoreboard.json</a>.</li>
<li>Flashscribe's own CI runs the larger suite with test-only settings (an accelerated lifecycle day, SSE-C
over HTTP); that figure, quoted in the README, is higher than the one here and is not comparable.</li>
<li>Think a server is set up unfairly? Open an issue or a pull request against run.sh. Settings from a
server's maintainers are welcome.</li>
</ul>
</div></div></section>
</main>
<footer><div class=wrap>
  <span>Built by <a href="{REPO}/blob/master/.github/workflows/scoreboard.yml">scoreboard.yml</a>.
  The software was tested as published; these numbers say nothing about performance or durability.</span>
  <span>Apache-2.0</span>
</div></footer>
</body></html>
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("out")
    ap.add_argument("--commit", default="")
    ap.add_argument("--run-url", default="")
    a = ap.parse_args()
    rows = load(a.results)
    if not any(not r.get("missing") for r in rows):
        print("no results", file=sys.stderr)
        return 1
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "index.html"), "w") as f:
        f.write(page(rows, a.commit, a.run_url))
    with open(os.path.join(a.out, "scoreboard.json"), "w") as f:
        json.dump({"commit": a.commit, "servers": rows}, f, indent=1)
    for r in rows:
        print(f"{r['server']:12} " + ("no result" if r.get("missing") else f"{r['rate']:5.1f}%  {r['passed']}/{r['applicable']}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
