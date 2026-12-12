#!/usr/bin/env python3
"""Summarise an s3-tests JUnit report: pass rate, top failure causes, gate check."""
import argparse
import collections
import json
import os
import sys
import xml.etree.ElementTree as ET


# Feature groups for the scoreboard: a test belongs to a group when it has
# one of the group's markers or its name contains one of the words. Most
# s3-tests have no feature marker, hence the words.
FEATURES = {
    "ACLs": ({"object_ownership"}, ["acl"]),
    "bucket policies": ({"bucket_policy", "user_policy"}, ["policy"]),
    "checksums": ({"checksum"}, ["checksum"]),
    "conditional requests": ({"conditional_write"}, ["_if_", "ifmatch", "ifnonematch", "conditional"]),
    "copy": ({"copy"}, ["copy"]),
    "CORS": (set(), ["cors"]),
    "encryption": ({"sse_s3", "bucket_encryption", "encryption"}, ["encryption", "sse"]),
    "lifecycle": ({"lifecycle"}, ["lifecycle"]),
    "listing": ({"list_objects_v2"}, ["list"]),
    "multipart": (set(), ["multipart"]),
    "object lock": ({"object_lock"}, ["object_lock", "retention", "legal_hold"]),
    "POST uploads": (set(), ["post_object"]),
    "presigned URLs": (set(), ["presigned", "expires"]),
    "S3 Select": ({"s3select"}, []),
    "signatures": ({"auth_aws2", "auth_aws4", "auth_common"}, ["_v2_", "_v4_", "auth_"]),
    "tagging": ({"tagging"}, ["tagging", "_tags"]),
    "versioning": ({"versioning", "delete_marker"}, ["versioning", "versioned", "version"]),
    "website": ({"s3website"}, ["website"]),
}


def features(tests, markers_path):
    """{group: {"passed": n, "applicable": n}} over the tests that ran."""
    marks = {}
    if markers_path and os.path.exists(markers_path):
        with open(markers_path) as f:
            marks = json.load(f)
    out = {}
    for name, outcome in tests.items():
        if outcome == "skipped":
            continue
        m = set(marks.get(name, []))
        for group, (gmarks, words) in FEATURES.items():
            if m & gmarks or any(w in name for w in words):
                c = out.setdefault(group, {"passed": 0, "applicable": 0})
                c["applicable"] += 1
                c["passed"] += outcome == "passed"
    return dict(sorted(out.items(), key=lambda kv: kv[0].lower()))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("junit")
    ap.add_argument("--gate", type=float, default=0.0, help="minimum pass %% of applicable tests")
    ap.add_argument("--markdown")
    ap.add_argument("--json")
    ap.add_argument("--markers", help="{test: [markers]} from markers_out.py, for per-feature counts")
    args = ap.parse_args()

    root = ET.parse(args.junit).getroot()
    cases = root.iter("testcase")
    counts = collections.Counter()
    causes = collections.Counter()
    tests = {}
    for case in cases:
        outcome = "passed"
        for child in case:
            if child.tag in ("failure", "error", "skipped"):
                outcome = child.tag
                if child.tag != "skipped":
                    msg = (child.get("message") or child.text or "").strip().splitlines()
                    causes[(msg[0] if msg else "unknown")[:140]] += 1
                break
        counts[outcome] += 1
        tests[case.get("name")] = outcome

    applicable = counts["passed"] + counts["failure"] + counts["error"]
    rate = 100.0 * counts["passed"] / applicable if applicable else 0.0
    ok = rate >= args.gate

    lines = [
        "## S3 compatibility (Ceph s3-tests)",
        "",
        f"**{rate:.1f}%** of applicable tests pass "
        f"({counts['passed']} passed, {counts['failure']} failed, {counts['error']} errors, "
        f"{counts['skipped']} skipped). Gate: {args.gate:.0f}% -> {'PASS' if ok else 'FAIL'}.",
        "",
        "| Top failure causes | Tests |",
        "|---|---|",
    ]
    lines += [f"| `{c.replace('|', '/')}` | {n} |" for c, n in causes.most_common(10)]
    report = "\n".join(lines) + "\n"
    print(report)

    if args.markdown:
        with open(args.markdown, "w") as f:
            f.write(report)
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"pass_rate": rate, "gate": args.gate, **counts,
                       "features": features(tests, args.markers), "tests": tests}, f, indent=1)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(report)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
