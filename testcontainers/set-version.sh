#!/usr/bin/env bash
# Stamps VERSION (X.Y.Z) into the Python, Node and Java manifests. The Go
# module has no version in a file: it is the tag testcontainers/go/vX.Y.Z.
#   testcontainers/set-version.sh 0.2.0
set -euo pipefail
v=${1:?usage: set-version.sh X.Y.Z}
[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must be X.Y.Z, got $v" >&2; exit 1; }
cd "$(dirname "$0")"
python3 - "$v" <<'PY'
import json, re, sys
v = sys.argv[1]
p = "python/pyproject.toml"
s = open(p).read()
s, n = re.subn(r'(?m)^version = "[^"]*"$', f'version = "{v}"', s, count=1)
assert n == 1, p
open(p, "w").write(s)
for p in ("node/package.json",):
    d = json.load(open(p))
    d["version"] = v
    open(p, "w").write(json.dumps(d, indent=2) + "\n")
p = "node/package-lock.json"
d = json.load(open(p))
d["version"] = v
d["packages"][""]["version"] = v
open(p, "w").write(json.dumps(d, indent=2) + "\n")
p = "java/pom.xml"
s = open(p).read()
s, n = re.subn(r"(<artifactId>testcontainers-flashscribe</artifactId>\s*<version>)[^<]*(</version>)",
              rf"\g<1>{v}\g<2>", s, count=1)
assert n == 1, p
open(p, "w").write(s)
PY
grep -H '^version' python/pyproject.toml
grep -H '"version"' node/package.json
grep -H -m1 -A1 '<artifactId>testcontainers-flashscribe' java/pom.xml | tail -1
