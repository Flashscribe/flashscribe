#!/usr/bin/env bash
# M4 exit criterion, against MinIO itself: `fsc migrate` from a real MinIO
# server (run as a black box) to Flashscribe, and `fsc admin iam import` of
# an archive written by `mc admin cluster iam export`.
#
# The source gets, through plain S3 calls: a bucket with small, inline-sized
# and multipart objects; a versioned bucket with several versions per key,
# delete markers, tags and user metadata; and an object-lock bucket with
# retention and a legal hold. With `mc`: a custom policy, users (one
# disabled), a group with a policy, and a service account.
#
# After the migration every bucket's version listing must match the
# source's in order (key, size, ETag, delete markers), the latest contents
# must be byte-identical, and tags, metadata, retention and legal holds must
# match. After the IAM import the users, group and service account must
# work on Flashscribe with the permissions they had on MinIO.
#
#   MINIO=/path/to/minio MC=/path/to/mc tests/migrate/minio.sh
#
# Without MINIO, a Flashscribe server stands in for the source and the IAM
# part is skipped (to check the script itself where MinIO is not at hand).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj"
cleanup() {
  for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done
  [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"
}
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
F="$B/fsc"
PIDS=""
wait_http() { for _ in $(seq 1 300); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; echo "no answer from $1" >&2; return 1; }

# --- the source --------------------------------------------------------------
if [ -n "${MINIO:-}" ]; then
  MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin \
    "$MINIO" server --address 127.0.0.1:9210 --console-address 127.0.0.1:9211 "$W/src{1...4}" > "$W/minio.log" 2>&1 &
  PIDS="$PIDS $!"
  wait_http http://127.0.0.1:9210/minio/health/cluster # live answers before the drives are formatted
  echo "source: MinIO $("$MINIO" --version 2>/dev/null | head -1)"
else
  FLASHSCRIBE_ROOT_USER=minioadmin FLASHSCRIBE_ROOT_PASSWORD=minioadmin \
    "$B/flashscribe" server --address 127.0.0.1:9210 "$W/src{1...4}" > "$W/source.log" 2>&1 &
  PIDS="$PIDS $!"
  wait_http http://127.0.0.1:9210/health/live
  echo "source: Flashscribe standing in for MinIO (MINIO not set; IAM part skipped)"
fi
$F alias set src http://127.0.0.1:9210 minioadmin minioadmin >/dev/null

# --- the target --------------------------------------------------------------
FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
  "$B/flashscribe" server --address 127.0.0.1:9220 "$W/dst{1...4}" > "$W/target.log" 2>&1 &
PIDS="$PIDS $!"
wait_http http://127.0.0.1:9220/health/live
$F alias set dst http://127.0.0.1:9220 admin adminsecret123 >/dev/null

# --- data --------------------------------------------------------------------
blob() { head -c "$2" /dev/urandom > "$W/obj/$1"; echo "$W/obj/$1"; }
$F mb src/docs >/dev/null
for i in $(seq 1 20); do $F cp "$(blob d$i $((i * 997)))" "src/docs/dir$((i % 3))/d$i" >/dev/null; done
$F cp "$(blob big 200000)" src/docs/big-inline-limit >/dev/null
$F cp "$(blob multi $((70 << 20)))" src/docs/multipart.bin >/dev/null # above fsc's 64 MiB multipart threshold
$F cp --attr "x-amz-meta-owner=alice;Content-Type=text/x-report" "$(blob rep 4000)" src/docs/report >/dev/null
$F tag set src/docs/report "team=ops&tier=gold" >/dev/null

$F mb --with-versioning src/versioned >/dev/null
for k in a b c; do
  for v in 1 2 3; do
    $F cp --attr "x-amz-meta-rev=$v" "$(blob $k$v $((v * 1500 + ${#k})))" "src/versioned/$k" >/dev/null
  done
done
$F rm src/versioned/b >/dev/null            # a delete marker on top
$F cp "$(blob c4 9000)" src/versioned/c >/dev/null
$F rm src/versioned/c >/dev/null
$F cp "$(blob c5 7000)" src/versioned/c >/dev/null # a version above a delete marker
$F tag set src/versioned/a "v=latest" >/dev/null

$F mb --with-lock src/locked >/dev/null
$F cp "$(blob l1 3000)" src/locked/held >/dev/null
$F legalhold set src/locked/held >/dev/null
$F cp "$(blob l2 3000)" src/locked/retained >/dev/null
$F retention set GOVERNANCE 2d src/locked/retained >/dev/null
echo "source: 3 buckets written"

# --- IAM on MinIO, exported by mc --------------------------------------------
if [ -n "${MINIO:-}" ]; then
  : "${MC:?MC (the mc binary) is needed with MINIO}"
  export MC_CONFIG_DIR="$W/mc"
  "$MC" alias set src http://127.0.0.1:9210 minioadmin minioadmin >/dev/null
  cat > "$W/readdocs.json" <<'JSON'
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::docs","arn:aws:s3:::docs/*"]}]}
JSON
  "$MC" admin policy create src readdocs "$W/readdocs.json" >/dev/null
  "$MC" admin user add src alice alicesecret123 >/dev/null
  "$MC" admin policy attach src readdocs --user alice >/dev/null
  "$MC" admin user add src carol carolsecret123 >/dev/null
  "$MC" admin group add src writers carol >/dev/null
  "$MC" admin policy attach src readwrite --group writers >/dev/null
  "$MC" admin user add src bob bobsecret12345 >/dev/null
  "$MC" admin user disable src bob >/dev/null
  "$MC" admin user svcacct add src alice --access-key svcalice123 --secret-key svcalicesecret123 >/dev/null
  (cd "$W" && "$MC" admin cluster iam export src >/dev/null)
  ZIP=$(ls "$W"/*iam-info.zip)
  echo "IAM exported by mc: $(basename "$ZIP") ($(wc -c < "$ZIP") bytes)"
fi

# --- migrate -----------------------------------------------------------------
t0=$(date +%s)
$F migrate --parallel 8 --state "$W/state.json" src dst | tail -3
# The one-line form: URLs with credentials instead of aliases. A dry run
# after the copy finds nothing left to do, and never prints a secret key.
OUT=$($F migrate --dry-run "http://minioadmin:minioadmin@127.0.0.1:9210" "http://admin:adminsecret123@127.0.0.1:9220" 2>&1)
echo "$OUT" | tail -2
if echo "$OUT" | grep -q "adminsecret123"; then echo "FAIL: migrate printed a secret key"; exit 1; fi
echo "migrated in $(( $(date +%s) - t0 ))s"

# --- compare -----------------------------------------------------------------
cat > "$W/cmp.py" <<'PY'
import json, sys
def rows(path):
    out = []
    for line in open(path):
        line = line.strip()
        if line:
            v = json.loads(line)
            etag = v.get("etag", "").strip('"')
            # A multipart ETag depends on the part sizes the copy used.
            out.append((v["key"], v.get("size", 0), "" if "-" in etag else etag, v.get("isDeleteMarker", False)))
    return out
a, b = rows(sys.argv[1]), rows(sys.argv[2])
if a != b:
    print(f"{sys.argv[3]}: version listings differ\n  source {a}\n  target {b}")
    sys.exit(1)
print(f"{sys.argv[3]}: {len(a)} versions and delete markers match, in order")
PY
fail=0
for b in docs versioned locked; do
  $F --json ls --recursive --versions "src/$b" > "$W/$b.src"
  $F --json ls --recursive --versions "dst/$b" > "$W/$b.dst"
  python3 "$W/cmp.py" "$W/$b.src" "$W/$b.dst" "$b" || fail=1
done
# Latest contents, byte for byte.
n=0
for path in $(for b in docs versioned locked; do $F --json ls --recursive "src/$b" | python3 -c "
import json, sys
for l in sys.stdin:
    print('$b/' + json.loads(l)['key'])"; done); do
  cmp -s <($F cat "src/$path") <($F cat "dst/$path") || { echo "$path: contents differ"; fail=1; }
  n=$((n + 1))
done
echo "latest contents identical: $n objects"
# Headers that must survive: metadata, content type, tags, lock state.
same() { # what, command...
  local what=$1; shift
  local a b
  a=$($F --json "$@" "src/$what" 2>&1 | python3 -c "$PICK" 2>&1 || true)
  b=$($F --json "$@" "dst/$what" 2>&1 | python3 -c "$PICK" 2>&1 || true)
  if [ "$a" != "$b" ]; then echo "$what ($*): source $a, target $b"; fail=1; else echo "  $what $1: $a"; fi
}
PICK='import json,sys; v=json.load(sys.stdin); print(json.dumps({k: v[k] for k in sorted(v) if k.startswith("x-amz-meta-") or k in ("content-type","content-length","x-amz-object-lock-mode","x-amz-object-lock-legal-hold")}))'
same docs/report stat
same versioned/a stat
same locked/held stat
same locked/retained stat
PICK='import json,sys; print(json.dumps(json.load(sys.stdin), sort_keys=True))'
same docs/report tag list
same versioned/a tag list
same locked/held legalhold info
same locked/retained retention info

# --- IAM import --------------------------------------------------------------
if [ -n "${MINIO:-}" ]; then
  $F admin iam import dst "$ZIP"
  as() { $F alias set "$1" http://127.0.0.1:9220 "$2" "$3" "${@:4}" >/dev/null; }
  as alice alice alicesecret123
  as carol carol carolsecret123
  # bob is disabled: alias set would reject his keys, so skip its check (as mc's --api does).
  as bob bob bobsecret12345 --api S3v4
  as svc svcalice123 svcalicesecret123
  expect() { # description, want (ok|denied), command...
    local d=$1 want=$2; shift 2
    if "$@" >/dev/null 2>&1; then got=ok; else got=denied; fi
    if [ "$got" = "$want" ]; then echo "  $d: $got"; else echo "  $d: $got, expected $want"; fail=1; fi
  }
  echo "IAM on Flashscribe after the import:"
  expect "alice reads docs (custom policy)" ok $F cat alice/docs/report
  expect "alice writes docs" denied $F cp "$W/obj/d1" alice/docs/new
  expect "alice reads versioned" denied $F cat alice/versioned/a
  expect "carol writes (group policy readwrite)" ok $F cp "$W/obj/d1" carol/versioned/from-carol
  expect "bob (disabled) reads" denied $F cat bob/docs/report
  expect "alice's service account reads docs" ok $F cat svc/docs/report
  expect "alice's service account writes docs" denied $F cp "$W/obj/d1" svc/docs/new
fi

[ "$fail" = 0 ] || { echo "migration from MinIO: FAILED"; exit 1; }
echo "migration from MinIO: ok"
