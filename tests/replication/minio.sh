#!/usr/bin/env bash
# Bucket replication from Flashscribe to MinIO (run as a black box): the
# replica requests Flashscribe sends are MinIO's own (`x-minio-source-*`
# headers, `x-amz-replication-status: REPLICA` and the version in
# `?versionId=` on the PUT, delete markers as `DELETE ?versionId=` with the marker header),
# so a MinIO bucket can be a replication target, as it is for another MinIO.
#
# A versioned bucket on Flashscribe replicates (async, delete markers
# included) to a versioned bucket on MinIO. After writes of several
# versions, a multipart object, delete markers and tag changes, and once the
# queue is empty, MinIO must list the same versions in the same order (the
# same ids, written by MinIO in its UUID form), with the same sizes, ETags,
# contents and tags, each marked REPLICA.
#
#   MINIO=/path/to/minio tests/replication/minio.sh
#
# Without MINIO, a second Flashscribe server stands in for MinIO.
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

FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
  "$B/flashscribe" server --address 127.0.0.1:9230 "$W/fs{1...4}" > "$W/flashscribe.log" 2>&1 &
PIDS="$PIDS $!"
wait_http http://127.0.0.1:9230/health/live
$F alias set fs http://127.0.0.1:9230 admin adminsecret123 >/dev/null

if [ -n "${MINIO:-}" ]; then
  MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin \
    "$MINIO" server --address 127.0.0.1:9240 --console-address 127.0.0.1:9241 "$W/mn{1...4}" > "$W/minio.log" 2>&1 &
  PIDS="$PIDS $!"
  wait_http http://127.0.0.1:9240/minio/health/live
  echo "target: MinIO $("$MINIO" --version 2>/dev/null | head -1)"
else
  FLASHSCRIBE_ROOT_USER=minioadmin FLASHSCRIBE_ROOT_PASSWORD=minioadmin \
    "$B/flashscribe" server --address 127.0.0.1:9240 "$W/mn{1...4}" > "$W/target.log" 2>&1 &
  PIDS="$PIDS $!"
  wait_http http://127.0.0.1:9240/health/live
  echo "target: Flashscribe standing in for MinIO (MINIO not set)"
fi
$F alias set mn http://127.0.0.1:9240 minioadmin minioadmin >/dev/null

$F mb --with-versioning fs/data >/dev/null
$F mb --with-versioning mn/data >/dev/null
$F replicate add fs/data --remote-bucket mn/data --replicate delete,delete-marker

blob() { head -c "$2" /dev/urandom > "$W/obj/$1"; echo "$W/obj/$1"; }
for k in a b c; do
  for v in 1 2 3; do
    $F cp --attr "x-amz-meta-rev=$v" "$(blob $k$v $((v * 1500 + ${#k})))" "fs/data/$k" >/dev/null
  done
done
$F cp "$(blob big $((70 << 20)))" fs/data/big.bin >/dev/null   # multipart
$F rm fs/data/b >/dev/null                                    # a delete marker on top
$F cp "$(blob c4 9000)" fs/data/c >/dev/null
$F rm fs/data/c >/dev/null
$F cp "$(blob c5 7000)" fs/data/c >/dev/null                   # a version above a marker
$F tag set fs/data/a "team=ops&tier=gold" >/dev/null
echo "writes done"

drained() {
  $F --json replicate ls fs/data | python3 -c '
import json, sys
v = json.load(sys.stdin)
sys.exit(0 if all(t.get("pending", 0) == 0 for t in v["targets"]) else 1)'
}
for _ in $(seq 1 240); do drained && break; sleep 0.5; done
if ! drained; then
  echo "the queue did not drain"; $F replicate queue fs/data; tail -20 "$W/flashscribe.log"
  echo "--- source versions"; $F ls --recursive --versions fs/data || true
  echo "--- target versions"; $F ls --recursive --versions mn/data || true
  [ -f "$W/minio.log" ] && { echo "--- MinIO log"; tail -30 "$W/minio.log"; }
  exit 1
fi

# Version ids compared without dashes, lowercased: MinIO keeps a
# Flashscribe id (32 hex digits) as a UUID and prints it with dashes.
listing() { $F --json ls --recursive --versions "$1/data" | python3 -c '
import json, sys
for l in sys.stdin:
    v = json.loads(l)
    print(v["key"], v["versionId"].replace("-", "").lower(), v.get("size", 0), v.get("etag", ""),
          v.get("isDeleteMarker", False), v.get("isLatest", False))'; }
listing fs > "$W/fs.lst"; listing mn > "$W/mn.lst"
if ! diff "$W/fs.lst" "$W/mn.lst" > "$W/diff"; then
  echo "the buckets differ (< Flashscribe, > target):"; cat "$W/diff"; tail -20 "$W/flashscribe.log"; exit 1
fi
echo "versions and delete markers identical, in order: $(wc -l < "$W/fs.lst")"
n=0
for k in $($F --json ls --recursive fs/data | python3 -c 'import json,sys; [print(json.loads(l)["key"]) for l in sys.stdin]'); do
  cmp -s <($F cat "fs/data/$k") <($F cat "mn/data/$k") || { echo "$k: contents differ"; exit 1; }
  [ "$($F --json tag list "fs/data/$k")" = "$($F --json tag list "mn/data/$k")" ] || { echo "$k: tags differ"; exit 1; }
  st=$($F --json stat "mn/data/$k" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("x-amz-replication-status",""))')
  [ "$st" = REPLICA ] || { echo "$k: replication status on the target is '$st', not REPLICA"; bad=1; }
  n=$((n + 1))
done
[ -z "${bad:-}" ] || exit 1
echo "latest contents, tags and REPLICA status identical: $n objects"
echo "replication to ${MINIO:+MinIO}${MINIO:-a stand-in}: ok"
