#!/usr/bin/env bash
# Bucket replication (M7) between Flashscribe servers.
#
# 1. Active-active: buckets on servers A and B replicate to each other.
#    Both sides take writes (new versions, overwrites, delete markers, a
#    version removed, tag changes, a multipart object, and the same keys
#    written on both sides at once). Once both queues are empty, the two
#    buckets must hold the same versions in the same order (ids, ETags,
#    sizes, delete markers), the same contents and the same tags.
# 2. One-way, sync, to server C: a write is on C when its PUT returns.
#
#   tests/replication/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj"
cleanup() { for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
F="$B/fsc"
PIDS=""
start() { # name port
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    "$B/flashscribe" server --address "127.0.0.1:$2" "$W/$1/d{1...4}" > "$W/$1.log" 2>&1 &
  PIDS="$PIDS $!"
  for _ in $(seq 1 100); do curl -fsS -o /dev/null "http://127.0.0.1:$2/health/live" 2>/dev/null && break; sleep 0.1; done
  $F alias set "$1" "http://127.0.0.1:$2" admin adminsecret123 >/dev/null
}
start a 9711; start b 9712; start c 9713
for s in a b c; do $F mb --with-versioning "$s/data" >/dev/null; done

$F replicate add a/data --remote-bucket b/data
$F replicate add b/data --remote-bucket a/data
$F replicate add a/data --remote-bucket c/data --sync --replicate delete-marker

blob() { head -c "$2" /dev/urandom > "$W/obj/$1"; echo "$W/obj/$1"; }
# Sync to C: there when the PUT returns.
$F cp "$(blob sync1 5000)" a/data/sync-check >/dev/null
$F cat c/data/sync-check | cmp -s "$W/obj/sync1" - || { echo "sync replication: not on C when the PUT returned"; exit 1; }
echo "sync: the object was on C when the PUT returned"

for i in $(seq 1 15); do $F cp "$(blob a$i $((i * 700)))" "a/data/k$i" >/dev/null; done
for i in $(seq 10 25); do $F cp "$(blob b$i $((i * 900)))" "b/data/k$i" >/dev/null; done   # 10-15 on both sides
$F cp "$(blob big $((70 << 20)))" a/data/big.bin >/dev/null                                     # multipart
$F rm a/data/k3 >/dev/null                                                                     # delete marker on A
$F rm b/data/k20 >/dev/null                                                                    # and on B
$F tag set a/data/k5 "team=ops" >/dev/null
$F cp "$(blob a5b 1234)" a/data/k5 >/dev/null
# The same key written on both sides at (nearly) the same time.
for i in 1 2 3; do
  # (Wait for these two only: a bare `wait` would wait for the servers.)
  $F cp "$(blob ra$i 333)" a/data/race >/dev/null & p1=$!
  $F cp "$(blob rb$i 444)" b/data/race >/dev/null & p2=$!
  wait "$p1" "$p2"
done
echo "writes done on both sides"

drained() { # alias: every target's queue empty
  $F --json replicate ls "$1/data" | python3 -c '
import json, sys
v = json.load(sys.stdin)
sys.exit(0 if all(t.get("pending", 0) == 0 for t in v["targets"]) else 1)'
}
for _ in $(seq 1 240); do drained a && drained b && break; sleep 0.5; done
drained a && drained b || { echo "queues did not drain"; $F replicate ls a/data; $F replicate ls b/data; $F replicate queue a/data; $F replicate queue b/data; [ -n "${HOLD:-}" ] && sleep "$HOLD"; exit 1; }
sleep 1

listing() { $F --json ls --recursive --versions "$1/data" | python3 -c '
import json, sys
for l in sys.stdin:
    v = json.loads(l)
    print(v["key"], v["versionId"], v.get("size", 0), v.get("etag", ""), v.get("isDeleteMarker", False), v.get("isLatest", False))'; }
listing a > "$W/a.lst"; listing b > "$W/b.lst"
if ! diff "$W/a.lst" "$W/b.lst" > "$W/diff"; then echo "the buckets differ:"; head -20 "$W/diff"; exit 1; fi
echo "active-active: $(wc -l < "$W/a.lst") versions and delete markers identical on A and B, in order"
n=0
for k in $($F --json ls --recursive a/data | python3 -c 'import json,sys; [print(json.loads(l)["key"]) for l in sys.stdin]'); do
  cmp -s <($F cat "a/data/$k") <($F cat "b/data/$k") || { echo "$k: contents differ"; exit 1; }
  [ "$($F --json tag list "a/data/$k")" = "$($F --json tag list "b/data/$k")" ] || { echo "$k: tags differ"; exit 1; }
  n=$((n + 1))
done
echo "latest contents and tags identical: $n objects"
# Replication status as clients see it.
st=$($F --json stat a/data/k1 | python3 -c 'import json,sys; print(json.load(sys.stdin).get("x-amz-replication-status",""))')
rst=$($F --json stat b/data/k1 | python3 -c 'import json,sys; print(json.load(sys.stdin).get("x-amz-replication-status",""))')
echo "replication status: source $st, replica $rst"
[ "$rst" = REPLICA ]
# C got A's delete marker (that rule replicates markers).
$F cat c/data/k3 >/dev/null 2>&1 && { echo "C: the delete marker was not replicated"; exit 1; }
echo "replication: ok"
