#!/usr/bin/env bash
# Server pools on one node: two pools from the command line (MinIO's
# convention: each `{...}` argument is a pool), objects of every shape,
# then pool 0 is decommissioned through fsc while reads go on. Every object
# must read back byte-for-byte, no read may fail, pool 0's drives must end
# up without shard files, new writes must avoid it, and everything must
# survive a restart. Then the retired pool leaves the command line: one
# more start moves the metadata replicas off it (drive identities record
# which drive is which), and the node runs without pool 0's drives, given
# in a different order.
#
#   tests/pools/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj" "$W/got"
PORT=${FS_PORT:-9660}
cleanup() { [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"

DRIVES=("$W/p0/d{1...4}" "$W/p1/d{1...4}")
start() {
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    "$B/flashscribe" server --address "127.0.0.1:$PORT" "${DRIVES[@]}" >> "$W/server.log" 2>&1 &
  PID=$!
  for _ in $(seq 1 100); do curl -fsS -o /dev/null "http://127.0.0.1:$PORT/health/live" 2>/dev/null && return; sleep 0.1; done
  echo "server did not start"; cat "$W/server.log"; exit 1
}
start
F="$B/fsc"
$F alias set s "http://127.0.0.1:$PORT" admin adminsecret123 >/dev/null
$F admin pool list s
$F mb s/data >/dev/null

sizes=(10 5000 300000 2500000 7000000)
for i in $(seq 1 50); do
  head -c "${sizes[$((i % 5))]}" /dev/urandom > "$W/obj/o$i"
  $F cp "$W/obj/o$i" "s/data/o$i" >/dev/null
done
count() { find "$W/$1" -name 's-*' -type f | wc -l; }
echo "shard files: pool 0 $(count p0), pool 1 $(count p1)"
[ "$(count p0)" -gt 0 ] && [ "$(count p1)" -gt 0 ] || { echo "both pools should hold data"; exit 1; }

# Continuous reads during the decommission.
: > "$W/rerr"
( while [ ! -f "$W/stop" ]; do
    o=o$(( RANDOM % 50 + 1 ))
    $F cat "s/data/$o" 2>/dev/null | cmp -s "$W/obj/$o" - || echo "$o" >> "$W/rerr"
  done ) & READER=$!
$F admin decommission start s 0
for _ in $(seq 1 240); do
  st=$($F --json admin decommission status s | python3 -c 'import json,sys;print(json.load(sys.stdin).get("state",""))')
  [ "$st" = done ] && break; sleep 0.5
done
touch "$W/stop"; wait $READER
$F admin decommission status s
[ "$st" = done ] || { echo "decommission did not finish"; tail "$W/server.log"; exit 1; }
echo "reads that failed during the decommission: $(wc -l < "$W/rerr")"
[ ! -s "$W/rerr" ]

sleep 1
echo "shard files after: pool 0 $(count p0), pool 1 $(count p1)"
[ "$(count p0)" -eq 0 ]
for i in $(seq 1 50); do $F cat "s/data/o$i" | cmp -s "$W/obj/o$i" - || { echo "o$i differs"; exit 1; }; done
echo "all 50 objects read back"

head -c 3000000 /dev/urandom > "$W/obj/after"
$F cp "$W/obj/after" s/data/after >/dev/null
[ "$(count p0)" -eq 0 ] || { echo "a write landed in the retired pool"; exit 1; }

kill "$PID"; wait "$PID" 2>/dev/null || true; start
# Captured, not piped into `head`: closing the pipe early makes fsc fail
# writing the rest ("Broken pipe"), which pipefail turns into a failure.
pools=$($F admin pool list s)
[[ "${pools%%$'\n'*}" == *retired* ]] || { echo "pool 0 should still be retired after a restart"; echo "$pools"; exit 1; }
for i in 1 2 3 4 5 after; do o=o$i; [ "$i" = after ] && o=after; $F cat "s/data/$o" | cmp -s "$W/obj/$o" -; done
$F admin rebalance start s >/dev/null
grep -q "the metadata is on a retired pool" "$W/server.log" || { echo "no metadata move scheduled"; exit 1; }

# One more start moves the metadata; then pool 0's drives go, and pool 1's
# are given in another order.
kill "$PID"; wait "$PID" 2>/dev/null || true; start
grep -q "metadata replicas moved" "$W/server.log" || { echo "the metadata did not move"; exit 1; }
kill "$PID"; wait "$PID" 2>/dev/null || true
mv "$W/p0" "$W/p0.gone"
DRIVES=("$W/p1/d4" "$W/p1/d2" "$W/p1/d1" "$W/p1/d3")
start
for i in $(seq 1 50) after; do o=o$i; [ "$i" = after ] && o=after; $F cat "s/data/$o" | cmp -s "$W/obj/$o" - || { echo "$o differs without pool 0"; exit 1; }; done
head -c 2000000 /dev/urandom > "$W/obj/late"
$F cp "$W/obj/late" s/data/late >/dev/null
$F cat s/data/late | cmp -s "$W/obj/late" -
if grep -q "WARNING: no drive given" "$W/server.log"; then echo "a retired pool's absent drives were reported as missing"; exit 1; fi
echo "all 51 objects read back without pool 0's drives, pool 1's drives reordered; a new write works"
echo "pools: ok"
