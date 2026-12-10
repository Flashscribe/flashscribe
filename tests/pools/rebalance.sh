#!/usr/bin/env bash
# Rebalancing between pools on one node. All pools share one filesystem
# here, so the test gives each drive a capacity of its own
# (FLASHSCRIBE_TEST_DRIVE_BYTES: free space = that capacity minus what the
# drive holds). Pool 0 is filled, pool 1 is added empty, and
# `fsc admin rebalance start` must move versions until the pools' free
# fractions are within a few percent, while reads go on: no read may fail,
# every object must read back byte-for-byte, also after a restart.
#
#   tests/pools/rebalance.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj"
PORT=${FS_PORT:-9670}
cleanup() { [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"

# 80 MB per drive, both pools.
export FLASHSCRIBE_TEST_DRIVE_BYTES="$W/p0=80000000;$W/p1=80000000"
DRIVES=("$W/p0/d{1...4}")
start() {
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    "$B/flashscribe" server --address "127.0.0.1:$PORT" "${DRIVES[@]}" >> "$W/server.log" 2>&1 &
  PID=$!
  for _ in $(seq 1 100); do curl -fsS -o /dev/null "http://127.0.0.1:$PORT/health/live" 2>/dev/null && return; sleep 0.1; done
  echo "server did not start"; cat "$W/server.log"; exit 1
}
stop() { kill "$PID"; wait "$PID" 2>/dev/null || true; }
F="$B/fsc"
start
$F alias set s "http://127.0.0.1:$PORT" admin adminsecret123 >/dev/null
$F mb s/data >/dev/null
for i in $(seq 1 40); do
  head -c $((1500000 + i * 1000)) /dev/urandom > "$W/obj/o$i"
  $F cp "$W/obj/o$i" "s/data/o$i" >/dev/null
done
echo "pool 0: 40 objects written"

stop
DRIVES=("$W/p0/d{1...4}" "$W/p1/d{1...4}")
start
cat > "$W/frac.py" <<'PY'
import json, sys
out = []
for p in json.load(sys.stdin)["pools"]:
    t = p.get("totalBytes") or 0
    out.append(f"{(p.get('freeBytes') or 0) / t:.3f}" if t else "?")
print(" ".join(out))
PY
fractions() { $F --json admin pool list s | python3 "$W/frac.py"; }
count() { find "$W/$1" -name 's-*' -type f | wc -l; }
sleep 6 # a capacity refresh
echo "free fractions before: $(fractions); shard files: pool 0 $(count p0), pool 1 $(count p1)"

: > "$W/rerr"
( while [ ! -f "$W/stop" ]; do
    o=o$(( RANDOM % 40 + 1 ))
    $F cat "s/data/$o" 2>/dev/null | cmp -s "$W/obj/$o" - || echo "$o" >> "$W/rerr"
  done ) & READER=$!
$F admin rebalance start s >/dev/null
for _ in $(seq 1 240); do
  st=$($F --json admin rebalance status s | python3 -c 'import json,sys;print(json.load(sys.stdin).get("state",""))')
  [ "$st" = done ] && break; sleep 0.5
done
touch "$W/stop"; wait $READER
[ "$st" = done ] || { echo "rebalance did not finish"; $F --json admin rebalance status s; echo; echo "free fractions: $(fractions)"; grep -v "^erasure\|^flashscribe" "$W/server.log" | tail; exit 1; }
sleep 6
fr=$(fractions)
echo "free fractions after: $fr; shard files: pool 0 $(count p0), pool 1 $(count p1)"
echo "reads that failed during the rebalance: $(wc -l < "$W/rerr")"
[ ! -s "$W/rerr" ]
[ "$(count p1)" -gt 0 ] || { echo "nothing moved to pool 1"; exit 1; }
python3 -c '
import sys
a, b = map(float, sys.argv[1].split())
print(f"difference {abs(a - b):.3f}")
sys.exit(0 if abs(a - b) <= 0.10 else 1)' "$fr" || { echo "pools are not balanced"; exit 1; }
for i in $(seq 1 40); do $F cat "s/data/o$i" | cmp -s "$W/obj/o$i" - || { echo "o$i differs"; exit 1; }; done
stop; start
for i in $(seq 1 40); do $F cat "s/data/o$i" | cmp -s "$W/obj/o$i" - || { echo "o$i differs after a restart"; exit 1; }; done
echo "all 40 objects read back, also after a restart"
echo "rebalance: ok"
