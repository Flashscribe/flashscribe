#!/usr/bin/env bash
# Distributed pools (M6): a 4-node cluster (pool 0) grows by two nodes as
# pool 1 (`fsc admin cluster pool add`; the running nodes add it to their
# store live, without a restart, while writes go on), new objects
# land in both pools, then pool 0 is decommissioned:
# every object must read back through every node, and pool 0's drives
# must end up without shard files.
#
#   tests/distributed/pools.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj"
cleanup() { pkill -f "flashscribe server --address 127.0.0.1:95" 2>/dev/null || true; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
F="$B/fsc"

export FLASHSCRIBE_CLUSTER_METADATA=on FLASHSCRIBE_CLUSTER_NODES=4
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$B/flashscribe" server --address "127.0.0.1:950$i" "$W/n$i/d{1...2}" "$@" >> "$W/n$i.log" 2>&1 &
}
stop() { pkill -f "flashscribe server --address 127.0.0.1:950$1" || true; sleep 1; }
wait_ready() { for _ in $(seq 1 900); do curl -fsS -o /dev/null "http://127.0.0.1:950$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 not ready" >&2; tail -20 "$W/n$1.log" >&2; return 1; }

start 1 --cluster-init
for _ in $(seq 1 100); do [ -s "$W/n1/d1.cluster/join-token" ] && break; sleep 0.1; done
TOKEN=$(cat "$W/n1/d1.cluster/join-token")
for i in 2 3 4; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9501; done
for i in 1 2 3 4 5 6; do "$F" alias set "n$i" "http://127.0.0.1:950$i" admin adminsecret123 --api S3v4 >/dev/null; done
for i in 1 2 3 4; do wait_ready "$i"; done
"$F" mb n1/data >/dev/null

sizes=(10 5000 300000 2500000)
write() { head -c "${sizes[$(( $1 % 4 ))]}" /dev/urandom > "$W/obj/o$1"; "$F" cp "$W/obj/o$1" "n$2/data/o$1" >/dev/null; }
# Through whichever node answers (as a load balancer would).
write_any() {
  head -c 5000 /dev/urandom > "$W/obj/w$1"
  for n in 1 2 3 4 5 6 1 2 3 4 5 6; do
    timeout 30 "$F" cp "$W/obj/w$1" "n$n/data/w$1" >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  return 1
}
for i in $(seq 1 20); do write "$i" $(( i % 4 + 1 )); done
echo "pool 0: 20 objects written"

# Two more nodes; they wait until an operator adds them as a pool.
for i in 5 6; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9501; done
for n in 5 6; do
  for _ in $(seq 1 150); do grep -q "not in the drive layout" "$W/n$n.log" 2>/dev/null && break; sleep 0.2; done
done
"$F" admin cluster pool add n1
wait_ready 5; wait_ready 6
# No restart: each running node notices and adds the pool to its store.
# Writes go on meanwhile, through any node that answers.
pids() { for i in 1 2 3 4; do pgrep -f "flashscribe server --address 127.0.0.1:950$i"; done | paste -sd' '; }
before=$(pids)
pools_of() { "$F" --json admin pool list "n$1" 2>/dev/null | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["pools"]))' 2>/dev/null || echo 0; }
: > "$W/werr"
( k=1000; while [ ! -f "$W/wstop" ]; do k=$((k+1)); write_any "$k" || echo "$k" >> "$W/werr"; done ) & WP=$!
for i in 1 2 3 4; do
  for _ in $(seq 1 600); do [ "$(pools_of "$i")" = 2 ] && break; sleep 0.5; done
  [ "$(pools_of "$i")" = 2 ] || { echo "node $i did not pick up the new pool"; tail -5 "$W/n$i.log"; exit 1; }
done
touch "$W/wstop"; wait $WP
echo "every node serves both pools; writes that failed meanwhile: $(wc -l < "$W/werr")"
[ ! -s "$W/werr" ]
[ "$(pids)" = "$before" ] || { echo "a node restarted (processes $before, now $(pids))"; exit 1; }
echo "  no node restarted: $(grep -h "added 1 pool" "$W"/n[1-4].log | wc -l) of 4 added the pool live"
"$F" admin pool list n1

for i in $(seq 21 60); do write "$i" $(( i % 6 + 1 )); done
p1=$(find "$W/n5" "$W/n6" -name 's-*' -type f | wc -l)
echo "after growing: $p1 shard files on the new pool"
[ "$p1" -gt 0 ]

"$F" admin decommission start n2 0
for _ in $(seq 1 600); do
  st=$("$F" --json admin decommission status n3 | python3 -c 'import json,sys;print(json.load(sys.stdin).get("state",""))')
  [ "$st" = done ] && break; sleep 0.5
done
"$F" admin decommission status n3
[ "$st" = done ]
sleep 2
p0=$(find "$W"/n[1-4] -name 's-*' -type f | wc -l)
echo "shard files left on pool 0: $p0"
[ "$p0" -eq 0 ]
for i in $(seq 1 60); do
  for n in 1 4 6; do "$F" cat "n$n/data/o$i" | cmp -s "$W/obj/o$i" - || { echo "o$i via n$n differs"; exit 1; }; done
done
echo "all 60 objects read back through nodes 1, 4 and 6"
echo "distributed pools: ok"
