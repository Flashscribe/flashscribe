#!/usr/bin/env bash
# Two nodes killed at once under load (M6 exit criterion: "kill any M nodes
# under load with zero errors on reads"). Six processes with three drives
# each: three 3+3 erasure sets with one drive per node, and object metadata
# on Raft ranges with five voters, so two nodes down leave every set a write
# quorum and every range a quorum. `fsc bench` (every GET verified) runs over
# all nodes and retries another node when one is unreachable, as a load
# balancer would. Then the two come back and healing rebuilds their shards.
#
#   tests/distributed/two-down.sh            BENCH_SECS=20 by default
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
SECS=${BENCH_SECS:-20}
cleanup() {
  pkill -f "flashscribe server --address 127.0.0.1:95" 2>/dev/null || true
  [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"
}
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
F="$B/fsc"

export FLASHSCRIBE_CLUSTER_METADATA=on FLASHSCRIBE_CLUSTER_NODES=6
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$B/flashscribe" server --address "127.0.0.1:950$i" "$W/n$i/d{1...3}" "$@" >> "$W/n$i.log" 2>&1 &
}
wait_ready() { for _ in $(seq 1 900); do curl -fsS -o /dev/null "http://127.0.0.1:950$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 not ready" >&2; tail -20 "$W/n$1.log" >&2; return 1; }

start 1 --cluster-init
for _ in $(seq 1 100); do [ -s "$W/n1/d1.cluster/join-token" ] && break; sleep 0.1; done
TOKEN=$(cat "$W/n1/d1.cluster/join-token")
for i in 2 3 4 5 6; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9501; done
for i in 1 2 3 4 5 6; do wait_ready "$i"; "$F" alias set "n$i" "http://127.0.0.1:950$i" admin adminsecret123 >/dev/null; done
grep -h "erasure set" "$W/n1.log" | tail -1
"$F" mb n1/bench >/dev/null
# Metadata ranges must reach five voters before the test means anything.
for _ in $(seq 1 120); do
  v=$("$F" --json admin cluster status n1 | python3 -c '
import json, sys
s = json.load(sys.stdin)
print(min((len(r["voters"]) for r in s["ranges"] if r["range"] != "0"), default=0))')
  [ "$v" -ge 5 ] && break; sleep 1
done
echo "metadata ranges have at least $v voters"
[ "$v" -ge 5 ]

HOSTS=n1,n2,n3,n4,n5,n6/bench
bench() { "$F" bench "$HOSTS" --duration "$1" --concurrency 16 --size 256KiB --objects 40 --retry-hosts --json > "$2" 2> "$2.err" || true; }
summary() { python3 - "$1" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
parts = [f"{k} {v['opsPerSec']:.0f}/s p99 {v['p99Ms']:.0f}ms" for k, v in r["ops"].items()]
retried = sum(v["retried"] for v in r["ops"].values())
print(f"  {', '.join(parts)}; errors {r['errors']}, retried {retried}")
for k, v in r["ops"].items():
    if v.get("firstError"):
        print(f"    first {k} error: {v['firstError']}")
PY
}
errors() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["errors"])' "$1"; }

echo "1. baseline (${SECS}s)"
bench "${SECS}s" "$W/b1.json"; summary "$W/b1.json"

echo "2. nodes 2 and 5 killed at once under load"
bench "$((SECS * 2))s" "$W/b2.json" & BP=$!
sleep $((SECS / 2))
pkill -f "flashscribe server --address 127.0.0.1:9502"
pkill -f "flashscribe server --address 127.0.0.1:9505"
wait $BP; summary "$W/b2.json"
[ "$(errors "$W/b2.json")" = 0 ] || { echo "requests failed with two nodes down"; cat "$W/b2.json.err"; exit 1; }

echo "3. still two down (${SECS}s), and objects written that must heal later"
bench "${SECS}s" "$W/b3.json"; summary "$W/b3.json"
[ "$(errors "$W/b3.json")" = 0 ] || { echo "requests failed with two nodes down"; exit 1; }
mkdir -p "$W/obj"
"$F" mb n1/keep >/dev/null
for i in $(seq 1 20); do
  head -c $(( i * 50000 )) /dev/urandom > "$W/obj/k$i"
  "$F" cp "$W/obj/k$i" "n$(( i % 4 == 0 ? 1 : i % 4 == 1 ? 3 : i % 4 == 2 ? 4 : 6 ))/keep/k$i" >/dev/null
done
echo "  20 objects written with nodes 2 and 5 down"

echo "4. both back"
start 2; start 5; wait_ready 2; wait_ready 5
bench "${SECS}s" "$W/b4.json"; summary "$W/b4.json"
[ "$(errors "$W/b4.json")" = 0 ] || { echo "requests failed after the nodes came back"; exit 1; }
for i in $(seq 1 20); do "$F" cat "n2/keep/k$i" | cmp -s "$W/obj/k$i" - || { echo "k$i differs (read through node 2)"; exit 1; }; done
echo "  the 20 objects read back through node 2"
t0=$(date +%s)
for _ in $(seq 1 300); do grep -qh "shards_rebuilt: [1-9]" "$W"/n*.log && break; sleep 2; done
grep -h "^heal: " "$W"/n*.log | tail -3 | cut -c1-200
grep -qh "shards_rebuilt: [1-9]" "$W"/n*.log
echo "  healed within $(( $(date +%s) - t0 ))s of the last bench run"
echo "two down: ok"
