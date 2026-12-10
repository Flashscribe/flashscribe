#!/usr/bin/env bash
# Node memory against metadata size: a 3-node cluster with metadata on Raft
# ranges takes N small objects (1 KiB, stored inline in their metadata, so
# the metadata is most of the data), goes idle, and reports each node's RSS
# and the range state it keeps in memory; then it lists every object
# (loading every range back) and checks the count.
#
#   scripts/bench/metadata-memory.sh [CACHE_MB]     (default 256; 0: no limit)
#   OBJECTS=50000 ...
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
CACHE=${1:-256}
OBJECTS=${OBJECTS:-40000}
cleanup() { pkill -f "flashscribe server --address 127.0.0.1:93" 2>/dev/null || true; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
F="$B/fsc"
export FLASHSCRIBE_CLUSTER_METADATA=on FLASHSCRIBE_CLUSTER_NODES=3 FLASHSCRIBE_CLUSTER_CACHE_MB=$CACHE
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$B/flashscribe" server --address "127.0.0.1:930$i" "$W/n$i/d{1...2}" "$@" >> "$W/n$i.log" 2>&1 &
}
wait_ready() { for _ in $(seq 1 900); do curl -fsS -o /dev/null "http://127.0.0.1:930$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 not ready" >&2; return 1; }
start 1 --cluster-init
for _ in $(seq 1 100); do [ -s "$W/n1/d1.cluster/join-token" ] && break; sleep 0.1; done
TOKEN=$(cat "$W/n1/d1.cluster/join-token")
for i in 2 3; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9301; done
for i in 1 2 3; do wait_ready "$i"; "$F" alias set "n$i" "http://127.0.0.1:930$i" admin adminsecret123 >/dev/null; done
"$F" mb n1/meta >/dev/null

report() {
  for i in 1 2 3; do
    pid=$(pgrep -f "flashscribe server --address 127.0.0.1:930$i")
    rss=$(awk '/VmRSS/{print int($2/1024)}' "/proc/$pid/status")
    "$F" --json admin cluster status "n$i" > "$W/status.json"
    python3 - "$W/status.json" "$i" "$rss" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
m = s.get("memory", {})
mib = m.get("residentBytes", 0) / 2**20
print(f"  node {sys.argv[2]}: RSS {sys.argv[3]} MiB; range state in memory {mib:.1f} MiB, "
      f"replicas evicted {m.get('evictedReplicas', 0)} of {len(s['localReplicas'])}, "
      f"quiet {s.get('quietReplicas', 0)}")
PY
  done
}
echo "== cache ${CACHE} MiB; writing $OBJECTS objects of 1 KiB"
t0=$(date +%s)
# Each worker writes until the total is reached (puts only, objects kept).
"$F" bench n1,n2,n3/meta --duration 3600s --concurrency 16 --size 1KiB --objects 1 --mix put=100 --keep --stop-after "$OBJECTS" > "$W/bench.txt"
echo "  written in $(( $(date +%s) - t0 ))s"
report
echo "== idle 15 s"
cpu() { for i in 1 2 3; do pid=$(pgrep -f "flashscribe server --address 127.0.0.1:930$i"); awk '{print $14 + $15}' "/proc/$pid/stat"; done | paste -sd' '; }
c0=$(cpu); sleep 15; c1=$(cpu)
python3 -c '
import sys, os
a = list(map(int, sys.argv[1].split())); b = list(map(int, sys.argv[2].split()))
hz = os.sysconf("SC_CLK_TCK")
print("  CPU while idle: " + ", ".join(f"node {i+1} {100 * (y - x) / hz / 15:.1f}%" for i, (x, y) in enumerate(zip(a, b))))' "$c0" "$c1"
report
echo "== listing every object (every range loaded again)"
t0=$(date +%s)
n=$("$F" ls --recursive n2/meta | wc -l)
echo "  listed $n objects in $(( $(date +%s) - t0 ))s"
report
echo "== every node restarted, then idle 15 s (what holding the replicas costs, without the write peak)"
pkill -f "flashscribe server --address 127.0.0.1:93"; sleep 2
t0=$(date +%s)
for i in 1 2 3; do start "$i"; done
for i in 1 2 3; do wait_ready "$i"; echo "  node $i ready $(( $(date +%s) - t0 ))s after the restart"; done
sleep 15
report
[ -n "${HOLD:-}" ] && { echo "holding for ${HOLD}s"; sleep "$HOLD"; } || true
