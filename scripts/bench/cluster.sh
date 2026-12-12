#!/usr/bin/env bash
# Throughput of a 4-node cluster on one machine (one 4+4 erasure set over
# every node's drives, metadata on Raft ranges): 4 MiB PUTs, then 4 MiB
# GETs, then a 64 KiB mix, with fsc bench over all nodes. Measures the
# cross-node data path (the storage RPC), not the disks.
#
#   scripts/bench/cluster.sh                BENCH_SECS=15 by default
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
SECS=${BENCH_SECS:-15}
cleanup() { pkill -f "flashscribe server --address 127.0.0.1:94" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
F="$B/fsc"
export FLASHSCRIBE_CLUSTER_METADATA=on FLASHSCRIBE_CLUSTER_NODES=4
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$B/flashscribe" server --address "127.0.0.1:940$i" "$W/n$i/d{1...2}" "$@" >> "$W/n$i.log" 2>&1 &
}
wait_ready() { for _ in $(seq 1 900); do curl -fsS -o /dev/null "http://127.0.0.1:940$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 not ready" >&2; return 1; }
start 1 --cluster-init
for _ in $(seq 1 100); do [ -s "$W/n1/d1.cluster/join-token" ] && break; sleep 0.1; done
TOKEN=$(cat "$W/n1/d1.cluster/join-token")
for i in 2 3 4; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9401; done
for i in 1 2 3 4; do wait_ready "$i"; "$F" alias set "n$i" "http://127.0.0.1:940$i" admin adminsecret123 >/dev/null; done
"$F" mb n1/bench >/dev/null
run() { echo "-- $1, $4 worker(s)"; "$F" bench n1,n2,n3,n4/bench --duration "${SECS}s" --concurrency "$4" --size "$2" --objects 32 --mix "$3" | tail -n +2; }
run "4 MiB PUT" 4MiB put=100 16
run "4 MiB GET" 4MiB get=100 16
run "64 KiB mix" 64KiB get=60,put=30,delete=10 16
# One request at a time: latency, where overlapping shard I/O shows.
run "4 MiB PUT" 4MiB put=100 1
run "4 MiB GET" 4MiB get=100 1
