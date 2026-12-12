#!/usr/bin/env bash
# Two node failures in a row on a five-node, one-rack cluster: after the
# first node has been unreachable for the dead interval, its metadata
# replicas move to the spare node; a second failure after that leaves every
# range with a quorum, so every write still succeeds and every acknowledged
# write stays readable. (A second failure before the repair, or with every
# node of a range's racks lost, can stop ranges: that is what replicas are
# for.)
#
#   tests/cluster/second-failure.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
cleanup() { pkill -f "flashscribe server --address 127.0.0.1:96" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"

export FLASHSCRIBE_CLUSTER_SPLIT_KEYS=64 FLASHSCRIBE_CLUSTER_MERGE_KEYS=16
DEAD=5
export FLASHSCRIBE_CLUSTER_DEAD_SECS=$DEAD
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$B/flashscribe" server --address "127.0.0.1:960$i" "$W/n$i/d{1...2}" "$@" >> "$W/n$i.log" 2>&1 &
}
wait_up() { for _ in $(seq 1 100); do curl -fsS -o /dev/null "http://127.0.0.1:960$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 did not start" >&2; cat "$W/n$1.log" >&2; return 1; }

start 1 --cluster-init; wait_up 1
for i in 1 2 3 4 5; do "$B/fsc" alias set "n$i" "http://127.0.0.1:960$i" admin adminsecret123 --api S3v4 >/dev/null; done
TOKEN=$("$B/fsc" admin cluster token n1)
for i in 2 3 4 5; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9601; wait_up "$i"; done
sleep 4

: > "$W/acked"; fails=0
put() { # from to: through the nodes in the list
  local from=$1 to=$2; shift 2
  local via=("$@")
  for i in $(seq -w "$from" "$to"); do
    n=${via[$(( 10#$i % ${#via[@]} ))]}
    if timeout 20 "$B/fsc" admin cluster kv put "n$n" "key$i" "v$i" >/dev/null 2>&1; then echo "key$i" >> "$W/acked"; else fails=$((fails+1)); fi
  done
}
put 001 200 1 2 3 4 5
echo "writes through every node: $(wc -l < "$W/acked") acknowledged"

pkill -f "flashscribe server --address 127.0.0.1:9605"
put 201 260 1 2 3 4
echo "node 5 lost: $(wc -l < "$W/acked") acknowledged, $fails failed"
# The dead interval, then time for the moves (snapshots to node 1..4).
sleep $((DEAD + 20))
put 261 300 1 2 3 4
pkill -f "flashscribe server --address 127.0.0.1:9604"
put 301 400 1 2 3
echo "node 4 lost too: $(wc -l < "$W/acked") acknowledged, $fails failed"

timeout 120 "$B/fsc" admin cluster kv ls n1 key | awk '{print $1}' | sort > "$W/have"
sort "$W/acked" > "$W/want"
missing=$(comm -23 "$W/want" "$W/have" | wc -l)
echo "acknowledged but missing: $missing"
[ "$missing" -eq 0 ] && [ "$fails" -eq 0 ]
echo "second failure: ok"
