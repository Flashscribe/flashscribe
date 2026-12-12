#!/usr/bin/env bash
# A real five-process cluster on one machine: init, join with tokens across
# three racks, writes through every node (with range splits), a full
# restart, the loss of a node; every acknowledged write must stay readable.
# Also checks that a forged join token and unsigned transport messages are
# refused.
#
#   tests/cluster/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
cleanup() { pkill -f "flashscribe server --address 127.0.0.1:97" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"

# Small ranges, so 350 keys exercise splits (and merges).
export FLASHSCRIBE_CLUSTER_SPLIT_KEYS=64 FLASHSCRIBE_CLUSTER_MERGE_KEYS=16
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$B/flashscribe" server --address "127.0.0.1:970$i" "$W/n$i/d{1...2}" "$@" >> "$W/n$i.log" 2>&1 &
}
wait_up() { for _ in $(seq 1 100); do curl -fsS -o /dev/null "http://127.0.0.1:970$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 did not start" >&2; cat "$W/n$1.log" >&2; return 1; }

start 1 --cluster-init --rack r0; wait_up 1
for i in 1 2 3 4 5; do "$B/fsc" alias set "n$i" "http://127.0.0.1:970$i" admin adminsecret123 --api S3v4 >/dev/null; done
TOKEN=$("$B/fsc" admin cluster token n1)
racks=(x r0 r1 r2 r1 r2)
for i in 2 3 4 5; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9701 --rack "${racks[$i]}"; wait_up "$i"; done
sleep 4

: > "$W/acked"; fails=0
put() { # from to modulo offset
  for i in $(seq -w "$1" "$2"); do
    n=$(( (10#$i % $3) + $4 ))
    if timeout 20 "$B/fsc" admin cluster kv put "n$n" "key$i" "v$i" >/dev/null 2>&1; then echo "key$i" >> "$W/acked"; else fails=$((fails+1)); fi
  done
}
put 001 150 5 1
echo "writes through every node: $(wc -l < "$W/acked") acknowledged"

pkill -f "flashscribe server --address 127.0.0.1:97"; sleep 1
for i in 1 2 3 4 5; do start "$i"; done
for i in 1 2 3 4 5; do wait_up "$i"; done
put 151 250 5 1
echo "after restarting every node: $(wc -l < "$W/acked") acknowledged"

pkill -f "flashscribe server --address 127.0.0.1:9701"
put 251 350 4 2
echo "after losing node 1: $(wc -l < "$W/acked") acknowledged, $fails failed"

timeout 120 "$B/fsc" admin cluster kv ls n3 key | awk '{print $1}' | sort > "$W/have"
sort "$W/acked" > "$W/want"
missing=$(comm -23 "$W/want" "$W/have" | wc -l)
echo "acknowledged but missing: $missing"
"$B/fsc" admin cluster status n3 | sed -n '/ranges/,$p'

T=$("$B/fsc" admin cluster token n2)
bad=$(curl -s -X POST http://127.0.0.1:9702/flashscribe/cluster/v1/join \
  -d "{\"token\":\"${T%.*}.00\",\"node\":42,\"rack\":\"x\",\"addr\":\"http://x\"}")
unsigned=$(curl -s -o /dev/null -w "%{http_code}" -X POST http://127.0.0.1:9702/flashscribe/cluster/v1/msg --data-binary junk)
echo "forged join token: $bad; unsigned message: $unsigned"

[ "$missing" -eq 0 ] && [ "$fails" -eq 0 ] && [ "$unsigned" = 403 ] && [[ "$bad" == *BadSignature* ]]
echo "cluster: ok"
