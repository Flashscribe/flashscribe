#!/usr/bin/env bash
# M6 exit criterion with warp itself: "kill any M nodes under warp load with
# zero errors on reads". Six processes with three drives each (three 3+3
# erasure sets, one drive per node; metadata ranges with five voters), warp
# `mixed` load (GET, STAT, PUT, DELETE) on the four nodes that stay up, as a
# load balancer that drops dead nodes would send it, and nodes 2 and 5
# killed at once a third of the way in. warp must report no errors.
#
#   tests/distributed/warp.sh            (needs `warp` on PATH; WARP_SECS=60)
set -euo pipefail

command -v warp >/dev/null || { echo "warp is not installed (https://github.com/minio/warp)"; exit 2; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
SECS=${WARP_SECS:-60}
cleanup() {
  pkill -f "flashscribe server --address 127.0.0.1:95" 2>/dev/null || true
  cp "$W/warp.out" "$ROOT/target/warp.out" 2>/dev/null || true # kept for CI
  [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"
}
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"

export FLASHSCRIBE_CLUSTER_METADATA=on FLASHSCRIBE_CLUSTER_NODES=6
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$B/flashscribe" server --address "127.0.0.1:950$i" "$W/n$i/d{1...3}" "$@" >> "$W/n$i.log" 2>&1 &
}
wait_ready() { for _ in $(seq 1 900); do curl -fsS -o /dev/null "http://127.0.0.1:950$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 not ready" >&2; tail -20 "$W/n$1.log" >&2; return 1; }

start 1 --cluster-init
for _ in $(seq 1 100); do [ -s "$W/n1/d1.cluster/join-token" ] && break; sleep 0.1; done
[ -s "$W/n1/d1.cluster/join-token" ] || { echo "node 1 wrote no join token" >&2; tail -40 "$W/n1.log" >&2; exit 1; }
TOKEN=$(cat "$W/n1/d1.cluster/join-token")
for i in 2 3 4 5 6; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9501; done
for i in 1 2 3 4 5 6; do wait_ready "$i"; done
"$B/fsc" alias set n1 http://127.0.0.1:9501 admin adminsecret123 >/dev/null
for _ in $(seq 1 120); do
  v=$("$B/fsc" --json admin cluster status n1 | python3 -c '
import json, sys
s = json.load(sys.stdin)
print(min((len(r["voters"]) for r in s["ranges"] if r["range"] != "0"), default=0))')
  [ "$v" -ge 5 ] && break; sleep 1
done
echo "metadata ranges have at least $v voters; $(warp --version 2>&1 | head -1)"

( sleep $((SECS / 3))
  pkill -f "flashscribe server --address 127.0.0.1:9502"
  pkill -f "flashscribe server --address 127.0.0.1:9505"
  echo "nodes 2 and 5 killed" ) & KILLER=$!
timeout $((SECS * 3 + 120)) warp mixed --host 127.0.0.1:9501,127.0.0.1:9503,127.0.0.1:9504,127.0.0.1:9506 \
  --access-key admin --secret-key adminsecret123 \
  --duration "${SECS}s" --concurrent 16 --obj.size 256KiB --objects 200 \
  --noclear > "$W/warp.out" 2>&1 || { echo "warp failed:"; tail -30 "$W/warp.out"; exit 1; }
# Only the killer: a bare `wait` would also wait for the servers.
wait "$KILLER"
echo "warp's summary:"
grep -vE "^\s*$" "$W/warp.out" | grep -iE "operation|average|errors|throughput:" | head -30 || true
# Error lines, not a summary saying there were none (grep finding none is
# the good case, hence `|| true`).
errs() { grep -iE "error" "$W/warp.out" | grep -viE "errors?[: ]+0([^0-9]|$)" || true; }
errors=$(errs | wc -l)
echo "error lines in warp's output: $errors"
[ "$errors" = 0 ] || { errs | head -10; exit 1; }
echo "warp: ok"
