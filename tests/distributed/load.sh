#!/usr/bin/env bash
# Load, node loss and rolling upgrade (M6 exit criteria), on four
# processes (one 4+4 erasure set, metadata on Raft ranges), with `fsc
# bench` (warp-style mixed load; every GET verified) spread over all nodes
# and retrying another node when one is unreachable, as a load balancer
# would:
#   1. baseline;
#   2. a node killed under load, then restarted: no request may fail;
#   3. a rolling upgrade to a new build under load (`fsc admin update`):
#      no request may fail, every node must end on the new build;
#   4. an upgrade to a build that fails at startup: that node must roll
#      itself back and the rollout must stop.
#
#   tests/distributed/load.sh            (BENCH_SECS=20 by default)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/www"
SECS=${BENCH_SECS:-20}
cleanup() {
  pkill -f "flashscribe server --address 127.0.0.1:94" 2>/dev/null || true
  [ -n "${WWW:-}" ] && kill "$WWW" 2>/dev/null
  [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"
}
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
# The nodes run a copy of the binary that can be replaced in place.
cp "$B/flashscribe" "$W/flashscribe"
F="$B/fsc"

export FLASHSCRIBE_CLUSTER_METADATA=on FLASHSCRIBE_CLUSTER_NODES=4
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$W/flashscribe" server --address "127.0.0.1:940$i" "$W/n$i/d{1...2}" "$@" >> "$W/n$i.log" 2>&1 &
}
wait_ready() { for _ in $(seq 1 900); do curl -fsS -o /dev/null "http://127.0.0.1:940$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 not ready" >&2; tail -20 "$W/n$1.log" >&2; return 1; }

start 1 --cluster-init
for _ in $(seq 1 100); do [ -s "$W/n1/d1.cluster/join-token" ] && break; sleep 0.1; done
TOKEN=$(cat "$W/n1/d1.cluster/join-token")
for i in 2 3 4; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9401; done
for i in 1 2 3 4; do wait_ready "$i"; "$F" alias set "n$i" "http://127.0.0.1:940$i" admin adminsecret123 >/dev/null; done
"$F" mb n1/bench >/dev/null
HOSTS=n1,n2,n3,n4/bench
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

echo "2. node 3 killed under load, then restarted"
bench "$((SECS * 2))s" "$W/b2.json" & BP=$!
sleep $((SECS / 2)); pkill -f "flashscribe server --address 127.0.0.1:9403"
sleep "$SECS"; start 3
wait $BP; summary "$W/b2.json"
wait_ready 3
[ "$(errors "$W/b2.json")" = 0 ] || { echo "requests failed while a node was down"; cat "$W/b2.json.err"; exit 1; }

echo "3. rolling upgrade under load"
cp "$W/flashscribe" "$W/www/flashscribe.new"
head -c 64 /dev/urandom >> "$W/www/flashscribe.new"   # a different build of the same code
SUM=$(sha256sum "$W/www/flashscribe.new" | cut -d' ' -f1)
NEW=${SUM:0:16}
(cd "$W/www" && exec python3 -m http.server 18765 --bind 127.0.0.1 >/dev/null 2>&1) & WWW=$!
sleep 1
: > "$W/b3.err"; rm -f "$W/b3.stop"
( n=0; while [ ! -f "$W/b3.stop" ]; do n=$((n+1)); bench 10s "$W/b3.$n.json"
    [ -s "$W/b3.$n.json" ] || { cat "$W/b3.$n.json.err" >> "$W/b3.failed"; sleep 1; }; done ) & BP=$!
"$F" admin update n1 --url http://127.0.0.1:18765/flashscribe.new --sha256 "$SUM" --timeout 180s
touch "$W/b3.stop"; wait $BP
total=0; for f in "$W"/b3.*.json; do [ -s "$f" ] || continue; e=$(errors "$f"); total=$((total + e)); summary "$f"; done
if [ -s "$W/b3.failed" ]; then echo "  bench runs that could not start:"; head -3 "$W/b3.failed"; total=$((total + 1)); fi
for i in 1 2 3 4; do
  b=$("$F" --json admin info "n$i" | python3 -c 'import json,sys;print(json.load(sys.stdin)["build"])')
  [ "$b" = "$NEW" ] || { echo "node $i runs build $b, not $NEW"; exit 1; }
done
echo "  every node runs build $NEW; requests failed during the rollout: $total"
[ "$total" = 0 ]

echo "4. an upgrade to a build that fails at startup"
cp "$W/flashscribe" "$W/www/flashscribe.bad"
head -c 64 /dev/urandom >> "$W/www/flashscribe.bad"
BADSUM=$(sha256sum "$W/www/flashscribe.bad" | cut -d' ' -f1)
# Every node is told (through its environment) to fail when it runs that build.
pkill -f "flashscribe server --address 127.0.0.1:94"; sleep 1
export FLASHSCRIBE_TEST_FAIL_START_BUILD=${BADSUM:0:16}
for i in 1 2 3 4; do start "$i"; done
for i in 1 2 3 4; do wait_ready "$i"; done
if "$F" admin update n1 --url http://127.0.0.1:18765/flashscribe.bad --sha256 "$BADSUM" --timeout 40s; then
  echo "the rollout should have stopped"; exit 1
fi
sleep 2
builds=$(for i in 1 2 3 4; do "$F" --json admin info "n$i" | python3 -c 'import json,sys;print(json.load(sys.stdin)["build"])'; done | sort -u)
echo "  builds after the failed rollout: $builds"
[ "$builds" = "$NEW" ]
grep -h "rolling back" "$W"/n*.log | head -1
echo "load: ok"
