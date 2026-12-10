#!/usr/bin/env bash
# Distributed mode (M6): four processes, two drives each, one 4+4 erasure
# set over all eight drives and object metadata on the cluster's Raft
# ranges. Objects are written through every node and must read back
# byte-for-byte through every other node; then, under continuous reads and
# writes, a node is killed (reads must not fail), brought back, and a
# different node is killed: everything acknowledged, including what was
# written while the first node was down, must still read back.
#
#   tests/distributed/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj" "$W/got"
cleanup() { pkill -f "flashscribe server --address 127.0.0.1:96" 2>/dev/null || true; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"

export FLASHSCRIBE_CLUSTER_METADATA=on FLASHSCRIBE_CLUSTER_NODES=4
start() {
  local i=$1; shift
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    nohup "$B/flashscribe" server --address "127.0.0.1:960$i" "$W/n$i/d{1...2}" "$@" >> "$W/n$i.log" 2>&1 &
}
# Ready means S3 answers (the store is open), not just that the port is up.
wait_ready() { for _ in $(seq 1 600); do curl -fsS -o /dev/null "http://127.0.0.1:960$1/health/live" 2>/dev/null && return 0; sleep 0.1; done; echo "node $1 not ready" >&2; tail -20 "$W/n$1.log" >&2; return 1; }

start 1 --cluster-init
for _ in $(seq 1 100); do [ -s "$W/n1/d1.cluster/join-token" ] && break; sleep 0.1; done
TOKEN=$(cat "$W/n1/d1.cluster/join-token")
for i in 2 3 4; do start "$i" --join "$TOKEN" --join-peer http://127.0.0.1:9601; done
for i in 1 2 3 4; do wait_ready "$i"; "$B/fsc" alias set "n$i" "http://127.0.0.1:960$i" admin adminsecret123 >/dev/null; done
grep -h "erasure set\|metadata:" "$W/n1.log" | head -2

"$B/fsc" mb n1/data >/dev/null
# Objects of every shape: inline (small), erasure-coded, multi-block, multipart.
sizes=(10 5000 200000 1500000 7000000)
: > "$W/acked"
write() { # name node
  local f="$W/obj/$1" sz=${sizes[$(( $(echo "$1" | cksum | cut -d' ' -f1) % ${#sizes[@]} ))]}
  head -c "$sz" /dev/urandom > "$f"
  if timeout 60 "$B/fsc" cp "$f" "n$2/data/$1" >/dev/null 2>&1; then echo "$1" >> "$W/acked"; else echo "write $1 via n$2 failed"; fi
}
check_all() { # nodes... ; every acknowledged object through each node
  local bad=0
  while read -r o; do
    for n in "$@"; do
      if ! timeout 60 "$B/fsc" cat "n$n/data/$o" > "$W/got/$o" 2>/dev/null || ! cmp -s "$W/obj/$o" "$W/got/$o"; then
        echo "read $o via n$n: wrong or failed"; bad=$((bad+1))
      fi
    done
  done < "$W/acked"
  return $bad
}

# IAM is shared: a user created through node 1 works through node 3.
"$B/fsc" admin user add n1 alice alice-secret-key >/dev/null
"$B/fsc" admin policy attach n1 readwrite --user alice >/dev/null
sleep 3
"$B/fsc" alias set a3 http://127.0.0.1:9603 alice alice-secret-key >/dev/null
"$B/fsc" ls a3/data >/dev/null && echo "a user created through node 1 works through node 3"

for i in $(seq 1 40); do write "o$i" $(( i % 4 + 1 )); done
echo "written through every node: $(wc -l < "$W/acked")"
check_all 1 2 3 4
echo "every object reads back through every node"

# Continuous reads while a node dies; writes keep going too.
reader() { # node -> errors in $W/rerr.$1
  : > "$W/rerr.$1"
  while [ ! -f "$W/stop" ]; do
    o=$(shuf -n1 "$W/acked")
    if ! timeout 60 "$B/fsc" cat "n$1/data/$o" 2>/dev/null | cmp -s "$W/obj/$o" -; then echo "$o" >> "$W/rerr.$1"; fi
  done
}
rm -f "$W/stop"; reader 1 & R1=$!; reader 3 & R3=$!
sleep 2
pkill -f "flashscribe server --address 127.0.0.1:9602"
echo "node 2 killed"
for i in $(seq 41 60); do write "o$i" $(( i % 2 * 2 + 1 )); done   # through n1 and n3
sleep 2
touch "$W/stop"; wait $R1 $R3
rerr=$(cat "$W/rerr.1" "$W/rerr.3" | wc -l)
echo "reads that failed while node 2 was down: $rerr"

start 2; wait_ready 2
# Its drives come back into service and wake healing on the coordinator,
# which rebuilds the shards written while node 2 was down.
healed=""
for _ in $(seq 1 120); do
  healed=$(grep -ho "heal: .*shards_rebuilt: [1-9][0-9]*" "$W"/n*.log | tail -1 || true)
  [ -n "$healed" ] && break; sleep 0.5
done
echo "${healed:-no healing pass rebuilt anything}"
pkill -f "flashscribe server --address 127.0.0.1:9603"
echo "node 2 back, node 3 killed"
check_all 1 2 4
echo "all $(wc -l < "$W/acked") acknowledged objects read back with node 3 down"
[ "$rerr" -eq 0 ] && [ "$(wc -l < "$W/acked")" -eq 60 ] && [ -n "$healed" ]
echo "distributed: ok"
