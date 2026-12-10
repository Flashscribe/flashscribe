#!/usr/bin/env bash
# The io_uring question (docs/architecture-and-mvp.md, M2 notes): would an
# io_uring disk backend make Flashscribe faster? Measures, on this machine:
#   1. fio: io_uring against blocking I/O (psync, what Flashscribe does) on
#      Flashscribe's I/O patterns: concurrent sequential shard writes ended
#      by fsync, small synced writes (metadata commits), small random reads;
#   2. Flashscribe itself (fsc bench, one node, 4 drives in DIR).
# If Flashscribe is far below what blocking I/O already delivers, I/O
# submission is not its bottleneck and io_uring cannot help much.
#
#   scripts/bench/io-uring.sh [DIR]     (default: a temporary directory)
#   BENCH_SECS=20 FIO_SIZE=512m ...
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DIR=${1:-$(mktemp -d)}
SECS=${BENCH_SECS:-15}
SIZE=${FIO_SIZE:-256m}
command -v fio >/dev/null || { echo "fio is required (apt-get install fio)"; exit 2; }
mkdir -p "$DIR/fio"
PARSE="$DIR/fio-parse.py"
cat > "$PARSE" <<'PY'
import json, sys
text = sys.stdin.read()
j = json.loads(text[text.index("{"):])["jobs"][0]
w, r = j["write"], j["read"]
op = w if w["io_bytes"] > r["io_bytes"] else r
lat = op.get("clat_ns", {}).get("percentile", {}).get("99.000000", 0) / 1e6
print("%9.0f MiB/s %9.0f IOPS  p99 %7.2f ms" % (op["bw_bytes"] / 2**20, op["iops"], lat))
PY
cleanup() { [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null; rm -rf "$DIR/fio" "$DIR/fs"; }
trap cleanup EXIT

run_fio() { # name engine extra-args...
  local name=$1 engine=$2; shift 2
  fio --name="$name" --directory="$DIR/fio" --ioengine="$engine" --output-format=json \
      --group_reporting "$@" 2>/dev/null \
    | python3 "$PARSE"
  rm -f "$DIR"/fio/*
}

echo "== fio on $DIR ($(uname -r)) =="
printf '%-52s %s\n' "pattern / engine" "result"
for e in psync io_uring; do
  printf '%-52s ' "shard writes: 8 files, 256 KiB, fsync at end ($e)"
  run_fio shards "$e" --rw=write --bs=256k --size="$SIZE" --numjobs=8 --end_fsync=1 --iodepth=8
done
for e in psync io_uring; do
  printf '%-52s ' "metadata commits: 16 KiB writes, fsync each ($e)"
  run_fio commits "$e" --rw=write --bs=16k --size=32m --numjobs=4 --fsync=1 --iodepth=1
done
for e in psync io_uring; do
  printf '%-52s ' "random reads: 4 KiB, 4 jobs ($e)"
  fio --name=prep --directory="$DIR/fio" --rw=write --bs=1m --size="$SIZE" --numjobs=4 >/dev/null 2>&1
  printf '%s\n' "$(fio --name=prep --directory="$DIR/fio" --ioengine="$e" --rw=randread --bs=4k \
      --size="$SIZE" --numjobs=4 --iodepth=32 --runtime=10 --time_based --group_reporting \
      --output-format=json 2>/dev/null | python3 "$PARSE")"
  rm -f "$DIR"/fio/*
done

echo
echo "== Flashscribe (one node, 4 drives in $DIR/fs) =="
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
export HOME="$DIR/home"; mkdir -p "$HOME"
FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
  "$ROOT/target/release/flashscribe" server --address 127.0.0.1:9799 "$DIR/fs/d{1...4}" > "$DIR/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 100); do curl -fsS -o /dev/null http://127.0.0.1:9799/health/live 2>/dev/null && break; sleep 0.1; done
F="$ROOT/target/release/fsc"
$F alias set bench http://127.0.0.1:9799 admin adminsecret123 >/dev/null
# CPU busy and I/O-wait percentages over a run (from /proc/stat): if the
# CPUs are busy and I/O wait is low, faster I/O submission cannot help.
cpu() { awk '/^cpu /{print $2+$3+$4+$7+$8, $6, $2+$3+$4+$5+$6+$7+$8}' /proc/stat; }
measure() { # label size mix
  echo "-- 16 workers, $2 objects, $3 ($1)"
  local a b
  a=$(cpu)
  $F bench bench/bench-io --duration "${SECS}s" --concurrency 16 --size "$2" --objects 32 --mix "$3" | tail -n +2
  b=$(cpu)
  python3 -c '
import sys
a = list(map(int, sys.argv[1].split())); b = list(map(int, sys.argv[2].split()))
busy, wait, total = (b[i] - a[i] for i in range(3))
print(f"   CPU busy {100 * busy / total:.0f}%, I/O wait {100 * wait / total:.0f}% ({sys.argv[3]} cores)")' "$a" "$b" "$(nproc)"
}
measure "erasure-coded" 4MiB put=100
measure "erasure-coded" 4MiB get=100
measure "inline, metadata-bound" 16KiB put=100
