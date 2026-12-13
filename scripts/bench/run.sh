#!/usr/bin/env bash
# The reproducible benchmark: `make bench` (or this script) on any Linux or
# macOS machine. It starts one Flashscribe server on BENCH_DRIVES drive
# directories under BENCH_DIR, runs `fsc bench` (a warp-style mix of GET,
# STAT, PUT and DELETE, every GET verified) at four object sizes, and writes
# a report with the machine's details next to the numbers. The same runs go
# against any other S3 server given in BENCH_TARGETS, with the same client
# and the same settings, so results can be compared and reproduced.
#
#   make bench
#   BENCH_SECS=60 BENCH_CONCURRENCY=32 make bench
#   BENCH_TARGETS="minio=http://KEY:SECRET@127.0.0.1:9100" make bench
#
# Environment:
#   BENCH_SECS         seconds per run (default 20)
#   BENCH_CONCURRENCY  client workers (default 16)
#   BENCH_SIZES        object sizes (default "4KiB 64KiB 1MiB 16MiB")
#   BENCH_DRIVES       drive directories for the local server (default 4)
#   BENCH_DIR          where they go (default: a temporary directory; put it
#                      on the disk you want to measure)
#   BENCH_TARGETS      extra servers, "name=http://KEY:SECRET@host:port ..."
#   BENCH_SKIP_LOCAL   1: do not start a local Flashscribe (targets only)
#   FS_BIN_DIR         directory with flashscribe and fsc (default: a
#                      release build of this checkout)
#   BENCH_OUT          report directory (default bench-results/<time>)
#
# Needs python3 for the report. If `warp` is on PATH, run scripts/bench/
# warp-vs-minio.sh too for warp's own numbers.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SECS=${BENCH_SECS:-20}
CONC=${BENCH_CONCURRENCY:-16}
SIZES=${BENCH_SIZES:-"4KiB 64KiB 1MiB 16MiB"}
DRIVES=${BENCH_DRIVES:-4}
OUT=${BENCH_OUT:-"$ROOT/bench-results/$(date -u +%Y%m%dT%H%M%SZ)"}
W=$(mktemp -d)
DIR=${BENCH_DIR:-"$W/drives"}
PORT=${BENCH_PORT:-9190}
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait 2>/dev/null || true; rm -rf "$W"; [ -z "${BENCH_DIR:-}" ] || rm -rf "$DIR"/bench-drive*; }
trap cleanup EXIT
command -v python3 >/dev/null || { echo "python3 is needed for the report" >&2; exit 2; }

if [ -z "${FS_BIN_DIR:-}" ]; then
  cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
  FS_BIN_DIR="$ROOT/target/release"
fi
FS="$FS_BIN_DIR/flashscribe"
FSC="$FS_BIN_DIR/fsc"
export HOME="$W/home"
mkdir -p "$HOME" "$OUT"

targets=()
if [ "${BENCH_SKIP_LOCAL:-0}" != 1 ]; then
  drives=()
  for i in $(seq 1 "$DRIVES"); do mkdir -p "$DIR/bench-drive$i"; drives+=("$DIR/bench-drive$i"); done
  pw=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
  FLASHSCRIBE_ROOT_USER=bench FLASHSCRIBE_ROOT_PASSWORD="$pw" \
    "$FS" server --quiet --address "127.0.0.1:$PORT" "${drives[@]}" >"$OUT/flashscribe.log" 2>&1 &
  PID=$!
  export MC_HOST_flashscribe="http://bench:$pw@127.0.0.1:$PORT"
  targets+=(flashscribe)
fi
for t in ${BENCH_TARGETS:-}; do
  name=${t%%=*}
  export "MC_HOST_$name=${t#*=}"
  targets+=("$name")
done
[ ${#targets[@]} -gt 0 ] || { echo "nothing to benchmark" >&2; exit 2; }

for t in "${targets[@]}"; do
  for _ in $(seq 1 60); do "$FSC" ready "$t" >/dev/null 2>&1 && break; sleep 1; done
  "$FSC" mb --ignore-existing "$t/fsbench" >/dev/null
done

# Objects per run: enough that GETs do not all hit one object, few enough
# that 16 MiB objects fit in memory-backed temp directories.
objects_for() { case "$1" in *GiB|16MiB|*[0-9][0-9]MiB) echo 20 ;; *MiB) echo 100 ;; *) echo 500 ;; esac; }

for t in "${targets[@]}"; do
  for s in $SIZES; do
    echo "bench: $t, $s objects, ${SECS}s, $CONC workers" >&2
    "$FSC" --json bench "$t/fsbench" --duration "${SECS}s" --concurrency "$CONC" \
      --size "$s" --objects "$(objects_for "$s")" >"$OUT/$t-$s.json"
  done
done

version=$("$FS" --version 2>/dev/null | head -1 || true)
commit=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
python3 - "$OUT" "$SECS" "$CONC" "$DRIVES" "$DIR" "$version" "$commit" "${targets[@]}" <<'PY'
import json, os, platform, subprocess, sys
out, secs, conc, drives, ddir, version, commit, *targets = sys.argv[1:]
def sh(cmd):
    try: return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception: return ""
cpu = sh("lscpu | sed -n 's/^Model name: *//p' | head -1") or sh("sysctl -n machdep.cpu.brand_string") or platform.processor()
cores = os.cpu_count()
mem = sh("awk '/MemTotal/ {printf \"%.1f GiB\", $2/1048576}' /proc/meminfo") or sh("sysctl -n hw.memsize | awk '{printf \"%.1f GiB\", $1/1073741824}'")
fs = sh(f"df -hT '{ddir}' 2>/dev/null | tail -1 | awk '{{print $2\" (\"$1\")\"}}'") or sh(f"df -h '{ddir}' | tail -1 | awk '{{print $1}}'")
rows, raw = [], {}
for t in targets:
    for f in sorted(os.listdir(out)):
        if f.startswith(t + "-") and f.endswith(".json"):
            d = json.load(open(os.path.join(out, f))); raw[f[:-5]] = d
            size = f[len(t) + 1:-5]
            for op in ("get", "put", "stat", "delete"):
                o = d["ops"].get(op)
                if o: rows.append((t, size, op, o["opsPerSec"], o["mibPerSec"], o["p50Ms"], o["p99Ms"], o["errors"]))
order = {"4KiB": 0, "64KiB": 1, "1MiB": 2, "16MiB": 3}
rows.sort(key=lambda r: (order.get(r[1], 9), r[1], r[2], r[0]))
lines = ["# Flashscribe benchmark", "",
         "| | |", "|---|---|",
         f"| Flashscribe | {version or 'n/a'} (commit {commit}) |",
         f"| Machine | {platform.system()} {platform.release()}, {platform.machine()} |",
         f"| CPU | {cpu} ({cores} threads) |", f"| Memory | {mem} |",
         f"| Drives | {drives} directories on {fs or ddir} |",
         f"| Client | fsc bench, {conc} workers, {secs} s per run, mix get=60 stat=15 put=20 delete=5, GETs verified |",
         f"| Targets | {', '.join(targets)} |", "",
         "| Size | Op | Target | ops/s | MiB/s | p50 ms | p99 ms | errors |",
         "|---|---|---|---:|---:|---:|---:|---:|"]
for t, size, op, ops, mib, p50, p99, err in rows:
    lines.append(f"| {size} | {op} | {t} | {ops:.0f} | {mib:.1f} | {p50:.2f} | {p99:.2f} | {err} |")
lines += ["", "Raw results: the JSON files in this directory (`fsc --json bench`).",
          "Reproduce: `make bench` with the settings above (see scripts/bench/run.sh)."]
open(os.path.join(out, "report.md"), "w").write("\n".join(lines) + "\n")
json.dump({"version": version, "commit": commit, "seconds": secs, "concurrency": conc, "results": raw},
          open(os.path.join(out, "results.json"), "w"), indent=1)
print("\n".join(lines))
PY
echo "bench: report in $OUT/report.md" >&2
