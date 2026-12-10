#!/usr/bin/env bash
# Performance against MinIO: the same warp benchmarks against MinIO (the
# parity reference release) and Flashscribe, one node with four drive
# directories each, on the same machine, one server at a time.
#
# The R1 target (docs/architecture-and-mvp.md): at least MinIO's throughput
# for objects of 1 MiB or more; better on small objects and LIST.
#
#   tests/perf/compare.sh                 needs `warp` on PATH, and MinIO
#   PERF_SECS=20 PERF_CONCURRENCY=16 ...  (PERF_REF_BINARY, or Go to build it)
#   PERF_ONLY="put-4KiB get-4KiB" ...     run only these benchmarks
#
# Writes tests/perf/results/report.md (and the raw warp output beside it).
# MinIO is only ever run as a black box: its release tag is compiled, never read.
set -euo pipefail

command -v warp >/dev/null || { echo "warp is not installed (https://github.com/minio/warp)"; exit 2; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
RESULTS="$ROOT/tests/perf/results"
SECS=${PERF_SECS:-20}
CONC=${PERF_CONCURRENCY:-16}
REF_RELEASE=${PERF_REF_RELEASE:-RELEASE.2025-04-22T22-12-26Z}
REF_BIN=${PERF_REF_BINARY:-"$ROOT/target/parity-minio-$REF_RELEASE"}
W=$(mktemp -d)
rm -rf "$RESULTS" && mkdir -p "$RESULTS"
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT

if [ ! -x "$REF_BIN" ]; then
  command -v go >/dev/null || { echo "no MinIO binary at $REF_BIN and Go is not installed" >&2; exit 2; }
  src=$(mktemp -d)
  git clone -q --depth 1 --branch "$REF_RELEASE" https://github.com/minio/minio "$src" 2>/dev/null
  (cd "$src" && CGO_ENABLED=0 go build -trimpath -o "$REF_BIN.tmp" .) && mv "$REF_BIN.tmp" "$REF_BIN"
  rm -rf "$src"
fi
cargo build -q --release -p fs-server --manifest-path "$ROOT/Cargo.toml"

# name|warp arguments. Sizes either side of the inline-object threshold and
# of 1 MiB; LIST over many small objects.
BENCHES=(
  "put-4KiB|put --obj.size 4KiB"
  "get-4KiB|get --obj.size 4KiB --objects 2500"
  "stat-4KiB|stat --obj.size 4KiB --objects 2500"
  "put-1MiB|put --obj.size 1MiB"
  "get-1MiB|get --obj.size 1MiB --objects 500"
  "put-16MiB|put --obj.size 16MiB"
  "get-16MiB|get --obj.size 16MiB --objects 64"
  "mixed-1MiB|mixed --obj.size 1MiB --objects 500"
  # Enough objects that neither server deletes them all before warp has a
  # measurement window (20,000 lasted MinIO 7 s and Flashscribe under 4 s).
  "delete-4KiB|delete --obj.size 4KiB --objects 60000 --batch 100"
  "list-1KiB|list --obj.size 1KiB --objects 20000"
)

start() { # start SERVER PORT
  local data="$W/$1"; rm -rf "$data"; mkdir -p "$data"
  case $1 in
    minio)
      MINIO_ROOT_USER=perfadmin MINIO_ROOT_PASSWORD=perfadmin123 \
        "$REF_BIN" server --address "127.0.0.1:$2" --console-address "127.0.0.1:$(($2 + 1))" \
        "$data/d{1...4}" > "$LOG" 2>&1 & ;;
    flashscribe)
      FLASHSCRIBE_ROOT_USER=perfadmin FLASHSCRIBE_ROOT_PASSWORD=perfadmin123 \
        "$ROOT/target/release/flashscribe" server --address "127.0.0.1:$2" \
        "$data/d{1...4}" > "$LOG" 2>&1 & ;;
  esac
  PID=$!
  for _ in $(seq 1 300); do curl -fsS -o /dev/null "http://127.0.0.1:$2/minio/health/live" 2>/dev/null && return 0; sleep 0.2; done
  echo "$1 did not start" >&2; tail -20 "$LOG" >&2; exit 1
}
stop() { kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; PID=""; }

# A fresh server for every benchmark, MinIO and Flashscribe alternating, so
# neither inherits the other's page cache or a fuller disk.
for b in "${BENCHES[@]}"; do
  name=${b%%|*}; args=${b#*|}
  [ -n "${PERF_ONLY:-}" ] && [[ " $PERF_ONLY " != *" $name "* ]] && continue
  for server in minio flashscribe; do
    # Cold page cache for each run where we may drop it (root, or sudo -n).
    sync
    if [ -w /proc/sys/vm/drop_caches ]; then echo 3 > /proc/sys/vm/drop_caches
    else sudo -n sh -c 'echo 3 > /proc/sys/vm/drop_caches' 2>/dev/null || true; fi
    LOG="$RESULTS/$name-$server.log"
    start "$server" 9700
    echo "== $name on $server"
    # shellcheck disable=SC2086
    if ! timeout $((SECS * 6 + 300)) warp $args --host 127.0.0.1:9700 \
        --access-key perfadmin --secret-key perfadmin123 \
        --duration "${SECS}s" --concurrent "$CONC" --noclear \
        --benchdata "$W/$name-$server" > "$RESULTS/$name-$server.txt" 2>&1; then
      echo "warp failed:"; tail -20 "$RESULTS/$name-$server.txt"
    fi
    grep -E "Report:|Operation:|Average:|Reqs:" "$RESULTS/$name-$server.txt" | head -8 || true
    grep -qE "Report:|Operation:" "$RESULTS/$name-$server.txt" || {
      echo "-- no report from warp:"; tail -15 "$RESULTS/$name-$server.txt"; }
    # The errors themselves, and what the server logged, when there were any.
    if grep -qiE "[1-9][0-9]* errors|error" "$RESULTS/$name-$server.txt"; then
      echo "-- distinct error lines:"
      grep -iE "error" "$RESULTS/$name-$server.txt" | grep -viE "errors?[: ]+0([^0-9]|$)" | sed -E 's/[0-9]+/N/g' | sort | uniq -c | sort -rn | head -8 || true
      echo "-- server log (last lines):"; tail -15 "$LOG" || true
    fi
    stop
  done
done

python3 - "$RESULTS" "$SECS" "$CONC" "$REF_RELEASE" <<'PY'
import os, re, sys
res, secs, conc, ref = sys.argv[1:]
def parse(path):
    """warp's text summary: {OP: [MiB/s or None, obj/s, p50 ms, p99 ms, errors]}."""
    out, op = {}, None
    unit = {"ns": 1e-6, "µs": 1e-3, "us": 1e-3, "ms": 1.0, "s": 1000.0}
    def ms(v):
        m = re.match(r"([\d.]+)\s*(ns|µs|us|ms|s)\b", v)
        return float(m.group(1)) * unit[m.group(2)] if m else None
    for line in open(path, errors="replace"):
        m = re.search(r"(?:Report|Operation):\s*([A-Z]+)", line)
        if m:
            op = m.group(1); continue
        if op is None:
            continue
        m = re.search(r"Average:\s*(?:([\d.]+)\s*MiB/s,\s*)?([\d.]+)\s*obj/s(?:,\s*(\d+)\s*errors)?", line)
        if m and op not in out:
            out[op] = [float(m.group(1)) if m.group(1) else None, float(m.group(2)), None, None, int(m.group(3) or 0)]
            continue
        m = re.search(r"Reqs:.*?50%:\s*([^,]+),.*?99%:\s*([^,]+)", line)
        if m and op in out and out[op][2] is None:
            out[op][2], out[op][3] = ms(m.group(1)), ms(m.group(2))
    return out
names = []
for f in sorted(os.listdir(res)):
    m = re.match(r"(.+)-(minio|flashscribe)\.txt$", f)
    if m and m.group(1) not in names:
        names.append(m.group(1))
order = ["put-4KiB", "get-4KiB", "stat-4KiB", "put-1MiB", "get-1MiB", "put-16MiB", "get-16MiB", "mixed-1MiB", "delete-4KiB", "list-1KiB"]
names.sort(key=lambda n: order.index(n) if n in order else 99)
rows = []
for n in names:
    a = parse(os.path.join(res, f"{n}-minio.txt")) if os.path.exists(os.path.join(res, f"{n}-minio.txt")) else {}
    b = parse(os.path.join(res, f"{n}-flashscribe.txt")) if os.path.exists(os.path.join(res, f"{n}-flashscribe.txt")) else {}
    for op in sorted(set(a) | set(b)):
        ra, rb = a.get(op), b.get(op)
        def fmt(r):
            if not r: return "failed", ""
            tput = (f"{r[0]:.1f} MiB/s, " if r[0] is not None else "") + f"{r[1]:.1f} obj/s"
            lat = f"{r[2]:.1f} / {r[3]:.1f}" if r[2] is not None and r[3] is not None else ""
            return tput, lat
        ratio = f"{rb[1] / ra[1]:.2f}×" if ra and rb and ra[1] else "–"
        (ta, la), (tb, lb) = fmt(ra), fmt(rb)
        errs = f"{ra[4] if ra else '–'} / {rb[4] if rb else '–'}"
        rows.append(f"| {n} | {op} | {ta} | {tb} | **{ratio}** | {la} | {lb} | {errs} |")
md = [f"# Flashscribe against MinIO ({ref})", "",
      f"warp, one node with four drive directories each, same machine, one server at a time; {secs} s per benchmark, {conc} concurrent.",
      "Ratio is Flashscribe's operations per second over MinIO's (above 1: Flashscribe is faster). Latency is p50 / p99 in ms.", "",
      "| Benchmark | Op | MinIO | Flashscribe | Ratio | MinIO p50 / p99 | Flashscribe p50 / p99 | Errors (MinIO / Flashscribe) |",
      "|---|---|---|---|---|---|---|---|", *rows, ""]
open(os.path.join(res, "report.md"), "w").write("\n".join(md))
print("\n".join(md))
PY
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$RESULTS/report.md" >> "$GITHUB_STEP_SUMMARY" || true
