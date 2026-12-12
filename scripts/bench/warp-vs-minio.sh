#!/usr/bin/env bash
# Flashscribe against MinIO with warp, side by side on this machine: one
# node, the same four drives, the same credentials, the same warp runs.
# Each run gets a fresh server on freshly made drives; the servers
# alternate run by run so that drift (page cache, disk state, thermal)
# hits both. Prints a markdown table: ops/s, MiB/s, p50/p99 latency per
# server and workload, and where the CPU went over the measured window.
#
#   scripts/bench/warp-vs-minio.sh
#
# Knobs (environment):
#   BENCH_SECS=30            duration of each warp run
#   BENCH_PUT_MIB_SECS=20    cap on PUT runs of objects of 1 MiB or more
#                            (disk space: see BENCH_DRIVE_GIB)
#   BENCH_CONCURRENT=16      warp --concurrent
#   BENCH_SIZES="64KiB 4MiB" object sizes; LIST runs at the first one only
#   BENCH_WORKLOADS="put get mixed list"
#   BENCH_SERVERS="flashscribe minio"   also flashscribe-NAME=PATH: another
#                            Flashscribe binary, e.g. a baseline build
#   BENCH_REPEAT=1           run everything this many times; the table shows
#                            the median and the range of ops/s
#   BENCH_DRIVES=loop|dirs   loop (default when root): four loop-mounted ext4
#                            images, so each "drive" is its own filesystem as
#                            in production. dirs: four directories under one
#                            temp dir; MinIO then needs MINIO_CI_CD=1 (it
#                            refuses drives on the root disk otherwise).
#   BENCH_DRIVE_GIB=4        size of each sparse loop image
#   BENCH_WAIT_IDLE=1        wait for the machine to go idle before each run,
#                            and run again (twice at most) any run during
#                            which other processes used over 20% of a core
#                            (BENCH_IDLE_PCT=10 and BENCH_OTHER_MAX=20 set
#                            "idle" and "over")
#   BENCH_PROFILE_DIR=DIR    also take a CPU profile of Flashscribe in every
#                            run (fsc admin profile, 20 s, mid-run) into DIR
#   BENCH_OUT=FILE           also write the table to FILE
#   BENCH_RAW_DIR=DIR        keep warp's full output of every run in DIR
#   MINIO_BIN, WARP_BIN      prebuilt binaries; otherwise both are built with
#                            Go into target/bench-tools (see build_tools)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
TOOLS="$ROOT/target/bench-tools"
MINIO_RELEASE=${MINIO_RELEASE:-RELEASE.2025-04-22T22-12-26Z}
WARP_VERSION=${WARP_VERSION:-v1.1.4}
SECS=${BENCH_SECS:-30}
# Large PUTs fill the drives (twice the data with 2+2): 4 MiB objects for
# 30 s at 300 MiB/s would be 18 GiB written.
PUT_MIB_SECS=${BENCH_PUT_MIB_SECS:-20}
CONC=${BENCH_CONCURRENT:-16}
SIZES=${BENCH_SIZES:-"64KiB 4MiB"}
WORKLOADS=${BENCH_WORKLOADS:-"put get mixed list"}
REPEAT=${BENCH_REPEAT:-1}
SERVERS=""
declare -A FS_BIN=()
for s in ${BENCH_SERVERS:-flashscribe minio}; do
  # flashscribe-NAME=PATH: another Flashscribe binary (before/after a change)
  case $s in *=*) FS_BIN[${s%%=*}]=${s#*=}; s=${s%%=*} ;; esac
  SERVERS="$SERVERS $s"
done
DRIVES=${BENCH_DRIVES:-$([ "$(id -u)" = 0 ] && command -v losetup >/dev/null && echo loop || echo dirs)}
DRIVE_GIB=${BENCH_DRIVE_GIB:-4}
PORT=9710
USER_=benchadmin
PASS=benchsecret123

# MinIO no longer publishes binaries: build the release tag and warp with
# Go. Sources are only compiled, never read (clean room, as in
# tests/parity/run.sh). Built before HOME moves, so that Go's and Cargo's
# caches are the usual ones.
build_tools() {
  export PATH="$PATH:/usr/local/go/bin" CGO_ENABLED=0 GOBIN="$TOOLS"
  command -v go >/dev/null || { echo "Go is needed to build MinIO and warp (or set MINIO_BIN and WARP_BIN)" >&2; exit 2; }
  mkdir -p "$TOOLS"
  [ -x "$TOOLS/warp" ] || (cd "$TOOLS" && go install -trimpath "github.com/minio/warp@$WARP_VERSION")
  [ -x "$TOOLS/minio" ] || (cd "$TOOLS" && go install -trimpath "github.com/minio/minio@$MINIO_RELEASE")
}
if [ -z "${MINIO_BIN:-}" ] || [ -z "${WARP_BIN:-}" ]; then build_tools; fi
MINIO_BIN=${MINIO_BIN:-$TOOLS/minio}
WARP_BIN=${WARP_BIN:-$TOOLS/warp}
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"

W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/res"
SERVER_PID=""; SAMPLER_PID=""
stop_server() {
  [ -n "$SAMPLER_PID" ] && kill "$SAMPLER_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && { kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; }
  SERVER_PID=""; SAMPLER_PID=""
  for i in 1 2 3 4; do mountpoint -q "$W/d$i" 2>/dev/null && umount "$W/d$i"; done
  rm -rf "$W"/d? "$W"/img?
}
cleanup() { stop_server; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT

# Anything else using the CPU (a compiler, a test suite) skews the
# comparison: before each run, wait until the machine has been under 10%
# busy for 3 s.
busy_pct() { # over $1 seconds
  local a b
  read -r _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat; sleep "$1"
  read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat
  a=$(( (u2 + n2 + s2 + q2 + sq2 + st2) - (u1 + n1 + s1 + q1 + sq1 + st1) ))
  b=$(( a + (i2 + w2) - (i1 + w1) ))
  echo $(( b > 0 ? 100 * a / b : 0 ))
}
wait_idle() {
  [ "${BENCH_WAIT_IDLE:-1}" = 1 ] || return 0
  local n=0
  while [ "$(busy_pct 3)" -ge "${BENCH_IDLE_PCT:-10}" ]; do
    [ $n = 0 ] && echo "  (waiting for the machine to go idle)"
    n=$((n + 1)); [ $n -gt 600 ] && { echo "  (still busy; running anyway)"; break; }
  done
  return 0
}

make_drives() {
  for i in 1 2 3 4; do
    mkdir -p "$W/d$i"
    if [ "$DRIVES" = loop ]; then
      truncate -s "${DRIVE_GIB}G" "$W/img$i"
      mkfs.ext4 -q -F -E nodiscard "$W/img$i"
      # discard: deleted files give their space back to the host (the
      # images are sparse), or DELETE-heavy runs fill the host disk.
      mount -o loop,discard "$W/img$i" "$W/d$i"
    fi
  done
}

wait_http() { for _ in $(seq 1 300); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; echo "timeout waiting for $1" >&2; return 1; }

start_server() {
  make_drives
  case $1 in
    flashscribe*)
      FLASHSCRIBE_ROOT_USER=$USER_ FLASHSCRIBE_ROOT_PASSWORD=$PASS \
        "${FS_BIN[$1]:-$B/flashscribe}" server --address "127.0.0.1:$PORT" "$W/d{1...4}" > "$W/server.log" 2>&1 &
      SERVER_PID=$!
      wait_http "http://127.0.0.1:$PORT/health/live" ;;
    minio)
      local ci=""; [ "$DRIVES" = dirs ] && ci=1
      MINIO_CI_CD=$ci MINIO_UPDATE=off MINIO_ROOT_USER=$USER_ MINIO_ROOT_PASSWORD=$PASS \
        "$MINIO_BIN" server --address "127.0.0.1:$PORT" --console-address "127.0.0.1:$((PORT + 1))" \
        "$W/d{1...4}" > "$W/server.log" 2>&1 &
      SERVER_PID=$!
      wait_http "http://127.0.0.1:$PORT/minio/health/ready" ;;
  esac
}

# One line a second: time; the machine's total, idle and iowait jiffies;
# the server's and warp's utime+stime; and the CPU used since the start by
# every other user-space process (kernel threads, such as the loop devices'
# workers, are left out: they work for the server).
cat > "$W/sampler.py" <<'EOF'
import os, sys, time
srv, me = int(sys.argv[1]), os.getpid()
prev, other = None, 0
while os.path.exists(f"/proc/{srv}"):
    with open("/proc/stat") as f:
        v = list(map(int, f.readline().split()[1:9]))
    s = w = 0
    cur = {}
    for p in os.listdir("/proc"):
        if not p.isdigit() or int(p) == me:
            continue
        try:
            with open(f"/proc/{p}/stat") as f:
                data = f.read()
        except OSError:
            continue
        r = data.rfind(")")
        comm, fields = data[data.find("(") + 1:r], data[r + 2:].split()
        if int(fields[6]) & 0x200000:  # PF_KTHREAD
            continue
        j = int(fields[11]) + int(fields[12])
        if int(p) == srv:
            s = j
        elif comm == "warp":
            w += j
        else:
            cur[int(p)] = j
    if prev is not None:
        other += sum(j - prev.get(p, 0) for p, j in cur.items())
    prev = cur
    print(int(time.time()), sum(v), v[3], v[4], s, w, other, flush=True)
    time.sleep(1)
EOF

# Prints "SAMPLE ..." for the last $2 seconds of the samples in $1 (warp
# runs with --noclear: no cleanup phase after the measured one), a second
# dropped at each end. CPU is in % of one core (400 = all of a 4-core
# machine); iowait in % of the machine.
window() {
  python3 - "$1" "$2" <<'EOF'
import sys
rows = [list(map(int, l.split())) for l in open(sys.argv[1]) if len(l.split()) == 7]
secs = int(sys.argv[2])
if len(rows) >= 3:
    end = rows[-2]
    start = next((r for r in rows if r[0] >= end[0] - secs + 1), rows[0])
    dt, dtot = end[0] - start[0], end[1] - start[1]
    if dt > 0 and dtot > 0:
        pct = lambda j: j / dt  # jiffies (1/100 s) over dt seconds -> % of a core
        busy = dtot - (end[2] - start[2]) - (end[3] - start[3])
        srv, warp, other = (pct(end[i] - start[i]) for i in (4, 5, 6))
        kernel = max(0.0, pct(busy) - srv - warp - other)
        print(f"SAMPLE cpu={srv:.0f} warp={warp:.0f} kernel={kernel:.0f} other={other:.0f} "
              f"iowait={(end[3] - start[3]) / dtot * 100:.1f} busy={busy / dtot * 100:.0f}")
EOF
}

run_warp() { # server size workload rep -> $W/res/server.size.workload.rep.txt
  local server=$1 size=$2 wl=$3 objs=() out="$W/res/$1.$2.$3.r$4.txt" secs=$SECS
  case $wl in
    put) case $size in *MiB) [ "$secs" -gt "$PUT_MIB_SECS" ] && secs=$PUT_MIB_SECS ;; esac ;;
    get|mixed) case $size in *MiB) objs=(--objects $((2048 / ${size%MiB}))) ;; *) objs=(--objects 2500) ;; esac ;;
    list) objs=(--objects 10000) ;;
  esac
  local attempt
  for attempt in 1 2 3; do
    wait_idle
    start_server "$server"
    python3 "$W/sampler.py" "$SERVER_PID" > "$W/samples" & SAMPLER_PID=$!
    local prof=""
    if [ -n "${BENCH_PROFILE_DIR:-}" ] && [[ "$server" == flashscribe* ]]; then
      mkdir -p "$BENCH_PROFILE_DIR"
      "$B/fsc" alias set bench "http://127.0.0.1:$PORT" $USER_ $PASS >/dev/null
      # warp first uploads the objects GET, MIXED and LIST read (not
      # measured; its output is silent until the end): start once they are
      # all there, a few seconds into the measured phase.
      local want=0; [ ${#objs[@]} -gt 0 ] && want=${objs[1]}
      ( n=0 tries=0
        while [ "$want" -gt 0 ] && [ "$n" -lt "$want" ] && [ $((tries += 1)) -lt 300 ]; do
          sleep 1
          n=$("$B/fsc" ls --recursive bench/warp-benchmark-bucket 2>/dev/null | wc -l || echo 0)
        done
        sleep 4
        "$B/fsc" admin profile bench --duration 20s --out "$BENCH_PROFILE_DIR/$server-$size-$wl" \
          > "$BENCH_PROFILE_DIR/$server-$size-$wl.log" 2>&1 ) & prof=$!
    fi
    local tries
    for tries in 1 2 3 4 5; do
      (cd "$W" && "$WARP_BIN" "$wl" --host "127.0.0.1:$PORT" --access-key $USER_ --secret-key $PASS \
        --duration "${secs}s" --concurrent "$CONC" --obj.size "$size" "${objs[@]}" \
        --noclear --no-color > "$out" 2>&1) && break
      # MinIO reports ready a moment before it accepts requests.
      grep -q "Server not initialized" "$out" || break
      sleep 3
    done
    [ -n "$prof" ] && { wait "$prof" || true; }
    window "$W/samples" "$secs" >> "$out" || true
    stop_server
    local avg; avg=$(tr '\r' '\n' < "$out" | grep -A1 'Report: \(Total\|PUT\|GET\|LIST\)' | grep Average | tail -1 | sed 's/^ \* //' || true)
    echo "  $server $size $wl: ${avg:-(no result: $(tail -1 "$out"))} $(grep -o 'SAMPLE.*' "$out" || true)"
    local other; other=$(grep -o 'other=[0-9]*' "$out" | cut -d= -f2 || true)
    [ "${BENCH_WAIT_IDLE:-1}" = 1 ] && [ "${other:-0}" -gt "${BENCH_OTHER_MAX:-20}" ] && [ "$attempt" -lt 3 ] || break
    echo "  (other processes used ${other}% of a core during the run: running it again)"
  done
}

avail=$(df -B1G --output=avail "$W" | tail -1 | tr -d ' ')
if [ "$DRIVES" = loop ] && [ "$avail" -lt $((4 * DRIVE_GIB + 2)) ]; then
  echo "only ${avail} GiB free under $W: lower BENCH_DRIVE_GIB (now $DRIVE_GIB) or free space" >&2; exit 2
fi
echo "drives: $DRIVES; warp $WARP_VERSION, $SECS s per run, concurrency $CONC; MinIO $MINIO_RELEASE"
first=${SIZES%% *}
for rep in $(seq 1 "$REPEAT"); do
  for size in $SIZES; do
    for wl in $WORKLOADS; do
      [ "$wl" = list ] && [ "$size" != "$first" ] && continue
      for server in $SERVERS; do run_warp "$server" "$size" "$wl" "$rep"; done
    done
  done
done

[ -n "${BENCH_RAW_DIR:-}" ] && { mkdir -p "$BENCH_RAW_DIR"; cp "$W"/res/* "$BENCH_RAW_DIR"/; } || true
python3 - "$W/res" > "$W/table.md" <<'EOF'
import os, re, statistics, sys
d = sys.argv[1]
def parse(path):
    ops, cur, sample = {}, None, {}
    for line in open(path, errors="replace").read().replace("\r", "\n").splitlines():
        m = re.match(r"Report: (\w+)\.", line)
        if m:
            cur = m.group(1); ops[cur] = {}; continue
        if cur and "* Average:" in line:
            mb = re.search(r"([\d.]+) MiB/s", line); ob = re.search(r"([\d.]+) obj/s", line)
            ops[cur]["mib"] = float(mb.group(1)) if mb else None
            ops[cur]["ops"] = float(ob.group(1)) if ob else None
        if cur and "* Reqs:" in line:
            for k, pat in (("p50", r"50%: ([\d.]+)(\w+)"), ("p99", r"99%: ([\d.]+)(\w+)")):
                m2 = re.search(pat, line)
                if m2:
                    ops[cur][k] = float(m2.group(1)) * {"ms": 1, "s": 1000, "µs": 0.001, "us": 0.001}.get(m2.group(2), 1)
        if "SAMPLE " in line:  # warp's last line has no newline
            sample = {k: float(v) for k, v in (kv.split("=") for kv in line[line.index("SAMPLE "):].split()[1:])}
    return ops, sample
runs = {}
for f in sorted(os.listdir(d)):
    parts = f.rsplit(".", 4)
    if len(parts) != 5:
        continue
    server, size, wl, _rep, _ = parts
    runs.setdefault((size, wl), {}).setdefault(server, []).append(parse(os.path.join(d, f)))
def size_key(s):
    n = float(re.match(r"[\d.]+", s).group(0)); return n * {"KiB": 1, "MiB": 1024}.get(s.lstrip("0123456789."), 1 / 1024)
order = {"put": 0, "get": 1, "mixed": 2, "list": 3}
med = lambda xs: statistics.median(xs) if xs else None
def num(v, p=0):
    return "" if v is None else f"{v:,.{p}f}"
reps = max(len(v) for s in runs.values() for v in s.values())
print(f"Median of {reps} run(s) per row; ops/s range in brackets when repeated. Latency in ms. "
      "CPU in % of one core over the measured window (400 = the whole 4-core machine): the server, "
      "warp, the kernel's own threads (loop-device I/O, writeback) and any other process.")
print()
print("| size | workload | op | server | ops/s | MiB/s | p50 ms | p99 ms | server CPU | warp CPU | kernel CPU | other CPU | iowait % |")
print("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for (size, wl) in sorted(runs, key=lambda k: (size_key(k[0]), order.get(k[1], 9))):
    servers = runs[(size, wl)]
    opnames = sorted({o for rs in servers.values() for r in rs for o in r[0]}, key=lambda o: (o == "Total", o))
    for op in opnames:
        for server in sorted(servers):
            rs = servers[server]
            get = lambda k: [r[0][op][k] for r in rs if r[0].get(op, {}).get(k) is not None]
            ops = get("ops")
            rng = f" [{min(ops):,.0f}–{max(ops):,.0f}]" if len(ops) > 1 else ""
            whole = op in ("Total", wl.upper())
            cpu = [num(med([r[1][k] for r in rs if k in r[1]])) if whole else "" for k in ("cpu", "warp", "kernel", "other")]
            iow = num(med([r[1]["iowait"] for r in rs if "iowait" in r[1]]), 1) if whole else ""
            print(f"| {size} | {wl} | {op} | {server} | {num(med(ops))}{rng} | {num(med(get('mib')), 1)} | "
                  f"{num(med(get('p50')), 1)} | {num(med(get('p99')), 1)} | " + " | ".join(cpu) + f" | {iow} |")
EOF
cat "$W/table.md"
[ -n "${BENCH_OUT:-}" ] && cp "$W/table.md" "$BENCH_OUT" || true
