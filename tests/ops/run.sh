#!/usr/bin/env bash
# Operations tooling against a running server:
#   - fsc admin trace: live requests, filters (--errors, --bucket), JSON;
#   - fsc admin speedtest: object (PUT/GET, its bucket removed) and drive
#     (every drive measured, no file left behind);
#   - fsc admin profile: a CPU profile in the pprof format (read with
#     `go tool pprof` when Go is installed);
#   - OpenTelemetry: spans exported to an OTLP/HTTP collector, joined to the
#     caller's trace through `traceparent`, with the configured header and
#     service name; probes get none. Checked against the OTLP schema when
#     opentelemetry-proto is installed (CI installs it), and against a real
#     OpenTelemetry Collector when OTEL_COLLECTOR_URL points at one.
#
#   tests/ops/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
cleanup() { for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
PIDS=""
fail() { echo "FAIL: $*"; echo "--- server log"; tail -30 "$W/server.log" || true; exit 1; }
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; fail "no answer from $1"; }
wait_for() { # seconds, condition...
  local n=$(( $1 * 5 )); shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 0.2; done
  return 1
}

python3 "$ROOT/tests/ops/collector.py" 14318 "$W/spans.jsonl" > "$W/collector.log" 2>&1 &
PIDS="$PIDS $!"
# The server exports to the stand-in, or to a real collector if given.
OTLP=${OTEL_COLLECTOR_URL:-http://127.0.0.1:14318}
FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
OTEL_EXPORTER_OTLP_ENDPOINT="$OTLP" OTEL_EXPORTER_OTLP_HEADERS="x-api-key=k%3D1" \
OTEL_SERVICE_NAME=ops-test \
  "$B/flashscribe" server --address 127.0.0.1:9430 "$W/d{1...4}" > "$W/server.log" 2>&1 &
PIDS="$PIDS $!"
wait_http http://127.0.0.1:9430/health/ready
$F alias set s http://127.0.0.1:9430 admin adminsecret123 >/dev/null
grep -q "OpenTelemetry: exporting traces to $OTLP/v1/traces" "$W/server.log" || fail "the exporter did not start"

# --- trace --------------------------------------------------------------------
$F --json admin trace s --bucket opsb > "$W/trace.jsonl" 2>"$W/trace.err" &
PIDS="$PIDS $!"
$F admin trace s --errors > "$W/errors.txt" 2>&1 &
PIDS="$PIDS $!"
sleep 1
$F mb s/opsb >/dev/null
$F mb s/other >/dev/null
echo hello > "$W/f"
$F cp "$W/f" s/opsb/k >/dev/null
$F cat s/opsb/missing >/dev/null 2>&1 || true
wait_for 10 grep -q '"getobject"' "$W/trace.jsonl" || fail "no getobject in the trace"
python3 - "$W/trace.jsonl" <<'EOF' || fail "trace content"
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
# `fsc mb` checks first with HeadBucket, traced under its action, s3:ListBucket.
lines = [l for l in lines if l["api"] != "listbucket"]
apis = [l["api"] for l in lines]
assert apis[:3] == ["createbucket", "putobject", "getobject"], apis
assert all(l["bucket"] == "opsb" for l in lines), "only the bucket asked for"
put = lines[1]
assert put["object"] == "k" and put["rx"] == 6 and put["status"] == 200, put
assert put["node"] == "127.0.0.1:9430" and len(put["requestId"]) == 16, put
miss = lines[2]
assert miss["status"] == 404 and miss["error"] == "NoSuchKey", miss
print("trace: ok")
EOF
wait_for 10 grep -q "404 NoSuchKey" "$W/errors.txt" || fail "--errors shows the 404"
grep -q "createbucket" "$W/errors.txt" && fail "--errors shows only errors"
echo "trace --errors: ok"

# --- speedtest ----------------------------------------------------------------
$F --json admin speedtest s --size 2MiB --concurrent 4 --duration 1s > "$W/st.json" || fail "object speedtest"
python3 - "$W/st.json" <<'EOF' || fail "object speedtest result"
import json, sys
v = json.load(open(sys.argv[1]))
n = v["nodes"][0]
for p in ("put", "get"):
    assert n[p]["objects"] >= 4 and n[p]["errorCount"] == 0, n[p]
    assert n[p]["bytesPerSec"] > 0, n[p]
assert v["total"]["put"]["bytesPerSec"] == n["put"]["bytesPerSec"]
assert "cleanup" not in n, n
print("speedtest object: ok", round(n["put"]["bytesPerSec"] / 2**20), "MiB/s PUT,",
      round(n["get"]["bytesPerSec"] / 2**20), "MiB/s GET")
EOF
$F ls s | grep -q speedtest && fail "the speedtest bucket was left behind"
$F --json admin speedtest drive s --size 16MiB --block 1MiB > "$W/drive.json" || fail "drive speedtest"
python3 - "$W/drive.json" <<'EOF' || fail "drive speedtest result"
import json, sys
d = json.load(open(sys.argv[1]))["nodes"][0]["drives"]
assert len(d) == 4, d
for x in d:
    assert "error" not in x and x["writeBytesPerSec"] > 0 and x["readBytesPerSec"] > 0, x
print("speedtest drive: ok")
EOF
for d in "$W"/d1 "$W"/d2 "$W"/d3 "$W"/d4; do
  ls -a "$d" | grep -q speedtest && fail "a drive test file was left in $d"
done
$F admin speedtest s --size 0 >/dev/null 2>&1 && fail "a bad size is refused"

# --- profile ------------------------------------------------------------------
($F admin speedtest s --size 1MiB --concurrent 4 --duration 3s >/dev/null 2>&1 || true) &
LOAD=$!
$F admin profile s --duration 2s --out "$W/prof" > "$W/prof.txt" || fail "profile"
P=$(ls "$W"/prof/profile-*.pb.gz)
[ "$(head -c2 "$P" | od -An -tx1 | tr -d ' ')" = "1f8b" ] || fail "the profile is not gzipped"
grep -q "samples in 2s at 99 Hz" "$W/prof.txt" || fail "profile summary: $(cat "$W/prof.txt")"
if command -v go >/dev/null; then
  go tool pprof -top "$P" > "$W/pprof.txt" 2>&1 || fail "go tool pprof: $(cat "$W/pprof.txt")"
  grep -q "Type: cpu" "$W/pprof.txt" || fail "go tool pprof: $(cat "$W/pprof.txt")"
  echo "profile: ok (go tool pprof reads it)"
else
  echo "profile: ok (Go not installed: pprof format not checked)"
fi
wait "$LOAD"

# --- OpenTelemetry ------------------------------------------------------------
TP=00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01
curl -s -o /dev/null -H "traceparent: $TP" http://127.0.0.1:9430/opsb/k
curl -s -o /dev/null http://127.0.0.1:9430/health/live
if [ -z "${OTEL_COLLECTOR_URL:-}" ]; then
  wait_for 10 grep -q 0af7651916cd43dd8448eb211c80319c "$W/spans.jsonl" || fail "no span for the traced request: $(cat "$W/collector.log")"
  grep -q "refused an export" "$W/collector.log" && fail "the collector refused an export: $(cat "$W/collector.log")"
  python3 - "$W/spans.jsonl" <<'EOF' || fail "span content"
import json, sys
spans = [json.loads(l) for l in open(sys.argv[1])]
attrs = lambda s: {a["key"]: list(a["value"].values())[0] for a in s["attributes"]}
traced = [s for s in spans if s["traceId"] == "0af7651916cd43dd8448eb211c80319c"]
assert len(traced) == 1, traced
s = traced[0]
assert s["parentSpanId"] == "b7ad6b7169203331", s
assert s["name"] == "s3.getobject" and s["kind"] == 2, s
a = attrs(s)
assert a["http.request.method"] == "GET" and a["aws.s3.bucket"] == "opsb" and a["aws.s3.key"] == "k", a
assert a["http.response.status_code"] == "403", a  # anonymous
assert s["resource"]["service.name"] == {"stringValue": "ops-test"}, s["resource"]
assert s["apiKey"] == "k=1", "the configured header is sent"
assert not any(attrs(x).get("url.path", "").startswith("/health") for x in spans), "probes get no span"
assert any(x["name"] == "s3.putobject" for x in spans), "fsc's own requests are traced too"
print(f"opentelemetry: ok ({len(spans)} spans, schema check {open(sys.argv[1].replace('spans.jsonl', 'collector.log')).readline().split(':')[1].strip()})")
EOF
else
  sleep 3
  grep -q "cannot export" "$W/server.log" && fail "export to $OTEL_COLLECTOR_URL failed: $(grep 'cannot export' "$W/server.log")"
  echo "opentelemetry: exported to $OTEL_COLLECTOR_URL without errors"
fi
echo "ops: all checks passed"
