#!/usr/bin/env bash
# Opt-in telemetry end to end, against a local collector (a python
# http.server that records every report):
#   - off by default: nothing reaches the collector, and `fsc admin
#     telemetry show` still prints the exact report, marked off;
#   - on without a URL: the server refuses to start;
#   - on: reports arrive every interval, each equal in shape to what
#     `show` prints, and holding no bucket or object names, no user names
#     and no addresses;
#   - a completed `fsc migrate` into the server is counted;
#   - a collector that is down is recorded as lastError, and the server
#     keeps serving.
#
#   tests/telemetry/run.sh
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
PORT=9490
SRC_PORT=9491
COL_PORT=9492
EP=http://127.0.0.1:$PORT
fail() { echo "FAIL: $*"; echo "--- server log"; tail -30 "$W/server.log" || true; echo "--- reports"; tail -3 "$W/reports.jsonl" 2>/dev/null || true; exit 1; }
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; fail "no answer from $1"; }
export FLASHSCRIBE_ROOT_USER=telemetryroot FLASHSCRIBE_ROOT_PASSWORD=telemetry-secret-123

cat > "$W/collector.py" <<'EOF'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, log = int(sys.argv[1]), sys.argv[2]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        with open(log, "a") as f:
            f.write(json.dumps({"ua": self.headers.get("user-agent"), "report": json.loads(body)}) + "\n")
        self.send_response(204); self.end_headers()
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
EOF
python3 "$W/collector.py" "$COL_PORT" "$W/reports.jsonl" &
PIDS="$PIDS $!"
wait_http "http://127.0.0.1:$COL_PORT/"

start() { # DIR PORT [ENV...]: a server in the background
  local dir=$1 port=$2; shift 2
  mkdir -p "$dir"
  env "$@" "$B/flashscribe" server --address "127.0.0.1:$port" "$dir" >>"$W/server.log" 2>&1 &
  SERVER=$!
  PIDS="$PIDS $SERVER"
  wait_http "http://127.0.0.1:$port/health/ready"
}
stop() { kill "$SERVER"; wait "$SERVER" 2>/dev/null || true; }

# --- on without a URL: refused at startup ----------------------------------------------
if FLASHSCRIBE_TELEMETRY=on timeout 20 "$B/flashscribe" server --address 127.0.0.1:$PORT "$W/refused" >"$W/refused.log" 2>&1; then
  fail "the server started with FLASHSCRIBE_TELEMETRY=on and no URL"
fi
grep -q "FLASHSCRIBE_TELEMETRY_URL" "$W/refused.log" || fail "no hint about FLASHSCRIBE_TELEMETRY_URL: $(cat "$W/refused.log")"

# --- off by default ----------------------------------------------------------------------
start "$W/data" $PORT FLASHSCRIBE_TELEMETRY_INTERVAL=1 FLASHSCRIBE_TELEMETRY_URL="http://127.0.0.1:$COL_PORT/r"
$F alias set t "$EP" "$FLASHSCRIBE_ROOT_USER" "$FLASHSCRIBE_ROOT_PASSWORD" >/dev/null
$F mb t/secret-bucket-name >/dev/null
echo hello | $F pipe t/secret-bucket-name/private/object-key.txt >/dev/null
$F admin user add t telemetryuser telemetryuser-secret >/dev/null
SHOW=$($F --json admin telemetry show t)
echo "$SHOW" | python3 -c '
import json, sys
v = json.load(sys.stdin)
assert v["enabled"] is False, v
p = v["payload"]
assert p["schema"] == 1 and p["nodes"] == 1 and p["drives"] >= 1, p
assert p["migrations"] == 0, p
assert len(p["instance"]) == 32, p
' || fail "show (off): $SHOW"
$F admin telemetry show t | grep -q "off (nothing is sent" || fail "the text output does not say telemetry is off"
sleep 3
[ ! -s "$W/reports.jsonl" ] || fail "a report was sent while telemetry was off"
stop
echo "off by default: ok"

# --- on: reports arrive and match show ---------------------------------------------------
start "$W/data" $PORT FLASHSCRIBE_TELEMETRY=on FLASHSCRIBE_TELEMETRY_INTERVAL=1 FLASHSCRIBE_TELEMETRY_URL="http://127.0.0.1:$COL_PORT/r"
for _ in $(seq 1 50); do [ "$(cat "$W/reports.jsonl" 2>/dev/null | wc -l)" -ge 2 ] && break; sleep 0.2; done
[ "$(wc -l <"$W/reports.jsonl")" -ge 2 ] || fail "fewer than 2 reports in 10 s"
SHOW=$($F --json admin telemetry show t)
python3 - "$W/reports.jsonl" "$SHOW" <<'EOF' || fail "reports do not match show"
import json, sys
reports = [json.loads(l) for l in open(sys.argv[1])]
show = json.loads(sys.argv[2])
assert show["enabled"] is True and show["lastSent"] and show["lastError"] is None, show
last = reports[-1]
assert last["ua"].startswith("flashscribe/"), last
r = last["report"]
assert set(r) == set(show["payload"]), (set(r), set(show["payload"]))
assert r["instance"] == show["payload"]["instance"], "the id changed across a restart"
raw = open(sys.argv[1]).read()
for leak in ["secret-bucket-name", "object-key", "private/", "telemetryuser", "telemetryroot", "127.0.0.1", "hello"]:
    assert leak not in raw, f"report leaks {leak!r}"
EOF
echo "reports: ok ($(wc -l <"$W/reports.jsonl") sent)"

# --- a completed migration is counted ----------------------------------------------------
SERVER_MAIN=$SERVER
start "$W/src" $SRC_PORT
SERVER_SRC=$SERVER
$F alias set s "http://127.0.0.1:$SRC_PORT" "$FLASHSCRIBE_ROOT_USER" "$FLASHSCRIBE_ROOT_PASSWORD" >/dev/null
$F mb s/moved >/dev/null
echo a | $F pipe s/moved/a >/dev/null
$F migrate s t >/dev/null 2>&1 || fail "migrate failed"
$F migrate --dry-run s t >/dev/null 2>&1 || fail "migrate --dry-run failed"
M=$($F --json admin telemetry show t | python3 -c 'import json,sys; print(json.load(sys.stdin)["payload"]["migrations"])')
[ "$M" = 1 ] || fail "migrations counted: $M, expected 1 (a dry run does not count)"
kill "$SERVER_SRC"; wait "$SERVER_SRC" 2>/dev/null || true
SERVER=$SERVER_MAIN
echo "migrations: ok"
stop

# --- collector down: recorded, server unaffected -------------------------------------------
start "$W/data" $PORT FLASHSCRIBE_TELEMETRY=on FLASHSCRIBE_TELEMETRY_INTERVAL=1 FLASHSCRIBE_TELEMETRY_URL="http://127.0.0.1:1/r"
for _ in $(seq 1 50); do
  E=$($F --json admin telemetry show t | python3 -c 'import json,sys; print(json.load(sys.stdin)["lastError"] or "")')
  [ -n "$E" ] && break; sleep 0.2
done
[ -n "$E" ] || fail "no lastError with the collector down"
$F cat t/secret-bucket-name/private/object-key.txt | grep -q hello || fail "the server stopped serving"
stop
echo "collector down: ok ($E)"
echo "telemetry: ok"
