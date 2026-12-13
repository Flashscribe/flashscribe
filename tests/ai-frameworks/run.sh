#!/usr/bin/env bash
# Runs test_frameworks.py against a local Flashscribe server, in a virtual
# environment with requirements.txt.   tests/ai-frameworks/run.sh
#   FS_BIN_DIR  directory with flashscribe (default: debug build of this checkout)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d)
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
if [ -z "${FS_BIN_DIR:-}" ]; then
  cargo build -q -p fs-server --manifest-path "$ROOT/Cargo.toml"
  FS_BIN_DIR="$ROOT/target/debug"
fi
VENV=${AI_VENV:-"$W/venv"}
[ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q -r "$ROOT/tests/ai-frameworks/requirements.txt"
port=${FS_PORT:-9160}
export FS_ENDPOINT="http://127.0.0.1:$port" FS_ACCESS_KEY=frameworks FS_SECRET_KEY=frameworks-secret
mkdir -p "$W/data"
FLASHSCRIBE_ROOT_USER=$FS_ACCESS_KEY FLASHSCRIBE_ROOT_PASSWORD=$FS_SECRET_KEY \
  "$FS_BIN_DIR/flashscribe" server --quiet --address "127.0.0.1:$port" "$W/data" >"$W/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 60); do curl -fsS -o /dev/null "$FS_ENDPOINT/health/ready" 2>/dev/null && break; sleep 1; done
"$VENV/bin/python" "$ROOT/tests/ai-frameworks/test_frameworks.py" || { tail -20 "$W/server.log"; exit 1; }
