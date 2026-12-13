# Shared by the integration tests: a Flashscribe server on the host, and
# helpers. The other software runs in containers on the host network.
#   FS_BIN_DIR  directory with flashscribe and fsc (default: build this
#               checkout, debug profile)
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
FS_PORT=${FS_PORT:-9150}
FS_USER=integration
FS_PASS=integration-secret
CONTAINERS=()
FS_PID=""

cleanup() {
  for c in "${CONTAINERS[@]}"; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  [ -n "$FS_PID" ] && kill "$FS_PID" 2>/dev/null
  wait 2>/dev/null || true
  rm -rf "$W"
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*" >&2; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

start_flashscribe() {
  if [ -z "${FS_BIN_DIR:-}" ]; then
    cargo build -q -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
    FS_BIN_DIR="$ROOT/target/debug"
  fi
  FSC="$FS_BIN_DIR/fsc"
  mkdir -p "$W/d1" "$W/d2" "$W/d3" "$W/d4"
  FLASHSCRIBE_ROOT_USER=$FS_USER FLASHSCRIBE_ROOT_PASSWORD=$FS_PASS \
    "$FS_BIN_DIR/flashscribe" server --quiet --address "${FS_LISTEN:-127.0.0.1}:$FS_PORT" \
    "$W/d1" "$W/d2" "$W/d3" "$W/d4" >"$W/flashscribe.log" 2>&1 &
  FS_PID=$!
  for _ in $(seq 1 60); do
    "$FSC" alias set fs "http://127.0.0.1:$FS_PORT" "$FS_USER" "$FS_PASS" >/dev/null 2>&1 && return 0
    sleep 1
  done
  cat "$W/flashscribe.log" >&2
  fail "the server did not start"
}

# run_container NAME ARGS...: docker run -d on the host network, removed on exit.
run_container() {
  local name=$1; shift
  docker rm -f "$name" >/dev/null 2>&1 || true
  CONTAINERS+=("$name")
  docker run -d --name "$name" --network host "$@" >/dev/null
}

# wait_for URL [SECONDS]: until it answers 2xx.
wait_for() {
  for _ in $(seq 1 "${2:-120}"); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 1; done
  return 1
}

# objects BUCKET: how many objects the bucket holds.
objects() { "$FSC" ls --recursive "fs/$1" | wc -l; }
