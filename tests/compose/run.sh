#!/usr/bin/env bash
# The compose-file swap: a MinIO compose file runs with the image line changed.
#
# Each case in tests/compose/cases/ is a compose file written for MinIO
# (`minio/minio`, often with a `minio/mc` init container). For each:
#   1. scripts/minio-compose-swap.py swaps the image lines (and mc for fsc);
#      the diff is printed, and nothing else changes;
#   2. `docker compose up -d`, then wait until every service with a health
#      check is healthy, every one-shot service has exited 0 and the rest
#      are running;
#   3. the case's check.sh runs against the published ports.
#
#   tests/compose/run.sh                       # builds the image from ./Dockerfile
#   FLASHSCRIBE_IMAGE=flashscribe:dev tests/compose/run.sh [CASE...]
#   DOCKER="sudo docker" tests/compose/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/tests/compose"
read -r -a DOCKER <<<"${DOCKER:-docker}"
IMAGE=${FLASHSCRIBE_IMAGE:-}
if [ -z "$IMAGE" ]; then
  IMAGE=flashscribe:compose-test
  "${DOCKER[@]}" build -q -t "$IMAGE" "$ROOT" >/dev/null
fi
W=$(mktemp -d)
P=""
cleanup() {
  [ -n "$P" ] && (cd "$W/case" && "${DOCKER[@]}" compose -p "$P" down -v --remove-orphans >/dev/null 2>&1) || true
  # Files the containers made (root, uid 1000) go with a container's help.
  "${DOCKER[@]}" run --rm -v "$W:/w" --entrypoint rm "$IMAGE" -rf /w/case /w/fsc >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

fail() { echo "FAIL ($NAME): $*" >&2; (cd "$W/case" && "${DOCKER[@]}" compose -p "$P" logs --tail 30) >&2; exit 1; }
# fsc from the image, on the host network, as the calling user.
fsc() { "${DOCKER[@]}" run --rm --network host --user "$(id -u):$(id -g)" -e FSC_CONFIG_DIR="$W/fsc" \
          -v "$W:$W" --entrypoint fsc "$IMAGE" "$@"; }

# Every service settled: health checks healthy, one-shot services exited 0.
settled() {
  "${DOCKER[@]}" compose -p "$P" ps -a --format json | python3 -c '
import json, sys
text = sys.stdin.read().strip()
rows = json.loads(text) if text.startswith("[") else [json.loads(l) for l in text.splitlines() if l.strip()]
bad = []
for r in rows:
    name, state, health, code = r.get("Service"), r.get("State"), r.get("Health", ""), r.get("ExitCode", 0)
    # Health is empty for a while after each (re)start; Status still says.
    status = r.get("Status", "")
    if not health and "(health: starting)" in status:
        health = "starting"
    if not health and "(unhealthy)" in status:
        health = "unhealthy"
    if state == "exited" and code == 0:
        continue
    if state == "exited":
        print(f"{name} exited with {code}"); sys.exit(2)
    if state != "running" or (health and health != "healthy"):
        bad.append(f"{name}: {state} {health}")
print("; ".join(bad))
sys.exit(1 if bad else 0)'
}

cases=("$@")
[ ${#cases[@]} -gt 0 ] || mapfile -t cases < <(ls "$HERE/cases")
for NAME in "${cases[@]}"; do
  echo "== $NAME"
  # The previous case's drives belong to the container's user: remove
  # them from inside a container, as the final cleanup does.
  [ -d "$W/case" ] && "${DOCKER[@]}" run --rm -v "$W:/w" --entrypoint rm "$IMAGE" -rf /w/case >/dev/null 2>&1 || true
  rm -rf "$W/case" && cp -r "$HERE/cases/$NAME" "$W/case"
  CASE="$W/case"
  python3 "$ROOT/scripts/minio-compose-swap.py" -i --image "$IMAGE" "$CASE/docker-compose.yml"
  P="fscompose-$NAME"
  (cd "$CASE" && "${DOCKER[@]}" compose -p "$P" up -d --quiet-pull >/dev/null 2>&1) \
    || (cd "$CASE" && "${DOCKER[@]}" compose -p "$P" up -d) || fail "compose up"
  # Settled three polls in a row: a crash-looping service is "running" for
  # moments between restarts.
  ok="" streak=0
  for _ in $(seq 1 120); do
    rc=0; status=$(cd "$CASE" && settled) || rc=$?
    [ "$rc" -eq 2 ] && fail "$status"
    if [ "$rc" -eq 0 ]; then streak=$((streak + 1)); else streak=0; fi
    [ "$streak" -ge 3 ] && { ok=1; break; }
    sleep 1
  done
  [ -n "$ok" ] || fail "not settled after 120 s: $status"
  (set -e; source "$CASE/check.sh")
  (cd "$CASE" && "${DOCKER[@]}" compose -p "$P" down -v --remove-orphans >/dev/null 2>&1)
  P=""
  echo "ok $NAME"
done
echo "all ${#cases[@]} compose files work with only the swap"
