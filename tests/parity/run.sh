#!/usr/bin/env bash
# Runs the behavioural parity suite: MinIO (reference) vs Flashscribe (target).
#
#   tests/parity/run.sh
#   PARITY_REF_ENDPOINT=http://host:9100 tests/parity/run.sh   # use an existing reference
#
# Without PARITY_REF_ENDPOINT, the reference is started with Docker from
# PARITY_REF_IMAGE, the release binary, or a build of the release tag
# (PARITY_REF_BINARY: where to keep it): the last MinIO community release
# before features were removed from it. We only ever run the reference as a black box.
#
# The init-script scenarios also need mc (PARITY_REF_CLI: where to keep it;
# its release binary, else a build of its release tag with Go) and fsc.
# Without mc they are skipped.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/tests/parity"
RESULTS="$HERE/results"
VENV="$ROOT/target/parity-venv"
# The last MinIO community release before features were removed from it.
REF_RELEASE=${PARITY_REF_RELEASE:-RELEASE.2025-04-22T22-12-26Z}
# Docker first, then the release binary, then a build from the release tag
# (the images and binaries are no longer published).
REF_IMAGE=${PARITY_REF_IMAGE:-docker.io/minio/minio:$REF_RELEASE}
REF_BINARY_URL=${PARITY_REF_BINARY_URL:-https://dl.min.io/server/minio/release/linux-amd64/archive/minio.$REF_RELEASE}
# The mc release of the same time.
MC_RELEASE=${PARITY_MC_RELEASE:-RELEASE.2025-04-16T18-13-26Z}
MC_BINARY_URL=${PARITY_MC_BINARY_URL:-https://dl.min.io/client/mc/release/linux-amd64/archive/mc.$MC_RELEASE}
mkdir -p "$RESULTS"
# Both sides get the same static KMS key, so SSE-S3 and bucket encryption
# compare like with like (MinIO needs a KMS for SSE-S3).
KMS_KEY="parity-key:$(printf 'flashscribe-parity-kms-key-32byt' | base64)"

# A cached environment may lack its packages: check them, not the directory.
"$VENV/bin/python" -c "import boto3" 2>/dev/null || {
  python3 -m venv --clear "$VENV"; "$VENV/bin/pip" install -q -r "$HERE/requirements.txt"; }

CONTAINER=""; SERVER_PID=""; REF_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  [ -n "$REF_PID" ] && kill "$REF_PID" 2>/dev/null || true
  [ -n "$CONTAINER" ] && docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# MinIO no longer publishes community images or binaries: the fallback
# compiles the same release tag with Go. The checkout is only compiled,
# never read (clean room); the reference stays a black box.
build_reference() {
  command -v go >/dev/null || { echo "no reference: the image and binary are gone and Go is not installed" >&2; return 1; }
  local src; src=$(mktemp -d)
  git clone -q --depth 1 --branch "$REF_RELEASE" https://github.com/minio/minio "$src" 2>/dev/null
  (cd "$src" && CGO_ENABLED=0 go build -trimpath -o "$1.tmp" .) && mv "$1.tmp" "$1"
  rm -rf "$src"
}

# mc, run as a black box like the reference: the release binary, else a
# build of the release tag (the module proxy serves its source; it is only
# compiled, never read).
fetch_mc() {
  [ -x "$1" ] && return 0
  curl -fsSL -o "$1.tmp" "$MC_BINARY_URL" 2>/dev/null && chmod +x "$1.tmp" && mv "$1.tmp" "$1" && return 0
  command -v go >/dev/null || { echo "no mc: the binary is gone and Go is not installed" >&2; return 1; }
  local bin; bin=$(mktemp -d)
  GOBIN="$bin" CGO_ENABLED=0 go install "github.com/minio/mc@$MC_RELEASE" && mv "$bin/mc" "$1"
  rm -rf "$bin"
}

wait_http() { for _ in $(seq 1 100); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; echo "timeout waiting for $1" >&2; return 1; }

if [ -z "${PARITY_REF_ENDPOINT:-}" ]; then
  if command -v docker >/dev/null && docker info >/dev/null 2>&1 \
     && CONTAINER=$(docker run -d --rm -p 127.0.0.1:9100:9000 \
          -e MINIO_ROOT_USER=minioadmin -e MINIO_ROOT_PASSWORD=minioadmin -e MINIO_KMS_SECRET_KEY="$KMS_KEY" "$REF_IMAGE" server /data); then
    echo "reference: $REF_IMAGE (docker)"
  else
    CONTAINER=""
    BIN=${PARITY_REF_BINARY:-"$ROOT/target/parity-minio-$REF_RELEASE"}
    [ -x "$BIN" ] || { curl -fsSL -o "$BIN.tmp" "$REF_BINARY_URL" && chmod +x "$BIN.tmp" && mv "$BIN.tmp" "$BIN"; } \
      || build_reference "$BIN"
    REF_DATA=$(mktemp -d)
    MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin MINIO_KMS_SECRET_KEY="$KMS_KEY" \
      "$BIN" server --address 127.0.0.1:9100 --console-address 127.0.0.1:9101 "$REF_DATA" > "$RESULTS/reference.log" 2>&1 &
    REF_PID=$!
    echo "reference: $REF_RELEASE (binary)"
  fi
  PARITY_REF_ENDPOINT=http://127.0.0.1:9100
  wait_http "$PARITY_REF_ENDPOINT/minio/health/live"
fi

if [ -z "${PARITY_TARGET_ENDPOINT:-}" ]; then
  cargo build -q --release -p fs-server --manifest-path "$ROOT/Cargo.toml"
  FS_DATA=$(mktemp -d)
  FLASHSCRIBE_ROOT_USER=minioadmin FLASHSCRIBE_ROOT_PASSWORD=minioadmin FLASHSCRIBE_KMS_SECRET_KEY="$KMS_KEY" \
    "$ROOT/target/release/flashscribe" server --address 127.0.0.1:9000 "$FS_DATA/d{1...4}" > "$RESULTS/server.log" 2>&1 &
  SERVER_PID=$!
  PARITY_TARGET_ENDPOINT=http://127.0.0.1:9000
  wait_http "$PARITY_TARGET_ENDPOINT/health/live"
fi

# The init-script scenarios: mc against the reference, fsc against the target.
cargo build -q --release -p fs-cli --manifest-path "$ROOT/Cargo.toml"
MC=${PARITY_REF_CLI:-"$ROOT/target/parity-mc-$MC_RELEASE"}
CLI_ARGS=()
if fetch_mc "$MC"; then
  CLI_ARGS=(--ref-cli "$MC" --target-cli "$ROOT/target/release/fsc")
else
  echo "init-script scenarios skipped: no mc" >&2
fi

"$VENV/bin/python" "$HERE/parity.py" --ref "$PARITY_REF_ENDPOINT" --target "$PARITY_TARGET_ENDPOINT" \
  "${CLI_ARGS[@]}" --markdown "$RESULTS/summary.md" --json "$RESULTS/results.json" ${PARITY_STRICT:+--strict} "$@"
