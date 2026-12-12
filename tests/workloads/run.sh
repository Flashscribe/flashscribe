#!/usr/bin/env bash
# Client workloads against a local Flashscribe: rclone (copy, check, sync
# with deletes, multipart, server-side move, ranged reads, purge) and
# restic (init, backup, check --read-data, restore, forget --prune).
# Runs twice: plain, and with compression on for every object.
#
#   tests/workloads/run.sh            # needs rclone and restic on PATH
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/fs-workloads.XXXXXX")
PORT=${FS_PORT:-9450}
EP="http://127.0.0.1:$PORT"
AK=wkadmin; SK=wkadmin-secret-key
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

for b in rclone restic; do
  command -v "$b" >/dev/null || { echo "workloads: $b not installed" >&2; exit 2; }
done
cargo build -q --release -p fs-server --manifest-path "$ROOT/Cargo.toml"

# A test tree: small files, empty file, nested dirs, odd names, and files
# above the multipart cutoff.
SRC="$WORK/src"
mkdir -p "$SRC/a/b/c" "$SRC/spaces dir" "$SRC/üñí"
for i in $(seq 1 40); do head -c $((i * 977)) /dev/urandom > "$SRC/a/f$i.bin"; done
for i in $(seq 1 20); do seq 1 $((i * 500)) > "$SRC/a/b/log$i.txt"; done
: > "$SRC/a/b/c/empty"
echo "hello" > "$SRC/spaces dir/a file.txt"
echo "unicode" > "$SRC/üñí/名前.txt"
head -c $((12 * 1024 * 1024)) /dev/urandom > "$SRC/big.bin"
seq 1 2000000 > "$SRC/big.txt"   # ~14 MiB, compressible

start_server() {
  [ -n "$SERVER_PID" ] && { kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; }
  rm -rf "$WORK/data"
  env FLASHSCRIBE_ROOT_USER=$AK FLASHSCRIBE_ROOT_PASSWORD=$SK "$@" \
    "$ROOT/target/release/flashscribe" server --address "127.0.0.1:$PORT" "$WORK/data/d{1...4}" \
    > "$WORK/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 50); do curl -fsS "$EP/health/live" >/dev/null 2>&1 && return; sleep 0.1; done
  echo "server did not start"; cat "$WORK/server.log"; exit 1
}

# Local endpoint only: a CA bundle meant for a proxy breaks older rclone.
unset AWS_CA_BUNDLE
export RCLONE_CONFIG_FS_TYPE=s3 RCLONE_CONFIG_FS_PROVIDER=Other RCLONE_CONFIG_FS_ENDPOINT=$EP \
  RCLONE_CONFIG_FS_ACCESS_KEY_ID=$AK RCLONE_CONFIG_FS_SECRET_ACCESS_KEY=$SK RCLONE_CONFIG_FS_REGION=us-east-1
R=(rclone --config /dev/null -q --s3-upload-cutoff 5M --s3-chunk-size 5M --transfers 8)

run_rclone() {
  "${R[@]}" mkdir fs:rclone-test
  "${R[@]}" copy "$SRC" fs:rclone-test/tree
  "${R[@]}" check "$SRC" fs:rclone-test/tree                       # sizes + MD5 (ETags)
  "${R[@]}" check --download "$SRC" fs:rclone-test/tree            # full content
  # Ranged read through rclone's cat --offset/--count.
  want=$(dd if="$SRC/big.bin" iflag=skip_bytes,count_bytes skip=1000000 count=4096 status=none | md5sum)
  got=$("${R[@]}" cat --offset 1000000 --count 4096 fs:rclone-test/tree/big.bin | md5sum)
  [ "$want" = "$got" ] || { echo "rclone: ranged read differs"; exit 1; }
  # Sync with changes and deletions.
  cp -r "$SRC" "$WORK/src2"; rm -rf "$WORK/src2/a/b"; echo changed > "$WORK/src2/a/f1.bin"
  "${R[@]}" sync "$WORK/src2" fs:rclone-test/tree
  "${R[@]}" check "$WORK/src2" fs:rclone-test/tree
  [ "$("${R[@]}" lsf -R fs:rclone-test/tree | grep -c 'log')" = 0 ] || { echo "rclone: sync left deleted files"; exit 1; }
  # Server-side move (copy + delete), then purge.
  "${R[@]}" moveto fs:rclone-test/tree/big.txt fs:rclone-test/moved/big.txt
  "${R[@]}" check --download "$SRC/big.txt" fs:rclone-test/moved/ 2>/dev/null || cmp <("${R[@]}" cat fs:rclone-test/moved/big.txt) "$SRC/big.txt"
  "${R[@]}" purge fs:rclone-test
  rm -rf "$WORK/src2"
  echo "  rclone: ok"
}

run_restic() {
  export RESTIC_REPOSITORY="s3:$EP/restic" RESTIC_PASSWORD=workload-test AWS_ACCESS_KEY_ID=$AK AWS_SECRET_ACCESS_KEY=$SK
  restic -q init
  restic -q backup "$SRC"
  echo more > "$SRC/added.txt"
  restic -q backup "$SRC"
  restic -q check --read-data
  restic -q restore latest --target "$WORK/restore"
  diff -r "$SRC" "$WORK/restore$SRC"
  restic -q forget --keep-last 1 --prune
  restic -q check --read-data
  [ "$(restic --json snapshots | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')" = 1 ]
  rm -rf "$WORK/restore" "$SRC/added.txt"
  echo "  restic: ok"
}

echo "workloads: plain"
start_server
run_rclone; run_restic
echo "workloads: compression on for every object"
start_server FLASHSCRIBE_COMPRESSION_ENABLE=on FLASHSCRIBE_COMPRESSION_EXTENSIONS= FLASHSCRIBE_COMPRESSION_MIME_TYPES=
run_rclone; run_restic
echo "workloads: ok"
