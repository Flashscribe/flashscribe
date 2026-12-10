#!/usr/bin/env bash
# Jepsen-style test: a five-node cluster under kills and pauses, client
# reads, writes and compare-and-sets (S3 conditional writes), and a
# linearizability check of every key's history. See jepsen.py.
#
#   tests/jepsen/run.sh                      DURATION=90 CLIENTS=10 SEED=...
#   KEEP=1 tests/jepsen/run.sh               keep logs and history.txt
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d)
cleanup() {
  pkill -CONT -f "flashscribe server --address 127.0.0.1:970" 2>/dev/null || true
  pkill -KILL -f "flashscribe server --address 127.0.0.1:970" 2>/dev/null || true
  [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"
}
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
python3 "$ROOT/tests/jepsen/jepsen.py" "$ROOT/target/release" "$W"
