#!/usr/bin/env bash
# Fails if storage code bypasses the fs-core-io seams (std::fs, real clocks,
# sleeping, OS randomness). Such calls make code untestable under the
# deterministic simulator. Allowed only in the files listed below.
set -euo pipefail
cd "$(dirname "$0")/.."

ALLOW=(
  crates/fs-core-io/src/real.rs   # the production implementations of the seams
  crates/fs-server/src/           # the server binary: wiring, TLS files, `flashscribe up`
  crates/fs-server/tests/         # end-to-end tests that start the real binary
  crates/fs-meta/examples/        # benchmarks: wall-clock timing of real disks
  crates/fs-cli/src/              # fsc is a client: its config file and the wall clock for signing
  crates/fs-client/src/           # the S3 client: the wall clock for request signatures
  crates/fs-operator/src/         # the Kubernetes operator: service-account files, /dev/urandom, its polling loop
  crates/fs-s3/src/handler/notify.rs  # keep-alive timer on ListenBucketNotification streams (no storage I/O)
  crates/fs-sim/src/bin/          # CLI wall-clock timing of simulation runs
  crates/fs-sim/tests/            # tests exercising the real disk
)
PATTERN='std::fs|std::time::(Instant|SystemTime)|Instant::now|SystemTime::now|thread::sleep|tokio::time|getrandom|rand::|std::net::(TcpListener|TcpStream|UdpSocket)'

hits=$(grep -rnE "$PATTERN" crates --include="*.rs" | grep -vE "^[^:]+:[0-9]+:[[:space:]]*//" | grep -vE "^($(IFS="|"; echo "${ALLOW[*]}"))" || true)
if [ -n "$hits" ]; then
  echo "error: direct I/O, time or randomness outside the fs-core-io seams:" >&2
  echo "$hits" >&2
  echo "Use fs_core_io::{Disk, Clock, Entropy} instead, or (rarely) extend the allowlist in $0 with a reason." >&2
  exit 1
fi
echo "io seams: ok"
