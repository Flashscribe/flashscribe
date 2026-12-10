#!/usr/bin/env bash
# Runs Ceph's s3-tests (pinned) against Flashscribe and reports the pass rate.
#
#   tests/s3-compat/run.sh                 # build + start a local server, run, report
#   FS_ENDPOINT=host:port tests/s3-compat/run.sh   # test an already running server
#
# Environment:
#   S3TESTS_GATE    minimum pass percentage of applicable tests (default 0 =
#                   report only; CI sets the milestone floor: M1 30, M2 70, M3 90, R1 95)
#   S3TESTS_FILTER  extra pytest -k expression (e.g. "bucket_list")
#   S3TESTS_REF     s3-tests commit (pinned below; bump deliberately)
#   FS_SERVER_ARGS  extra arguments for the local server (e.g. --cluster-init;
#                   with FLASHSCRIBE_CLUSTER_METADATA=on, metadata on Raft ranges)
#   S3TESTS_RESULTS where reports go (default tests/s3-compat/results)
#   S3TESTS_PROFILE "scoreboard" also leaves out the tests that need test-only
#                   server settings (an accelerated lifecycle day, SSE-C over
#                   plain HTTP), so every server is measured on the same set
#   S3TESTS_CONF_SET  a file of "section|key|value" lines applied to the
#                   generated s3tests.conf (another server's keys and owner IDs)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/tests/s3-compat"
S3TESTS_REF=${S3TESTS_REF:-5b3987116eca0b4b8fa57d6b10f3db57bab196b6}
WORK=${S3TESTS_DIR:-$ROOT/target/s3-tests}
RESULTS=${S3TESTS_RESULTS:-$HERE/results}
GATE=${S3TESTS_GATE:-0}

# Features that need infrastructure outside the S3 API under test, or that
# describe non-AWS (RGW-specific) behaviour. Everything else counts.
EXCLUDE_MARKERS=(fails_on_aws cloud_transition cloud_restore lifecycle_transition
  iam_account iam_cross_account iam_role iam_tenant iam_user role_policy
  session_policy s3control sns_topic webidentity_test token_claims_trust_policy_test
  token_principal_tag_role_policy_test token_request_tag_trust_policy_test
  token_resource_tags_test token_role_tags_test token_tag_keys_test abac_test
  bucket_logging bucket_logging_cleanup fails_without_logging_rollover)
if [ "${S3TESTS_PROFILE:-}" = scoreboard ]; then
  EXCLUDE_MARKERS+=(lifecycle_expiration encryption)
fi
MARKER_EXPR=$(printf 'not %s and ' "${EXCLUDE_MARKERS[@]}"); MARKER_EXPR=${MARKER_EXPR% and }

mkdir -p "$RESULTS" "$(dirname "$WORK")"

# 1. Fetch the pinned suite.
if [ "$(git -C "$WORK" rev-parse HEAD 2>/dev/null || true)" != "$S3TESTS_REF" ]; then
  rm -rf "$WORK"; git init -q "$WORK"
  git -C "$WORK" fetch -q --depth 1 https://github.com/ceph/s3-tests "$S3TESTS_REF"
  git -C "$WORK" checkout -q FETCH_HEAD
fi

# 2. Python environment.
if [ ! -x "$WORK/.venv/bin/pytest" ]; then
  python3 -m venv "$WORK/.venv"
  "$WORK/.venv/bin/pip" install -q -r "$WORK/requirements.txt" pytest-timeout
fi

# 3. Server.
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT
if [ -z "${FS_ENDPOINT:-}" ]; then
  PORT=${FS_PORT:-9000}
  FS_ENDPOINT="127.0.0.1:$PORT"
  cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
  DATA="$ROOT/target/s3-compat-data"; rm -rf "$DATA"
  ROOT_AK=fsadmin; ROOT_SK=fsadmin-secret-key
  # A fixed, public test master key for SSE-S3. s3-tests runs over plain
  # HTTP, so SSE-C is allowed without TLS.
  FLASHSCRIBE_KMS_SECRET_KEY=s3-tests:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY= \
  FLASHSCRIBE_ROOT_USER=$ROOT_AK FLASHSCRIBE_ROOT_PASSWORD=$ROOT_SK \
  FLASHSCRIBE_LIFECYCLE_DEBUG_DAY_SECS=2 \
  FLASHSCRIBE_SSE_C_OVER_HTTP=on \
    "$ROOT/target/release/flashscribe" server --address "$FS_ENDPOINT" ${FS_SERVER_ARGS:-} "$DATA/d{1...${FS_DRIVES:-4}}" > "$RESULTS/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 150); do
    curl -fsS "http://$FS_ENDPOINT/health/live" >/dev/null 2>&1 && break
    sleep 0.1
  done
  curl -fsS "http://$FS_ENDPOINT/health/live" >/dev/null 2>&1 \
    || { echo "the server did not start; its log ends:" >&2; tail -40 "$RESULTS/server.log" >&2; exit 1; }
  # Provision the s3-tests fixture users (public test keys from
  # s3tests.conf.in) with `fsc`, as an operator would. Each may create and
  # list buckets; everything else follows ownership, ACLs and policies.
  export FSC_HOST_s3tests="http://$ROOT_AK:$ROOT_SK@$FS_ENDPOINT"
  FSC="$ROOT/target/release/fsc"
  printf '%s' '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:CreateBucket","s3:ListAllMyBuckets"],"Resource":["arn:aws:s3:::*"]}]}' > "$WORK.account.json"
  "$FSC" admin policy create s3tests s3-tests-account "$WORK.account.json" >/dev/null
  add_user() { # access secret canonical-id display-name email
    "$FSC" admin user add s3tests "$1" "$2" --canonical-id "$3" --display-name "$4" --email "$5" >/dev/null
    "$FSC" admin policy attach s3tests s3-tests-account --user "$1" >/dev/null
  }
  add_user 0555b35654ad1656d804 'h7GhxuBLTrlhVUyxSPUKUV8r/2EI4ngqJxD7iBdBYLhwluN30JaT3Q==' testid 'M. Tester' tester@example.com
  add_user NOPQRSTUVWXYZABCDEFG nopqrstuvwxyzabcdefghijklmnabcdefghijklm 56789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234 john.doe john.doe@example.com
  add_user HIJKLMNOPQRSTUVWXYZA opqrstuvwxyzabcdefghijklmnopqrstuvwxyzab 'testx$9876543210abcdef0123456789abcdef0123456789abcdef0123456789abcdef' 'testx$tenanteduser' tenanteduser@example.com
fi
HOST=${FS_ENDPOINT%:*}; PORT=${FS_ENDPOINT##*:}
sed -e "s/@HOST@/$HOST/" -e "s/@PORT@/$PORT/" "$HERE/s3tests.conf.in" > "$WORK/s3tests.conf"
if [ -n "${S3TESTS_CONF_SET:-}" ]; then
  python3 - "$WORK/s3tests.conf" "$S3TESTS_CONF_SET" <<'PY'
import configparser, sys
c = configparser.RawConfigParser(); c.optionxform = str; c.read(sys.argv[1])
for line in open(sys.argv[2]):
    if line.strip():
        sec, key, val = line.rstrip("\n").split("|", 2)
        c.set(sec, key, val)
with open(sys.argv[1], "w") as f: c.write(f)
PY
fi

# 4. Run.
echo "s3-tests @ ${S3TESTS_REF:0:12} against http://$FS_ENDPOINT (gate ${GATE}%)"
set +e
(cd "$WORK" && S3TEST_CONF="$WORK/s3tests.conf" S3TESTS_MARKERS_OUT="$RESULTS/markers.json" \
  PYTHONPATH="$HERE${PYTHONPATH:+:$PYTHONPATH}" .venv/bin/pytest -p markers_out \
  s3tests/functional/test_s3.py s3tests/functional/test_headers.py s3tests/functional/test_s3select.py \
  -m "$MARKER_EXPR" ${S3TESTS_FILTER:+-k "$S3TESTS_FILTER"} \
  --timeout 60 -q -p no:cacheprovider -o junit_family=xunit2 \
  --junitxml="$RESULTS/junit.xml" > "$RESULTS/pytest.log" 2>&1)
set -e

# 5. Report (exit status of this script = gate result).
python3 "$HERE/summarize.py" "$RESULTS/junit.xml" --gate "$GATE" \
  --markdown "$RESULTS/summary.md" --json "$RESULTS/summary.json" --markers "$RESULTS/markers.json"
