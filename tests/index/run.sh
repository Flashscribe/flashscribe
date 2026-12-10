#!/usr/bin/env bash
# Metadata tables (I1): a bucket's versions kept in an Iceberg table and read
# through the Iceberg REST catalog.
#   - fsc index enable: the table is built, then follows writes, overwrites,
#     deletes (delete markers), tags and object lock, split in several files;
#   - PyIceberg (OAuth2 client credentials, vended credentials) reads the same
#     versions as ListObjectVersions;
#   - a user sees only the tables of buckets they may list, and the vended
#     credentials read only that table's files; the tables bucket refuses
#     writes, root included;
#   - fsc index rebuild: no new commit when nothing changed (rebuild equals
#     incremental); fsc index disable removes the table and its files;
#   - with INDEX_DUCKDB=1, DuckDB's iceberg extension reads the table too
#     (CI sets it; the extension is downloaded from extensions.duckdb.org).
#
#   pip install boto3 pyiceberg pyarrow [duckdb]; tests/index/run.sh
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
EP=http://127.0.0.1:9440
fail() { echo "FAIL: $*"; echo "--- server log"; tail -30 "$W/server.log" || true; exit 1; }
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; fail "no answer from $1"; }
wait_for() { # seconds, condition...
  local n=$(( $1 * 5 )); shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 0.2; done
  return 1
}
status() { $F --json index status "s/$1"; }
field() { status "$1" | python3 -c "import json,sys; print(json.load(sys.stdin)['tables'][0]['$2'])"; }

FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
  "$B/flashscribe" server --address 127.0.0.1:9440 "$W/d{1...4}" > "$W/server.log" 2>&1 &
PIDS="$PIDS $!"
wait_http $EP/health/ready
$F alias set s $EP admin adminsecret123 >/dev/null

# --- data ---------------------------------------------------------------------
$F mb --with-lock s/inv >/dev/null
$F mb --with-versioning s/denied >/dev/null
$F index enable s/inv --rows-per-file 40 >/dev/null
$F index enable s/denied >/dev/null
mkdir -p "$W/many"
for i in $(seq -w 1 150); do echo "object $i" > "$W/many/o$i"; done
$F cp --recursive "$W/many/" s/inv/many/ >/dev/null
$F cp "$W/many/o001" s/denied/x >/dev/null
echo v1 > "$W/f"; $F cp "$W/f" s/inv/over >/dev/null
echo v22 > "$W/f"; $F cp "$W/f" s/inv/over >/dev/null
$F rm s/inv/many/o002 >/dev/null                      # a delete marker
$F cp --attr "Content-Type=text/plain;X-Amz-Meta-Team=ops" "$W/f" s/inv/doc >/dev/null
$F tag set s/inv/doc 'team=ops&tier=gold' >/dev/null
$F cp "$W/f" s/inv/locked >/dev/null
$F retention set GOVERNANCE 1d s/inv/locked >/dev/null
$F legalhold set s/inv/locked >/dev/null

# --- a user who may list inv only -------------------------------------------------
cat > "$W/inv.json" <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions","s3:GetObject"],"Resource":["arn:aws:s3:::inv","arn:aws:s3:::inv/*"]}]}
EOF
$F admin user add s reader readersecret123 >/dev/null
$F admin policy create s inv-reader "$W/inv.json" >/dev/null
$F admin policy attach s inv-reader --user reader >/dev/null

# --- the table follows the bucket ------------------------------------------------
ARGS=(--expect-tag doc:team:ops --expect-lock locked --user reader readersecret123 --denied denied)
[ -n "${INDEX_DUCKDB:-}" ] && ARGS+=(--duckdb)
python3 "$ROOT/tests/index/check.py" $EP admin adminsecret123 inv "${ARGS[@]}" || fail "check.py"
FILES=$(field inv files)
[ "$FILES" -ge 3 ] || fail "expected several data files, got $FILES"
$F index status s | grep -q "inv" || fail "status lists the table"
echo "status: $FILES files"

# The tables bucket refuses writes, root included, and is not listed.
echo x > "$W/x"
$F cp "$W/x" s/flashscribe-tables/inv/x >/dev/null 2>&1 && fail "root wrote to the tables bucket"
$F ls s | grep -q flashscribe-tables && fail "the tables bucket is listed"

# --- incremental changes, then a rebuild that finds nothing to change ----------
$F cp "$W/f" s/inv/late >/dev/null                    # a new key past the last file
$F cp "$W/f" s/inv/many/o075 >/dev/null               # a new version in a middle file
$F rm s/inv/many/o140 >/dev/null
C0=$(field inv commits)
python3 "$ROOT/tests/index/check.py" $EP admin adminsecret123 inv >/dev/null || fail "check after incremental changes"
[ "$(field inv commits)" -gt "$C0" ] || fail "no incremental commit"
C=$(field inv commits)
$F index rebuild s/inv >/dev/null
rebuilt() { [ "$(field inv rebuildPending)" = False ]; }
wait_for 30 rebuilt || fail "the rebuild did not finish"
sleep 2
[ "$(field inv commits)" = "$C" ] || fail "a rebuild without changes committed ($C -> $(field inv commits))"
echo "rebuild: no new commit"
python3 "$ROOT/tests/index/check.py" $EP admin adminsecret123 inv >/dev/null || fail "check after rebuild"

# --- disable --------------------------------------------------------------------
$F index disable s/inv >/dev/null
wait_for 20 sh -c "! $F ls --recursive s/flashscribe-tables/inv/ 2>/dev/null | grep -q ." || fail "the table's files remain"
echo "disable: table and files removed"
echo "index: ok"
