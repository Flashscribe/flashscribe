#!/usr/bin/env bash
# Batch jobs (M7): `fsc batch` between two servers.
#   - replicate, push: every version of a versioned bucket (delete markers
#     included) reaches a remote bucket with the same version ids;
#   - replicate, pull: the remote objects matching a tag filter are copied in,
#     metadata and tags kept;
#   - expire: a retain-versions rule, a rule deleting old objects (delete
#     markers), and a rule removing keys whose latest version is a marker;
#   - a job file in MinIO's YAML format, status, cancel and rm.
#
#   tests/batch/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
# Built before HOME moves (cargo keeps its registry under HOME).
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj"
cleanup() { for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
PIDS=""
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; echo "no answer from $1"; exit 1; }

FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
  "$B/flashscribe" server --address 127.0.0.1:9410 "$W/a/d{1...4}" > "$W/a.log" 2>&1 &
PIDS="$PIDS $!"
FLASHSCRIBE_ROOT_USER=remote FLASHSCRIBE_ROOT_PASSWORD=remotesecret123 \
  "$B/flashscribe" server --address 127.0.0.1:9420 "$W/b/d{1...4}" > "$W/b.log" 2>&1 &
PIDS="$PIDS $!"
wait_http http://127.0.0.1:9410/health/live
wait_http http://127.0.0.1:9420/health/live
$F alias set a http://127.0.0.1:9410 admin adminsecret123 >/dev/null
$F alias set b http://127.0.0.1:9420 remote remotesecret123 >/dev/null

blob() { head -c "$2" /dev/urandom > "$W/obj/$1"; echo "$W/obj/$1"; }
wait_job() { # alias id -> final status
  local s
  for _ in $(seq 1 200); do
    s=$($F --json batch status "$1" "$2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')
    [ "$s" != running ] && { echo "$s"; return; }
    sleep 0.2
  done
  echo timeout
}
job_id() { python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])'; }
versions() { # alias/bucket -> "key versionId marker" lines, sorted
  $F --json ls --recursive --versions "$1" | python3 -c '
import json, sys
for l in sys.stdin:
    v = json.loads(l)
    print(v["key"], v.get("versionId", v.get("version_id", "")), v.get("isDeleteMarker", v.get("delete_marker", False)))' | sort
}

# --- push ---------------------------------------------------------------------
$F mb --with-versioning a/src >/dev/null
$F mb --with-versioning b/dst >/dev/null
for i in 1 2 3; do $F cp "$(blob v$i $((i * 100000)))" a/src/multi >/dev/null; done
$F cp "$(blob big $((20 << 20)))" a/src/dir/big >/dev/null
$F cp "$(blob gone 1000)" a/src/gone >/dev/null
$F rm a/src/gone >/dev/null
cat > "$W/push.yaml" <<EOF
replicate:
  apiVersion: v1
  source:
    type: minio
    bucket: src
  target:
    type: minio
    bucket: dst
    endpoint: "http://127.0.0.1:9420"
    path: auto
    credentials:
      accessKey: remote
      secretKey: remotesecret123   # a comment
  flags:
    retry:
      attempts: 3
EOF
$F batch generate a replicate | grep -q 'replicate:'
id=$($F --json batch start a "$W/push.yaml" | job_id)
st=$(wait_job a "$id")
[ "$st" = complete ] || { echo "push: $st"; $F batch status a "$id"; exit 1; }
diff <(versions a/src) <(versions b/dst) || { echo "push: versions differ"; exit 1; }
$F cat b/dst/multi | cmp -s "$W/obj/v3" - || { echo "push: content differs"; exit 1; }
$F cat b/dst/dir/big | cmp -s "$W/obj/big" - || { echo "push: content differs"; exit 1; }
$F --json batch status a "$id" | grep -q 'remotesecret123' && { echo "status shows the secret"; exit 1; }
echo "push: $(versions a/src | wc -l) versions (a delete marker among them), same ids, same content"

# --- pull ---------------------------------------------------------------------
$F mb b/remote >/dev/null
$F mb a/pulled >/dev/null
for i in 1 2 3 4; do
  $F cp --attr "x-amz-meta-n=$i;content-type=text/x-test" "$(blob p$i $((i * 70000)))" "b/remote/in/p$i" >/dev/null
done
$F tag set b/remote/in/p1 'keep=yes' >/dev/null
$F tag set b/remote/in/p3 'keep=yesplease&other=1' >/dev/null
$F tag set b/remote/in/p4 'keep=no' >/dev/null
cat > "$W/pull.json" <<EOF
{"replicate": {"apiVersion": "v1",
  "source": {"bucket": "remote", "prefix": "in/", "endpoint": "http://127.0.0.1:9420",
             "credentials": {"accessKey": "remote", "secretKey": "remotesecret123"}},
  "target": {"bucket": "pulled", "prefix": "out/"},
  "flags": {"filter": {"tags": [{"key": "keep", "value": "yes*"}]}}}}
EOF
id=$($F --json batch start a "$W/pull.json" | job_id)
st=$(wait_job a "$id")
[ "$st" = complete ] || { echo "pull: $st"; $F batch status a "$id"; exit 1; }
got=$($F --json ls --recursive a/pulled | python3 -c 'import json,sys; print(" ".join(sorted(json.loads(l)["key"] for l in sys.stdin)))')
[ "$got" = "out/p1 out/p3" ] || { echo "pull: got $got"; exit 1; }
$F cat a/pulled/out/p3 | cmp -s "$W/obj/p3" - || { echo "pull: content differs"; exit 1; }
$F --json stat a/pulled/out/p3 | grep -q 'text/x-test' || { echo "pull: content type lost"; $F --json stat a/pulled/out/p3; exit 1; }
$F --json stat a/pulled/out/p3 | grep -qi 'x-amz-meta-n' || { echo "pull: metadata lost"; exit 1; }
$F tag list a/pulled/out/p3 | grep -q 'other' || { echo "pull: tags lost"; exit 1; }
echo "pull: tag filter applied; content, type, metadata and tags kept"

# --- expire -------------------------------------------------------------------
$F mb --with-versioning a/exp >/dev/null
for i in 1 2 3; do $F cp "$(blob l$i 1000)" a/exp/app.log >/dev/null; done
$F cp "$(blob t 1000)" a/exp/notes.txt >/dev/null
$F cp "$(blob k 1000)" a/exp/keep.bin >/dev/null
$F cp "$(blob d 1000)" a/exp/dead >/dev/null
$F rm a/exp/dead >/dev/null
sleep 2
cat > "$W/expire.yaml" <<'EOF'
expire:
  apiVersion: v1
  bucket: exp
  rules:
    - type: object
      name: "*.log"
      purge:
        retainVersions: 1
    - type: object
      name: "*.txt"
      olderThan: 1s
      purge:
        # retainVersions: 0
    - type: deleted
      olderThan: 1s
EOF
id=$($F --json batch start a "$W/expire.yaml" | job_id)
st=$(wait_job a "$id")
[ "$st" = complete ] || { echo "expire: $st"; $F batch status a "$id"; exit 1; }
v=$(versions a/exp)
echo "$v"
[ "$(echo "$v" | grep -c '^app.log ')" = 1 ] || { echo "expire: app.log should keep one version"; exit 1; }
$F cat a/exp/app.log | cmp -s "$W/obj/l3" - || { echo "expire: the newest app.log was not kept"; exit 1; }
echo "$v" | grep -q '^dead ' && { echo "expire: dead should be gone"; exit 1; }
[ "$(echo "$v" | grep -c '^notes.txt ')" = 2 ] || { echo "expire: notes.txt should have a delete marker"; exit 1; }
echo "$v" | grep '^notes.txt ' | grep -q True || { echo "expire: notes.txt has no delete marker"; exit 1; }
[ "$(echo "$v" | grep -c '^keep.bin ')" = 1 ] || { echo "expire: keep.bin changed"; exit 1; }
echo "expire: retainVersions, a DELETE by age, and dead keys purged"

# --- list, cancel, remove -----------------------------------------------------
$F batch ls a
n=$($F --json batch ls a | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["jobs"]))')
[ "$n" = 3 ] || { echo "ls: $n jobs"; exit 1; }
if $F batch cancel a "$id" 2>/dev/null; then echo "a finished job was canceled"; exit 1; fi
$F batch rm a "$id" >/dev/null
# A bad job is refused.
echo 'expire: {bucket: exp}' > "$W/bad.yaml"
if $F batch start a "$W/bad.yaml" 2>/dev/null; then echo "a job without rules was accepted"; exit 1; fi
# A long job, canceled while it runs.
$F mb a/many >/dev/null
seq 1 1500 | xargs -P 16 -I{} sh -c "printf x | $F pipe a/many/k{} >/dev/null"
printf 'expire:\n  bucket: many\n  rules:\n    - type: object\n' > "$W/many.yaml"
id=$($F --json batch start a "$W/many.yaml" | job_id)
$F batch cancel a "$id" >/dev/null || true
st=$(wait_job a "$id")
[ "$st" = canceled ] || [ "$st" = complete ] || { echo "cancel: $st"; exit 1; }
echo "cancel: $st"
echo "batch jobs: ok"
