#!/usr/bin/env bash
# Site replication (M7): three servers made one with
# `fsc admin replicate add a b c`.
#
# Before: A has a bucket with objects and a user with a policy; B has
# another bucket. After the join every site must have both buckets
# (versioned), their objects, and the user (who can sign in anywhere).
# After: a bucket created on C with tags, a user added on B, objects
# written on B, a bucket policy set on A, and a bucket removed on A must
# all show up everywhere. Two sites changing the same bucket's tags at
# once must end with the same tags.
#
#   tests/replication/site.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj"
cleanup() { for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
F="$B/fsc"
PIDS=""
start() { # name port
  FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    "$B/flashscribe" server --address "127.0.0.1:$2" "$W/$1/d{1...4}" > "$W/$1.log" 2>&1 &
  PIDS="$PIDS $!"
  for _ in $(seq 1 100); do curl -fsS -o /dev/null "http://127.0.0.1:$2/health/live" 2>/dev/null && break; sleep 0.1; done
  $F alias set "$1" "http://127.0.0.1:$2" admin adminsecret123 >/dev/null
}
start a 9751; start b 9752; start c 9753
blob() { head -c "$2" /dev/urandom > "$W/obj/$1"; echo "$W/obj/$1"; }

# --- before the join ----------------------------------------------------------
$F mb a/photos >/dev/null
for i in 1 2 3; do $F cp "$(blob p$i $((i * 3000)))" "a/photos/p$i.jpg" >/dev/null; done
cat > "$W/rw.json" <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::*"]}]}
EOF
$F admin policy create a readwrite-all "$W/rw.json" >/dev/null
$F admin user add a alice alicesecret123 >/dev/null
$F admin policy attach a readwrite-all --user alice >/dev/null
$F mb b/logs >/dev/null
$F cp "$(blob l1 5000)" b/logs/l1.txt >/dev/null

# --- join ---------------------------------------------------------------------
for attempt in 1 2 3 4; do
  if out=$($F admin replicate add a b c 2>&1); then echo "$out"; break; fi
  echo "$out"
  case "$out" in
    *salt*) $F admin replicate reroll-salt c >/dev/null; $F admin replicate reroll-salt b >/dev/null ;;
    *) exit 1 ;;
  esac
done
$F admin replicate info b

drained() {
  for s in a b c; do
    $F --json admin replicate info "$s" | python3 -c '
import json, sys
v = json.load(sys.stdin)
sys.exit(0 if all(x["pending"] == 0 for x in v["sites"]) else 1)' || return 1
    for bk in $($F --json ls "$s" | python3 -c 'import json,sys; [print(json.loads(l)["key"].rstrip("/")) for l in sys.stdin]'); do
      $F --json replicate ls "$s/$bk" | python3 -c '
import json, sys
v = json.load(sys.stdin)
sys.exit(0 if all(t.get("pending", 0) == 0 for t in v["targets"]) else 1)' || return 1
    done
  done
}
settle() { for _ in $(seq 1 240); do drained && return 0; sleep 0.5; done; echo "did not settle"; for s in a b c; do $F admin replicate info $s; tail -5 "$W/$s.log"; done; exit 1; }
settle

buckets() { $F --json ls "$1" | python3 -c 'import json,sys; print(" ".join(sorted(json.loads(l)["key"].rstrip("/") for l in sys.stdin)))'; }
objects() { $F --json ls --recursive "$1" | python3 -c 'import json,sys; print(" ".join(sorted(json.loads(l)["key"] + ":" + json.loads(l).get("etag","") for l in sys.stdin)))'; }
same_everywhere() { # what to compare, as a shell function of the site
  local ref; ref=$("$1" a "${@:2}")
  for s in b c; do
    local got; got=$("$1" "$s" "${@:2}")
    [ "$got" = "$ref" ] || { echo "$1 ${*:2}: a has '$ref', $s has '$got'"; exit 1; }
  done
}
same_everywhere buckets
[ "$(buckets c)" = "logs photos" ] || { echo "buckets on c: $(buckets c)"; exit 1; }
objects_of() { objects "$1/$2"; }
same_everywhere objects_of photos
same_everywhere objects_of logs
[ "$($F --json version info c/photos | python3 -c 'import json,sys; print(str(json.load(sys.stdin).get("versioning","")).lower())')" = enabled ] \
  || { echo "photos is not versioned on c"; $F version info c/photos; exit 1; }
$F alias set c-alice http://127.0.0.1:9753 alice alicesecret123 >/dev/null
$F cat c-alice/photos/p2.jpg | cmp -s "$W/obj/p2" - || { echo "alice cannot read on c"; exit 1; }
echo "join: buckets, objects, versioning and IAM from before the join are on every site"

# --- after the join -----------------------------------------------------------
$F mb c/fresh >/dev/null
$F tag set c/fresh "team=media&env=prod" >/dev/null
settle   # (bucket creation reaches the other sites asynchronously)
$F admin user add b bob bobsecret12345 >/dev/null
$F admin policy attach b readwrite-all --user bob >/dev/null
$F cp "$(blob f1 7000)" b/fresh/f1.bin >/dev/null
$F anonymous set download a/photos >/dev/null
$F mb a/scratch >/dev/null
settle
$F rb a/scratch >/dev/null
settle
same_everywhere buckets
[ "$(buckets b)" = "fresh logs photos" ] || { echo "buckets on b: $(buckets b)"; exit 1; }
tags() { $F --json tag list "$1/$2"; }
same_everywhere tags fresh
same_everywhere objects_of fresh
$F alias set a-bob http://127.0.0.1:9751 bob bobsecret12345 >/dev/null
$F cat a-bob/fresh/f1.bin | cmp -s "$W/obj/f1" - || { echo "bob (added on b) cannot read on a"; exit 1; }
curl -fsS -o /dev/null http://127.0.0.1:9753/photos/p1.jpg || { echo "the bucket policy set on a does not allow anonymous reads on c"; exit 1; }
echo "after: bucket creation, tags, users, objects, bucket policy and bucket removal reached every site"

# Concurrent changes to one bucket's tags on two sites converge.
$F tag set a/logs "owner=a" >/dev/null & p1=$!
$F tag set b/logs "owner=b" >/dev/null & p2=$!
wait "$p1" "$p2"
settle
same_everywhere tags logs
echo "concurrent tag changes converged: $(tags a logs)"

$F admin replicate rm a >/dev/null
for s in a b c; do
  [ "$($F --json admin replicate info $s | python3 -c 'import json,sys; print(json.load(sys.stdin)["enabled"])')" = False ] \
    || { echo "$s still in a group"; exit 1; }
done
echo "site replication: ok"
