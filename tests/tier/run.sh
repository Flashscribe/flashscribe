#!/usr/bin/env bash
# Lifecycle transition to remote tiers (M7): S3, and when their emulators
# are reachable, Azure Blob Storage (Azurite) and Google Cloud Storage
# (fake-gcs-server).
#
# For each tier, a versioned bucket gets an inline object, a single-part
# object, a multipart object (encrypted with SSE-S3: its part layout must
# survive) and an overwritten key, then rules transitioning current
# versions after one day and noncurrent versions after one day ("days" are
# two seconds here). Checks:
#   - every version moves: the storage class becomes the tier, the content
#     is on the tier, the local drives shrink, and reads (whole and ranged)
#     still return the same bytes;
#   - RestoreObject brings a copy back (202, then 200), HEAD shows
#     x-amz-restore, and the copy goes again when its time is up;
#   - removing the versions deletes the remote copies;
#   - a tier in use cannot be removed.
#
#   tests/tier/run.sh
#   AZURITE=http://127.0.0.1:10000/devstoreaccount1 FAKE_GCS=http://127.0.0.1:4443 tests/tier/run.sh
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
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; echo "no answer from $1"; exit 1; }

FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 FLASHSCRIBE_LIFECYCLE_DEBUG_DAY_SECS=2 \
  FLASHSCRIBE_KMS_SECRET_KEY="test:$(head -c 32 /dev/zero | tr '\0' 'k' | base64)" \
  "$B/flashscribe" server --address 127.0.0.1:9310 "$W/src/d{1...4}" > "$W/src.log" 2>&1 &
PIDS="$PIDS $!"
FLASHSCRIBE_ROOT_USER=tieradmin FLASHSCRIBE_ROOT_PASSWORD=tiersecret123 \
  "$B/flashscribe" server --address 127.0.0.1:9320 "$W/remote/d{1...4}" > "$W/remote.log" 2>&1 &
PIDS="$PIDS $!"
wait_http http://127.0.0.1:9310/health/live
wait_http http://127.0.0.1:9320/health/live
$F alias set src http://127.0.0.1:9310 admin adminsecret123 >/dev/null
$F alias set remote http://127.0.0.1:9320 tieradmin tiersecret123 >/dev/null
$F mb remote/tier >/dev/null

# --- tiers --------------------------------------------------------------------
TIERS="WARM"
$F ilm tier add s3 src WARM --endpoint http://127.0.0.1:9320 --bucket tier --prefix fs \
  --access-key tieradmin --secret-key tiersecret123
AZ_KEY="Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
if [ -n "${AZURITE:-}" ]; then
  # The container, created with a Shared Key request.
  python3 - "$AZURITE" "$AZ_KEY" <<'EOF'
import base64, hmac, hashlib, sys, urllib.request, email.utils
ep, key = sys.argv[1].rstrip("/"), sys.argv[2]
account = ep.rsplit("/", 1)[1]
path = "/" + ep.split("://", 1)[1].split("/", 1)[1] + "/tier"
date = email.utils.formatdate(usegmt=True)
sts = "PUT\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:%s\nx-ms-version:2021-08-06\n/%s%s\nrestype:container" % (date, account, path)
sig = base64.b64encode(hmac.new(base64.b64decode(key), sts.encode(), hashlib.sha256).digest()).decode()
# No body: urllib would add a Content-Type the signature does not cover.
req = urllib.request.Request(ep + "/tier?restype=container", method="PUT",
    headers={"x-ms-date": date, "x-ms-version": "2021-08-06", "Content-Length": "0",
             "Authorization": "SharedKey %s:%s" % (account, sig)})
try:
    urllib.request.urlopen(req)
except urllib.error.HTTPError as e:
    if e.code != 409:
        raise
EOF
  $F ilm tier add azure src AZURE --endpoint "$AZURITE" --bucket tier --prefix fs \
    --account-name "${AZURITE##*/}" --account-key "$AZ_KEY"
  TIERS="$TIERS AZURE"
fi
if [ -n "${FAKE_GCS:-}" ]; then
  curl -fsS -o /dev/null -X POST -H 'content-type: application/json' -d '{"name":"tier"}' "$FAKE_GCS/storage/v1/b" || true
  $F ilm tier add gcs src GCS --endpoint "$FAKE_GCS" --bucket tier --prefix fs
  TIERS="$TIERS GCS"
fi
$F ilm tier ls src
# A tier that cannot be reached is refused.
if $F ilm tier add s3 src BAD --endpoint http://127.0.0.1:9 --bucket x --access-key a --secret-key b 2>/dev/null; then
  echo "an unreachable tier was accepted"; exit 1
fi

blob() { head -c "$2" /dev/urandom > "$W/obj/$1"; echo "$W/obj/$1"; }
du_src() { du -sk "$W/src" | cut -f1; }
for T in $TIERS; do
  b=$(echo "$T" | tr 'A-Z' 'a-z')
  $F mb --with-versioning "src/$b" >/dev/null
  $F encrypt set sse-s3 "src/$b/" >/dev/null 2>&1 || $F encrypt set sse-s3 "src/$b" >/dev/null
  $F cp "$(blob $b-small 100)" "src/$b/small" >/dev/null
  $F cp "$(blob $b-one 3000000)" "src/$b/one" >/dev/null
  $F cp "$(blob $b-big $((70 << 20)))" "src/$b/big" >/dev/null       # multipart, encrypted
  $F cp "$(blob $b-old 200000)" "src/$b/twice" >/dev/null
  $F cp "$(blob $b-new 300000)" "src/$b/twice" >/dev/null
done
before=$(du_src)
for T in $TIERS; do
  b=$(echo "$T" | tr 'A-Z' 'a-z')
  $F ilm rule add "src/$b" --transition-days 1 --transition-tier "$T" \
    --noncurrent-transition-days 1 --noncurrent-transition-tier "$T" >/dev/null
done
# An unknown tier is refused.
if $F ilm rule add src/warm --transition-days 1 --transition-tier NOPE 2>/dev/null; then
  echo "a rule naming an unknown tier was accepted"; exit 1
fi

classes() { # every version's storage class, one per line
  $F --json ls --recursive --versions "src/$1" | python3 -c '
import json, sys
for l in sys.stdin:
    v = json.loads(l)
    print(v["key"], v.get("storageClass", v.get("storage_class", "")))'
}
all_moved() { ! classes "$1" | grep -qv " $2\$"; }
for T in $TIERS; do
  b=$(echo "$T" | tr 'A-Z' 'a-z')
  for _ in $(seq 1 120); do all_moved "$b" "$T" && break; sleep 0.5; done
  all_moved "$b" "$T" || { echo "$T: not every version moved:"; classes "$b"; tail -20 "$W/src.log"; exit 1; }
  for k in small one big twice; do
    src="$W/obj/$b-$k"; [ "$k" = twice ] && src="$W/obj/$b-new"
    $F cat "src/$b/$k" | cmp -s "$src" - || { echo "$T/$k: content differs after the transition"; exit 1; }
  done
  # A range of the encrypted multipart object, across a part boundary.
  off=$(( (64 << 20) - 1000 ))
  python3 - "$W/obj/$b-big" "$off" > "$W/want" <<'EOF'
import sys
f = open(sys.argv[1], "rb"); f.seek(int(sys.argv[2])); sys.stdout.buffer.write(f.read(5000))
EOF
  url=$($F share download --expire 5m "src/$b/big" | grep -o 'http[^ ]*' | head -1)
  curl -fsS -r "$off-$((off + 4999))" "$url" | cmp -s "$W/want" - || { echo "$T: ranged read differs"; exit 1; }
  echo "$T: every version moved; contents, a ranged read of an encrypted multipart object, all intact"
done
after=$(du_src)
echo "local drives: ${before} KiB -> ${after} KiB"
[ "$after" -lt $((before / 3)) ] || { echo "the local data was not freed"; exit 1; }
n=$($F --json ls --recursive remote/tier | wc -l)
[ "$n" -ge 5 ] || { echo "only $n objects on the S3 tier"; exit 1; }

# --- restore ------------------------------------------------------------------
out=$($F --json restore src/warm/one --days 2)
echo "$out" | grep -q '"restored":true' || { echo "restore: $out"; exit 1; }
$F --json restore src/warm/one --days 2 | grep -q '"restored":false' || { echo "a second restore was not a 200"; exit 1; }
$F --json stat src/warm/one | grep -q 'ongoing-request' || { echo "no x-amz-restore after a restore"; $F --json stat src/warm/one; exit 1; }
$F cat src/warm/one | cmp -s "$W/obj/warm-one" - || { echo "restored content differs"; exit 1; }
for _ in $(seq 1 60); do $F --json stat src/warm/one | grep -q 'ongoing-request' || break; sleep 0.5; done
if $F --json stat src/warm/one | grep -q 'ongoing-request'; then echo "the restored copy did not expire"; exit 1; fi
$F cat src/warm/one | cmp -s "$W/obj/warm-one" - || { echo "content differs after the restore expired"; exit 1; }
echo "restore: 202 then 200, x-amz-restore shown, the copy expires"

# --- a tier in use, then removal ----------------------------------------------
if $F ilm tier rm src WARM 2>/dev/null; then echo "a tier in use was removed"; exit 1; fi
$F rm --recursive --versions --force src/warm >/dev/null
for _ in $(seq 1 60); do [ "$($F --json ls --recursive remote/tier | wc -l)" -eq 0 ] && break; sleep 0.5; done
left=$($F --json ls --recursive remote/tier | wc -l)
[ "$left" -eq 0 ] || { echo "$left remote objects left after the versions were removed"; exit 1; }
$F ilm rule rm src/warm >/dev/null
$F ilm tier rm src WARM >/dev/null
echo "removed versions' remote copies deleted; an unused tier removed"
echo "tiers ($TIERS): ok"
