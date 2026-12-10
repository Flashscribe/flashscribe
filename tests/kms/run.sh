#!/usr/bin/env bash
# SSE with a KMS (M8): the built-in KMS, KES or Vault transit.
#
#   tests/kms/run.sh                 built-in KMS (FLASHSCRIBE_KMS_SECRET_KEY)
#   KMS=kes tests/kms/run.sh         KES: KES_ENDPOINT, KES_CLIENT_CERT, KES_CLIENT_KEY,
#                                    KES_CA (CI runs a real KES); without
#                                    KES_ENDPOINT, a local stand-in
#   KMS=vault tests/kms/run.sh       Vault transit: VAULT_ADDR, VAULT_TOKEN (CI runs
#                                    a real dev server); without VAULT_ADDR, a stand-in
#   KMS=aws AWS_KMS_ENDPOINT=http://127.0.0.1:5000 tests/kms/run.sh
#                                    an AWS KMS API (CI runs moto); no stand-in
#
# Checks: objects written under the built-in KMS stay readable after an
# external KMS is configured; key create/list/status; SSE-S3 and SSE-KMS
# (named key, multipart) writes and reads, also after restarts (no cached
# keys); an unknown key is refused; batch key rotation rewraps SSE-KMS
# objects under another key and moves built-in-wrapped objects to the
# external KMS, after which the secret key is no longer needed.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
# Built before HOME moves (cargo keeps its registry under HOME).
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/obj"
KMS=${KMS:-builtin}
cleanup() { for p in ${PIDS:-} ${SRV:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
PIDS=""
SRV=""
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; echo "no answer from $1"; tail -20 "$W/server.log"; exit 1; }
SECRET="test-key:$(head -c 32 /dev/zero | tr '\0' 's' | base64)"

# --- the external KMS ----------------------------------------------------------
declare -a EXT=()
case "$KMS" in
  builtin) ;;
  kes)
    if [ -z "${KES_ENDPOINT:-}" ]; then
      c="$W/certs"
      "$ROOT/tests/kms/certs.sh" "$c" >/dev/null
      python3 "$ROOT/tests/kms/standin.py" kes 7373 "$c/server.crt" "$c/server.key" "$c/ca.crt" &
      PIDS="$PIDS $!"
      KES_ENDPOINT=https://127.0.0.1:7373 KES_CLIENT_CERT="$c/client.crt" KES_CLIENT_KEY="$c/client.key" KES_CA="$c/ca.crt"
      echo "KES: local stand-in"
    fi
    EXT=(FLASHSCRIBE_KMS_KES_ENDPOINT="$KES_ENDPOINT" FLASHSCRIBE_KMS_KES_KEY_NAME=fs-default
         FLASHSCRIBE_KMS_KES_CLIENT_CERT="$KES_CLIENT_CERT" FLASHSCRIBE_KMS_KES_CLIENT_KEY="$KES_CLIENT_KEY"
         FLASHSCRIBE_KMS_KES_CAPATH="$KES_CA")
    ;;
  vault)
    if [ -z "${VAULT_ADDR:-}" ]; then
      VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=standin-token
      python3 "$ROOT/tests/kms/standin.py" vault 8200 "$VAULT_TOKEN" &
      PIDS="$PIDS $!"
      echo "Vault: local stand-in"
    fi
    EXT=(FLASHSCRIBE_KMS_VAULT_ENDPOINT="$VAULT_ADDR" FLASHSCRIBE_KMS_VAULT_TOKEN="$VAULT_TOKEN"
         FLASHSCRIBE_KMS_VAULT_KEY_NAME=fs-default)
    ;;
  aws)
    [ -n "${AWS_KMS_ENDPOINT:-}" ] || { echo "KMS=aws needs AWS_KMS_ENDPOINT"; exit 1; }
    EXT=(FLASHSCRIBE_KMS_AWS_REGION=us-east-1 FLASHSCRIBE_KMS_AWS_ENDPOINT="$AWS_KMS_ENDPOINT"
         FLASHSCRIBE_KMS_AWS_ACCESS_KEY=testing FLASHSCRIBE_KMS_AWS_SECRET_KEY=testing
         FLASHSCRIBE_KMS_AWS_KEY_NAME=fs-default)
    ;;
  *) echo "KMS: builtin, kes, vault or aws"; exit 1 ;;
esac

start() { # env assignments...
  [ -n "$SRV" ] && { kill "$SRV"; wait "$SRV" 2>/dev/null || true; }
  env FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 "$@" \
    "$B/flashscribe" server --address 127.0.0.1:9510 "$W/data/d{1...4}" >> "$W/server.log" 2>&1 &
  SRV=$!
  wait_http http://127.0.0.1:9510/health/live
}
blob() { head -c "$2" /dev/urandom > "$W/obj/$1"; echo "$W/obj/$1"; }
same() { $F cat "a/$1" | cmp -s "$W/obj/$2" - || { echo "a/$1 differs"; tail -5 "$W/server.log"; exit 1; }; }
stat_has() { grep -q -- "$2" <<<"$($F --json stat "a/$1")" || { echo "a/$1: no $2 in"; $F --json stat "a/$1"; exit 1; }; }
wait_job() {
  local s
  for _ in $(seq 1 200); do
    s=$($F --json batch status a "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')
    [ "$s" != running ] && { echo "$s"; return; }
    sleep 0.2
  done
  echo timeout
}
job() { # file -> runs it, checks it completes; prints the objects count
  local id st
  id=$($F --json batch start a "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  st=$(wait_job "$id")
  [ "$st" = complete ] || { echo "job: $st"; $F batch status a "$id"; exit 1; }
  $F --json batch status a "$id" | python3 -c 'import json,sys; j=json.load(sys.stdin); print(j["objects"], j["failed"])'
}

# --- built-in first --------------------------------------------------------------
start FLASHSCRIBE_KMS_SECRET_KEY="$SECRET"
$F alias set a http://127.0.0.1:9510 admin adminsecret123 >/dev/null
$F mb a/old >/dev/null
$F encrypt set sse-s3 a/old >/dev/null
$F cp "$(blob old1 300000)" a/old/one >/dev/null
stat_has old/one AES256
has() { grep -q -- "$1" <<<"$2"; }   # (no pipe from fsc: grep -q closing it early fails the pipeline)
has builtin "$($F admin kms status a)" || { echo "kms status:"; $F admin kms status a; exit 1; }

# --- then the KMS under test -------------------------------------------------------
if [ "$KMS" != builtin ]; then
  start "${EXT[@]}" FLASHSCRIBE_KMS_SECRET_KEY="$SECRET"
  for _ in $(seq 1 50); do has online "$($F admin kms status a)" && break; sleep 0.2; done
  st=$($F admin kms status a); echo "$st"
  has "$KMS" "$st" || { echo "kms status: not $KMS"; exit 1; }
  has online "$st" || { echo "kms: offline"; tail -5 "$W/server.log"; exit 1; }
  $F admin kms key create a k2 >/dev/null
  $F admin kms key create a k3 >/dev/null
  grep -qx k2 <<<"$($F admin kms key list a)" || { echo "key list:"; $F admin kms key list a; exit 1; }
  has 'Encryption ✔' "$($F admin kms key status a k2)" || { echo "key status:"; $F admin kms key status a k2; exit 1; }
  same old/one old1
  echo "$KMS: online; keys created and listed; an object from the built-in KMS still reads"
fi

$F mb a/kms >/dev/null
$F encrypt set sse-kms k2 a/kms >/dev/null
$F cp "$(blob small 1000)" a/kms/small >/dev/null
$F cp "$(blob big $((70 << 20)))" a/kms/big >/dev/null
stat_has kms/small aws:kms
stat_has kms/small k2
$F mb a/sses3 >/dev/null
$F encrypt set sse-s3 a/sses3 >/dev/null
$F cp "$(blob s3obj 50000)" a/sses3/obj >/dev/null
stat_has sses3/obj AES256
same kms/small small; same kms/big big; same sses3/obj s3obj
if [ "$KMS" != builtin ]; then
  $F mb a/nokey >/dev/null
  $F encrypt set sse-kms no-such-key a/nokey >/dev/null
  if $F cp "$(blob x 10)" a/nokey/x 2>"$W/err"; then echo "a write under an unknown key succeeded"; exit 1; fi
  grep -qi "KMS" "$W/err" || { echo "unknown key: unexpected error"; cat "$W/err"; exit 1; }
fi
echo "SSE-KMS (named key, multipart) and SSE-S3 written and read"

# --- key rotation -------------------------------------------------------------------
printf 'keyrotate:\n  apiVersion: v1\n  bucket: kms\n  encryption:\n    type: sse-kms\n    key: k3\n' > "$W/rot.yaml"
n=$(job "$W/rot.yaml")
[ "$n" = "2 0" ] || { echo "rotation: $n (2 0 expected)"; exit 1; }
stat_has kms/small k3
stat_has kms/big k3
same kms/small small; same kms/big big
n=$(job "$W/rot.yaml")
[ "$n" = "0 0" ] || { echo "a second rotation rewrapped again: $n"; exit 1; }
printf 'keyrotate:\n  apiVersion: v1\n  bucket: old\n  encryption:\n    type: sse-s3\n' > "$W/rot2.yaml"
n=$(job "$W/rot2.yaml")
if [ "$KMS" != builtin ]; then
  [ "$n" = "1 0" ] || { echo "moving to $KMS: $n (1 0 expected)"; exit 1; }
fi
echo "key rotation: SSE-KMS objects rewrapped under k3 (once), SSE-S3 objects moved to the default key"

# --- restart: nothing cached ---------------------------------------------------------
if [ "$KMS" != builtin ]; then
  start "${EXT[@]}"   # no secret key: everything is on the external KMS now
else
  start FLASHSCRIBE_KMS_SECRET_KEY="$SECRET"
fi
same old/one old1; same kms/small small; same kms/big big; same sses3/obj s3obj
echo "after a restart$([ "$KMS" != builtin ] && echo ' without the secret key'): every object reads"
echo "kms ($KMS): ok"
