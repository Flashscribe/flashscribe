#!/usr/bin/env bash
# One row of the public S3 compatibility scoreboard: starts SERVER, gives it
# the three s3-tests users, and runs the pinned s3-tests through
# tests/s3-compat/run.sh with S3TESTS_PROFILE=scoreboard, so every server is
# measured on the same tests in the same way.
#
#   tests/s3-compat/scoreboard/run.sh flashscribe|minio|rustfs|seaweedfs|garage
#
# Results land in target/scoreboard/SERVER/ (summary.json, junit.xml,
# meta.json). build_page.py turns a directory of them into the page.
#
# How each server is set up (and nothing more: no tuning):
#   flashscribe  the local release build, 4 drives, the built-in KMS key
#   minio        $MINIO and $MC (the last community release, built from its
#                tag by the workflow), 4 drives, MINIO_KMS_SECRET_KEY set;
#                the main user is root, the other two get the readwrite policy
#   rustfs       the rustfs/rustfs image as its quickstart runs it; users
#                added with mc's admin commands, readwrite policy
#   seaweedfs    the chrislusf/seaweedfs image's `mini` quickstart, with the
#                three identities in an -s3.config file, each allowed all actions
#   garage       the dxflrs/garage image, one node; Garage makes its own
#                keys (GK...), so the users are three new keys allowed to
#                create buckets, and the region is us-east-1
# Servers without per-user bucket ownership cannot keep one user out of
# another's buckets; the tests that check that fail there, and the page says so.
# Owner IDs and display names are read back from each server (ListBuckets),
# not assumed. Maintainers are welcome to send better settings.
set -euo pipefail

SERVER=${1:?usage: $0 flashscribe|minio|rustfs|seaweedfs|garage}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
HERE="$ROOT/tests/s3-compat/scoreboard"
OUT=${SCOREBOARD_OUT:-$ROOT/target/scoreboard}/$SERVER
PORT=${SCOREBOARD_PORT:-9300}
EP=127.0.0.1:$PORT
RUSTFS_IMAGE=${RUSTFS_IMAGE:-rustfs/rustfs:1.0.7}
SEAWEEDFS_IMAGE=${SEAWEEDFS_IMAGE:-chrislusf/seaweedfs:4.56}
GARAGE_IMAGE=${GARAGE_IMAGE:-dxflrs/garage:v2.6.0}
rm -rf "$OUT"; mkdir -p "$OUT"
W=$(mktemp -d)
CONTAINER=""; PID=""
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
  if [ -n "$CONTAINER" ]; then docker logs "$CONTAINER" > "$OUT/server.log" 2>&1 || true; docker rm -f "$CONTAINER" >/dev/null 2>&1 || true; fi
  rm -rf "$W" 2>/dev/null || sudo rm -rf "$W" 2>/dev/null || true
}
trap cleanup EXIT
wait_http() { for _ in $(seq 1 300); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; echo "no answer from $1" >&2; return 1; }
wait_s3() { # any HTTP answer on the S3 port
  for _ in $(seq 1 300); do curl -s -o /dev/null "http://$EP/" 2>/dev/null && return 0; sleep 0.2; done
  echo "no answer on $EP" >&2; return 1
}

# The s3-tests fixture users (public test keys, as in s3tests.conf.in).
MAIN_AK=0555b35654ad1656d804;  MAIN_SK='h7GhxuBLTrlhVUyxSPUKUV8r/2EI4ngqJxD7iBdBYLhwluN30JaT3Q=='
ALT_AK=NOPQRSTUVWXYZABCDEFG;   ALT_SK=nopqrstuvwxyzabcdefghijklmnabcdefghijklm
TEN_AK=HIJKLMNOPQRSTUVWXYZA;   TEN_SK=opqrstuvwxyzabcdefghijklmnopqrstuvwxyzab
KMS_KEY='s3-tests:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY='

mc_users() { # add alt and tenant through mc's admin commands, readwrite policy
  : "${MC:?MC (the mc binary) is needed for $SERVER}"
  export MC_CONFIG_DIR="$W/mc"
  "$MC" alias set sb "http://$EP" "$MAIN_AK" "$MAIN_SK" >/dev/null
  for u in "$ALT_AK:$ALT_SK" "$TEN_AK:$TEN_SK"; do
    "$MC" admin user add sb "${u%%:*}" "${u#*:}" >/dev/null
    "$MC" admin policy attach sb readwrite --user "${u%%:*}" >/dev/null
  done
}

VERSION=""; SETUP=""
case "$SERVER" in
  flashscribe)
    cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
    VERSION=$("$ROOT/target/release/flashscribe" version 2>/dev/null | head -1)
    SETUP="release build, 4 drives, built-in KMS key; users added with fsc"
    ;;
  minio)
    : "${MINIO:?MINIO (the minio binary) is needed}"
    mkdir -p "$W"/d{1..4}
    MINIO_ROOT_USER=$MAIN_AK MINIO_ROOT_PASSWORD=$MAIN_SK MINIO_KMS_SECRET_KEY=$KMS_KEY MINIO_CI_CD=on \
      "$MINIO" server --address "$EP" --console-address 127.0.0.1:$((PORT + 1)) "$W/d{1...4}" > "$OUT/server.log" 2>&1 &
    PID=$!
    wait_http "http://$EP/minio/health/cluster"
    mc_users
    VERSION=${MINIO_VERSION:-RELEASE.2025-04-22T22-12-26Z} # a source build reports no version
    SETUP="last community release built from its tag, 4 drives, MINIO_KMS_SECRET_KEY; alt users with the readwrite policy"
    ;;
  rustfs)
    CONTAINER=sb-rustfs
    docker run -d --name $CONTAINER -p "$EP:9000" \
      -e RUSTFS_ACCESS_KEY=$MAIN_AK -e RUSTFS_SECRET_KEY="$MAIN_SK" "$RUSTFS_IMAGE" >/dev/null
    wait_s3; sleep 2
    mc_users
    VERSION=${RUSTFS_IMAGE##*:}
    SETUP="$RUSTFS_IMAGE as its quickstart runs it; alt users added with mc, readwrite policy"
    ;;
  seaweedfs)
    CONTAINER=sb-seaweedfs
    python3 - "$W/s3.json" "$MAIN_AK" "$MAIN_SK" "$ALT_AK" "$ALT_SK" "$TEN_AK" "$TEN_SK" <<'PY'
import json, sys
p, *k = sys.argv[1:]
ids = [{"name": n, "credentials": [{"accessKey": a, "secretKey": s}],
        "actions": ["Admin", "Read", "Write", "List", "Tagging"]}
       for n, a, s in zip(["main", "alt", "tenant"], k[0::2], k[1::2])]
json.dump({"identities": ids}, open(p, "w"))
PY
    chmod 644 "$W/s3.json"
    docker run -d --name $CONTAINER -p "$EP:8333" -v "$W/s3.json:/etc/s3.json:ro" \
      "$SEAWEEDFS_IMAGE" mini -dir=/data -s3.config=/etc/s3.json >/dev/null
    wait_s3; sleep 5
    VERSION=${SEAWEEDFS_IMAGE##*:}
    SETUP="$SEAWEEDFS_IMAGE, its mini quickstart; three identities with all actions"
    ;;
  garage)
    CONTAINER=sb-garage
    cat > "$W/garage.toml" <<EOF
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "0.0.0.0:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
[s3_api]
s3_region = "us-east-1"
api_bind_addr = "0.0.0.0:3900"
root_domain = ".s3.garage.localhost"
[admin]
api_bind_addr = "0.0.0.0:3903"
EOF
    chmod 644 "$W/garage.toml"
    docker run -d --name $CONTAINER -p "$EP:3900" -v "$W/garage.toml:/etc/garage.toml:ro" "$GARAGE_IMAGE" >/dev/null
    g() { docker exec $CONTAINER /garage "$@"; }
    for _ in $(seq 1 100); do g status >/dev/null 2>&1 && break; sleep 0.2; done
    NODE=$(g status 2>/dev/null | awk '/^[0-9a-f]{16}/ {print $1; exit}')
    [ -n "$NODE" ] || { g status; echo "no Garage node id" >&2; exit 1; }
    g layout assign -z dc1 -c 10G "$NODE" >/dev/null
    g layout apply --version 1 >/dev/null
    key() { # name -> "ID SECRET"
      local o; o=$(g key create "$1")
      g key allow --create-bucket "$1" >/dev/null
      echo "$(echo "$o" | awk -F': *' '/Key ID/ {print $2}') $(echo "$o" | awk -F': *' '/Secret key/ {print $2}')"
    }
    read -r MAIN_AK MAIN_SK <<<"$(key main)"
    read -r ALT_AK ALT_SK <<<"$(key alt)"
    read -r TEN_AK TEN_SK <<<"$(key tenant)"
    [ -n "$MAIN_SK" ] && [ -n "$TEN_SK" ] || { echo "could not read Garage keys" >&2; exit 1; }
    wait_s3
    VERSION=${GARAGE_IMAGE##*:}
    SETUP="$GARAGE_IMAGE, one node; three keys Garage made, allowed to create buckets; region us-east-1"
    ;;
  *) echo "unknown server $SERVER" >&2; exit 2 ;;
esac

# Owner IDs and display names as the server reports them, and the keys, into
# the s3-tests configuration (Flashscribe's run provisions the fixture's own).
if [ "$SERVER" != flashscribe ]; then
  python3 -m venv "$W/venv" && "$W/venv/bin/pip" install -q boto3
  "$W/venv/bin/python" - "$EP" "$W/conf_set" \
    main "$MAIN_AK" "$MAIN_SK" alt "$ALT_AK" "$ALT_SK" tenant "$TEN_AK" "$TEN_SK" <<'PY'
import sys, boto3
from botocore.config import Config
ep, out, *users = sys.argv[1:]
lines = []
for sec, ak, sk in zip(users[0::3], users[1::3], users[2::3]):
    c = boto3.client("s3", endpoint_url=f"http://{ep}", aws_access_key_id=ak, aws_secret_access_key=sk,
                     region_name="us-east-1", config=Config(s3={"addressing_style": "path"}))
    owner = c.list_buckets().get("Owner") or {}
    sec = f"s3 {sec}"
    lines += [f"{sec}|access_key|{ak}", f"{sec}|secret_key|{sk}"]
    if owner.get("ID"):
        lines.append(f"{sec}|user_id|{owner['ID']}")
    lines.append(f"{sec}|display_name|{owner.get('DisplayName') or owner.get('ID') or sec}")
    print(f"{sec}: owner {owner}")
open(out, "w").write("\n".join(lines) + "\n")
PY
  export FS_ENDPOINT=$EP S3TESTS_CONF_SET="$W/conf_set"
fi

echo "scoreboard: $SERVER $VERSION"
set +e
S3TESTS_PROFILE=scoreboard S3TESTS_RESULTS="$OUT" "$ROOT/tests/s3-compat/run.sh"
set -e
python3 - "$OUT/meta.json" "$SERVER" "$VERSION" "$SETUP" <<'PY'
import json, sys, datetime
p, server, version, setup = sys.argv[1:]
json.dump({"server": server, "version": version, "setup": setup,
           "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")}, open(p, "w"), indent=1)
PY
[ -s "$OUT/summary.json" ] || { echo "no results for $SERVER" >&2; exit 1; }
