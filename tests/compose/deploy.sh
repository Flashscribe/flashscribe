#!/usr/bin/env bash
# The ready-made compose files in deploy/compose: the single server serves
# S3 and the console; the four-node cluster forms, spreads one erasure set
# over all eight drives, and keeps reading and writing with a node stopped.
#
#   FLASHSCRIBE_IMAGE=flashscribe:compose-test tests/compose/deploy.sh
set -euo pipefail
cd "$(dirname "$0")/../../deploy/compose"
IMG=${FLASHSCRIBE_IMAGE:?set FLASHSCRIBE_IMAGE to the image to test}
export FLASHSCRIBE_IMAGE=${IMG%:*} FLASHSCRIBE_VERSION=${IMG##*:}
fail() { echo "FAIL: $*" >&2; exit 1; }
# fsc from the image, on the host's network; MC_HOST_<alias> gives the server.
fsc() { docker run --rm -i --network host --entrypoint fsc -e "MC_HOST_s=$EP" "$IMG" "$@"; }
cleanup() {
  docker compose -p fsdeploy1 down -v >/dev/null 2>&1 || true
  docker compose -p fsdeploy4 -f docker-compose.distributed.yml down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== docker-compose.yml"
docker compose -p fsdeploy1 up -d --wait --wait-timeout 90
EP=http://admin:change-me-please@127.0.0.1:9000
fsc mb s/single >/dev/null
echo one | fsc pipe s/single/a.txt >/dev/null
[ "$(fsc cat s/single/a.txt)" = one ] || fail "single: read back"
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9001/)
case $code in 200|302) ;; *) fail "single: console answered $code" ;; esac
docker compose -p fsdeploy1 down -v >/dev/null

echo "== docker-compose.distributed.yml"
export FLASHSCRIBE_ROOT_PASSWORD=deploy-test-secret
FLASHSCRIBE_CLUSTER_SECRET=$(openssl rand -hex 32)
export FLASHSCRIBE_CLUSTER_SECRET
docker compose -p fsdeploy4 -f docker-compose.distributed.yml up -d --wait --wait-timeout 180
EP=http://admin:deploy-test-secret@127.0.0.1:9000
for _ in $(seq 60); do fsc mb s/dist >/dev/null 2>&1 && break; sleep 2; done
fsc ls s/dist >/dev/null || fail "distributed: bucket"
docker compose -p fsdeploy4 -f docker-compose.distributed.yml logs node1 \
  | grep -q "erasure set over 8 drives on 4 node" || fail "distributed: erasure set does not span 4 nodes"
[ "$(fsc admin cluster status s | grep -c 'http://node')" = 4 ] || fail "distributed: 4 nodes"
head -c 3000000 /dev/urandom > /tmp/fsdeploy.big
fsc pipe s/dist/big < /tmp/fsdeploy.big >/dev/null
docker compose -p fsdeploy4 -f docker-compose.distributed.yml stop node2
EP=http://admin:deploy-test-secret@127.0.0.1:9003
fsc cat s/dist/big | cmp - /tmp/fsdeploy.big || fail "distributed: read with node2 stopped"
echo w | fsc pipe s/dist/after >/dev/null || fail "distributed: write with node2 stopped"
rm -f /tmp/fsdeploy.big
echo "deploy compose files: ok"
