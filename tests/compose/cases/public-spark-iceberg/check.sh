# The warehouse bucket exists and is public; virtual-host style works on
# the compose network, as the catalog uses it.
fsc alias set ice http://127.0.0.1:9000 admin password >/dev/null || fail "alias"
fsc ls ice | grep -q 'warehouse/' || fail "no warehouse bucket"
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary meta http://127.0.0.1:9000/warehouse/db/t/metadata/v1.json)
[ "$code" = 200 ] || fail "anonymous PUT answered $code"
net="${P}_iceberg_net"
got=$("${DOCKER[@]}" run --rm --network "$net" --entrypoint curl "$IMAGE" -fsS http://warehouse.minio:9000/db/t/metadata/v1.json) \
  || fail "virtual-host GET from the compose network"
[ "$got" = meta ] || fail "virtual-host GET returned '$got'"
