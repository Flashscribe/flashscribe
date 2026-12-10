# The init container made the bucket (the harness already saw it exit 0);
# Storage, on the compose network, can write to it.
net="${P}_default"
out=$("${DOCKER[@]}" run --rm --network "$net" -e FSC_CONFIG_DIR=/tmp/fsc --entrypoint sh "$IMAGE" -ec '
  fsc alias set s http://minio:9000 supa-storage secret1234 >/dev/null
  fsc ls s
  echo obj > /tmp/o && fsc cp /tmp/o s/stub/tenant/o >/dev/null && fsc cat s/stub/tenant/o') || fail "fsc on the compose network"
echo "$out" | grep -q 'stub/' || fail "bucket stub missing: $out"
echo "$out" | tail -1 | grep -qx obj || fail "write/read: $out"
