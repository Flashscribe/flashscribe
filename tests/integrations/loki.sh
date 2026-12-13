#!/usr/bin/env bash
# Grafana Loki with its chunks and TSDB index on Flashscribe: push log lines,
# flush them to the bucket, start a fresh Loki (nothing in memory or on its
# disk) and query them back from object storage. See docs/integrations/loki.md.
source "$(dirname "$0")/lib.sh"
LOKI_IMAGE=${LOKI_IMAGE:-grafana/loki:3.3.2}

start_flashscribe
"$FSC" mb fs/loki >/dev/null

cat >"$W/loki.yaml" <<YAML
auth_enabled: false
server:
  http_listen_port: 3100
  grpc_listen_port: 9096
common:
  path_prefix: /tmp/loki
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
  storage:
    s3:
      endpoint: 127.0.0.1:$FS_PORT
      bucketnames: loki
      access_key_id: $FS_USER
      secret_access_key: $FS_PASS
      region: us-east-1
      insecure: true
      s3forcepathstyle: true
schema_config:
  configs:
    - from: 2024-01-01
      store: tsdb
      object_store: s3
      schema: v13
      index:
        prefix: index_
        period: 24h
ingester:
  chunk_idle_period: 1m
  wal:
    enabled: true
    flush_on_shutdown: true
YAML

say "Loki writes to Flashscribe"
run_container fs-loki -v "$W/loki.yaml:/etc/loki/config.yaml:ro" "$LOKI_IMAGE" -config.file=/etc/loki/config.yaml
wait_for http://127.0.0.1:3100/ready 180 || { docker logs fs-loki 2>&1 | grep -iE 'error|warn' | tail -15; fail "Loki did not become ready"; }

now=$(date +%s)
values=""
for i in $(seq 1 50); do
  values+="[\"$(( (now - 60 + i) * 1000000000 ))\",\"integration line $i\"],"
done
curl -fsS -H 'Content-Type: application/json' -X POST http://127.0.0.1:3100/loki/api/v1/push \
  -d "{\"streams\":[{\"stream\":{\"job\":\"flashscribe-test\"},\"values\":[${values%,}]}]}"
curl -fsS -X POST http://127.0.0.1:3100/flush
for _ in $(seq 1 60); do
  [ "$(objects loki)" -ge 2 ] && break
  sleep 1
done
n=$(objects loki)
[ "$n" -ge 2 ] || { docker logs fs-loki 2>&1 | grep -iE 'error|warn' | tail -15; fail "Loki wrote $n objects to the bucket"; }
# A clean stop ships the TSDB index of the head to the bucket.
docker stop -t 60 fs-loki >/dev/null
docker rm -f fs-loki >/dev/null
"$FSC" ls --recursive fs/loki >&2

say "a fresh Loki reads the lines back from the bucket"
run_container fs-loki -v "$W/loki.yaml:/etc/loki/config.yaml:ro" "$LOKI_IMAGE" -config.file=/etc/loki/config.yaml
wait_for http://127.0.0.1:3100/ready 180 || fail "Loki did not come back"
got=0
for _ in $(seq 1 60); do
  got=$(curl -fsS -G http://127.0.0.1:3100/loki/api/v1/query_range \
    --data-urlencode 'query={job="flashscribe-test"}' \
    --data-urlencode "start=$(( (now - 600) * 1000000000 ))" \
    --data-urlencode "end=$(( (now + 60) * 1000000000 ))" --data-urlencode limit=1000 |
    python3 -c 'import json,sys; print(sum(len(s["values"]) for s in json.load(sys.stdin)["data"]["result"]))')
  [ "$got" = 50 ] && break
  sleep 2
done
[ "$got" = 50 ] || { docker logs fs-loki 2>&1 | grep -iE 'error|warn' | tail -15; fail "read back $got of 50 lines"; }
echo "PASS: Loki stored 50 lines in Flashscribe and read them back after a restart" >&2
