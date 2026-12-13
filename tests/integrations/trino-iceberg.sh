#!/usr/bin/env bash
# Apache Iceberg tables on Flashscribe, queried with Trino: an Iceberg REST
# catalog keeps its warehouse in a bucket; Trino creates a table, inserts
# rows, updates and reads them, and the data and metadata files land in the
# bucket. See docs/integrations/iceberg.md.
source "$(dirname "$0")/lib.sh"
TRINO_IMAGE=${TRINO_IMAGE:-trinodb/trino:468}
REST_IMAGE=${ICEBERG_REST_IMAGE:-apache/iceberg-rest-fixture:1.8.1}

start_flashscribe
"$FSC" mb fs/warehouse >/dev/null

say "an Iceberg REST catalog with its warehouse on Flashscribe"
run_container fs-iceberg-rest \
  -e CATALOG_WAREHOUSE=s3://warehouse/ \
  -e CATALOG_IO__IMPL=org.apache.iceberg.aws.s3.S3FileIO \
  -e CATALOG_S3_ENDPOINT="http://127.0.0.1:$FS_PORT" \
  -e CATALOG_S3_PATH__STYLE__ACCESS=true \
  -e AWS_ACCESS_KEY_ID="$FS_USER" -e AWS_SECRET_ACCESS_KEY="$FS_PASS" -e AWS_REGION=us-east-1 \
  -e REST_PORT=8181 \
  "$REST_IMAGE"
wait_for http://127.0.0.1:8181/v1/config 120 || { docker logs fs-iceberg-rest 2>&1 | tail -20; fail "the catalog did not start"; }

mkdir -p "$W/trino/catalog"
cat >"$W/trino/catalog/iceberg.properties" <<PROPS
connector.name=iceberg
iceberg.catalog.type=rest
iceberg.rest-catalog.uri=http://127.0.0.1:8181
fs.native-s3.enabled=true
s3.endpoint=http://127.0.0.1:$FS_PORT
s3.path-style-access=true
s3.region=us-east-1
s3.aws-access-key=$FS_USER
s3.aws-secret-key=$FS_PASS
PROPS
cat >"$W/trino/config.properties" <<PROPS
coordinator=true
node-scheduler.include-coordinator=true
http-server.http.port=8095
discovery.uri=http://127.0.0.1:8095
PROPS

say "Trino writes and reads an Iceberg table"
run_container fs-trino \
  -v "$W/trino/catalog/iceberg.properties:/etc/trino/catalog/iceberg.properties:ro" \
  -v "$W/trino/config.properties:/etc/trino/config.properties:ro" \
  "$TRINO_IMAGE"
for _ in $(seq 1 180); do
  docker exec fs-trino trino --server http://127.0.0.1:8095 --execute 'SELECT 1' >/dev/null 2>&1 && break
  sleep 2
done
q() { docker exec fs-trino trino --server http://127.0.0.1:8095 --output-format TSV --execute "$1" 2>/dev/null; }
q 'SELECT 1' >/dev/null || { docker logs fs-trino 2>&1 | tail -30; fail "Trino did not start"; }
q "CREATE SCHEMA iceberg.demo"
q "CREATE TABLE iceberg.demo.events (id BIGINT, kind VARCHAR, at TIMESTAMP(6)) WITH (format = 'PARQUET')"
q "INSERT INTO iceberg.demo.events SELECT n, IF(n % 2 = 0, 'even', 'odd'), TIMESTAMP '2026-01-01 00:00:00' + n * INTERVAL '1' MINUTE FROM UNNEST(sequence(1, 1000)) AS t(n)"
q "UPDATE iceberg.demo.events SET kind = 'zero-mod-ten' WHERE id % 10 = 0"
got=$(q "SELECT kind, count(*) FROM iceberg.demo.events GROUP BY kind ORDER BY kind" | tr '\t\n' '  ')
[ "$got" = "even 400 odd 500 zero-mod-ten 100 " ] || fail "unexpected counts: $got"
snaps=$(q 'SELECT count(*) FROM iceberg.demo."events$snapshots"' | tr -d '"')
[ "$snaps" -ge 2 ] || fail "expected at least 2 snapshots, got $snaps"

parquet=$("$FSC" ls --recursive fs/warehouse | grep -c '\.parquet$' || true)
meta=$("$FSC" ls --recursive fs/warehouse | grep -c 'metadata\.json$' || true)
[ "$parquet" -ge 2 ] && [ "$meta" -ge 2 ] || fail "bucket holds $parquet Parquet and $meta metadata files"
echo "data files: $parquet Parquet, $meta metadata versions" >&2
echo "PASS: Trino created, updated and queried an Iceberg table stored on Flashscribe" >&2
