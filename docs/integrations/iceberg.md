# Apache Iceberg on Flashscribe

Iceberg tables keep their data (Parquet) and metadata files in object
storage; a catalog records where each table's current metadata is.
Flashscribe stores the files; use any Iceberg catalog.

## Trino

**Tested in CI** (`tests/integrations/trino-iceberg.sh`): an Iceberg REST
catalog with its warehouse in a Flashscribe bucket, and Trino 468 creating a
table, inserting and updating rows, and reading them back. The Parquet and
metadata files land in the bucket.

`etc/catalog/iceberg.properties`:

```properties
connector.name=iceberg
iceberg.catalog.type=rest
iceberg.rest-catalog.uri=http://iceberg-rest:8181
fs.native-s3.enabled=true
s3.endpoint=https://storage.example.com:9000
s3.path-style-access=true
s3.region=us-east-1
s3.aws-access-key=trino
s3.aws-secret-key=a-long-secret
```

The REST catalog used in the test is `apache/iceberg-rest-fixture`, set up
with `CATALOG_WAREHOUSE=s3://warehouse/`,
`CATALOG_IO__IMPL=org.apache.iceberg.aws.s3.S3FileIO`,
`CATALOG_S3_ENDPOINT=https://storage.example.com:9000` and
`CATALOG_S3_PATH__STYLE__ACCESS=true`, with AWS credentials in the
environment. For production use a catalog such as Apache Polaris, Lakekeeper
or Nessie, with the same S3 endpoint settings.

## Spark

The Spark and Iceberg quickstart (databricks/docker-spark-iceberg) runs
unchanged on Flashscribe with its `minio/minio` image swapped: it is one of
the real compose files in `tests/compose/cases/`, checked in CI. The
settings that matter are `spark.sql.catalog.<name>.io-impl =
org.apache.iceberg.aws.s3.S3FileIO`, `s3.endpoint` and
`s3.path-style-access=true`.

## Flashscribe's own metadata tables

Separately from tables you write, Flashscribe can keep each bucket's object
listing as an Iceberg table with its own REST catalog, for querying the
listing from DuckDB, Spark or PyIceberg. See the metadata tables in
`docs/ai.md`.
