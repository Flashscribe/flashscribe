# Grafana Loki on Flashscribe

**Tested in CI** (`tests/integrations/loki.sh`): Loki 3.3 stores its chunks
and TSDB index in a Flashscribe bucket; after a restart, with nothing left in
memory or on local disk, a fresh Loki reads the lines back from the bucket.

```yaml
common:
  storage:
    s3:
      endpoint: storage.example.com:9000   # host:port, no scheme
      bucketnames: loki
      access_key_id: loki
      secret_access_key: a-long-secret
      region: us-east-1
      s3forcepathstyle: true
      insecure: false                      # true for plain HTTP
schema_config:
  configs:
    - from: 2024-01-01
      store: tsdb
      object_store: s3
      schema: v13
      index:
        prefix: index_
        period: 24h
```

Create the bucket first (`fsc mb local/loki`). Retention by Loki's compactor
works on this bucket as on any S3; alternatively let Flashscribe expire old
chunks with a lifecycle rule (`fsc ilm rule add --expire-days 30 local/loki`),
but then Loki's index may point at deleted chunks until the compactor runs, so
prefer one or the other.

## Mimir and Tempo

Mimir and Tempo take the same S3 settings (`endpoint`, `bucket_name`,
`access_key_id`, `secret_access_key`, `insecure`, and path-style access
through `bucket_lookup_type: path` in Mimir, `forcepathstyle: true` in
Tempo). They are not yet tested in CI.
