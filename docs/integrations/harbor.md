# Harbor on Flashscribe

Not yet tested in CI. In `harbor.yml`, before running `./install.sh`:

```yaml
storage_service:
  s3:
    region: us-east-1
    bucket: harbor
    accesskey: harbor
    secretkey: a-long-secret
    regionendpoint: https://storage.example.com:9000
    secure: true
    v4auth: true
    rootdirectory: /registry
```

With the Helm chart: `persistence.imageChartStorage.type: s3` and the same
fields under `persistence.imageChartStorage.s3`. Harbor's registry addresses
the bucket path-style when `regionendpoint` is set.
