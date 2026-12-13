# Velero backups on Flashscribe

**Tested in CI** (`tests/integrations/velero.sh`): in a kind cluster, Velero
1.15 with the AWS plugin backs up a namespace (a ConfigMap and the files of a
volume, through the node agent) to a Flashscribe bucket; the namespace is
deleted and restored from the bucket, volume contents included.

```bash
fsc mb local/velero
printf '[default]\naws_access_key_id=velero\naws_secret_access_key=a-long-secret\n' > credentials-velero

velero install \
  --provider aws --plugins velero/velero-plugin-for-aws:v1.11.1 \
  --bucket velero --secret-file ./credentials-velero \
  --use-volume-snapshots=false --use-node-agent --default-volumes-to-fs-backup \
  --backup-location-config region=us-east-1,s3ForcePathStyle=true,s3Url=https://storage.example.com:9000
```

`--use-node-agent --default-volumes-to-fs-backup` copies volume contents
with Kopia into the same bucket; leave them out to back up Kubernetes objects
only. For backups that cannot be deleted before a retention period, create
the bucket with object lock (`fsc mb --with-lock`) and set a default
retention (`fsc retention set --default GOVERNANCE 30d local/velero`).
