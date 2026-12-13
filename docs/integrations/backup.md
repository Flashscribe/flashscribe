# restic and rclone on Flashscribe

**Tested in CI** (`tests/workloads/run.sh`): restic backs up, checks and
restores a repository on Flashscribe, and rclone syncs and checks a tree.

restic:

```bash
export AWS_ACCESS_KEY_ID=restic AWS_SECRET_ACCESS_KEY=a-long-secret
restic -r s3:https://storage.example.com:9000/restic init
restic -r s3:https://storage.example.com:9000/restic backup ~/documents
```

rclone (`rclone config`, or `~/.config/rclone/rclone.conf`):

```ini
[flashscribe]
type = s3
provider = Minio
endpoint = https://storage.example.com:9000
access_key_id = rclone
secret_access_key = a-long-secret
```

`provider = Minio` selects path-style requests and the S3 features MinIO
has, which Flashscribe implements too.
