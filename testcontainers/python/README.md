# Testcontainers module for Flashscribe (Python)

Starts a [Flashscribe](https://flashscribe.dev) S3 server in a container for a
test, with buckets ready (plain or versioned). It waits for `/health/ready`
and gives back the endpoint. Defaults: image `ghcr.io/flashscribe/flashscribe:latest`,
credentials `flashscribe` / `flashscribe-secret` (the secret must be at least
8 characters).

The method names copy this language's Testcontainers MinIO module, so moving
a test from MinIO means changing the class and the image, nothing else.

## Install

```bash
pip install "testcontainers-flashscribe[boto3]"
```

## Use

```python
from testcontainers_flashscribe import FlashscribeContainer

with FlashscribeContainer().with_buckets("uploads").with_bucket("history", versioning=True) as s3:
    client = s3.get_boto3_client()          # or s3.get_client() for the minio package
    client.put_object(Bucket="uploads", Key="a.txt", Body=b"hello")
    s3.get_config()                         # endpoint (host:port), endpoint_url, access_key, secret_key
```

Apache-2.0. Source and the other languages' modules:
https://github.com/flashscribe/flashscribe/tree/master/testcontainers
