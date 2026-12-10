# Testcontainers module for Flashscribe (Node)

Starts a [Flashscribe](https://flashscribe.dev) S3 server in a container for a
test, with buckets ready (plain or versioned). It waits for `/health/ready`
and gives back the endpoint. Defaults: image `ghcr.io/flashscribe/flashscribe:latest`,
credentials `flashscribe` / `flashscribe-secret` (the secret must be at least
8 characters).

The method names copy this language's Testcontainers MinIO module, so moving
a test from MinIO means changing the class and the image, nothing else.

## Install

```bash
npm install --save-dev testcontainers testcontainers-flashscribe
```

## Use

```ts
import { FlashscribeContainer } from "testcontainers-flashscribe";

const s3 = await new FlashscribeContainer().withBuckets("uploads").start();
const client = new S3Client({
  endpoint: s3.getConnectionUrl(), forcePathStyle: true, region: "us-east-1",
  credentials: { accessKeyId: s3.getUsername(), secretAccessKey: s3.getPassword() },
});
```

Apache-2.0. Source and the other languages' modules:
https://github.com/flashscribe/flashscribe/tree/master/testcontainers
