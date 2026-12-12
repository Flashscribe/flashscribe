# Testcontainers module for Flashscribe (Go)

Starts a [Flashscribe](https://flashscribe.dev) S3 server in a container for a
test, with buckets ready (plain or versioned). It waits for `/health/ready`
and gives back the endpoint. Defaults: image `ghcr.io/flashscribe/flashscribe:latest`,
credentials `flashscribe` / `flashscribe-secret` (the secret must be at least
8 characters).

The method names copy this language's Testcontainers MinIO module, so moving
a test from MinIO means changing the class and the image, nothing else.

## Install

```bash
go get github.com/flashscribe/flashscribe/testcontainers/go
```

## Use

```go
import flashscribe "github.com/flashscribe/flashscribe/testcontainers/go"

ctr, err := flashscribe.Run(ctx, flashscribe.DefaultImage,
	flashscribe.WithBuckets("uploads"), flashscribe.WithVersionedBuckets("history"))
testcontainers.CleanupContainer(t, ctr)
url, err := ctr.EndpointURL(ctx)            // http://host:port; ConnectionString gives host:port
// ctr.Username, ctr.Password
```

Apache-2.0. Source and the other languages' modules:
https://github.com/flashscribe/flashscribe/tree/master/testcontainers
