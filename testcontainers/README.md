# Testcontainers modules

[Testcontainers](https://testcontainers.com/) modules that start a
Flashscribe S3 server in a container for a test, with buckets ready. There
is one for each of Python, Go, Java and Node. Each takes the image
(`ghcr.io/flashscribe/flashscribe:latest` by default), root credentials
(`flashscribe` / `flashscribe-secret` by default; the secret must be at
least 8 characters) and the buckets to create, plain or versioned. It waits
for `/health/ready` and gives back the endpoint.

The method names copy each language's Testcontainers MinIO module. Moving a
test from MinIO means changing the class and the image, nothing else.

## Python

```python
# pip install "testcontainers-flashscribe[boto3] @ git+https://github.com/flashscribe/flashscribe#subdirectory=testcontainers/python"
from testcontainers_flashscribe import FlashscribeContainer

with FlashscribeContainer().with_buckets("uploads").with_bucket("history", versioning=True) as s3:
    client = s3.get_boto3_client()          # or s3.get_client() for the minio package
    client.put_object(Bucket="uploads", Key="a.txt", Body=b"hello")
    s3.get_config()                         # endpoint (host:port), endpoint_url, access_key, secret_key
```

## Go

```go
// go get github.com/flashscribe/flashscribe/testcontainers/go
import flashscribe "github.com/flashscribe/flashscribe/testcontainers/go"

ctr, err := flashscribe.Run(ctx, flashscribe.DefaultImage,
	flashscribe.WithBuckets("uploads"), flashscribe.WithVersionedBuckets("history"))
testcontainers.CleanupContainer(t, ctr)
url, err := ctr.EndpointURL(ctx)            // http://host:port; ConnectionString gives host:port
// ctr.Username, ctr.Password
```

## Java

```java
// io.github.flashscribe:testcontainers-flashscribe (build from testcontainers/java until it is published)
@Container
static FlashscribeContainer s3 = new FlashscribeContainer(FlashscribeContainer.DEFAULT_IMAGE)
        .withBuckets("uploads")
        .withVersionedBuckets("history");

S3Client client = S3Client.builder()
        .endpointOverride(URI.create(s3.getS3URL()))
        .forcePathStyle(true)
        .credentialsProvider(StaticCredentialsProvider.create(
                AwsBasicCredentials.create(s3.getUserName(), s3.getPassword())))
        .region(Region.US_EAST_1)
        .build();
```

## Node

```ts
// npm install --save-dev testcontainers testcontainers-flashscribe (from testcontainers/node until it is published)
import { FlashscribeContainer } from "testcontainers-flashscribe";

const s3 = await new FlashscribeContainer().withBuckets("uploads").start();
const client = new S3Client({
  endpoint: s3.getConnectionUrl(), forcePathStyle: true, region: "us-east-1",
  credentials: { accessKeyId: s3.getUsername(), secretAccessKey: s3.getPassword() },
});
```

## Using the MinIO modules instead

Flashscribe's image accepts what the Testcontainers MinIO modules send:
`server /data`, `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD` (or the older
`MINIO_ACCESS_KEY` / `MINIO_SECRET_KEY`), and the health check at
`/minio/health/live`. A test that already uses one of them can pass
Flashscribe's image to it:

```python
MinioContainer("ghcr.io/flashscribe/flashscribe:latest")
```

Java's `MinIOContainer` checks the image name, so wrap it with
`DockerImageName.parse("ghcr.io/flashscribe/flashscribe:latest").asCompatibleSubstituteFor("minio/minio")`.
Java's module is the only one that sends no credentials unless it is given
some; it then relies on MinIO's built-in `minioadmin:minioadmin`, which is
Flashscribe's default too, so it works as it is. These modules add bucket creation and Flashscribe's own defaults.

## How the modules work

Each module passes the credentials as `FLASHSCRIBE_ROOT_USER` and
`FLASHSCRIBE_ROOT_PASSWORD` and runs `server /data`. Once `/health/ready`
answers, it creates the buckets by running `fsc mb -p` inside the container.
It does that through an `MC_HOST_tc` alias set in the container's
environment, so the modules need no S3 SDK. The tests do use one: boto3,
aws-sdk-go-v2, AWS SDK for Java v2 and `@aws-sdk/client-s3`.

## Tests

CI job `testcontainers` builds the image and runs all four suites against it:

```bash
docker build -t flashscribe:dev .
export FLASHSCRIBE_IMAGE=flashscribe:dev
(cd testcontainers/python && pip install -e ".[test]" && pytest -q tests)
(cd testcontainers/go && go test ./...)
(cd testcontainers/java && mvn -B test)
(cd testcontainers/node && npm ci && npm test)
```

## Releasing

`.github/workflows/testcontainers-release.yml` publishes all four modules at
one version when a tag `testcontainers-vX.Y.Z` is pushed
(`set-version.sh` stamps the version into the manifests). Each registry is
switched on separately, by naming it in the repository variable
`TESTCONTAINERS_PUBLISH` (for example `pypi,npm`), once its account is set
up:

| Registry | One-time setup |
|---|---|
| PyPI | Add a pending Trusted Publisher for `testcontainers-flashscribe`: this repository, workflow `testcontainers-release.yml`, environment `pypi`. |
| npm | Create the package's Trusted Publisher (this repository and workflow, environment `npm`), or save an automation token as the secret `NPM_TOKEN`. |
| Maven Central | Verify the namespace `io.github.flashscribe` on central.sonatype.com, then save a Central Portal user token as `MAVEN_CENTRAL_USERNAME` / `MAVEN_CENTRAL_PASSWORD` and an armored GPG key (its public half on keys.openpgp.org) as `MAVEN_GPG_PRIVATE_KEY` / `MAVEN_GPG_PASSPHRASE`. |
| Go | Nothing: the workflow pushes the tag `testcontainers/go/vX.Y.Z`. proxy.golang.org can fetch it only while this repository is public. |

Run by hand, the workflow builds and checks every package and publishes
nothing.
