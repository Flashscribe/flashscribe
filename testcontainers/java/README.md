# Testcontainers module for Flashscribe (Java)

Starts a [Flashscribe](https://flashscribe.dev) S3 server in a container for a
test, with buckets ready (plain or versioned). It waits for `/health/ready`
and gives back the endpoint. Defaults: image `ghcr.io/flashscribe/flashscribe:latest`,
credentials `flashscribe` / `flashscribe-secret` (the secret must be at least
8 characters).

The method names copy this language's Testcontainers MinIO module, so moving
a test from MinIO means changing the class and the image, nothing else.

## Install

```xml
<dependency>
  <groupId>io.github.flashscribe</groupId>
  <artifactId>testcontainers-flashscribe</artifactId>
  <version>0.1.0</version>
  <scope>test</scope>
</dependency>
```

## Use

```java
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

Apache-2.0. Source and the other languages' modules:
https://github.com/flashscribe/flashscribe/tree/master/testcontainers
