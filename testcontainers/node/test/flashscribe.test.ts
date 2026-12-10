import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import {
  GetBucketVersioningCommand,
  GetObjectCommand,
  ListBucketsCommand,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { MinioContainer } from "@testcontainers/minio";
import { CreateBucketCommand } from "@aws-sdk/client-s3";
import { DEFAULT_IMAGE, FlashscribeContainer, type StartedFlashscribeContainer } from "../src";

const image = process.env.FLASHSCRIBE_IMAGE || DEFAULT_IMAGE;
let s3: StartedFlashscribeContainer;
let client: S3Client;

before(async () => {
  s3 = await new FlashscribeContainer(image)
    .withUsername("tc-user")
    .withPassword("tc-secret-key")
    .withBuckets("uploads", "logs")
    .withVersionedBuckets("history")
    .start();
  client = new S3Client({
    endpoint: s3.getConnectionUrl(),
    region: "us-east-1",
    forcePathStyle: true,
    credentials: { accessKeyId: s3.getUsername(), secretAccessKey: s3.getPassword() },
  });
});

after(async () => {
  client?.destroy();
  await s3?.stop();
});

test("buckets exist and objects round-trip", async () => {
  const names = new Set((await client.send(new ListBucketsCommand({}))).Buckets?.map((b) => b.Name));
  for (const n of ["uploads", "logs", "history"]) assert.ok(names.has(n), `bucket ${n} missing`);
  await client.send(new PutObjectCommand({ Bucket: "uploads", Key: "a/b.txt", Body: "hello" }));
  const got = await client.send(new GetObjectCommand({ Bucket: "uploads", Key: "a/b.txt" }));
  assert.equal(await got.Body?.transformToString(), "hello");
});

test("versioned bucket", async () => {
  const v = await client.send(new GetBucketVersioningCommand({ Bucket: "history" }));
  assert.equal(v.Status, "Enabled");
});

test("a short password is refused", () => {
  assert.throws(() => new FlashscribeContainer(image).withPassword("short"));
});

// README: "Using the MinIO modules instead".
test("the MinIO module runs this image", async () => {
  const m = await new MinioContainer(image).start();
  const c = new S3Client({
    endpoint: m.getConnectionUrl(),
    region: "us-east-1",
    forcePathStyle: true,
    credentials: { accessKeyId: m.getUsername(), secretAccessKey: m.getPassword() },
  });
  try {
    await c.send(new CreateBucketCommand({ Bucket: "from-minio-module" }));
  } finally {
    c.destroy();
    await m.stop();
  }
});
