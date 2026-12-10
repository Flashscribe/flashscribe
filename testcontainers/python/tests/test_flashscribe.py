import io
import os

import pytest

from testcontainers_flashscribe import FlashscribeContainer

IMAGE = os.environ.get("FLASHSCRIBE_IMAGE", "ghcr.io/flashscribe/flashscribe:latest")


@pytest.fixture(scope="module")
def s3():
    with (FlashscribeContainer(IMAGE, access_key="tc-user", secret_key="tc-secret-key")
          .with_buckets("uploads", "logs").with_bucket("history", versioning=True)) as c:
        yield c


def test_buckets_exist_and_objects_round_trip(s3):
    client = s3.get_boto3_client()
    names = {b["Name"] for b in client.list_buckets()["Buckets"]}
    assert {"uploads", "logs", "history"} <= names
    client.put_object(Bucket="uploads", Key="a/b.txt", Body=b"hello")
    assert client.get_object(Bucket="uploads", Key="a/b.txt")["Body"].read() == b"hello"


def test_versioned_bucket(s3):
    client = s3.get_boto3_client()
    assert client.get_bucket_versioning(Bucket="history")["Status"] == "Enabled"
    for body in (b"1", b"2"):
        client.put_object(Bucket="history", Key="k", Body=body)
    assert len(client.list_object_versions(Bucket="history", Prefix="k")["Versions"]) == 2


def test_minio_client_and_config(s3):
    cfg = s3.get_config()
    assert cfg["access_key"] == "tc-user" and cfg["endpoint_url"] == "http://" + cfg["endpoint"]
    m = s3.get_client()
    m.put_object("logs", "x", io.BytesIO(b"xyz"), length=3)
    assert m.get_object("logs", "x").data == b"xyz"


def test_short_secret_is_refused():
    with pytest.raises(ValueError):
        FlashscribeContainer(IMAGE, secret_key="short")


def test_the_minio_module_runs_this_image():
    # README: "Using the MinIO modules instead".
    from testcontainers.community.minio import MinioContainer

    with MinioContainer(IMAGE) as m:
        c = m.get_client()
        c.make_bucket("from-minio-module")
        c.put_object("from-minio-module", "k", io.BytesIO(b"v"), length=1)
        assert c.get_object("from-minio-module", "k").data == b"v"
