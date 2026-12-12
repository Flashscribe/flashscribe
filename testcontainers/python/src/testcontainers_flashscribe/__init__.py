"""Testcontainers module for Flashscribe.

    from testcontainers_flashscribe import FlashscribeContainer

    with FlashscribeContainer().with_bucket("uploads") as s3:
        client = s3.get_boto3_client()
        client.put_object(Bucket="uploads", Key="a.txt", Body=b"hello")

The names follow testcontainers' MinioContainer (``get_config``,
``get_client``), so moving a test from MinIO is a change of class.
"""
import time
import urllib.request

from testcontainers.core.container import DockerContainer

__all__ = ["FlashscribeContainer", "DEFAULT_IMAGE"]

DEFAULT_IMAGE = "ghcr.io/flashscribe/flashscribe:latest"
# The alias `fsc` inside the container uses to create buckets.
_ALIAS = "tc"


class FlashscribeContainer(DockerContainer):
    """A Flashscribe server with one drive, on ``port`` (9000) in the container.

    Args:
        image: The Flashscribe image.
        port: The S3 port inside the container.
        access_key: Root access key.
        secret_key: Root secret key (at least 8 characters).
    """

    def __init__(
        self,
        image: str = DEFAULT_IMAGE,
        port: int = 9000,
        access_key: str = "flashscribe",
        secret_key: str = "flashscribe-secret",
        **kwargs,
    ) -> None:
        if len(secret_key) < 8:
            raise ValueError("secret_key must be at least 8 characters")
        super().__init__(image, **kwargs)
        self.port = port
        self.access_key = access_key
        self.secret_key = secret_key
        self._buckets = []  # (name, versioning)
        self.with_exposed_ports(port)
        self.with_env("FLASHSCRIBE_ROOT_USER", access_key)
        self.with_env("FLASHSCRIBE_ROOT_PASSWORD", secret_key)
        self.with_env(f"MC_HOST_{_ALIAS}", f"http://{access_key}:{secret_key}@127.0.0.1:{port}")
        self.with_command(f"server /data --address :{port}")

    def with_bucket(self, name: str, versioning: bool = False) -> "FlashscribeContainer":
        """Creates bucket ``name`` once the server is ready."""
        self._buckets.append((name, versioning))
        return self

    def with_buckets(self, *names: str) -> "FlashscribeContainer":
        for n in names:
            self.with_bucket(n)
        return self

    def start(self, timeout: float = 60.0) -> "FlashscribeContainer":
        super().start()
        self._wait_ready(timeout)
        for name, versioning in self._buckets:
            cmd = ["fsc", "mb", "-p", f"{_ALIAS}/{name}"] + (["--with-versioning"] if versioning else [])
            code, out = self.get_wrapped_container().exec_run(cmd)
            if code != 0:
                raise RuntimeError(f"creating bucket {name}: {out.decode(errors='replace').strip()}")
        return self

    def _wait_ready(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                url = f"{self.get_endpoint_url()}/health/ready"
                with urllib.request.urlopen(url, timeout=2) as r:
                    if r.status == 200:
                        return
            except Exception as e:  # refused, reset, or the port not mapped yet
                last = e
            time.sleep(0.2)
        logs = self.get_wrapped_container().logs(tail=30).decode(errors="replace")
        raise TimeoutError(f"Flashscribe was not ready within {timeout:.0f} s ({last}):\n{logs}")

    def get_endpoint_url(self) -> str:
        """``http://host:port``, for boto3's ``endpoint_url`` and most SDKs."""
        return f"http://{self.get_container_host_ip()}:{self.get_exposed_port(self.port)}"

    def get_config(self) -> dict:
        """As MinioContainer's: ``endpoint`` (host:port), ``access_key``,
        ``secret_key``; and ``endpoint_url`` (with the scheme)."""
        return {
            "endpoint": f"{self.get_container_host_ip()}:{self.get_exposed_port(self.port)}",
            "endpoint_url": self.get_endpoint_url(),
            "access_key": self.access_key,
            "secret_key": self.secret_key,
        }

    def get_boto3_client(self, **kwargs):
        """A boto3 S3 client for this server (needs ``boto3``)."""
        import boto3

        kwargs.setdefault("region_name", "us-east-1")
        return boto3.client(
            "s3",
            endpoint_url=self.get_endpoint_url(),
            aws_access_key_id=self.access_key,
            aws_secret_access_key=self.secret_key,
            **kwargs,
        )

    def get_client(self, **kwargs):
        """A MinIO Python client, as MinioContainer.get_client (needs ``minio``)."""
        from minio import Minio

        c = self.get_config()
        return Minio(c["endpoint"], access_key=self.access_key, secret_key=self.secret_key, secure=False, **kwargs)
