"""pytest plugin for the s3-tests harness.

- Writes {test name: [markers]} to $S3TESTS_MARKERS_OUT: the JUnit report
  has no markers, and the scoreboard groups results by them.
- With S3TESTS_PROFILE=scoreboard, the fixture's bucket cleanup falls back
  to ListObjectsV2 on a server that answers ListObjectVersions with
  NotImplemented. Without it every test of such a server (Garage) fails in
  setup, whatever it tests; tests of versioning itself still fail there.
- With S3TESTS_PROFILE=scoreboard, a bucket the cleanup cannot delete is
  reported and left behind instead of failing the next test's setup (and,
  from then on, every test's): the test that left it already counts as a
  failure, once.
"""
import json
import os


def _cleanup_without_versions():
    import s3tests.functional as f
    from botocore.exceptions import ClientError

    plain = f.list_versions

    def list_versions(client, bucket, batch_size):
        try:
            yield from plain(client, bucket, batch_size)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "NotImplemented":
                raise
            for page in client.get_paginator("list_objects_v2").paginate(
                    Bucket=bucket, PaginationConfig={"PageSize": batch_size}):
                objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if objs:
                    yield objs

    f.list_versions = list_versions

    nuke = f.nuke_prefixed_buckets

    def nuke_prefixed_buckets(prefix, client=None):
        try:
            nuke(prefix, client)
        except Exception as e:  # noqa: BLE001 - reported, not hidden
            print(f"scoreboard: cleanup left a bucket behind: {e}")

    f.nuke_prefixed_buckets = nuke_prefixed_buckets


def pytest_collection_modifyitems(session, config, items):
    if os.environ.get("S3TESTS_PROFILE") == "scoreboard":
        _cleanup_without_versions()
    out = os.environ.get("S3TESTS_MARKERS_OUT")
    if not out:
        return
    marks = {item.name: sorted({m.name for m in item.iter_markers()}) for item in items}
    with open(out, "w") as f:
        json.dump(marks, f, indent=0, sort_keys=True)
