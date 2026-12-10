"""Reads metadata tables through Flashscribe's Iceberg REST catalog and
compares them with S3's own version listing.

    check.py ENDPOINT ACCESS_KEY SECRET_KEY BUCKET [--duckdb] [--user AK SK --denied BUCKET]

Uses PyIceberg (OAuth2 client credentials, vended S3 credentials) and, with
--duckdb, DuckDB's iceberg extension against the same catalog. Exits non-zero
on any difference.
"""

import sys
import time

import boto3
from botocore.config import Config
from pyiceberg.catalog import load_catalog


def s3(endpoint, ak, sk):
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=ak,
        aws_secret_access_key=sk,
        region_name="us-east-1",
        config=Config(s3={"addressing_style": "path"}),
    )


def s3_versions(c, bucket):
    """(key, version id, is_latest, is_delete_marker, size, etag) from S3."""
    out = set()
    for page in c.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []):
            vid = None if v["VersionId"] == "null" else v["VersionId"]
            out.add((v["Key"], vid, v["IsLatest"], False, v["Size"], v["ETag"].strip('"')))
        for d in page.get("DeleteMarkers", []):
            vid = None if d["VersionId"] == "null" else d["VersionId"]
            out.add((d["Key"], vid, d["IsLatest"], True, None, None))
    return out


def table_versions(rows):
    return {
        (r["key"], r["version_id"], r["is_latest"], r["is_delete_marker"], r["size"], r["e_tag"])
        for r in rows
    }


def catalog(endpoint, ak, sk):
    return load_catalog(
        "fs",
        type="rest",
        uri=f"{endpoint}/flashscribe/iceberg",
        credential=f"{ak}:{sk}",
    )


def wait_equal(endpoint, ak, sk, bucket, timeout=60):
    c = s3(endpoint, ak, sk)
    cat = catalog(endpoint, ak, sk)
    want, got, last = None, None, None
    deadline = time.time() + timeout
    while time.time() < deadline:
        want = s3_versions(c, bucket)
        try:
            t = cat.load_table(("metadata", bucket))
            rows = t.scan().to_arrow().to_pylist()
            got = table_versions(rows)
            if got == want:
                return t, rows
        except Exception as e:  # not built yet
            last = e
        time.sleep(0.5)
    print("FAIL: the table never matched S3", file=sys.stderr)
    if got is not None:
        print("  missing:", sorted(want - got)[:10], file=sys.stderr)
        print("  extra:  ", sorted(got - want)[:10], file=sys.stderr)
    else:
        print("  last error:", last, file=sys.stderr)
    sys.exit(1)


def main():
    endpoint, ak, sk, bucket = sys.argv[1:5]
    rest = sys.argv[5:]
    t, rows = wait_equal(endpoint, ak, sk, bucket)
    print(f"pyiceberg: {len(rows)} rows match S3's version listing "
          f"({len(t.snapshots())} snapshots retained)")
    # Columns beyond the listing.
    by_key = {}
    for r in rows:
        by_key.setdefault(r["key"], []).append(r)
    tagged = [r for r in rows if r["object_tags"]]
    meta = [r for r in rows if r["user_metadata"]]
    assert all(r["bucket"] == bucket for r in rows)
    assert all(r["last_modified_date"] is not None for r in rows)
    print(f"  tags on {len(tagged)} rows, user metadata on {len(meta)} rows")
    # Client credentials in HTTP Basic (as DuckDB sends them) or in the form.
    import requests

    url = f"{endpoint}/flashscribe/iceberg/v1/oauth/tokens"
    for kw in ({"auth": (ak, sk), "data": {"grant_type": "client_credentials"}},
               {"data": {"grant_type": "client_credentials", "client_id": ak, "client_secret": sk}}):
        r = requests.post(url, **kw)
        assert r.status_code == 200 and r.json()["access_token"], (r.status_code, r.text)
    r = requests.post(url, auth=(ak, "wrong"), data={"grant_type": "client_credentials"})
    assert r.status_code == 401, r.status_code
    if "--expect-tag" in rest:
        k, tk, tv = rest[rest.index("--expect-tag") + 1].split(":")
        r = [x for x in by_key[k] if x["is_latest"]][0]
        assert (tk, tv) in r["object_tags"], r["object_tags"]
        assert r["content_type"] == "text/plain", r["content_type"]
        print(f"  {k}: tags, content type and metadata as stored")
    if "--expect-lock" in rest:
        k = rest[rest.index("--expect-lock") + 1]
        r = [x for x in by_key[k] if x["is_latest"]][0]
        assert r["object_lock_mode"] == "GOVERNANCE", r
        assert r["object_lock_retain_until_date"] is not None, r
        assert r["object_lock_legal_hold_status"] == "ON", r
        print(f"  {k}: object lock columns as stored")
    if "--user" in rest:
        i = rest.index("--user")
        uak, usk = rest[i + 1], rest[i + 2]
        denied = rest[rest.index("--denied") + 1]
        cat = catalog(endpoint, uak, usk)
        names = [n for _, n in cat.list_tables("metadata")]
        assert bucket in names and denied not in names, names
        t = cat.load_table(("metadata", bucket))
        n = t.scan().to_arrow().num_rows
        assert n == len(rows), (n, len(rows))
        cfg = t.io.properties
        assert cfg.get("s3.session-token"), "vended credentials"
        try:
            cat.load_table(("metadata", denied))
            raise AssertionError("a table the user may not list was loaded")
        except Exception as e:
            assert "Forbidden" in type(e).__name__ or "403" in str(e) or "Not allowed" in str(e), e
        # The vended credentials read this table's files only.
        sess = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=cfg["s3.access-key-id"],
            aws_secret_access_key=cfg["s3.secret-access-key"],
            aws_session_token=cfg["s3.session-token"],
            region_name="us-east-1",
            config=Config(s3={"addressing_style": "path"}),
        )
        files = sess.list_objects_v2(Bucket="flashscribe-tables", Prefix=f"{bucket}/")
        assert files.get("KeyCount", 0) > 0, files
        for args in (
            {"Bucket": "flashscribe-tables", "Prefix": f"{denied}/"},
            {"Bucket": denied},
        ):
            try:
                sess.list_objects_v2(**args)
                raise AssertionError(f"vended credentials listed {args}")
            except sess.exceptions.ClientError as e:
                assert e.response["Error"]["Code"] == "AccessDenied", e
        try:
            sess.put_object(Bucket="flashscribe-tables", Key=f"{bucket}/x", Body=b"x")
            raise AssertionError("vended credentials wrote to the tables bucket")
        except sess.exceptions.ClientError as e:
            assert e.response["Error"]["Code"] == "AccessDenied", e
        print(f"  user: sees {bucket} only, vended credentials read its files only")
    if "--duckdb" in rest:
        import duckdb

        con = duckdb.connect()
        con.sql("INSTALL iceberg; LOAD iceberg; INSTALL httpfs; LOAD httpfs;")
        con.sql(
            f"CREATE SECRET fs (TYPE iceberg, CLIENT_ID '{ak}', CLIENT_SECRET '{sk}', "
            f"OAUTH2_SERVER_URI '{endpoint}/flashscribe/iceberg/v1/oauth/tokens')"
        )
        con.sql(
            f"ATTACH 'warehouse' AS fs (TYPE iceberg, ENDPOINT '{endpoint}/flashscribe/iceberg', SECRET fs)"
        )
        n, dm, latest = con.sql(
            f'SELECT count(*), count(*) FILTER (WHERE is_delete_marker), '
            f'count(*) FILTER (WHERE is_latest) FROM fs.metadata."{bucket}"'
        ).fetchone()
        assert n == len(rows), (n, len(rows))
        assert dm == sum(1 for r in rows if r["is_delete_marker"]), dm
        assert latest == sum(1 for r in rows if r["is_latest"]), latest
        times = []
        for _ in range(20):
            t0 = time.time()
            con.sql(f'SELECT count(*) FROM fs.metadata."{bucket}" WHERE is_latest').fetchone()
            times.append(time.time() - t0)
        times.sort()
        # The I1 exit criterion: metadata queryable in under 5 s (p99).
        assert times[-1] < 5, f"slowest query {times[-1]:.1f} s"
        print(f"duckdb: {n} rows, {dm} delete markers; query p50 {times[9]*1000:.0f} ms, "
              f"max {times[-1]*1000:.0f} ms")


if __name__ == "__main__":
    main()
