#!/usr/bin/env python3
"""Behavioural parity harness: run identical S3 scenarios against a reference
(MinIO, last community release) and Flashscribe, and diff what a client sees.

This compares *observable behaviour only* -- status codes, error codes,
headers and bodies -- and never looks at the reference's implementation.
That keeps the comparison clean-room (see docs/clean-room.md).

    parity.py --ref http://127.0.0.1:9100 --target http://127.0.0.1:9000
"""
import argparse
import hashlib
import json
import sys
import uuid

import boto3
from botocore.client import Config
from botocore.exceptions import ClientError, EndpointConnectionError

SCENARIOS = {}


def scenario(area):
    """Registers a scenario under a parity-matrix area (docs/architecture-and-mvp.md §3.4)."""
    def deco(fn):
        SCENARIOS[fn.__name__] = (area, fn)
        return fn
    return deco


class Recorder:
    """Runs S3 calls and records a normalised view of each outcome."""

    def __init__(self, client, bucket, cli=None, keys=None):
        self.c = client
        self.bucket = bucket
        self.obs = []
        # The command-line client for this side (mc for the reference, fsc
        # for the target) and the root keys, for the init-script scenarios.
        self.cli = cli
        self.keys = keys

    def call(self, label, op, keep=(), body=False, **kw):
        try:
            resp = getattr(self.c, op)(**kw)
        except ClientError as e:
            err = e.response.get("Error", {})
            self.obs.append({"step": label, "status": e.response["ResponseMetadata"]["HTTPStatusCode"],
                             "error": err.get("Code")})
            return None
        rec = {"step": label, "status": resp["ResponseMetadata"]["HTTPStatusCode"]}
        for k in keep:
            v = normalise(pick(resp, k), self.bucket)
            if k.endswith("TagSet") and isinstance(v, list):
                # A tag set has no order in S3, and MinIO's varies from run
                # to run (it keeps bucket tags in a Go map): compare as sets.
                v = sorted(v, key=lambda t: (str(t.get("Key")), str(t.get("Value"))))
            rec[k] = v
        if body:
            data = resp["Body"].read()
            rec["body_len"] = len(data)
            rec["body_sha256"] = hashlib.sha256(data).hexdigest()[:16]
        self.obs.append(rec)
        return resp


def pick(resp, path):
    cur = resp
    for part in path.split("."):
        if isinstance(cur, list):
            cur = [x.get(part) if isinstance(x, dict) else None for x in cur]
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def normalise(v, bucket):
    if isinstance(v, str):
        return v.replace(bucket, "<bucket>")
    if isinstance(v, list):
        return [normalise(x, bucket) for x in v]
    if isinstance(v, dict):
        return {k: normalise(x, bucket) for k, x in sorted(v.items())}
    return v


# --- scenarios ---------------------------------------------------------------

@scenario("S3 API")
def bucket_lifecycle(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("head", "head_bucket", Bucket=r.bucket)
    r.call("create again", "create_bucket", Bucket=r.bucket)
    resp = r.call("list buckets", "list_buckets")
    if resp is not None:
        r.obs.append({"step": "listed", "present": any(b["Name"] == r.bucket for b in resp["Buckets"])})
    r.call("delete", "delete_bucket", Bucket=r.bucket)
    r.call("head deleted", "head_bucket", Bucket=r.bucket)


@scenario("S3 API")
def invalid_bucket_name(r):
    r.call("uppercase name", "create_bucket", Bucket="Invalid_Bucket_Name")
    r.call("too short", "create_bucket", Bucket="ab")


@scenario("S3 API")
def put_get_head(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put", "put_object", keep=("ETag",), Bucket=r.bucket, Key="dir/hello.txt", Body=b"hello world",
           ContentType="text/plain", Metadata={"owner": "parity"})
    r.call("head", "head_object", keep=("ContentLength", "ContentType", "ETag", "Metadata"),
           Bucket=r.bucket, Key="dir/hello.txt")
    r.call("get", "get_object", keep=("ContentLength", "ContentType"), body=True, Bucket=r.bucket, Key="dir/hello.txt")
    r.call("range", "get_object", keep=("ContentRange", "ContentLength"), body=True,
           Bucket=r.bucket, Key="dir/hello.txt", Range="bytes=1-3")
    r.call("range unsatisfiable", "get_object", Bucket=r.bucket, Key="dir/hello.txt", Range="bytes=100-200")
    r.call("empty object", "put_object", keep=("ETag",), Bucket=r.bucket, Key="empty", Body=b"")
    r.call("get empty", "get_object", keep=("ContentLength",), body=True, Bucket=r.bucket, Key="empty")


@scenario("S3 API")
def missing_things(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("get missing key", "get_object", Bucket=r.bucket, Key="nope")
    r.call("head missing key", "head_object", Bucket=r.bucket, Key="nope")
    r.call("delete missing key", "delete_object", Bucket=r.bucket, Key="nope")
    r.call("get from missing bucket", "get_object", Bucket=r.bucket + "-missing", Key="x")
    r.call("delete non-empty bucket", "put_object", Bucket=r.bucket, Key="x", Body=b"1")
    r.call("delete non-empty bucket", "delete_bucket", Bucket=r.bucket)


@scenario("S3 API")
def list_objects_v2(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    for k in ["a/1", "a/2", "a/sub/3", "b/1", "c"]:
        r.call(f"put {k}", "put_object", Bucket=r.bucket, Key=k, Body=k.encode())
    r.call("list all", "list_objects_v2", keep=("KeyCount", "Contents.Key", "Contents.Size", "IsTruncated"),
           Bucket=r.bucket)
    r.call("prefix", "list_objects_v2", keep=("KeyCount", "Contents.Key"), Bucket=r.bucket, Prefix="a/")
    r.call("delimiter", "list_objects_v2", keep=("Contents.Key", "CommonPrefixes.Prefix"),
           Bucket=r.bucket, Delimiter="/")
    r.call("prefix+delimiter", "list_objects_v2", keep=("Contents.Key", "CommonPrefixes.Prefix"),
           Bucket=r.bucket, Prefix="a/", Delimiter="/")
    page = r.call("max-keys 2", "list_objects_v2", keep=("KeyCount", "Contents.Key", "IsTruncated"),
                  Bucket=r.bucket, MaxKeys=2)
    if page is not None and page.get("NextContinuationToken"):
        r.call("page 2", "list_objects_v2", keep=("KeyCount", "Contents.Key", "IsTruncated"),
               Bucket=r.bucket, MaxKeys=2, ContinuationToken=page["NextContinuationToken"])
    r.call("start-after", "list_objects_v2", keep=("Contents.Key",), Bucket=r.bucket, StartAfter="a/sub/3")


@scenario("S3 API")
def copy_and_overwrite(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put v1", "put_object", Bucket=r.bucket, Key="src", Body=b"version one")
    r.call("overwrite", "put_object", keep=("ETag",), Bucket=r.bucket, Key="src", Body=b"version two!")
    r.call("get", "get_object", body=True, Bucket=r.bucket, Key="src")
    r.call("copy", "copy_object", keep=("CopyObjectResult.ETag",), Bucket=r.bucket, Key="dst",
           CopySource={"Bucket": r.bucket, "Key": "src"})
    r.call("get copy", "get_object", body=True, Bucket=r.bucket, Key="dst")
    r.call("copy missing", "copy_object", Bucket=r.bucket, Key="dst2", CopySource={"Bucket": r.bucket, "Key": "nope"})


@scenario("S3 API")
def multipart_upload(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    mpu = r.call("initiate", "create_multipart_upload", Bucket=r.bucket, Key="big")
    if mpu is None:
        return
    uid = mpu["UploadId"]
    part1 = b"a" * (5 * 1024 * 1024)
    p1 = r.call("part 1", "upload_part", keep=("ETag",), Bucket=r.bucket, Key="big", UploadId=uid,
                PartNumber=1, Body=part1)
    p2 = r.call("part 2", "upload_part", keep=("ETag",), Bucket=r.bucket, Key="big", UploadId=uid,
                PartNumber=2, Body=b"tail")
    r.call("list parts", "list_parts", keep=("Parts.PartNumber", "Parts.Size"), Bucket=r.bucket, Key="big",
           UploadId=uid)
    if p1 is not None and p2 is not None:
        r.call("complete", "complete_multipart_upload", keep=("ETag",), Bucket=r.bucket, Key="big", UploadId=uid,
               MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": p1["ETag"]},
                                          {"PartNumber": 2, "ETag": p2["ETag"]}]})
    r.call("head", "head_object", keep=("ContentLength", "ETag"), Bucket=r.bucket, Key="big")
    small = r.call("initiate small", "create_multipart_upload", Bucket=r.bucket, Key="small")
    if small is not None:
        s1 = r.call("small part 1", "upload_part", Bucket=r.bucket, Key="small", UploadId=small["UploadId"],
                    PartNumber=1, Body=b"too small")
        s2 = r.call("small part 2", "upload_part", Bucket=r.bucket, Key="small", UploadId=small["UploadId"],
                    PartNumber=2, Body=b"x")
        if s1 is not None and s2 is not None:
            r.call("complete with undersized part", "complete_multipart_upload", Bucket=r.bucket, Key="small",
                   UploadId=small["UploadId"],
                   MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": s1["ETag"]},
                                              {"PartNumber": 2, "ETag": s2["ETag"]}]})
        r.call("abort", "abort_multipart_upload", Bucket=r.bucket, Key="small", UploadId=small["UploadId"])


@scenario("Versioning & WORM")
def versioning(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("status before", "get_bucket_versioning", keep=("Status",), Bucket=r.bucket)
    r.call("enable", "put_bucket_versioning", Bucket=r.bucket, VersioningConfiguration={"Status": "Enabled"})
    r.call("status after", "get_bucket_versioning", keep=("Status",), Bucket=r.bucket)
    v1 = r.call("put v1", "put_object", Bucket=r.bucket, Key="k", Body=b"one")
    r.call("put v2", "put_object", Bucket=r.bucket, Key="k", Body=b"two")
    r.call("list versions", "list_object_versions", keep=("Versions.Key", "Versions.IsLatest", "Versions.Size"),
           Bucket=r.bucket)
    r.call("delete (marker)", "delete_object", keep=("DeleteMarker",), Bucket=r.bucket, Key="k")
    r.call("get after delete", "get_object", Bucket=r.bucket, Key="k")
    if v1 is not None and v1.get("VersionId"):
        r.call("get v1 by id", "get_object", body=True, Bucket=r.bucket, Key="k", VersionId=v1["VersionId"])


@scenario("S3 API")
def object_tagging(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put", "put_object", Bucket=r.bucket, Key="t", Body=b"x", Tagging="env=dev&team=storage")
    r.call("get tags", "get_object_tagging", keep=("TagSet",), Bucket=r.bucket, Key="t")
    r.call("replace tags", "put_object_tagging", Bucket=r.bucket, Key="t",
           Tagging={"TagSet": [{"Key": "env", "Value": "prod"}]})
    r.call("get tags 2", "get_object_tagging", keep=("TagSet",), Bucket=r.bucket, Key="t")
    r.call("delete tags", "delete_object_tagging", Bucket=r.bucket, Key="t")
    r.call("get tags 3", "get_object_tagging", keep=("TagSet",), Bucket=r.bucket, Key="t")


@scenario("Versioning & WORM")
def object_lock_retention(r):
    r.call("create with lock", "create_bucket", Bucket=r.bucket, ObjectLockEnabledForBucket=True)
    r.call("versioning implied", "get_bucket_versioning", keep=("Status",), Bucket=r.bucket)
    r.call("lock config", "get_object_lock_configuration", keep=("ObjectLockConfiguration",), Bucket=r.bucket)
    r.call("default retention", "put_object_lock_configuration", Bucket=r.bucket,
           ObjectLockConfiguration={"ObjectLockEnabled": "Enabled",
                                    "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}}})
    r.call("lock config 2", "get_object_lock_configuration", keep=("ObjectLockConfiguration",), Bucket=r.bucket)
    v = r.call("put", "put_object", Bucket=r.bucket, Key="locked", Body=b"keep me")
    r.call("head shows retention", "head_object", keep=("ObjectLockMode",), Bucket=r.bucket, Key="locked")
    if v is None:
        return
    vid = v.get("VersionId")
    r.call("delete version refused", "delete_object", Bucket=r.bucket, Key="locked", VersionId=vid)
    r.call("delete makes a marker", "delete_object", keep=("DeleteMarker",), Bucket=r.bucket, Key="locked")
    r.call("shorten governance without bypass", "put_object_retention", Bucket=r.bucket, Key="locked", VersionId=vid,
           Retention={"Mode": "GOVERNANCE", "RetainUntilDate": "2001-01-01T00:00:00Z"})
    r.call("bypass governance", "delete_object", Bucket=r.bucket, Key="locked", VersionId=vid,
           BypassGovernanceRetention=True)
    c = r.call("put compliance", "put_object", Bucket=r.bucket, Key="comp", Body=b"c",
               ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate="2099-01-01T00:00:00Z")
    if c is not None:
        r.call("compliance cannot be bypassed", "delete_object", Bucket=r.bucket, Key="comp",
               VersionId=c.get("VersionId"), BypassGovernanceRetention=True)
        r.call("get retention", "get_object_retention", keep=("Retention.Mode",), Bucket=r.bucket, Key="comp",
               VersionId=c.get("VersionId"))
    r.call("retention on unlocked bucket", "put_object_retention", Bucket=r.bucket + "-nolock", Key="x",
           Retention={"Mode": "GOVERNANCE", "RetainUntilDate": "2099-01-01T00:00:00Z"})


@scenario("Versioning & WORM")
def legal_hold(r):
    r.call("create with lock", "create_bucket", Bucket=r.bucket, ObjectLockEnabledForBucket=True)
    v = r.call("put", "put_object", Bucket=r.bucket, Key="held", Body=b"h", ObjectLockLegalHoldStatus="ON")
    r.call("get hold", "get_object_legal_hold", keep=("LegalHold.Status",), Bucket=r.bucket, Key="held")
    if v is None:
        return
    vid = v.get("VersionId")
    r.call("delete held version", "delete_object", Bucket=r.bucket, Key="held", VersionId=vid)
    r.call("release", "put_object_legal_hold", Bucket=r.bucket, Key="held", VersionId=vid,
           LegalHold={"Status": "OFF"})
    r.call("get hold off", "get_object_legal_hold", keep=("LegalHold.Status",), Bucket=r.bucket, Key="held")
    r.call("delete after release", "delete_object", Bucket=r.bucket, Key="held", VersionId=vid)
    r.call("hold without lock", "create_bucket", Bucket=r.bucket + "-plain")
    r.call("put hold on plain bucket", "put_object", Bucket=r.bucket + "-plain", Key="x", Body=b"x",
           ObjectLockLegalHoldStatus="ON")
    cleanup(r.c, r.bucket + "-plain")


@scenario("Versioning & WORM")
def versioning_suspend_and_markers(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put before versioning", "put_object", keep=("VersionId",), Bucket=r.bucket, Key="k", Body=b"0")
    r.call("enable", "put_bucket_versioning", Bucket=r.bucket, VersioningConfiguration={"Status": "Enabled"})
    r.call("put v1", "put_object", Bucket=r.bucket, Key="k", Body=b"1")
    r.call("suspend", "put_bucket_versioning", Bucket=r.bucket, VersioningConfiguration={"Status": "Suspended"})
    r.call("status", "get_bucket_versioning", keep=("Status",), Bucket=r.bucket)
    r.call("put while suspended", "put_object", keep=("VersionId",), Bucket=r.bucket, Key="k", Body=b"2")
    r.call("versions", "list_object_versions", keep=("Versions.IsLatest", "Versions.Size"), Bucket=r.bucket)
    r.call("delete while suspended", "delete_object", keep=("DeleteMarker", "VersionId"), Bucket=r.bucket, Key="k")
    r.call("markers", "list_object_versions", keep=("DeleteMarkers.IsLatest", "DeleteMarkers.VersionId"),
           Bucket=r.bucket)
    r.call("head after marker", "head_object", Bucket=r.bucket, Key="k")
    r.call("get null version", "get_object", Bucket=r.bucket, Key="k", VersionId="null")
    r.call("bad version id", "get_object", Bucket=r.bucket, Key="k", VersionId="not-a-version")


@scenario("S3 API")
def presigned_urls(r):
    import urllib.error
    import urllib.request
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put", "put_object", Bucket=r.bucket, Key="p.txt", Body=b"presigned body")

    def fetch(label, url, method="GET", data=None):
        req = urllib.request.Request(url, method=method, data=data)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read()
                r.obs.append({"step": label, "status": resp.status,
                              "body_sha256": hashlib.sha256(body).hexdigest()[:16]})
        except urllib.error.HTTPError as e:
            code = ""
            body = e.read().decode(errors="replace")
            if "<Code>" in body:
                code = body.split("<Code>", 1)[1].split("</Code>", 1)[0]
            r.obs.append({"step": label, "status": e.code, "error": code})

    v2 = r.c.generate_presigned_url("get_object", Params={"Bucket": r.bucket, "Key": "p.txt"}, ExpiresIn=300)
    fetch("presigned get (SigV2)", v2)
    creds = r.c._request_signer._credentials
    v4c = boto3.client("s3", endpoint_url=r.c.meta.endpoint_url, aws_access_key_id=creds.access_key,
                       aws_secret_access_key=creds.secret_key, region_name="us-east-1",
                       config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
    get = v4c.generate_presigned_url("get_object", Params={"Bucket": r.bucket, "Key": "p.txt"}, ExpiresIn=300)
    fetch("presigned get", get)
    fetch("tampered signature", get[:-4] + ("0000" if not get.endswith("0000") else "1111"))
    fetch("other key, same signature", get.replace("p.txt", "q.txt"))
    put = v4c.generate_presigned_url("put_object", Params={"Bucket": r.bucket, "Key": "up.txt"}, ExpiresIn=300)
    fetch("presigned put", put, "PUT", b"uploaded")
    r.call("get uploaded", "get_object", body=True, Bucket=r.bucket, Key="up.txt")
    expired = v4c.generate_presigned_url("get_object", Params={"Bucket": r.bucket, "Key": "p.txt"}, ExpiresIn=0)
    import time as _t
    _t.sleep(1.5)
    fetch("expired", expired)
    too_long = v4c.generate_presigned_url("get_object", Params={"Bucket": r.bucket, "Key": "p.txt"},
                                          ExpiresIn=8 * 86400)
    fetch("expiry over 7 days", too_long)


@scenario("S3 API")
def conditional_requests(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    put = r.call("put", "put_object", Bucket=r.bucket, Key="c", Body=b"conditional")
    if put is None:
        return
    et = put["ETag"]
    r.call("if-match ok", "get_object", body=True, Bucket=r.bucket, Key="c", IfMatch=et)
    r.call("if-match wrong", "get_object", Bucket=r.bucket, Key="c", IfMatch='"0000"')
    r.call("if-none-match same", "get_object", Bucket=r.bucket, Key="c", IfNoneMatch=et)
    r.call("if-none-match other", "get_object", body=True, Bucket=r.bucket, Key="c", IfNoneMatch='"0000"')
    r.call("if-modified-since future", "get_object", Bucket=r.bucket, Key="c",
           IfModifiedSince="2099-01-01T00:00:00Z")
    r.call("if-unmodified-since past", "get_object", Bucket=r.bucket, Key="c",
           IfUnmodifiedSince="2000-01-01T00:00:00Z")
    r.call("head if-none-match", "head_object", Bucket=r.bucket, Key="c", IfNoneMatch=et)
    r.call("put if-none-match * on existing", "put_object", Bucket=r.bucket, Key="c", Body=b"x", IfNoneMatch="*")
    r.call("put if-none-match * on new", "put_object", Bucket=r.bucket, Key="new", Body=b"x", IfNoneMatch="*")
    r.call("put if-match right", "put_object", Bucket=r.bucket, Key="c", Body=b"y", IfMatch=et)
    r.call("put if-match stale", "put_object", Bucket=r.bucket, Key="c", Body=b"z", IfMatch=et)
    r.call("copy if-match wrong", "copy_object", Bucket=r.bucket, Key="d",
           CopySource={"Bucket": r.bucket, "Key": "c"}, CopySourceIfMatch='"0000"')


@scenario("S3 API")
def bucket_policy_anonymous(r):
    from botocore import UNSIGNED
    anon = boto3.client("s3", endpoint_url=r.c.meta.endpoint_url, region_name="us-east-1",
                        config=Config(signature_version=UNSIGNED, s3={"addressing_style": "path"},
                                      retries={"max_attempts": 1}))
    a = Recorder(anon, r.bucket)
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put", "put_object", Bucket=r.bucket, Key="pub/x", Body=b"public")
    r.call("put private", "put_object", Bucket=r.bucket, Key="priv/y", Body=b"private")
    r.call("no policy", "get_bucket_policy", Bucket=r.bucket)
    a.call("anon get before", "get_object", Bucket=r.bucket, Key="pub/x")
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:GetObject"],
         "Resource": [f"arn:aws:s3:::{r.bucket}/pub/*"]},
        {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{r.bucket}"], "Condition": {"StringLike": {"s3:prefix": ["pub/*"]}}}]}
    r.call("set policy", "put_bucket_policy", Bucket=r.bucket, Policy=json.dumps(policy))
    r.call("policy status", "get_bucket_policy_status", keep=("PolicyStatus.IsPublic",), Bucket=r.bucket)
    a.call("anon get allowed", "get_object", body=True, Bucket=r.bucket, Key="pub/x")
    a.call("anon get other prefix", "get_object", Bucket=r.bucket, Key="priv/y")
    a.call("anon put", "put_object", Bucket=r.bucket, Key="pub/z", Body=b"z")
    a.call("anon list with prefix", "list_objects_v2", keep=("Contents.Key",), Bucket=r.bucket, Prefix="pub/")
    a.call("anon list without prefix", "list_objects_v2", Bucket=r.bucket)
    r.call("invalid policy", "put_bucket_policy", Bucket=r.bucket, Policy='{"Version":"2012-10-17","Statement":[{"Effect":"Maybe"}]}')
    r.call("foreign resource", "put_bucket_policy", Bucket=r.bucket, Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                                 "Resource": "arn:aws:s3:::someone-else/*"}]}))
    r.call("delete policy", "delete_bucket_policy", Bucket=r.bucket)
    a.call("anon get after delete", "get_object", Bucket=r.bucket, Key="pub/x")
    r.obs.extend({**o, "step": "anon: " + o["step"]} for o in a.obs)


@scenario("S3 API")
def cors(r):
    import urllib.error
    import urllib.request
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("no cors", "get_bucket_cors", Bucket=r.bucket)
    r.call("set cors", "put_bucket_cors", Bucket=r.bucket, CORSConfiguration={"CORSRules": [
        {"AllowedOrigins": ["https://app.example.com"], "AllowedMethods": ["GET", "PUT"],
         "AllowedHeaders": ["*"], "ExposeHeaders": ["ETag"], "MaxAgeSeconds": 600}]})
    r.call("get cors", "get_bucket_cors", keep=("CORSRules",), Bucket=r.bucket)
    r.call("put", "put_object", Bucket=r.bucket, Key="o", Body=b"o")
    base = r.c.meta.endpoint_url

    def preflight(label, origin, method):
        req = urllib.request.Request(f"{base}/{r.bucket}/o", method="OPTIONS",
                                     headers={"Origin": origin, "Access-Control-Request-Method": method})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                h = {k.lower(): v for k, v in resp.getheaders()}
                r.obs.append({"step": label, "status": resp.status,
                              "allow-origin": h.get("access-control-allow-origin"),
                              "allow-methods": h.get("access-control-allow-methods")})
        except urllib.error.HTTPError as e:
            r.obs.append({"step": label, "status": e.code})

    preflight("preflight allowed", "https://app.example.com", "PUT")
    preflight("preflight other origin", "https://evil.example.com", "GET")
    preflight("preflight other method", "https://app.example.com", "DELETE")
    r.call("delete cors", "delete_bucket_cors", Bucket=r.bucket)
    r.call("no cors again", "get_bucket_cors", Bucket=r.bucket)


@scenario("Lifecycle / ILM")
def lifecycle_config(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("none", "get_bucket_lifecycle_configuration", Bucket=r.bucket)
    # One rule per kind first, to see which each server takes.
    rules = {
        "expiration": {"ID": "expire-logs", "Status": "Enabled", "Filter": {"Prefix": "logs/"},
                       "Expiration": {"Days": 30}},
        "noncurrent with tags": {"ID": "old-versions", "Status": "Enabled", "Filter": {"And": {
            "Prefix": "data/", "Tags": [{"Key": "tier", "Value": "cold"}]}},
            "NoncurrentVersionExpiration": {"NoncurrentDays": 7}},
        "abort uploads": {"ID": "uploads", "Status": "Enabled", "Filter": {"Prefix": "tmp/"},
                          "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 2}},
        "abort uploads, empty prefix": {"ID": "uploads2", "Status": "Enabled", "Filter": {"Prefix": ""},
                                        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 2}},
    }
    for label, rule in rules.items():
        r.call(f"set {label}", "put_bucket_lifecycle_configuration", Bucket=r.bucket,
               LifecycleConfiguration={"Rules": [rule]})
    r.call("set", "put_bucket_lifecycle_configuration", Bucket=r.bucket, LifecycleConfiguration={"Rules": [
        rules["expiration"], rules["noncurrent with tags"]]})
    r.call("get", "get_bucket_lifecycle_configuration", keep=("Rules.ID", "Rules.Status", "Rules.Expiration"),
           Bucket=r.bucket)
    r.call("expiry header", "put_object", keep=("Expiration",), Bucket=r.bucket, Key="logs/a", Body=b"a")
    r.call("invalid: no action", "put_bucket_lifecycle_configuration", Bucket=r.bucket, LifecycleConfiguration={
        "Rules": [{"ID": "x", "Status": "Enabled", "Filter": {"Prefix": ""}}]})
    r.call("invalid: days 0", "put_bucket_lifecycle_configuration", Bucket=r.bucket, LifecycleConfiguration={
        "Rules": [{"ID": "x", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 0}}]})
    r.call("invalid: duplicate ids", "put_bucket_lifecycle_configuration", Bucket=r.bucket, LifecycleConfiguration={
        "Rules": [{"ID": "d", "Status": "Enabled", "Filter": {"Prefix": "a"}, "Expiration": {"Days": 1}},
                  {"ID": "d", "Status": "Enabled", "Filter": {"Prefix": "b"}, "Expiration": {"Days": 1}}]})
    r.call("delete", "delete_bucket_lifecycle", Bucket=r.bucket)
    r.call("none again", "get_bucket_lifecycle_configuration", Bucket=r.bucket)


@scenario("Encryption")
def sse_s3(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put sse-s3", "put_object", keep=("ServerSideEncryption",), Bucket=r.bucket, Key="e", Body=b"secret",
           ServerSideEncryption="AES256")
    r.call("head", "head_object", keep=("ServerSideEncryption", "ContentLength"), Bucket=r.bucket, Key="e")
    r.call("get", "get_object", keep=("ServerSideEncryption",), body=True, Bucket=r.bucket, Key="e")
    r.call("range", "get_object", body=True, Bucket=r.bucket, Key="e", Range="bytes=2-4")
    r.call("no default", "get_bucket_encryption", Bucket=r.bucket)
    r.call("default encryption", "put_bucket_encryption", Bucket=r.bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    r.call("get default", "get_bucket_encryption",
           keep=("ServerSideEncryptionConfiguration.Rules",), Bucket=r.bucket)
    r.call("plain put is encrypted", "put_object", keep=("ServerSideEncryption",), Bucket=r.bucket, Key="d",
           Body=b"d")
    r.call("copy keeps encryption", "copy_object", keep=("ServerSideEncryption",), Bucket=r.bucket, Key="d2",
           CopySource={"Bucket": r.bucket, "Key": "d"})
    r.call("head copy", "head_object", keep=("ServerSideEncryption",), Bucket=r.bucket, Key="d2")
    r.call("bad algorithm", "put_object", Bucket=r.bucket, Key="bad", Body=b"x", ServerSideEncryption="AES512")
    r.call("delete default", "delete_bucket_encryption", Bucket=r.bucket)


@scenario("Encryption")
def sse_c(r):
    key, other = "k" * 32, "o" * 32  # botocore adds the base64 and MD5 headers
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put sse-c", "put_object", keep=("SSECustomerAlgorithm",), Bucket=r.bucket, Key="c", Body=b"customer",
           SSECustomerAlgorithm="AES256", SSECustomerKey=key)
    r.call("get with key", "get_object", body=True, Bucket=r.bucket, Key="c", SSECustomerAlgorithm="AES256",
           SSECustomerKey=key)
    r.call("get without key", "get_object", Bucket=r.bucket, Key="c")
    r.call("get with wrong key", "get_object", Bucket=r.bucket, Key="c", SSECustomerAlgorithm="AES256",
           SSECustomerKey=other)
    r.call("head without key", "head_object", Bucket=r.bucket, Key="c")


@scenario("S3 API")
def s3_select(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put csv", "put_object", Bucket=r.bucket, Key="t.csv",
           Body=b"name,age,city\nAnn,41,Oslo\nBob,17,Rome\nCy,29,Oslo\n")
    r.call("put json", "put_object", Bucket=r.bucket, Key="t.json",
           Body=b'{"n":1,"tags":["a"]}\n{"n":2,"tags":[]}\n{"n":3}\n')

    def select(label, key, expr, inp, out):
        try:
            resp = r.c.select_object_content(Bucket=r.bucket, Key=key, Expression=expr, ExpressionType="SQL",
                                             InputSerialization=inp, OutputSerialization=out)
            records = b""
            for ev in resp["Payload"]:
                if "Records" in ev:
                    records += ev["Records"]["Payload"]
            r.obs.append({"step": label, "status": 200, "records": records.decode(errors="replace")})
        except ClientError as e:
            r.obs.append({"step": label, "status": e.response["ResponseMetadata"]["HTTPStatusCode"],
                          "error": e.response.get("Error", {}).get("Code")})

    csv_in = {"CSV": {"FileHeaderInfo": "USE"}}
    select("csv where", "t.csv", "SELECT s.name FROM S3Object s WHERE CAST(s.age AS INT) > 20", csv_in, {"CSV": {}})
    select("csv count", "t.csv", "SELECT COUNT(*) FROM S3Object s WHERE s.city = 'Oslo'", csv_in, {"CSV": {}})
    select("csv to json", "t.csv", "SELECT s.name, s.city FROM S3Object s LIMIT 2", csv_in, {"JSON": {}})
    select("json sum", "t.json", "SELECT SUM(s.n) FROM S3Object s", {"JSON": {"Type": "LINES"}}, {"JSON": {}})
    select("json missing field", "t.json", "SELECT s.n FROM S3Object s WHERE s.tags IS MISSING",
           {"JSON": {"Type": "LINES"}}, {"JSON": {}})
    select("syntax error", "t.csv", "SELEC name FROM S3Object", csv_in, {"CSV": {}})
    select("missing key", "nope.csv", "SELECT * FROM S3Object", csv_in, {"CSV": {}})


@scenario("S3 API")
def checksums(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put crc32", "put_object", keep=("ChecksumCRC32",), Bucket=r.bucket, Key="c", Body=b"checksum me",
           ChecksumAlgorithm="CRC32")
    r.call("put sha256", "put_object", keep=("ChecksumSHA256",), Bucket=r.bucket, Key="s", Body=b"checksum me",
           ChecksumAlgorithm="SHA256")
    r.call("head with mode", "head_object", keep=("ChecksumCRC32",), Bucket=r.bucket, Key="c",
           ChecksumMode="ENABLED")
    r.call("wrong crc32", "put_object", Bucket=r.bucket, Key="w", Body=b"checksum me", ChecksumCRC32="AAAAAA==")
    r.call("wrong md5", "put_object", Bucket=r.bucket, Key="m", Body=b"x", ContentMD5="1B2M2Y8AsgTpgAmY7PhCfg==")


@scenario("S3 API")
def delete_objects_batch(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    for k in ["a", "b", "c"]:
        r.call(f"put {k}", "put_object", Bucket=r.bucket, Key=k, Body=k.encode())
    r.call("delete three and a missing one", "delete_objects", keep=("Deleted.Key", "Errors"), Bucket=r.bucket,
           Delete={"Objects": [{"Key": "a"}, {"Key": "b"}, {"Key": "missing"}]})
    r.call("quiet", "delete_objects", keep=("Deleted", "Errors"), Bucket=r.bucket,
           Delete={"Objects": [{"Key": "c"}], "Quiet": True})
    r.call("left", "list_objects_v2", keep=("KeyCount",), Bucket=r.bucket)
    r.call("empty list", "delete_objects", Bucket=r.bucket, Delete={"Objects": []})


@scenario("S3 API")
def bucket_tagging_and_listing_v1(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("no tags", "get_bucket_tagging", Bucket=r.bucket)
    r.call("set tags", "put_bucket_tagging", Bucket=r.bucket,
           Tagging={"TagSet": [{"Key": "team", "Value": "storage"}, {"Key": "env", "Value": "prod"}]})
    r.call("get tags", "get_bucket_tagging", keep=("TagSet",), Bucket=r.bucket)
    r.call("duplicate tag keys", "put_bucket_tagging", Bucket=r.bucket,
           Tagging={"TagSet": [{"Key": "a", "Value": "1"}, {"Key": "a", "Value": "2"}]})
    r.call("delete tags", "delete_bucket_tagging", Bucket=r.bucket)
    for k in ["x/1", "x/2", "y", "z z", "é"]:
        r.call(f"put {k}", "put_object", Bucket=r.bucket, Key=k, Body=b"1")
    r.call("v1 list", "list_objects", keep=("Contents.Key", "IsTruncated"), Bucket=r.bucket)
    r.call("v1 delimiter", "list_objects", keep=("Contents.Key", "CommonPrefixes.Prefix"), Bucket=r.bucket,
           Delimiter="/")
    r.call("v1 marker", "list_objects", keep=("Contents.Key",), Bucket=r.bucket, Marker="x/2")
    r.call("v1 max-keys", "list_objects", keep=("Contents.Key", "IsTruncated", "NextMarker"), Bucket=r.bucket,
           MaxKeys=2, Delimiter="/")
    r.call("v2 url encoding", "list_objects_v2", keep=("Contents.Key",), Bucket=r.bucket, EncodingType="url")
    r.call("location", "get_bucket_location", keep=("LocationConstraint",), Bucket=r.bucket)


@scenario("S3 API")
def object_metadata_and_copy(r):
    r.call("create", "create_bucket", Bucket=r.bucket)
    r.call("put with headers", "put_object", Bucket=r.bucket, Key="m", Body=b"meta",
           ContentType="application/json", CacheControl="max-age=60", ContentDisposition="inline",
           ContentEncoding="identity", ContentLanguage="en", Expires="2099-01-01T00:00:00Z",
           Metadata={"Mixed-Case": "Value", "empty": ""})
    r.call("head", "head_object", keep=("ContentType", "CacheControl", "ContentDisposition", "ContentEncoding",
                                        "ContentLanguage", "Metadata"), Bucket=r.bucket, Key="m")
    r.call("response overrides", "get_object", keep=("ContentType", "ContentDisposition"), Bucket=r.bucket,
           Key="m", ResponseContentType="text/plain", ResponseContentDisposition="attachment")
    r.call("copy keeps metadata", "copy_object", Bucket=r.bucket, Key="m2", CopySource={"Bucket": r.bucket, "Key": "m"})
    r.call("head copy", "head_object", keep=("ContentType", "Metadata"), Bucket=r.bucket, Key="m2")
    r.call("copy replaces metadata", "copy_object", Bucket=r.bucket, Key="m3",
           CopySource={"Bucket": r.bucket, "Key": "m"}, MetadataDirective="REPLACE",
           ContentType="text/csv", Metadata={"new": "1"})
    r.call("head replaced", "head_object", keep=("ContentType", "Metadata"), Bucket=r.bucket, Key="m3")
    r.call("copy onto itself without change", "copy_object", Bucket=r.bucket, Key="m",
           CopySource={"Bucket": r.bucket, "Key": "m"})
    r.call("copy onto itself replacing", "copy_object", Bucket=r.bucket, Key="m",
           CopySource={"Bucket": r.bucket, "Key": "m"}, MetadataDirective="REPLACE", Metadata={"v": "2"})
    r.call("key with odd characters", "put_object", Bucket=r.bucket, Key="a b/c+d/ü?x=1#y", Body=b"o")
    r.call("get odd key", "get_object", body=True, Bucket=r.bucket, Key="a b/c+d/ü?x=1#y")
    r.call("key too long", "put_object", Bucket=r.bucket, Key="k" * 1025, Body=b"x")


@scenario("Identity")
def sts_assume_role(r):
    import urllib.parse
    import urllib.request
    import urllib.error
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    creds = r.c._request_signer._credentials
    body = urllib.parse.urlencode({"Action": "AssumeRole", "Version": "2011-06-15", "DurationSeconds": "900"})
    req = AWSRequest(method="POST", url=r.c.meta.endpoint_url + "/", data=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    SigV4Auth(creds, "sts", "us-east-1").add_auth(req)
    try:
        with urllib.request.urlopen(urllib.request.Request(req.url, data=body.encode(), method="POST",
                                                           headers=dict(req.headers)), timeout=10) as resp:
            text = resp.read().decode()
            r.obs.append({"step": "assume role as root", "status": resp.status,
                          "has_credentials": "<AccessKeyId>" in text and "<SessionToken>" in text})
            ak = text.split("<AccessKeyId>", 1)[1].split("</AccessKeyId>", 1)[0]
            sk = text.split("<SecretAccessKey>", 1)[1].split("</SecretAccessKey>", 1)[0]
            tok = text.split("<SessionToken>", 1)[1].split("</SessionToken>", 1)[0]
    except (urllib.error.HTTPError, IndexError) as e:
        r.obs.append({"step": "assume role as root", "status": getattr(e, "code", 0)})
        return
    temp = boto3.client("s3", endpoint_url=r.c.meta.endpoint_url, aws_access_key_id=ak, aws_secret_access_key=sk,
                        aws_session_token=tok, region_name="us-east-1",
                        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))
    t = Recorder(temp, r.bucket)
    t.call("temp creates bucket", "create_bucket", Bucket=r.bucket)
    t.call("temp puts", "put_object", Bucket=r.bucket, Key="k", Body=b"k")
    no_token = boto3.client("s3", endpoint_url=r.c.meta.endpoint_url, aws_access_key_id=ak,
                            aws_secret_access_key=sk, region_name="us-east-1",
                            config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))
    n = Recorder(no_token, r.bucket)
    n.call("without the token", "get_object", Bucket=r.bucket, Key="k")
    r.obs.extend(t.obs + n.obs)


# --- init scripts (docs/architecture-and-mvp.md §10.3, item 2) ----------------
# What the `minio/mc` init containers of compose files run, with `mc` on the
# reference and `fsc` (the same words) on the target. Compared: whether each
# command succeeds, and what clients then see. Random rule IDs and output text
# are not compared.

CLI_SCENARIOS = set()


def cli_scenario(area):
    def deco(fn):
        CLI_SCENARIOS.add(fn.__name__)
        return scenario(area)(fn)
    return deco


@cli_scenario("Init scripts")
def init_script(r):
    import os
    import subprocess
    import tempfile
    ak, sk = r.keys.split(":", 1)
    url = r.c.meta.endpoint_url
    b = r.bucket
    other = b[:58] + "-othr"
    tag = hashlib.sha256(b.encode()).hexdigest()[:8]
    user, secret = f"app{tag}", f"appsecret{tag}"
    svc, svc_secret = f"svc{tag}app", f"svcsecret{tag}xyz"
    group, pol = f"grp{tag}", f"pol{tag}"
    tmp = tempfile.mkdtemp()
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": [f"arn:aws:s3:::{b}/*"]},
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": [f"arn:aws:s3:::{b}"]}]}
    open(os.path.join(tmp, "policy.json"), "w").write(json.dumps(policy))
    open(os.path.join(tmp, "hello.txt"), "w").write("hello\n")

    def cmd(label, *args):
        argv = [r.cli, "--config-dir", os.path.join(tmp, "cfg"), *args]
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        r.obs.append({"step": f"$ {label}", "exit": 0 if p.returncode == 0 else "error"})

    cmd("alias set", "alias", "set", "p", url, ak, sk)
    cmd("mb", "mb", f"p/{b}")
    cmd("mb -p again", "mb", "-p", f"p/{b}")
    cmd("mb existing", "mb", f"p/{b}")
    cmd("mb other", "mb", "--ignore-existing", f"p/{other}")
    cmd("anonymous set download prefix", "anonymous", "set", "download", f"p/{b}/pub")
    cmd("version enable", "version", "enable", f"p/{b}")
    cmd("ilm rule add", "ilm", "rule", "add", "--expire-days", "7", "--prefix", "tmp/", f"p/{b}")
    cmd("ilm rule add again", "ilm", "rule", "add", "--expire-days", "30", f"p/{b}")
    cmd("admin user add", "admin", "user", "add", "p", user, secret)
    cmd("admin policy create", "admin", "policy", "create", "p", pol, os.path.join(tmp, "policy.json"))
    cmd("admin policy attach user", "admin", "policy", "attach", "p", pol, "--user", user)
    cmd("admin group add", "admin", "group", "add", "p", group, user)
    cmd("admin policy attach group", "admin", "policy", "attach", "p", "readonly", "--group", group)
    cmd("admin user svcacct add", "admin", "user", "svcacct", "add",
        "--access-key", svc, "--secret-key", svc_secret, "p", user)
    cmd("cp", "cp", os.path.join(tmp, "hello.txt"), f"p/{b}/pub/hello.txt")
    cmd("cp private", "cp", os.path.join(tmp, "hello.txt"), f"p/{b}/priv/hello.txt")
    cmd("alias set with bad keys", "alias", "set", "bad", url, "nobody", "nobody-secret")

    def as_keys(k, s_):
        return boto3.client("s3", endpoint_url=url, aws_access_key_id=k, aws_secret_access_key=s_,
                            region_name="us-east-1",
                            config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))
    from botocore import UNSIGNED
    anon = Recorder(boto3.client("s3", endpoint_url=url, region_name="us-east-1",
                                 config=Config(signature_version=UNSIGNED, s3={"addressing_style": "path"},
                                               retries={"max_attempts": 1})), b)
    anon.call("anon get pub", "get_object", body=True, Bucket=b, Key="pub/hello.txt")
    anon.call("anon get priv", "get_object", Bucket=b, Key="priv/hello.txt")
    anon.call("anon list pub", "list_objects_v2", keep=("Contents.Key",), Bucket=b, Prefix="pub/")
    anon.call("anon put", "put_object", Bucket=b, Key="pub/x", Body=b"x")
    u = Recorder(as_keys(user, secret), b)
    u.call("user put", "put_object", Bucket=b, Key="u", Body=b"u")
    u.call("user get", "get_object", body=True, Bucket=b, Key="priv/hello.txt")
    u.call("user put other bucket", "put_object", Bucket=other, Key="u", Body=b"u")
    u.call("user create bucket", "create_bucket", Bucket=b[:58] + "-new1")
    v = Recorder(as_keys(svc, svc_secret), b)
    v.call("svcacct put", "put_object", Bucket=b, Key="s", Body=b"s")
    v.call("svcacct put other bucket", "put_object", Bucket=other, Key="s", Body=b"s")
    r.call("versioning", "get_bucket_versioning", keep=("Status",), Bucket=b)
    lc = r.call("lifecycle", "get_bucket_lifecycle_configuration", Bucket=b)
    if lc:
        rules = sorted((x.get("Filter", {}).get("Prefix", x.get("Prefix", "")),
                        x.get("Expiration", {}).get("Days"), x.get("Status")) for x in lc["Rules"])
        r.obs.append({"step": "lifecycle rules", "rules": rules})
    r.obs.extend({**o, "step": "anon: " + o["step"]} for o in anon.obs)
    r.obs.extend({**o, "step": "user: " + o["step"]} for o in u.obs)
    r.obs.extend({**o, "step": "svcacct: " + o["step"]} for o in v.obs)
    cleanup(r.c, other)
    cleanup(r.c, b[:58] + "-new1")


# --- runner ------------------------------------------------------------------

def client(endpoint, keys):
    ak, sk = keys.split(":", 1)
    return boto3.client("s3", endpoint_url=endpoint, aws_access_key_id=ak, aws_secret_access_key=sk,
                        region_name="us-east-1",
                        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1},
                                      connect_timeout=5, read_timeout=30))


def cleanup(c, bucket):
    try:
        for page in c.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                c.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        for up in c.list_multipart_uploads(Bucket=bucket).get("Uploads", []):
            c.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        c.delete_bucket(Bucket=bucket)
    except Exception:  # best effort
        pass


def run(c, name, fn, run_id, side, cli=None, keys=None):
    # Each side its own names: a compliance-locked object outlives the run.
    r = Recorder(c, f"parity-{name.replace('_', '-')}-{run_id}{side}"[:63], cli, keys)
    try:
        fn(r)
    except EndpointConnectionError as e:
        r.obs.append({"step": "connect", "error": f"EndpointConnectionError: {e}"})
    except Exception as e:  # a scenario bug or an unparseable answer: recorded, not fatal
        r.obs.append({"step": "exception", "error": f"{type(e).__name__}: {str(e)[:200]}"})
    finally:
        cleanup(c, r.bucket)
    return r.obs


# Steps where Flashscribe deliberately answers differently from MinIO, and
# why. Each follows AWS S3 (and, where noted, the s3-tests gate in CI).
# `"*"` covers every step of the scenario. These still show in the report.
DELIBERATE = {
    "bucket_lifecycle": {
        "create again": "re-creating a bucket one owns, unchanged, succeeds in AWS's us-east-1 (s3-tests expects 200); MinIO answers 409 BucketAlreadyOwnedByYou. `fsc mb` still reports the bucket as existing, as `mc mb` does (init_script scenario)",
    },
    "object_lock_retention": {
        "delete version refused": "AWS and s3-tests answer 403 AccessDenied for a version under retention; MinIO 400 InvalidRequest",
        "compliance cannot be bypassed": "AWS and s3-tests answer 403 AccessDenied when a compliance-mode version is deleted with the bypass header; MinIO 400 InvalidRequest",
    },
    "lifecycle_config": {
        "set abort uploads": "Flashscribe supports AbortIncompleteMultipartUpload rules as AWS does; this MinIO release rejects them with InvalidArgument",
        "set abort uploads, empty prefix": "Flashscribe supports AbortIncompleteMultipartUpload rules as AWS does; this MinIO release rejects them with InvalidArgument",
    },
    "bucket_tagging_and_listing_v1": {
        "v1 max-keys": "MinIO appends an internal cache tag to NextMarker; Flashscribe returns the plain key, as AWS does",
        "v2 url encoding": "with encoding-type=url AWS and s3-tests encode a space as %20; MinIO uses +",
    },
    "legal_hold": {
        "delete held version": "AWS and s3-tests answer 403 AccessDenied for a version under legal hold; MinIO 400 InvalidRequest",
    },
    "versioning_suspend_and_markers": {
        "delete while suspended": "AWS returns x-amz-delete-marker: true and version id null for the marker it creates; MinIO returns neither",
    },
    "presigned_urls": {
        "expiry over 7 days": "s3-tests expects 403 for X-Amz-Expires over 604800; MinIO 400 AuthorizationQueryParametersError",
    },
    "bucket_policy_anonymous": {
        "policy status": "a policy granting anonymous reads makes the bucket public by AWS's rules; MinIO always reports not public",
    },
    "cors": {
        "*": "Flashscribe implements the bucket CORS API (PUT/GET/DELETE ?cors and preflight rules); this MinIO release answers 501 NotImplemented",
    },
    "checksums": {
        "wrong crc32": "AWS and s3-tests answer BadDigest for a wrong x-amz-checksum-*; MinIO XAmzContentChecksumMismatch",
    },
    "sse_s3": {
        "copy keeps encryption": "a copy into a bucket with default encryption is encrypted, and AWS says so in the response; MinIO omits the header",
    },
}


def deliberate(scenario, step):
    d = DELIBERATE.get(scenario, {})
    return d.get(step) or d.get("*")


def diff(ref, tgt, scenario=""):
    """Differences, and those that are deliberate (see DELIBERATE)."""
    out, known = [], []
    for i in range(max(len(ref), len(tgt))):
        a = ref[i] if i < len(ref) else None
        b = tgt[i] if i < len(tgt) else None
        if a != b:
            step = (a or b or {}).get("step", "?")
            why = deliberate(scenario, step)
            (known if why else out).append({"ref": a, "target": b, "step": step, "reason": why})
    return out, known


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ref", required=True, help="reference endpoint (MinIO)")
    ap.add_argument("--target", required=True, help="endpoint under test (Flashscribe)")
    ap.add_argument("--ref-keys", default="minioadmin:minioadmin")
    ap.add_argument("--target-keys", default="minioadmin:minioadmin")
    ap.add_argument("--ref-cli", help="the reference's command-line client (mc), for the init-script scenarios")
    ap.add_argument("--target-cli", help="the target's command-line client (fsc)")
    ap.add_argument("--only", action="append", help="run only these scenarios")
    ap.add_argument("--markdown")
    ap.add_argument("--json")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any scenario differs")
    args = ap.parse_args()

    ref_c, tgt_c = client(args.ref, args.ref_keys), client(args.target, args.target_keys)
    run_id = uuid.uuid4().hex[:8]
    results = []
    for name, (area, fn) in SCENARIOS.items():
        if args.only and name not in args.only:
            continue
        if name in CLI_SCENARIOS and not (args.ref_cli and args.target_cli):
            print(f"skipped {name}: needs --ref-cli and --target-cli", file=sys.stderr)
            continue
        ref = run(ref_c, name, fn, run_id, "r", args.ref_cli, args.ref_keys)
        tgt = run(tgt_c, name, fn, run_id, "t", args.target_cli, args.target_keys)
        d, known = diff(ref, tgt, name)
        results.append({"scenario": name, "area": area, "match": not d, "steps": len(ref), "diffs": d,
                        "deliberate": known})

    matched = sum(r["match"] for r in results)
    lines = ["## Behavioural parity vs reference", "",
             f"**{matched}/{len(results)}** scenarios match the reference.", "",
             "| Area | Scenario | Result | First difference |", "|---|---|---|---|"]
    for r in results:
        first = ""
        if r["diffs"]:
            d0 = r["diffs"][0]
            step = (d0["ref"] or d0["target"] or {}).get("step", "?")
            first = f"`{step}`: ref `{json.dumps(d0['ref'])}` vs target `{json.dumps(d0['target'])}`"
            first = first.replace("|", "/")[:300]
        result = "match" if r["match"] else "DIFF"
        if r["deliberate"]:
            result += f" ({len(r['deliberate'])} deliberate)"
        lines.append(f"| {r['area']} | `{r['scenario']}` | {result} | {first} |")
    known = [(r["scenario"], k) for r in results for k in r["deliberate"]]
    if known:
        lines += ["", "### Deliberate differences", "", "| Scenario | Step | Why |", "|---|---|---|"]
        lines += [f"| `{s}` | `{k['step']}` | {k['reason']} |" for s, k in known]
    unexplained = [(r["scenario"], d) for r in results for d in r["diffs"]]
    if unexplained:
        lines += ["", "### Every difference", ""]
        lines += [f"- `{s}` `{d['step']}`: ref `{json.dumps(d['ref'])}` vs target `{json.dumps(d['target'])}`"
                  for s, d in unexplained]
    report = "\n".join(lines) + "\n"
    print(report)
    if args.markdown:
        open(args.markdown, "w").write(report)
    if args.json:
        json.dump(results, open(args.json, "w"), indent=2)
    import os
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(report)
    return 1 if args.strict and matched != len(results) else 0


if __name__ == "__main__":
    sys.exit(main())
