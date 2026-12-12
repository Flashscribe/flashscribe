#!/usr/bin/env bash
# S3 Vectors API end to end against a running server, with boto3's own
# s3vectors client (SigV4, REST-JSON):
#   - vector buckets and indexes: create, get (by name and ARN), list with
#     pagination, conflicts, delete rules;
#   - put, get, list (pages and segments), delete vectors; overwrites;
#   - QueryVectors: exact top-k against brute force (cosine and Euclidean),
#     metadata filters, non-filterable keys, deleted and overwritten
#     vectors never returned;
#   - permissions: a user allowed only QueryVectors on one index;
#     a bucket policy granting another; metadata needs GetVectors;
#   - tags; validation errors come back as boto3 exceptions.
#
#   pip install 'boto3>=1.39.9'; tests/vectors/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
# Keep packages pip installed for the user (HOME changes below).
export PYTHONUSERBASE="${PYTHONUSERBASE:-$(python3 -m site --user-base)}"
export HOME="$W/home"
mkdir -p "$HOME"
cleanup() { for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
PIDS=""
EP=http://127.0.0.1:9460
fail() { echo "FAIL: $*"; echo "--- server log"; tail -30 "$W/server.log" || true; exit 1; }
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; fail "no answer from $1"; }

FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
  "$B/flashscribe" server --address 127.0.0.1:9460 "$W/d{1...4}" > "$W/server.log" 2>&1 &
PIDS="$PIDS $!"
wait_http $EP/health/ready
F="$B/fsc"
$F alias set s $EP admin adminsecret123 >/dev/null
$F admin user add s qonly qonlysecret123 >/dev/null
cat > "$W/q.json" <<'P'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3vectors:QueryVectors"],
 "Resource":["arn:aws:s3vectors:us-east-1:000000000000:bucket/vb1/index/docs"]}]}
P
$F admin policy create s vq "$W/q.json" >/dev/null
$F admin policy attach s vq --user qonly >/dev/null
$F admin user add s other othersecret123 >/dev/null

python3 - "$EP" <<'PY' || fail "s3vectors checks"
import sys, math, random, json
import boto3, botocore
ep = sys.argv[1]
def client(ak, sk):
    return boto3.client("s3vectors", endpoint_url=ep, region_name="us-east-1",
                        aws_access_key_id=ak, aws_secret_access_key=sk)
v = client("admin", "adminsecret123")
def code(f):
    try:
        f()
    except botocore.exceptions.ClientError as e:
        return e.response["Error"]["Code"]
    return None

# --- buckets ----------------------------------------------------------------------
arn = v.create_vector_bucket(vectorBucketName="vb1")["vectorBucketArn"]
assert arn == "arn:aws:s3vectors:us-east-1:000000000000:bucket/vb1", arn
assert code(lambda: v.create_vector_bucket(vectorBucketName="vb1")) == "ConflictException"
assert code(lambda: v.create_vector_bucket(vectorBucketName="Bad_Name")) == "ValidationException"
for n in ["vb2", "vb3", "zz1"]:
    v.create_vector_bucket(vectorBucketName=n)
b = v.get_vector_bucket(vectorBucketArn=arn)["vectorBucket"]
assert b["vectorBucketName"] == "vb1" and b["encryptionConfiguration"]["sseType"] == "AES256", b
names, tok = [], None
while True:
    kw = {"maxResults": 2, "prefix": "vb"}
    if tok: kw["nextToken"] = tok
    r = v.list_vector_buckets(**kw)
    names += [x["vectorBucketName"] for x in r["vectorBuckets"]]
    tok = r.get("nextToken")
    if not tok: break
assert names == ["vb1", "vb2", "vb3"], names
assert code(lambda: v.get_vector_bucket(vectorBucketName="nope")) == "NotFoundException"
print("buckets: ok")

# --- indexes -----------------------------------------------------------------------
D = 24
iarn = v.create_index(vectorBucketName="vb1", indexName="docs", dataType="float32", dimension=D,
                      distanceMetric="cosine",
                      metadataConfiguration={"nonFilterableMetadataKeys": ["body"]})["indexArn"]
assert iarn.endswith(":bucket/vb1/index/docs"), iarn
v.create_index(vectorBucketName="vb1", indexName="geo", dataType="float32", dimension=3,
               distanceMetric="euclidean")
assert code(lambda: v.create_index(vectorBucketName="vb1", indexName="docs", dataType="float32",
                                   dimension=D, distanceMetric="cosine")) == "ConflictException"
assert code(lambda: v.create_index(vectorBucketName="vb1", indexName="xx1", dataType="float32",
                                   dimension=5000, distanceMetric="cosine")) == "ValidationException"
ix = v.get_index(indexArn=iarn)["index"]
assert ix["dimension"] == D and ix["distanceMetric"] == "cosine", ix
assert ix["metadataConfiguration"]["nonFilterableMetadataKeys"] == ["body"], ix
assert [i["indexName"] for i in v.list_indexes(vectorBucketName="vb1")["indexes"]] == ["docs", "geo"]
assert code(lambda: v.delete_vector_bucket(vectorBucketName="vb1")) == "ConflictException"
print("indexes: ok")

# --- vectors -----------------------------------------------------------------------
rng = random.Random(7)
def rv(): return [rng.uniform(-1, 1) for _ in range(D)]
data = {}
genres = ["drama", "comedy", "horror"]
for start in range(0, 1200, 500):
    batch = []
    for n in range(start, min(start + 500, 1200)):
        k = f"doc-{n:04d}"
        vec = rv()
        meta = {"genre": genres[n % 3], "year": 1990 + n % 30, "body": "x" * 50}
        data[k] = (vec, meta)
        batch.append({"key": k, "data": {"float32": vec}, "metadata": meta})
    v.put_vectors(vectorBucketName="vb1", indexName="docs", vectors=batch)
g = v.get_vectors(indexArn=iarn, keys=["doc-0005", "missing"], returnData=True, returnMetadata=True)["vectors"]
assert len(g) == 1 and g[0]["key"] == "doc-0005", g
assert all(abs(a - b) < 1e-6 for a, b in zip(g[0]["data"]["float32"], data["doc-0005"][0]))
assert g[0]["metadata"]["genre"] == "horror", g
# list: pages, then segments partition the keys
seen, tok = [], None
while True:
    kw = {"indexArn": iarn, "maxResults": 300}
    if tok: kw["nextToken"] = tok
    r = v.list_vectors(**kw)
    seen += [x["key"] for x in r["vectors"]]
    tok = r.get("nextToken")
    if not tok: break
assert seen == sorted(data), (len(seen), seen[:3])
segs = []
for i in range(4):
    tok, part = None, []
    while True:
        kw = {"indexArn": iarn, "segmentCount": 4, "segmentIndex": i, "maxResults": 1000}
        if tok: kw["nextToken"] = tok
        r = v.list_vectors(**kw)
        part += [x["key"] for x in r["vectors"]]
        tok = r.get("nextToken")
        if not tok: break
    segs.append(set(part))
assert set().union(*segs) == set(data) and sum(map(len, segs)) == len(data)
print("put, get, list: ok")

# --- queries ------------------------------------------------------------------------
def cos(a, b):
    na = math.sqrt(sum(x * x for x in a)); nb = math.sqrt(sum(x * x for x in b))
    return 1 - sum(x * y for x, y in zip(a, b)) / (na * nb)
def brute(q, k, pred=lambda m: True):
    c = sorted((cos(q, vec), key) for key, (vec, m) in data.items() if pred(m))
    return [key for _, key in c[:k]]
total = 0
for _ in range(20):
    q = rv()
    r = v.query_vectors(indexArn=iarn, queryVector={"float32": q}, topK=10, returnDistance=True)
    got = [x["key"] for x in r["vectors"]]
    total += len(set(got) & set(brute(q, 10)))
    assert r["distanceMetric"] == "cosine"
    d = [x["distance"] for x in r["vectors"]]
    assert d == sorted(d), d
assert total / 200 >= 0.9, f"recall {total/200}"
q = rv()
f = {"$and": [{"genre": "drama"}, {"year": {"$gte": 2005}}]}
r = v.query_vectors(indexArn=iarn, queryVector={"float32": q}, topK=5, filter=f, returnMetadata=True)
got = [x["key"] for x in r["vectors"]]
want = brute(q, 5, lambda m: m["genre"] == "drama" and m["year"] >= 2005)
assert got == want, (got, want)
assert all(x["metadata"]["genre"] == "drama" for x in r["vectors"])
# a non-filterable key cannot be filtered on
r = v.query_vectors(indexArn=iarn, queryVector={"float32": q}, topK=5, filter={"body": "x" * 50})
assert r["vectors"] == [], r
# deleted and overwritten vectors never come back
top = got[0]
v.delete_vectors(indexArn=iarn, keys=[top])
del data[top]
r = v.query_vectors(indexArn=iarn, queryVector={"float32": q}, topK=5, filter=f)
assert top not in [x["key"] for x in r["vectors"]], r
over = brute(q, 1)[0]
far = [-x for x in q]
v.put_vectors(indexArn=iarn, vectors=[{"key": over, "data": {"float32": far}, "metadata": {"genre": "x"}}])
data[over] = (far, {"genre": "x"})
r = v.query_vectors(indexArn=iarn, queryVector={"float32": q}, topK=3)
assert over not in [x["key"] for x in r["vectors"]], r
assert [x["key"] for x in r["vectors"]] == brute(q, 3)
# Euclidean
v.put_vectors(vectorBucketName="vb1", indexName="geo", vectors=[
    {"key": "a", "data": {"float32": [0, 0, 0]}}, {"key": "b", "data": {"float32": [3, 4, 0]}},
    {"key": "c", "data": {"float32": [1, 1, 1]}}])
r = v.query_vectors(vectorBucketName="vb1", indexName="geo", queryVector={"float32": [0, 0, 0]},
                    topK=3, returnDistance=True)
assert [x["key"] for x in r["vectors"]] == ["a", "c", "b"], r
assert abs(r["vectors"][2]["distance"] - 5) < 1e-4, r
assert code(lambda: v.query_vectors(indexArn=iarn, queryVector={"float32": [1, 2]}, topK=3)) == "ValidationException"
assert code(lambda: v.put_vectors(indexArn=iarn, vectors=[{"key": "z", "data": {"float32": [0.0] * D}}])) == "ValidationException"
print("queries: ok")

# --- permissions ------------------------------------------------------------------
qo = client("qonly", "qonlysecret123")
r = qo.query_vectors(indexArn=iarn, queryVector={"float32": q}, topK=2)
assert len(r["vectors"]) == 2
assert code(lambda: qo.query_vectors(indexArn=iarn, queryVector={"float32": q}, topK=2, returnMetadata=True)) == "AccessDeniedException"
assert code(lambda: qo.get_vectors(indexArn=iarn, keys=["doc-0001"])) == "AccessDeniedException"
assert code(lambda: qo.put_vectors(indexArn=iarn, vectors=[{"key": "k", "data": {"float32": q}}])) == "AccessDeniedException"
assert code(lambda: qo.query_vectors(vectorBucketName="vb1", indexName="geo", queryVector={"float32": [0, 0, 0]}, topK=1)) == "AccessDeniedException"
ot = client("other", "othersecret123")
assert code(lambda: ot.list_indexes(vectorBucketName="vb1")) == "AccessDeniedException"
pol = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["other"]},
       "Action": ["s3vectors:ListIndexes", "s3vectors:GetIndex"], "Resource": [arn, arn + "/index/*"]}]}
v.put_vector_bucket_policy(vectorBucketName="vb1", policy=json.dumps(pol))
assert json.loads(v.get_vector_bucket_policy(vectorBucketName="vb1")["policy"]) == pol
assert len(ot.list_indexes(vectorBucketName="vb1")["indexes"]) == 2
assert ot.get_index(indexArn=iarn)["index"]["indexName"] == "docs"
v.delete_vector_bucket_policy(vectorBucketName="vb1")
assert code(lambda: ot.list_indexes(vectorBucketName="vb1")) == "AccessDeniedException"
print("permissions: ok")

# --- tags, deletes -----------------------------------------------------------------
v.tag_resource(resourceArn=iarn, tags={"team": "search", "env": "test"})
assert v.list_tags_for_resource(resourceArn=iarn)["tags"] == {"team": "search", "env": "test"}
v.untag_resource(resourceArn=iarn, tagKeys=["env"])
assert v.list_tags_for_resource(resourceArn=iarn)["tags"] == {"team": "search"}
v.delete_index(vectorBucketName="vb1", indexName="geo")
v.create_index(vectorBucketName="vb1", indexName="geo", dataType="float32", dimension=3, distanceMetric="euclidean")
assert v.list_vectors(vectorBucketName="vb1", indexName="geo")["vectors"] == []
v.delete_index(indexArn=iarn)
v.delete_index(vectorBucketName="vb1", indexName="geo")
v.delete_vector_bucket(vectorBucketName="vb1")
assert code(lambda: v.get_vector_bucket(vectorBucketName="vb1")) == "NotFoundException"
print("tags and deletes: ok")
PY
echo "vectors: ok"
