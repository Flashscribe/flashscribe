#!/usr/bin/env bash
# Object Lambda (M8): a GET with lambdaArn is answered by the webhook, which
# reads the original through the presigned inputS3Url. Checks the transform
# (latest and a given version, by a signed and by a presigned request),
# the event, the route/token check, forwarded errors, and that only callers
# who may read the object reach the webhook.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
cleanup() { for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
PIDS=""
fail() { echo "FAIL: $*"; tail -20 "$W/server.log"; exit 1; }
LP=9572
python3 "$ROOT/tests/lambda/standin.py" $LP "$W/events.log" & PIDS="$PIDS $!"

URL=http://127.0.0.1:9570
FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
  MINIO_LAMBDA_WEBHOOK_ENABLE_swap=on MINIO_LAMBDA_WEBHOOK_ENDPOINT_swap=http://127.0.0.1:$LP/swap \
  MINIO_LAMBDA_WEBHOOK_AUTH_TOKEN_swap=sekrit \
  FLASHSCRIBE_LAMBDA_WEBHOOK_ENABLE_bad=on FLASHSCRIBE_LAMBDA_WEBHOOK_ENDPOINT_bad=http://127.0.0.1:$LP/bad \
  FLASHSCRIBE_LAMBDA_WEBHOOK_ENABLE_err=on FLASHSCRIBE_LAMBDA_WEBHOOK_ENDPOINT_err=http://127.0.0.1:$LP/err \
  "$B/flashscribe" server --address 127.0.0.1:9570 "$W/data/d{1...4}" > "$W/server.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 150); do curl -fsS -o /dev/null "$URL/health/live" 2>/dev/null && break; sleep 0.2; done
grep -q "arn:minio:s3-object-lambda::swap:webhook" "$W/server.log" || fail "no ARN logged"

$F alias set a "$URL" admin adminsecret123 >/dev/null
$F mb --with-versioning a/bkt >/dev/null
printf 'Hello, World!' | $F pipe a/bkt/doc >/dev/null
v1=$($F --json stat a/bkt/doc | python3 -c 'import json,sys; print(json.load(sys.stdin)["x-amz-version-id"])')
printf 'Second Version' | $F pipe a/bkt/doc >/dev/null
$F admin user add a reader readersecret123 >/dev/null
$F admin policy attach a readonly --user reader >/dev/null
$F admin user add a nobody nobodysecret123 >/dev/null

arn() { python3 -c "import urllib.parse,sys; print(urllib.parse.quote('arn:minio:s3-object-lambda::$1:webhook', safe=''))"; }
get() { # USER:SECRET QUERY -> body (status in $W/code)
  curl -sS --aws-sigv4 "aws:amz:us-east-1:s3" --user "$1" -o "$W/body" -D "$W/hdrs" -w '%{http_code}' \
    "$URL/bkt/doc?$2" > "$W/code"; cat "$W/body"; }

[ "$(get admin:adminsecret123 "lambdaArn=$(arn swap)")" = "sECOND vERSION" ] || fail "swap: $(cat "$W/body")"
grep -qi '^x-amz-meta-transformed: swapcase' "$W/hdrs" || fail "metadata header not passed on"
grep -qi '^content-type: text/plain' "$W/hdrs" || fail "content type not passed on"
[ "$(get admin:adminsecret123 "lambdaArn=$(arn swap)&versionId=$v1")" = "hELLO, wORLD!" ] || fail "version: $(cat "$W/body")"
[ "$(get reader:readersecret123 "lambdaArn=$(arn swap)")" = "sECOND vERSION" ] || fail "reader: $(cat "$W/body")"
python3 - "$W/events.log" <<'PY' || fail "event"
import json, sys
evs = [json.loads(l) for l in open(sys.argv[1])]
e = evs[-1]
assert e["auth"] == "Bearer sekrit", e["auth"]
ev = e["event"]
assert ev["userIdentity"]["accessKeyId"] == "reader", ev["userIdentity"]
assert ev["configuration"]["accessPointArn"] == "arn:minio:s3-object-lambda::swap:webhook"
assert "lambdaArn=" in ev["userRequest"]["url"] and "X-Amz-Signature" not in ev["userRequest"]["url"]
assert "authorization" not in ev["userRequest"]["headers"]
assert ev["protocolVersion"] == "1.00"
assert "X-Amz-Expires=3600" in ev["getObjectContext"]["inputS3Url"]
assert "versionId=" in evs[-2]["event"]["getObjectContext"]["inputS3Url"]
PY
n=$(wc -l < "$W/events.log")
get nobody:nobodysecret123 "lambdaArn=$(arn swap)" >/dev/null
[ "$(cat "$W/code")" = 403 ] || fail "a user who may not read got $(cat "$W/code")"
[ "$(wc -l < "$W/events.log")" = "$n" ] || fail "the webhook was called for a denied request"
get admin:adminsecret123 "lambdaArn=$(arn bad)" >/dev/null
[ "$(cat "$W/code")" = 502 ] && grep -q LambdaResponseInvalid "$W/body" || fail "bad answer: $(cat "$W/code") $(cat "$W/body")"
get admin:adminsecret123 "lambdaArn=$(arn err)" >/dev/null
[ "$(cat "$W/code")" = 403 ] && grep -q "not for you" "$W/body" || fail "forwarded error: $(cat "$W/code") $(cat "$W/body")"
get admin:adminsecret123 "lambdaArn=$(arn nope)" >/dev/null
[ "$(cat "$W/code")" = 400 ] || fail "unknown ARN: $(cat "$W/code")"
curl -sS --aws-sigv4 "aws:amz:us-east-1:s3" --user admin:adminsecret123 -o /dev/null -w '%{http_code}' \
  "$URL/bkt/none?lambdaArn=$(arn swap)" > "$W/code"
[ "$(cat "$W/code")" = 404 ] || fail "missing object: $(cat "$W/code")"
# A presigned URL with lambdaArn signed in (as MinIO's example does).
p=$(python3 - "$URL" <<'PY'
import datetime, hashlib, hmac, sys, urllib.parse
url, ak, sk, region = sys.argv[1], "admin", "adminsecret123", "us-east-1"
host = urllib.parse.urlparse(url).netloc
now = datetime.datetime.now(datetime.timezone.utc)
amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
scope = f"{day}/{region}/s3/aws4_request"
q = {"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Credential": f"{ak}/{scope}", "X-Amz-Date": amz,
     "X-Amz-Expires": "600", "X-Amz-SignedHeaders": "host",
     "lambdaArn": "arn:minio:s3-object-lambda::swap:webhook"}
enc = lambda s: urllib.parse.quote(s, safe="-_.~")
cq = "&".join(f"{enc(k)}={enc(v)}" for k, v in sorted(q.items()))
creq = f"GET\n/bkt/doc\n{cq}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD"
sts = f"AWS4-HMAC-SHA256\n{amz}\n{scope}\n{hashlib.sha256(creq.encode()).hexdigest()}"
k = ("AWS4" + sk).encode()
for m in (day, region, "s3", "aws4_request"):
    k = hmac.new(k, m.encode(), hashlib.sha256).digest()
sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
print(f"{url}/bkt/doc?{cq}&X-Amz-Signature={sig}")
PY
)
[ "$(curl -fsS "$p")" = "sECOND vERSION" ] || fail "presigned: $(curl -sS "$p")"
echo "Object Lambda: transforms (latest, a version, presigned), passes headers, checks route and token, forwards errors, authorizes first"
echo "lambda: ok"
