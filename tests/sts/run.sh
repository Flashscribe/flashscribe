#!/usr/bin/env bash
# STS and external identities (M8): temporary credentials from AssumeRole,
# an OpenID Connect token, a TLS client certificate and (with LDAP_ADDR) an
# LDAP login; then an Open Policy Agent deciding access.
#
#   tests/sts/run.sh               OpenID Connect and OPA stand-ins (tests/sts/standin.py)
#   LDAP_ADDR=127.0.0.1:389 tests/sts/run.sh
#                                  also LDAP: a directory with dc=example,dc=org, users
#                                  uid=dillon (password dillonpass1) and uid=eve under
#                                  ou=people, group cn=writers,ou=groups with member dillon,
#                                  admin cn=admin,dc=example,dc=org / adminpassword (CI)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
# Built before HOME moves (cargo keeps its registry under HOME).
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/certs/CAs"
cleanup() { for p in ${PIDS:-} ${SRV:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
PIDS=""
SRV=""
fail() { echo "FAIL: $*"; tail -20 "$W/server.log"; exit 1; }
has() { grep -q -- "$1" <<<"$2"; }

# --- certificates, the stand-ins -------------------------------------------------
c="$W/pki"
"$ROOT/tests/kms/certs.sh" "$c" >/dev/null   # CA, server (127.0.0.1), client (CN=client)
cp "$c/server.crt" "$W/certs/public.crt"; cp "$c/server.key" "$W/certs/private.key"
cp "$c/ca.crt" "$W/certs/CAs/ca.crt"
export FSC_CA_FILE="$c/ca.crt"
SP=9541
python3 "$ROOT/tests/sts/standin.py" $SP "$W/opa.log" & PIDS="$PIDS $!"
for _ in $(seq 1 50); do curl -fsS -o /dev/null "http://127.0.0.1:$SP/jwks" 2>/dev/null && break; sleep 0.1; done
tok() { curl -fsS "http://127.0.0.1:$SP/token?$1"; }

URL=https://127.0.0.1:9540
declare -a LDAP=()
if [ -n "${LDAP_ADDR:-}" ]; then
  LDAP=(FLASHSCRIBE_IDENTITY_LDAP_SERVER_ADDR="$LDAP_ADDR" FLASHSCRIBE_IDENTITY_LDAP_SERVER_INSECURE=on
        FLASHSCRIBE_IDENTITY_LDAP_LOOKUP_BIND_DN=cn=admin,dc=example,dc=org
        FLASHSCRIBE_IDENTITY_LDAP_LOOKUP_BIND_PASSWORD=adminpassword
        FLASHSCRIBE_IDENTITY_LDAP_USER_DN_SEARCH_BASE_DN=ou=people,dc=example,dc=org
        FLASHSCRIBE_IDENTITY_LDAP_USER_DN_SEARCH_FILTER='(uid=%s)'
        FLASHSCRIBE_IDENTITY_LDAP_GROUP_SEARCH_BASE_DN=ou=groups,dc=example,dc=org
        FLASHSCRIBE_IDENTITY_LDAP_GROUP_SEARCH_FILTER='(&(objectclass=groupOfNames)(member=%d))')
fi
start() { # extra env assignments...
  [ -n "$SRV" ] && { kill "$SRV"; wait "$SRV" 2>/dev/null || true; }
  env FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    FLASHSCRIBE_IDENTITY_OPENID_CONFIG_URL="http://127.0.0.1:$SP/.well-known/openid-configuration" \
    FLASHSCRIBE_IDENTITY_OPENID_CLIENT_ID=flashscribe FLASHSCRIBE_IDENTITY_TLS_ENABLE=on \
    "${LDAP[@]}" "$@" \
    "$B/flashscribe" server --address 127.0.0.1:9540 --certs-dir "$W/certs" "$W/data/d{1...4}" >> "$W/server.log" 2>&1 &
  SRV=$!
  for _ in $(seq 1 150); do curl -fsS --cacert "$c/ca.crt" -o /dev/null "$URL/health/live" 2>/dev/null && return 0; sleep 0.2; done
  fail "the server did not start"
}
# ok ALIAS CMD...: must succeed; no ALIAS CMD...: must fail
ok() { "$F" "${@:2}" >/dev/null 2>"$W/err" || fail "$1: ${*:2}: $(cat "$W/err")"; }
no() { if "$F" "${@:2}" >/dev/null 2>"$W/err"; then fail "$1: ${*:2} was allowed"; fi; }
echo "hello" > "$W/f"

start
$F alias set a "$URL" admin adminsecret123 >/dev/null
$F mb a/bkt >/dev/null
$F cp "$W/f" a/bkt/one >/dev/null
$F admin user add a alice alicesecret123 >/dev/null
$F admin policy attach a readwrite --user alice >/dev/null
$F alias set alice "$URL" alice alicesecret123 >/dev/null
echo '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::*"]}]}' > "$W/ro.json"
$F admin policy create a client "$W/ro.json" >/dev/null   # for the certificate's CN
has "$URL" "$($F idp info a | grep OpenID)" || has "127.0.0.1:$SP" "$($F idp info a)" || fail "idp info: $($F idp info a)"

# --- AssumeRole ----------------------------------------------------------------------
$F sts assume-role alice --save t1 >/dev/null || fail "assume-role"
ok t1 cat t1/bkt/one
ok t1 cp "$W/f" t1/bkt/two
ak=$($F --json alias ls | python3 -c 'import json,sys; print(json.load(sys.stdin)["t1"]["accessKey"])')
sk=$($F --json alias ls | python3 -c 'import json,sys; print(json.load(sys.stdin)["t1"]["secretKey"])')
$F alias set notoken "$URL" "$ak" "$sk" --api S3v4 >/dev/null
no notoken cat notoken/bkt/one
has InvalidToken "$(cat "$W/err")" || fail "no session token: $(cat "$W/err")"
$F alias set badtoken "$URL" "$ak" "$sk" --session-token wrong --api S3v4 >/dev/null
no badtoken cat badtoken/bkt/one
no t1 sts assume-role t1                       # temporary credentials cannot assume roles
$F sts assume-role alice --policy "$W/ro.json" --save t2 >/dev/null || fail "assume-role with a policy"
ok t2 cat t2/bkt/one
no t2 cp "$W/f" t2/bkt/three                     # the session policy narrows readwrite
$F sts assume-role a --duration 900 --save troot >/dev/null || fail "root assume-role"
ok troot admin user ls troot
if $F sts assume-role alice --duration 60 >/dev/null 2>&1; then fail "a 60 s duration was accepted"; fi
has alice "$($F admin sts ls a)" || fail "sts ls: $($F admin sts ls a)"
$F admin sts revoke a "$ak" >/dev/null
no t1 cat t1/bkt/one
$F sts assume-role alice --save t3 >/dev/null
$F admin user disable a alice >/dev/null
no t3 cat t3/bkt/one                             # a disabled parent ends its credentials
$F admin user enable a alice >/dev/null
ok t3 cat t3/bkt/one
echo "AssumeRole: credentials work with their token only, session policies narrow them, revoke and disabling the parent end them"

# --- AssumeRoleWithWebIdentity --------------------------------------------------------
$F sts web-identity "$URL" "$(tok 'sub=bob&policy=client')" --save w >/dev/null || fail "web identity"
ok w cat w/bkt/one
no w cp "$W/f" w/bkt/four
for bad in 'sub=bob&policy=client&tamper=1' 'sub=bob&policy=client&aud=someone-else' \
           'sub=bob&policy=client&ttl=-600' 'sub=bob&policy=client&iss=http://evil' \
           'sub=bob&policy=no-such-policy' 'sub=bob'; do
  if $F sts web-identity "$URL" "$(tok "$bad")" >/dev/null 2>"$W/err"; then fail "web identity accepted: $bad"; fi
done
echo "AssumeRoleWithWebIdentity: a valid token works with its policy; tampered, foreign, expired and policy-less tokens are refused"

# --- AssumeRoleWithCertificate -----------------------------------------------------------
$F sts certificate "$URL" --cert "$c/client.crt" --key "$c/client.key" --save cert >/dev/null || fail "certificate: $($F sts certificate "$URL" --cert "$c/client.crt" --key "$c/client.key" 2>&1)"
ok cert cat cert/bkt/one
no cert cp "$W/f" cert/bkt/five
if $F sts certificate "$URL" --cert "$c/server.crt" --key "$c/server.key" >/dev/null 2>&1; then
  fail "a certificate named like no policy was accepted"
fi
echo "AssumeRoleWithCertificate: the client certificate's CN names the policy"

# --- AssumeRoleWithLDAPIdentity -------------------------------------------------------------
if [ -n "${LDAP_ADDR:-}" ]; then
  if $F sts ldap "$URL" dillon dillonpass1 >/dev/null 2>&1; then fail "LDAP login without a mapped policy"; fi
  $F idp ldap policy attach a client --user uid=dillon,ou=people,dc=example,dc=org >/dev/null
  $F sts ldap "$URL" dillon dillonpass1 --save l >/dev/null || fail "ldap login: $($F sts ldap "$URL" dillon dillonpass1 2>&1)"
  ok l cat l/bkt/one
  no l cp "$W/f" l/bkt/six
  if $F sts ldap "$URL" dillon wrongpass >/dev/null 2>&1; then fail "a wrong LDAP password was accepted"; fi
  if $F sts ldap "$URL" dillon '' >/dev/null 2>&1; then fail "an empty LDAP password was accepted"; fi
  if $F sts ldap "$URL" nobody x >/dev/null 2>&1; then fail "an unknown LDAP user was accepted"; fi
  $F idp ldap policy attach a readwrite --group cn=writers,ou=groups,dc=example,dc=org >/dev/null
  ok l cp "$W/f" l/bkt/six                       # the group's policy applies at once
  has writers "$($F idp ldap policy ls a)" || fail "ldap policy ls"
  echo "AssumeRoleWithLDAPIdentity: policies mapped to the user's DN and groups; wrong passwords refused"
fi

# --- an Open Policy Agent decides ---------------------------------------------------------------
start FLASHSCRIBE_POLICY_OPA_URL="http://127.0.0.1:$SP/v1/data/flashscribe/allow"
ok alice cat alice/bkt/one
no alice cp "$W/f" alice/bkt/seven              # IAM says readwrite; the agent allows reads only
ok a cp "$W/f" a/bkt/seven                      # the root user is not asked
$F sts web-identity "$URL" "$(tok 'sub=carol&policy=client')" --save w2 >/dev/null
ok w2 cat w2/bkt/one
grep -q '"claims": {[^}]*"sub": "carol"' "$W/opa.log" || grep -q '"sub": "carol"' "$W/opa.log" || fail "OPA input has no claims: $(tail -2 "$W/opa.log")"
grep -q '"action": "s3:PutObject"' "$W/opa.log" || fail "OPA was not asked about the write"
echo "OPA: decides for users and federated identities (with their claims), not for root"
echo "sts: ok"
