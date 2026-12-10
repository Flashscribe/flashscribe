#!/usr/bin/env bash
# SFTP and FTP server modes (M8): uploads (small and multipart), downloads
# (whole and resumed), listings, directories, renames, deletes and buckets,
# through curl (sftp:// via libssh, ftp://) and Python's ftplib (FTPS);
# permissions are S3's: a read-only user can read and not write, wrong keys
# cannot log in.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME" "$W/certs"
cleanup() { [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
fail() { echo "FAIL: $*"; tail -20 "$W/server.log"; exit 1; }
has() { grep -q -- "$1" <<<"$2"; }

c="$W/pki"
"$ROOT/tests/kms/certs.sh" "$c" >/dev/null
cp "$c/server.crt" "$W/certs/public.crt"; cp "$c/server.key" "$W/certs/private.key"
export FSC_CA_FILE="$c/ca.crt"
URL=https://127.0.0.1:9560
SP=9562; FP=9561

declare -a LDAP=()
if [ -n "${LDAP_ADDR:-}" ]; then   # the directory of tests/sts/run.sh
  LDAP=(FLASHSCRIBE_IDENTITY_LDAP_SERVER_ADDR="$LDAP_ADDR" FLASHSCRIBE_IDENTITY_LDAP_SERVER_INSECURE=on
        FLASHSCRIBE_IDENTITY_LDAP_LOOKUP_BIND_DN=cn=admin,dc=example,dc=org
        FLASHSCRIBE_IDENTITY_LDAP_LOOKUP_BIND_PASSWORD=adminpassword
        FLASHSCRIBE_IDENTITY_LDAP_USER_DN_SEARCH_BASE_DN=ou=people,dc=example,dc=org
        FLASHSCRIBE_IDENTITY_LDAP_USER_DN_SEARCH_FILTER='(uid=%s)')
fi
env FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 "${LDAP[@]}" \
  "$B/flashscribe" server --address 127.0.0.1:9560 --certs-dir "$W/certs" \
  --sftp address=127.0.0.1:$SP --ftp address=127.0.0.1:$FP --ftp passive-port-range=30100-30120 \
  "$W/data/d{1...4}" > "$W/server.log" 2>&1 &
SRV=$!
for _ in $(seq 1 150); do curl -fsS --cacert "$c/ca.crt" -o /dev/null "$URL/health/live" 2>/dev/null && break; sleep 0.2; done
grep -q "serving SFTP" "$W/server.log" || fail "no SFTP"
grep -q "serving FTP" "$W/server.log" || fail "no FTP"

$F alias set a "$URL" admin adminsecret123 >/dev/null
$F mb a/bkt >/dev/null
$F admin user add a reader readersecret123 >/dev/null
$F admin policy attach a readonly --user reader >/dev/null

head -c 100 /dev/urandom > "$W/small"
head -c $((21 * 1024 * 1024 + 12345)) /dev/urandom > "$W/big"   # three parts
sum() { sha256sum "$1" | cut -d' ' -f1; }

# --- SFTP ------------------------------------------------------------------------
S="sftp://127.0.0.1:$SP"
sc() { curl -sS --insecure --user "${U:-admin:adminsecret123}" "$@"; }
sc -T "$W/small" "$S/bkt/s/small" || fail "sftp put small"
sc -T "$W/big" "$S/bkt/s/big" || fail "sftp put big"
sc -o "$W/got" "$S/bkt/s/big" || fail "sftp get big"
[ "$(sum "$W/got")" = "$(sum "$W/big")" ] || fail "sftp: big differs"
[ "$($F cat a/bkt/s/small | sha256sum | cut -d' ' -f1)" = "$(sum "$W/small")" ] || fail "sftp: small differs over S3"
sc -r 1000-1999 -o "$W/part" "$S/bkt/s/big" || fail "sftp ranged get"
[ "$(sum "$W/part")" = "$(tail -c +1001 "$W/big" | head -c 1000 | sha256sum | cut -d' ' -f1)" ] || fail "sftp: range differs"
l=$(sc "$S/bkt/s/")
has small "$l" && has big "$l" || fail "sftp ls: $l"
has bkt "$(sc "$S/")" || fail "sftp ls /: $(sc "$S/")"
sc -Q "mkdir /bkt/newdir" "$S/" -o /dev/null || fail "sftp mkdir"
$F ls a/bkt/ | grep -q newdir/ || fail "mkdir made no marker: $($F ls a/bkt/)"
sc -Q "rename /bkt/s/small /bkt/newdir/moved" "$S/" -o /dev/null || fail "sftp rename"
$F stat a/bkt/newdir/moved >/dev/null || fail "renamed object missing"
if $F stat a/bkt/s/small >/dev/null 2>&1; then fail "rename left the source"; fi
if sc -Q "rmdir /bkt/newdir" "$S/" -o /dev/null 2>/dev/null; then fail "removed a non-empty directory"; fi
sc -Q "rm /bkt/newdir/moved" "$S/" -o /dev/null || fail "sftp rm"
sc -Q "rmdir /bkt/newdir" "$S/" -o /dev/null || fail "sftp rmdir"
if $F ls a/bkt/ | grep -q newdir; then fail "rmdir left the directory"; fi
sc -Q "mkdir /sftpbucket" "$S/" -o /dev/null || fail "sftp mkdir bucket"
$F ls a | grep -q sftpbucket || fail "no bucket from mkdir"
sc -Q "rmdir /sftpbucket" "$S/" -o /dev/null || fail "sftp rmdir bucket"
if sc --user admin:wrongsecret123 "$S/" -o /dev/null 2>/dev/null; then fail "sftp: wrong secret accepted"; fi
U=reader:readersecret123 sc -o "$W/got2" "$S/bkt/s/big" || fail "sftp: reader cannot read"
if U=reader:readersecret123 sc -T "$W/small" "$S/bkt/s/nope" 2>/dev/null; then fail "sftp: reader could write"; fi
if $F stat a/bkt/s/nope >/dev/null 2>&1; then fail "sftp: the reader's upload exists"; fi
echo "SFTP: put (single and multipart), get (whole and ranged), ls, mkdir, rename, rm, rmdir, buckets; S3 permissions apply"

# --- FTP -------------------------------------------------------------------------
P="ftp://127.0.0.1:$FP"
fc() { curl -sS --user "${U:-admin:adminsecret123}" "$@"; }
fc --ftp-create-dirs -T "$W/big" "$P/bkt/f/big" || fail "ftp put big"
fc --ftp-pasv --disable-epsv -T "$W/small" "$P/bkt/f/small" || fail "ftp put (PASV)"
fc -o "$W/got" "$P/bkt/f/big" || fail "ftp get"
[ "$(sum "$W/got")" = "$(sum "$W/big")" ] || fail "ftp: big differs"
fc -C 5000000 -o "$W/tail" "$P/bkt/f/big" || fail "ftp resumed get"
[ "$(sum "$W/tail")" = "$(tail -c +5000001 "$W/big" | sha256sum | cut -d' ' -f1)" ] || fail "ftp: REST differs"
l=$(fc "$P/bkt/f/")
has small "$l" && has big "$l" || fail "ftp LIST: $l"
[ "$(fc -l "$P/bkt/f/" | sort | tr '\n' ' ')" = "big small " ] || fail "ftp NLST: $(fc -l "$P/bkt/f/")"
fc -Q "MKD /bkt/fdir" "$P/" -o /dev/null || fail "ftp MKD"
fc -Q "RNFR /bkt/f/small" -Q "RNTO /bkt/fdir/small2" "$P/" -o /dev/null || fail "ftp rename"
$F stat a/bkt/fdir/small2 >/dev/null || fail "ftp rename target missing"
fc -Q "DELE /bkt/fdir/small2" -Q "RMD /bkt/fdir" "$P/" -o /dev/null || fail "ftp DELE/RMD"
if $F ls a/bkt/ | grep -q fdir; then fail "RMD left the directory"; fi
if fc --user admin:wrongsecret123 "$P/" -o /dev/null 2>/dev/null; then fail "ftp: wrong secret accepted"; fi
if U=reader:readersecret123 fc -T "$W/small" "$P/bkt/f/nope" 2>/dev/null; then fail "ftp: reader could write"; fi
U=reader:readersecret123 fc -o /dev/null "$P/bkt/f/big" || fail "ftp: reader cannot read"

# FTPS (AUTH TLS, protected data), MLSD, SIZE, MDTM, and refusals, with ftplib.
python3 - "$FP" "$c/ca.crt" "$W/small" <<'EOF' || fail "ftplib"
import ftplib, io, ssl, sys
port, ca, small = int(sys.argv[1]), sys.argv[2], open(sys.argv[3], "rb").read()
ctx = ssl.create_default_context(cafile=ca)
ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)   # the test CA is minimal
f = ftplib.FTP_TLS(context=ctx)
f.connect("127.0.0.1", port)
f.login("admin", "adminsecret123")
f.prot_p()
f.cwd("/bkt/f")
assert f.pwd() == "/bkt/f", f.pwd()
f.storbinary("STOR tls-small", io.BytesIO(small))
buf = io.BytesIO(); f.retrbinary("RETR tls-small", buf.write)
assert buf.getvalue() == small
assert f.size("tls-small") == len(small)
assert f.sendcmd("MDTM tls-small").startswith("213 20")
facts = dict(f.mlsd())
assert facts["tls-small"]["type"] == "file" and facts["tls-small"]["size"] == str(len(small)), facts
f.cwd("..")
assert f.pwd() == "/bkt"
assert dict(f.mlsd())["f"]["type"] == "dir"
for bad in ["RETR /bkt/f/none", "CWD /nobucket", "STOR /toplevel"]:
    try:
        if bad.startswith("STOR"):
            f.storbinary(bad, io.BytesIO(b"x"))
        elif bad.startswith("RETR"):
            f.retrbinary(bad, lambda _: None)
        else:
            f.sendcmd(bad)
        raise SystemExit(f"accepted: {bad}")
    except ftplib.error_perm:
        pass
f.delete("/bkt/f/tls-small")
f.quit()
EOF
$F stat a/bkt/f/big >/dev/null
echo "FTP: put, get, REST, LIST/NLST/MLSD, MKD, RNFR/RNTO, DELE, RMD; FTPS with protected data; S3 permissions apply"

# --- OpenSSH's sftp (pipelined reads and writes), when sshpass is there ---------------------
if command -v sftp >/dev/null && command -v sshpass >/dev/null; then
  cat > "$W/batch" <<EOF2
cd /bkt
mkdir o
put $W/big o/big
get o/big $W/got3
ls -l o
rename o/big o/big2
rm o/big2
rmdir o
EOF2
  SSHPASS=adminsecret123 sshpass -e sftp -o BatchMode=no -P "$SP" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no -b "$W/batch" admin@127.0.0.1 > "$W/sftp.out" 2>&1 \
    || { cat "$W/sftp.out"; fail "OpenSSH sftp"; }
  [ "$(sum "$W/got3")" = "$(sum "$W/big")" ] || fail "OpenSSH sftp: download differs"
  if $F ls a/bkt/ | grep -q '^.*o/$'; then fail "OpenSSH sftp: o/ left behind"; fi
  echo "OpenSSH sftp: batch put/get/ls/rename/rm/rmdir"
fi

# --- LDAP users log in with their directory password ---------------------------------
if [ -n "${LDAP_ADDR:-}" ]; then
  $F idp ldap policy attach a readonly --user uid=dillon,ou=people,dc=example,dc=org >/dev/null
  U=dillon:dillonpass1 sc -o "$W/got4" "$S/bkt/s/big" || fail "sftp: LDAP login"
  U=dillon:dillonpass1 fc -o /dev/null "$P/bkt/f/big" || fail "ftp: LDAP login"
  if U=dillon:wrongpass sc -o /dev/null "$S/bkt/s/big" 2>/dev/null; then fail "sftp: wrong LDAP password accepted"; fi
  if U=dillon:dillonpass1 sc -T "$W/small" "$S/bkt/s/ldapnope" 2>/dev/null; then fail "sftp: LDAP reader could write"; fi
  echo "LDAP: directory users log in over SFTP and FTP with their mapped policies"
fi

# --- the host key survives a restart ------------------------------------------------
k1=$(grep -o 'host key SHA256:[^)]*' "$W/server.log" | head -1)
kill "$SRV"; wait "$SRV" 2>/dev/null || true
FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 FLASHSCRIBE_SFTP_ADDRESS=127.0.0.1:$SP \
  "$B/flashscribe" server --address 127.0.0.1:9560 --certs-dir "$W/certs" "$W/data/d{1...4}" > "$W/server2.log" 2>&1 &
SRV=$!
for _ in $(seq 1 150); do grep -q "serving SFTP" "$W/server2.log" && break; sleep 0.2; done
k2=$(grep -o 'host key SHA256:[^)]*' "$W/server2.log" | head -1)
[ -n "$k1" ] && [ "$k1" = "$k2" ] || fail "host key changed: $k1 / $k2"
sc -o "$W/got" "$S/bkt/s/big" && [ "$(sum "$W/got")" = "$(sum "$W/big")" ] || fail "sftp after restart"
echo "SFTP host key kept across restarts"
echo "files: ok"
