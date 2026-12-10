#!/usr/bin/env bash
# M4 exit criterion 1: a fresh machine to a working console in under 5
# minutes. Run as root on a machine with no Flashscribe state: installs
# from a release directory (the published release, or a mirror of it) with
# scripts/install.sh, lets `flashscribe up` set up credentials, TLS and a
# systemd unit, and times everything until the console answers over HTTPS.
# Then checks what a user does next: an S3 round trip with the generated
# credentials, a service restart, and that the service comes back.
#
#   sudo RELEASE_URL=https://github.com/flashscribe/flashscribe/releases/latest/download \
#     tests/install/fresh-vm.sh
#   sudo RELEASE_DIR=dist tests/install/fresh-vm.sh     (serves a local build)
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (the service is installed system-wide)"; exit 2; }
[ -d /run/systemd/system ] || { echo "no systemd here"; exit 2; }
[ ! -e /etc/flashscribe ] || { echo "/etc/flashscribe exists: not a fresh machine"; exit 2; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LIMIT=${LIMIT_SECS:-300}

if [ -n "${RELEASE_DIR:-}" ]; then
  # A local mirror, served over HTTP as the installer expects.
  (cd "$RELEASE_DIR" && exec python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1) &
  MIRROR=$!
  trap 'kill $MIRROR 2>/dev/null || true' EXIT
  for _ in $(seq 1 50); do curl -fsS -o /dev/null http://127.0.0.1:8765/ && break; sleep 0.1; done
  RELEASE_URL=http://127.0.0.1:8765
fi
: "${RELEASE_URL:?RELEASE_URL or RELEASE_DIR}"

echo "machine: $(nproc) CPUs, $(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo) MiB, $(. /etc/os-release && echo "$PRETTY_NAME")"
t0=$(date +%s.%N)
FLASHSCRIBE_DOWNLOAD_URL="$RELEASE_URL" \
FLASHSCRIBE_UP_ARGS="--yes /srv/flashscribe/disk{1...4}" \
  sh "$ROOT/scripts/install.sh" 2>&1 | sed 's/^/  | /'
t1=$(date +%s.%N)
for _ in $(seq 1 600); do
  code=$(curl -ks -o /dev/null -w '%{http_code}' https://127.0.0.1:9000/flashscribe/console/ || true)
  [ "$code" = 200 ] && break; sleep 0.1
done
t2=$(date +%s.%N)
[ "$code" = 200 ] || { echo "the console did not answer (HTTP $code)"; journalctl -u flashscribe --no-pager | tail -30; exit 1; }
secs() { python3 -c "print(f'{$2 - $1:.1f}')"; }
echo "install script: $(secs "$t0" "$t1") s; console answering over HTTPS: $(secs "$t0" "$t2") s after the start"

systemctl is-active --quiet flashscribe || { echo "the flashscribe unit is not active"; exit 1; }
echo "systemd: flashscribe.service $(systemctl is-enabled flashscribe), $(systemctl is-active flashscribe)"

# What a user does next, with the credentials `up` wrote.
# (A systemd EnvironmentFile, not a shell script: read the two values.)
env_of() { sed -n "s/^$1=//p" /etc/flashscribe/flashscribe.env | head -1; }
FLASHSCRIBE_ROOT_USER=$(env_of FLASHSCRIBE_ROOT_USER)
FLASHSCRIBE_ROOT_PASSWORD=$(env_of FLASHSCRIBE_ROOT_PASSWORD)
export HOME=${HOME:-/root}
fsc alias set fresh https://127.0.0.1:9000 "$FLASHSCRIBE_ROOT_USER" "$FLASHSCRIBE_ROOT_PASSWORD" \
  --ca /etc/flashscribe/certs/CAs/flashscribe-ca.crt >/dev/null
head -c 300000 /dev/urandom > /tmp/fresh.obj
fsc mb fresh/first >/dev/null
fsc cp /tmp/fresh.obj fresh/first/hello >/dev/null
fsc cat fresh/first/hello | cmp -s /tmp/fresh.obj - || { echo "the object does not read back"; exit 1; }
echo "S3: bucket created, object written and read back with the generated credentials"

systemctl restart flashscribe
# Live means the process answers; ready means it serves requests (until
# then S3 calls get 503 "The server is starting").
ready=
for _ in $(seq 1 600); do
  curl -ksf -o /dev/null https://127.0.0.1:9000/health/ready && { ready=1; break; }
  sleep 0.1
done
[ -n "$ready" ] || { echo "the service is not ready 60 s after a restart"; exit 1; }
fsc cat fresh/first/hello | cmp -s /tmp/fresh.obj - || { echo "the object does not read back after a service restart"; exit 1; }
echo "service restarted: object still there"

total=$(secs "$t0" "$t2")
python3 -c "import sys; sys.exit(0 if $total <= $LIMIT else 1)" || { echo "over the ${LIMIT}s limit"; exit 1; }
echo "fresh machine to console: ${total}s (limit ${LIMIT}s): ok"
