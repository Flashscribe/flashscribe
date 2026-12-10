#!/usr/bin/env bash
# The .deb and .rpm packages (packaging/linux/).
#
#   tests/packages/run.sh containers DIR   # install in clean distro images
#   sudo tests/packages/run.sh systemd DIR # install on this host and run the service
#
# DIR holds the packages. "containers" installs each in Debian, Ubuntu,
# Fedora and Rocky Linux images and checks the user, the generated password,
# the file modes, and that the server starts as the flashscribe user from the
# installed settings and serves S3. "systemd" (a CI runner, as root)
# installs the .deb, starts the unit, checks it runs as flashscribe and
# serves S3, upgrades over it (settings and data kept), and removes it.
set -euo pipefail
mode=${1:?containers or systemd}
dir=$(cd "${2:?directory with the packages}" && pwd)
deb=$(ls "$dir"/*amd64.deb | head -1)
rpm=$(ls "$dir"/*x86_64.rpm | head -1)
fail() { echo "FAIL: $*" >&2; exit 1; }

# Run inside the image after installing: checks, then start the server.
inside='
set -eu
id flashscribe
[ "$(stat -c %U:%a /var/lib/flashscribe)" = flashscribe:750 ] || { echo "data dir: $(stat -c %U:%a /var/lib/flashscribe)"; exit 1; }
[ "$(stat -c %U:%G:%a /etc/flashscribe/flashscribe.env)" = root:flashscribe:640 ] || { echo "env file: $(stat -c %U:%G:%a /etc/flashscribe/flashscribe.env)"; exit 1; }
grep -Eq "^FLASHSCRIBE_ROOT_PASSWORD=[0-9a-f]{32}$" /etc/flashscribe/flashscribe.env || { echo "no generated password"; exit 1; }
[ -f /usr/lib/systemd/system/flashscribe.service ]
set -a; . /etc/flashscribe/flashscribe.env; set +a
FLASHSCRIBE_RUN_AS=flashscribe /usr/bin/flashscribe server >/tmp/log 2>&1 &
export MC_HOST_p="http://$FLASHSCRIBE_ROOT_USER:$FLASHSCRIBE_ROOT_PASSWORD@127.0.0.1:9000"
for _ in $(seq 50); do fsc mb p/pkg >/dev/null 2>&1 && break; sleep 0.2; done
fsc ls p/pkg >/dev/null 2>&1 || { echo "server did not start:"; cat /tmp/log; exit 1; }
echo hello | fsc pipe p/pkg/x >/dev/null
[ "$(fsc cat p/pkg/x)" = hello ] || { cat /tmp/log; exit 1; }
[ "$(stat -c %U /var/lib/flashscribe/meta.redb)" = flashscribe ] || { echo "data not owned by flashscribe"; exit 1; }
fsc --version >/dev/null 2>&1 || fsc version >/dev/null
echo "  serves S3 as flashscribe"
'

case $mode in
containers)
  for img in ${DEB_IMAGES-debian:12 ubuntu:24.04}; do
    echo "== $img (.deb)"
    docker run --rm -v "$deb:/p.deb:ro" "$img" sh -c "apt-get install -y -qq /p.deb >/dev/null && $inside" \
      || fail "$img"
  done
  for img in ${RPM_IMAGES-fedora:41 rockylinux:9}; do
    echo "== $img (.rpm)"
    docker run --rm -v "$rpm:/p.rpm:ro" "$img" sh -c "rpm -i /p.rpm && $inside" || fail "$img"
  done
  ;;
systemd)
  [ "$(id -u)" = 0 ] || fail "run as root"
  echo "== install"
  apt-get install -y -qq "$deb" >/dev/null
  systemctl enable --now flashscribe
  set -a; . /etc/flashscribe/flashscribe.env; set +a
  export MC_HOST_p="http://$FLASHSCRIBE_ROOT_USER:$FLASHSCRIBE_ROOT_PASSWORD@127.0.0.1:9000"
  for _ in $(seq 100); do fsc mb p/pkg >/dev/null 2>&1 && break; sleep 0.2; done
  echo kept | fsc pipe p/pkg/x >/dev/null || { journalctl -u flashscribe --no-pager | tail -30; fail "put"; }
  [ "$(ps -o user= -p "$(systemctl show -p MainPID --value flashscribe)")" = flashscribe ] || fail "not running as flashscribe"
  echo "== upgrade (reinstall over it)"
  pw=$FLASHSCRIBE_ROOT_PASSWORD
  echo "# a local edit" >> /etc/flashscribe/flashscribe.env
  apt-get install -y -qq --reinstall "$deb" >/dev/null
  grep -q "^FLASHSCRIBE_ROOT_PASSWORD=$pw$" /etc/flashscribe/flashscribe.env || fail "password changed on upgrade"
  grep -q "a local edit" /etc/flashscribe/flashscribe.env || fail "settings replaced on upgrade"
  systemctl is-active --quiet flashscribe || fail "not running after upgrade"
  for _ in $(seq 100); do [ "$(fsc cat p/pkg/x 2>/dev/null)" = kept ] && break; sleep 0.2; done
  [ "$(fsc cat p/pkg/x)" = kept ] || fail "data lost on upgrade"
  echo "== remove"
  apt-get remove -y -qq flashscribe >/dev/null
  ! systemctl is-active --quiet flashscribe || fail "still running after remove"
  [ -f /var/lib/flashscribe/meta.redb ] || fail "data removed with the package"
  ;;
*) fail "mode: containers or systemd" ;;
esac
echo "packages ($mode): ok"
