#!/bin/sh
# Creates the flashscribe user and data directory and, on first install, a
# random root password. Leaves the service stopped.
set -e
if ! getent group flashscribe >/dev/null 2>&1; then
  groupadd --system flashscribe
fi
if ! getent passwd flashscribe >/dev/null 2>&1; then
  shell=/usr/sbin/nologin
  [ -x "$shell" ] || shell=/sbin/nologin
  [ -x "$shell" ] || shell=/bin/false
  useradd --system --gid flashscribe --home-dir /var/lib/flashscribe \
    --no-create-home --shell "$shell" \
    --comment "Flashscribe object storage" flashscribe
fi
chown flashscribe:flashscribe /var/lib/flashscribe
chmod 0750 /var/lib/flashscribe
env=/etc/flashscribe/flashscribe.env
if [ -f "$env" ]; then
  chown root:flashscribe "$env"
  chmod 0640 "$env"
  if grep -q '^FLASHSCRIBE_ROOT_PASSWORD=$' "$env"; then
    pw=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-32)
    sed -i "s/^FLASHSCRIBE_ROOT_PASSWORD=\$/FLASHSCRIBE_ROOT_PASSWORD=$pw/" "$env"
    echo "flashscribe: a root password was generated in $env"
  fi
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  if systemctl is-active --quiet flashscribe; then
    systemctl restart flashscribe || true
  else
    echo "flashscribe: start it with: systemctl enable --now flashscribe"
  fi
fi
exit 0
