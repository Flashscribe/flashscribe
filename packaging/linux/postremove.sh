#!/bin/sh
# Data in /var/lib/flashscribe and the settings are kept on removal; a
# Debian purge removes the settings, never the data.
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
if [ "$1" = purge ]; then
  rm -f /etc/flashscribe/flashscribe.env
  rmdir /etc/flashscribe 2>/dev/null || true
fi
exit 0
