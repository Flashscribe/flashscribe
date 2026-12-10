#!/bin/sh
# Stops the service when the package is removed (not on upgrade).
set -e
case "$1" in
  0|remove|purge)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl disable --now flashscribe >/dev/null 2>&1 || true
    fi ;;
esac
exit 0
