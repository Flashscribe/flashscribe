#!/bin/bash
# Runs while the intro is shown: starts the server and installs fsc from the
# same image.
set -e
docker run -d --name flashscribe -p 9000:9000 -p 9001:9001 -v fsdata:/data \
  -e FLASHSCRIBE_ROOT_USER=admin -e FLASHSCRIBE_ROOT_PASSWORD=killercoda \
  ghcr.io/flashscribe/flashscribe server /data --console-address :9001
docker cp flashscribe:/usr/local/bin/fsc /usr/local/bin/fsc
until fsc alias set local http://localhost:9000 admin killercoda >/dev/null 2>&1; do sleep 1; done
touch /tmp/flashscribe-ready
