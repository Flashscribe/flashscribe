#!/usr/bin/env bash
# Sets up the playground shell: puts fsc on the PATH, points the `local`
# alias at the server and fills a bucket to try search on.
#   FS_ENDPOINT  the server (default http://flashscribe:9000)
#   FS_BIN       directory holding fsc (default /opt/flashscribe/bin)
set -euo pipefail
endpoint=${FS_ENDPOINT:-http://flashscribe:9000}
bin=${FS_BIN:-/opt/flashscribe/bin}
root=$(cd "$(dirname "$0")/../.." && pwd)

if [ -w /usr/local/bin ] || [ "$(id -u)" = 0 ]; then
  ln -sf "$bin/fsc" /usr/local/bin/fsc
elif command -v sudo >/dev/null; then
  sudo ln -sf "$bin/fsc" /usr/local/bin/fsc
fi
fsc=$(command -v fsc || echo "$bin/fsc")

for _ in $(seq 1 60); do
  "$fsc" alias set local "$endpoint" admin playground-only >/dev/null 2>&1 && break
  sleep 1
done
"$fsc" ready local
"$fsc" mb --ignore-existing local/docs
"$fsc" cp "$root"/README.md "$root"/docs/*.md local/docs/ >/dev/null
"$fsc" search enable local/docs >/dev/null
for _ in $(seq 1 60); do
  "$fsc" search status local/docs 2>/dev/null | grep -q 'pending 0' && break
  sleep 1
done
echo "playground ready: the bucket docs holds the README and docs/*.md, with search on"
