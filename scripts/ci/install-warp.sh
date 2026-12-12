#!/usr/bin/env bash
# Installs the newest warp release that has a plain Linux x86-64 archive,
# checked against the release's own checksums before it is installed to
# /usr/local/bin. Needs `gh` (GH_TOKEN) and sudo. Used by CI.
set -euo pipefail
D=$(mktemp -d) && cd "$D"
# Asset names change between releases, and some releases ship only an RDMA
# build: take the newest release with a plain Linux x86-64 archive, checked
# against its checksums list or its own .sha256sum file.
gh api 'repos/minio/warp/releases?per_page=30' \
  --jq '.[] | select(.draft | not) | .tag_name as $t | .assets[] | "\($t) \(.name)"' > assets.txt
tarball=$(grep -iE ' warp_[^ ]*linux[_-](x86_64|amd64)\.tar\.gz$' assets.txt | head -1)
[ -n "$tarball" ] || { echo "no plain Linux x86-64 warp archive in recent releases"; cat assets.txt; exit 1; }
tag=${tarball%% *}; tarball=${tarball#* }
sums=$(grep "^$tag " assets.txt | cut -d' ' -f2 | grep -iE "^($tarball\.sha256(sum)?|.*checksums?\.txt)$" | head -1)
[ -n "$sums" ] || { echo "warp $tag has no checksums for $tarball"; exit 1; }
echo "warp $tag: $tarball, checked with $sums"
gh release download "$tag" -R minio/warp --pattern "$tarball" --pattern "$sums"
# A per-file checksum may be the bare hash, without the name.
[ "$(awk '{print NF; exit}' "$sums")" = 1 ] && echo "$(cat "$sums")  $tarball" > "$sums"
sha256sum -c --ignore-missing "$sums"
tar -xzf "$tarball"
sudo install -m 0755 "$(find . -type f -name warp | head -1)" /usr/local/bin/warp
warp --version
