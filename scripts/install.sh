#!/bin/sh
# Flashscribe installer.
#
#   curl -fsSL https://raw.githubusercontent.com/flashscribe/flashscribe/master/scripts/install.sh | sh
#
# Downloads the release for this OS and CPU, checks its SHA-256, installs
# `flashscribe` and `fsc`, then runs `flashscribe up` (credentials, TLS,
# service) unless FLASHSCRIBE_NO_UP=1.
#
# Environment:
#   FLASHSCRIBE_VERSION  release tag, e.g. v0.1.0 (default: latest)
#   FLASHSCRIBE_BIN_DIR  install directory (default: /usr/local/bin as root,
#                        ~/.local/bin otherwise)
#   FLASHSCRIBE_NO_UP    set to 1 to only install the binaries
#   FLASHSCRIBE_DOWNLOAD_URL  directory holding the release assets (a mirror;
#                        overrides FLASHSCRIBE_VERSION)
#   FLASHSCRIBE_UP_ARGS  extra arguments for `flashscribe up` (e.g. "--yes /mnt/disk{1...4}")
set -eu

repo="flashscribe/flashscribe"
say() { printf 'flashscribe-install: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }

case "$(uname -s)" in
  Linux) os=unknown-linux-musl ;;
  Darwin) os=apple-darwin ;;
  *) die "unsupported OS $(uname -s); build from source: cargo install --git https://github.com/$repo fs-server fs-cli" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) die "unsupported CPU $(uname -m)" ;;
esac
target="$arch-$os"
asset="flashscribe-$target.tar.gz"
version="${FLASHSCRIBE_VERSION:-latest}"
if [ -n "${FLASHSCRIBE_DOWNLOAD_URL:-}" ]; then
  base="${FLASHSCRIBE_DOWNLOAD_URL%/}"
elif [ "$version" = latest ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi

if [ "$(id -u)" = 0 ]; then bin="${FLASHSCRIBE_BIN_DIR:-/usr/local/bin}"; else bin="${FLASHSCRIBE_BIN_DIR:-$HOME/.local/bin}"; fi
command -v curl >/dev/null 2>&1 || die "curl is required"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
say "downloading $asset ($version)"
curl -fsSL "$base/$asset" -o "$tmp/$asset" || die "download failed: $base/$asset"
curl -fsSL "$base/$asset.sha256" -o "$tmp/$asset.sha256" || die "checksum download failed"
want="$(cut -d' ' -f1 <"$tmp/$asset.sha256")"
if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum "$tmp/$asset" | cut -d' ' -f1)"
else got="$(shasum -a 256 "$tmp/$asset" | cut -d' ' -f1)"; fi
[ "$want" = "$got" ] || die "checksum mismatch for $asset (want $want, got $got)"

tar -xzf "$tmp/$asset" -C "$tmp"
mkdir -p "$bin"
for b in flashscribe fsc; do
  install -m 0755 "$tmp/$b" "$bin/$b" 2>/dev/null || { cp "$tmp/$b" "$bin/$b"; chmod 0755 "$bin/$b"; }
done
say "installed $("$bin/flashscribe" version) and fsc to $bin"
case ":$PATH:" in *":$bin:"*) ;; *) say "note: $bin is not on PATH" ;; esac

if [ "${FLASHSCRIBE_NO_UP:-0}" != 1 ]; then
  # shellcheck disable=SC2086 # word splitting of FLASHSCRIBE_UP_ARGS is intended
  if [ -t 0 ] || [ -n "${FLASHSCRIBE_UP_ARGS:-}" ]; then
    exec "$bin/flashscribe" up ${FLASHSCRIBE_UP_ARGS:-}
  elif [ -r /dev/tty ]; then
    exec "$bin/flashscribe" up </dev/tty
  else
    exec "$bin/flashscribe" up --yes
  fi
fi
