#!/usr/bin/env bash
# vigil installer for Linux and macOS.
#   curl -fsSL https://raw.githubusercontent.com/TyrusRC/vigil/main/install.sh | bash
# Environment:
#   VIGIL_VERSION      release tag to install (default: latest)
#   VIGIL_INSTALL_DIR  target directory (default: /usr/local/bin if writable, else ~/.local/bin)
set -euo pipefail

REPO="TyrusRC/vigil"
BASE="https://github.com/${REPO}/releases"

die() { echo "install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required"; }

need curl
need uname

case "$(uname -s)" in
  Linux)  os=linux ;;
  Darwin) os=darwin ;;
  *) die "unsupported OS $(uname -s); on Windows download the .exe from ${BASE}" ;;
esac
case "$(uname -m)" in
  x86_64|amd64)  arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

if [ -n "${VIGIL_INSTALL_DIR:-}" ]; then
  dir="$VIGIL_INSTALL_DIR"
elif [ -w /usr/local/bin ]; then
  dir=/usr/local/bin
else
  dir="$HOME/.local/bin"
fi

if [ -n "${VIGIL_VERSION:-}" ]; then
  url_base="${BASE}/download/${VIGIL_VERSION}"
else
  url_base="${BASE}/latest/download"
fi

asset="vigil-${os}-${arch}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

if curl -fsSL "${url_base}/${asset}" -o "${tmp}/${asset}" 2>/dev/null \
   && curl -fsSL "${url_base}/checksums.txt" -o "${tmp}/checksums.txt" 2>/dev/null; then
  want="$(awk -v f="$asset" '$2==f || $2=="*"f {print $1}' "${tmp}/checksums.txt")"
  [ -n "$want" ] || die "no checksum listed for ${asset}"
  [ "$(sha256_of "${tmp}/${asset}")" = "$want" ] || die "checksum mismatch for ${asset}; refusing to install"
  mkdir -p "$dir"
  install -m 0755 "${tmp}/${asset}" "${dir}/vigil"
  echo "Installed $("${dir}/vigil" --version 2>/dev/null || echo vigil) to ${dir}/vigil"
else
  echo "No prebuilt release found for ${os}/${arch}; building from source with Go."
  need go
  GOBIN="$dir" go install "github.com/${REPO}/cmd/vigil@${VIGIL_VERSION:-latest}"
  echo "Installed vigil to ${dir}/vigil"
fi

case ":$PATH:" in
  *":${dir}:"*) ;;
  *) echo "Note: ${dir} is not on your PATH. Add it:  export PATH=\"${dir}:\$PATH\"" ;;
esac
echo "Update later with: vigil update"
