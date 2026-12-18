#!/bin/sh
set -eu

REPO="qybaihe/nxa"
INSTALL_DIR="${NXA_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${NXA_VERSION:-latest}"

usage() {
  cat <<'EOF'
nxa installer — verified SHA-256 binary installation from GitHub Releases

Usage:
  curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh
  curl -fsSL https://qybaihe.github.io/nxa/install.sh | NXA_VERSION=v1.3.0 sh
  sh install.sh [--help]

Environment variables:
  NXA_VERSION            Release tag to install (default: latest, e.g. v1.3.0)
  NXA_INSTALL_DIR        Destination directory (default: $HOME/.local/bin)
  NXA_DOWNLOAD_BASE_URL  Override release download base URL (for mirrors/offline tests)
  NXA_OS                 Override detected OS (Darwin | Linux)
  NXA_ARCH               Override detected CPU arch (arm64 | aarch64 | x86_64)
EOF
}

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --help for usage)" >&2
      exit 2
      ;;
  esac
done

OS="${NXA_OS:-$(uname -s)}"
ARCH="${NXA_ARCH:-$(uname -m)}"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64)        TARGET="x86_64-apple-darwin" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64)  TARGET="x86_64-unknown-linux-musl" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS" >&2
    echo "For Windows, run: irm https://qybaihe.github.io/nxa/install.ps1 | iex" >&2
    echo "Or download from: https://github.com/${REPO}/releases" >&2
    exit 1
    ;;
esac

ARCHIVE="nxa-${TARGET}.tar.gz"

if [ -n "${NXA_DOWNLOAD_BASE_URL:-}" ]; then
  BASE_URL="${NXA_DOWNLOAD_BASE_URL%/}"
elif [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *)  TAG="v${VERSION}" ;;
  esac
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ARCHIVE} (${VERSION})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(awk -v file="$ARCHIVE" '$2 == file || $2 == ("*" file) { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED" ]; then
  echo "Failed to find SHA-256 checksum for ${ARCHIVE} in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "Neither sha256sum nor shasum found; refusing unverified install." >&2
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "SHA-256 verification failed for ${ARCHIVE}!" >&2
  echo "  expected: ${EXPECTED}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

echo "Verified SHA-256: ${ACTUAL}"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
mkdir -p "${INSTALL_DIR}"
install -m 755 "${TMP_DIR}/nxa-${TARGET}/nxa" "${INSTALL_DIR}/nxa"
if [ -f "${TMP_DIR}/nxa-${TARGET}/nxa-mcp" ]; then
  install -m 755 "${TMP_DIR}/nxa-${TARGET}/nxa-mcp" "${INSTALL_DIR}/nxa-mcp"
fi

echo "Installed nxa to ${INSTALL_DIR}/nxa"
"${INSTALL_DIR}/nxa" --version

case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH to run 'nxa' directly:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
