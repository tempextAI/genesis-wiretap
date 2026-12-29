#!/bin/sh
# Install genesis-wiretap from GitHub Releases with SHA-256 verification.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/tempextAI/genesis-wiretap/main/install.sh | sh
#   WIRETAP_VERSION=v1.1.0 WIRETAP_INSTALL_DIR="$HOME/.local/bin" sh install.sh
set -eu

REPO="${WIRETAP_REPO:-tempextAI/genesis-wiretap}"
VERSION="${WIRETAP_VERSION:-latest}"
INSTALL_DIR="${WIRETAP_INSTALL_DIR:-$HOME/.local/bin}"

fail() {
  printf 'install.sh: %s\n' "$1" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

validate_repo() {
  case "$1" in
    *..*|*//*|/*|*/) fail "invalid WIRETAP_REPO: $1" ;;
  esac
  printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' \
    || fail "invalid WIRETAP_REPO: expected owner/name"
}

validate_tag() {
  case "$1" in
    *..*|*/*|*\\*) fail "invalid release tag: $1" ;;
  esac
  printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9._-]+$' \
    || fail "invalid release tag: $1"
}

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os" in
    Darwin)
      case "$arch" in
        arm64|aarch64) printf 'aarch64-apple-darwin' ;;
        x86_64) printf 'x86_64-apple-darwin' ;;
        *) fail "unsupported macOS architecture: $arch" ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64) printf 'x86_64-unknown-linux-musl' ;;
        aarch64|arm64) printf 'aarch64-unknown-linux-musl' ;;
        *) fail "unsupported Linux architecture: $arch" ;;
      esac
      ;;
    *) fail "unsupported OS: $os (use install.ps1 on Windows)" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}' | tr '[:upper:]' '[:lower:]'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}' | tr '[:upper:]' '[:lower:]'
  else
    fail "sha256sum or shasum is required to verify the downloaded archive"
  fi
}

resolve_version() {
  if [ "$VERSION" != "latest" ]; then
    validate_tag "$VERSION"
    printf '%s' "$VERSION"
    return
  fi
  api_url="https://api.github.com/repos/${REPO}/releases/latest"
  tag=$(curl -fsSL --proto '=https' --tlsv1.2 "$api_url" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)
  [ -n "$tag" ] || fail "could not resolve latest release tag from $api_url"
  validate_tag "$tag"
  printf '%s' "$tag"
}

for cmd in curl tar mktemp awk sed find grep tr install mv; do
  need_cmd "$cmd"
done

validate_repo "$REPO"
TARGET=$(detect_target)
TAG=$(resolve_version)
ARCHIVE="genesis-wiretap-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/wiretap-install.XXXXXX")
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf 'Downloading %s (%s)...\n' "$ARCHIVE" "$TAG"
curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED=$(tr -d '\r' < "${TMP_DIR}/SHA256SUMS.txt" \
  | awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) {print $1}' \
  | head -n 1 \
  | tr '[:upper:]' '[:lower:]')
printf '%s\n' "$EXPECTED" | grep -Eq '^[0-9a-f]{64}$' \
  || fail "valid SHA-256 checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt"

ACTUAL=$(sha256_file "${TMP_DIR}/${ARCHIVE}")
[ "$EXPECTED" = "$ACTUAL" ] || fail "SHA-256 mismatch for ${ARCHIVE}: expected ${EXPECTED}, got ${ACTUAL}"
printf 'Verified SHA-256: %s\n' "$ACTUAL"

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
BIN_SRC=$(find "$TMP_DIR" -maxdepth 3 -type f -name genesis-wiretap | head -n 1)
[ -n "$BIN_SRC" ] || fail "genesis-wiretap binary not found in archive"

mkdir -p "$INSTALL_DIR"
STAGE_BIN="${INSTALL_DIR}/.genesis-wiretap.tmp.$$"
install -m 0755 "$BIN_SRC" "$STAGE_BIN"
mv -f "$STAGE_BIN" "${INSTALL_DIR}/genesis-wiretap"
printf 'Installed %s/genesis-wiretap (%s)\n' "$INSTALL_DIR" "$TAG"

ACTIVE=$(command -v genesis-wiretap 2>/dev/null || true)
if [ -z "$ACTIVE" ]; then
  printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
elif [ "$ACTIVE" != "${INSTALL_DIR}/genesis-wiretap" ]; then
  printf 'Warning: PATH currently resolves genesis-wiretap to %s instead of %s/genesis-wiretap.\n' "$ACTIVE" "$INSTALL_DIR" >&2
  printf 'Put %s earlier in PATH or remove the older binary, then run `genesis-wiretap doctor --env`.\n' "$INSTALL_DIR" >&2
fi
