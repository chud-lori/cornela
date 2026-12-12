#!/bin/sh
set -eu

if [ "$(uname -s)" != "Linux" ]; then
  echo "cornela installer: Linux is required" >&2
  exit 1
fi

repo="${CORNELA_REPO:-chud-lori/cornela}"

case "$(uname -m)" in
  x86_64 | amd64)
    arch="x86_64"
    ;;
  aarch64 | arm64)
    arch="aarch64"
    ;;
  *)
    echo "cornela installer: unsupported architecture: $(uname -m)" >&2
    exit 1
    ;;
esac

version="${CORNELA_VERSION:-latest}"
prefix="${PREFIX:-/usr/local}"

if command -v curl >/dev/null 2>&1; then
  fetch="curl -fsSL"
elif command -v wget >/dev/null 2>&1; then
  fetch="wget -qO-"
else
  echo "cornela installer: curl or wget is required" >&2
  exit 1
fi

if [ "$version" = "latest" ]; then
  base_url="https://github.com/$repo/releases/latest/download"
else
  base_url="https://github.com/$repo/releases/download/$version"
fi

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

if command -v sha256sum >/dev/null 2>&1; then
  hash_cmd="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  hash_cmd="shasum -a 256"
else
  echo "cornela installer: sha256sum or shasum is required to verify the release" >&2
  exit 1
fi

archive="$tmp_dir/cornela.tar.gz"
checksum="$tmp_dir/cornela.tar.gz.sha256"

asset_version=${version#v}
archive_url="$base_url/cornela-$asset_version-$arch-linux.tar.gz"
checksum_url="$archive_url.sha256"

if [ "$version" = "latest" ]; then
  archive_url="$base_url/cornela-latest-$arch-linux.tar.gz"
  checksum_url="$archive_url.sha256"
fi

echo "downloading $archive_url"
$fetch "$archive_url" > "$archive"

echo "downloading $checksum_url"
if ! $fetch "$checksum_url" > "$checksum"; then
  echo "cornela installer: failed to fetch $checksum_url; refusing to install unverified archive" >&2
  exit 1
fi

expected=$(awk '{print $1}' "$checksum")
if [ -z "$expected" ]; then
  echo "cornela installer: checksum file is empty; refusing to install" >&2
  exit 1
fi
actual=$($hash_cmd "$archive" | awk '{print $1}')
if [ "$expected" != "$actual" ]; then
  echo "cornela installer: checksum mismatch (expected $expected, got $actual)" >&2
  exit 1
fi

workflow="$repo/.github/workflows/release.yml"
if [ "${CORNELA_SKIP_SIGNATURE:-0}" = "1" ]; then
  echo "cornela installer: CORNELA_SKIP_SIGNATURE=1 set; relying on the checksum alone" >&2
elif command -v cosign >/dev/null 2>&1; then
  bundle="$archive.sigstore.json"
  echo "downloading $archive_url.sigstore.json"
  if ! $fetch "$archive_url.sigstore.json" > "$bundle"; then
    echo "cornela installer: failed to fetch the signature bundle; refusing to install unsigned archive" >&2
    exit 1
  fi
  if [ "$version" = "latest" ]; then
    identity_flag="--certificate-identity-regexp"
    identity="^https://github\\.com/$(printf '%s' "$workflow" | sed 's/\./\\./g')@refs/tags/v"
  else
    identity_flag="--certificate-identity"
    identity="https://github.com/$workflow@refs/tags/$version"
  fi
  if ! cosign verify-blob --bundle "$bundle" "$identity_flag" "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$archive"; then
    echo "cornela installer: signature verification failed; refusing to install" >&2
    exit 1
  fi
elif command -v gh >/dev/null 2>&1; then
  if ! gh attestation verify "$archive" --repo "$repo" --signer-workflow "$workflow"; then
    echo "cornela installer: attestation verification failed; refusing to install" >&2
    exit 1
  fi
else
  echo "cornela installer: cosign or gh is required to verify the release signature; install one, or set CORNELA_SKIP_SIGNATURE=1 to rely on the checksum alone" >&2
  exit 1
fi

tar -xzf "$archive" -C "$tmp_dir"
release_dir=$(find "$tmp_dir" -maxdepth 1 -type d -name 'cornela-*-linux' | head -n 1)
if [ -z "$release_dir" ]; then
  echo "cornela installer: release archive layout is invalid" >&2
  exit 1
fi

PREFIX="$prefix" "$release_dir/install.sh"
