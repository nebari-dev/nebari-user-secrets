#!/usr/bin/env bash
# Install the pinned Helm release for linux/amd64 (the CI runner) into the
# directory $1, after checking the archive's checksum.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/load-pins.sh"
: "${1:?usage: install-helm.sh <dir>}" "${HELM_VERSION:?}" "${HELM_SHA256:?}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 --max-time 120 -o "$tmp/helm.tar.gz" "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz"
echo "$HELM_SHA256  $tmp/helm.tar.gz" | sha256sum --check --quiet
mkdir -p "$1"
tar -xzf "$tmp/helm.tar.gz" -C "$tmp"
install -m 0755 "$tmp/linux-amd64/helm" "$1/helm"
