#!/usr/bin/env bash
# Writes the release assets that goreleaser has no builder for into <outdir>
# (default dist/):
#   <outdir>/user-secrets-<version>.tgz                  the chart, packaged with
#       version <version>, appVersion <tag> and image <image>:<tag> as its
#       default image (on a copy: chart/ is not modified)
#   <outdir>/nebari-user-secrets-cluster-<tag>.tar.gz    cluster/ as a tarball
# Called by .goreleaser.yml (a post-build hook of the user-secrets build) as:
#   hack/release-assets.sh <version> <tag> <outdir> <arch>
# The hook runs once per build target, so the script exits unless <arch> is
# amd64 (or empty, for a manual run).
set -euo pipefail

version="${1:?usage: release-assets.sh <version> <tag>}"
tag="${2:?usage: release-assets.sh <version> <tag>}"
out="${3:-dist}"
arch="${4:-amd64}"
[ "$arch" = amd64 ] || exit 0
image="${IMAGE:-ghcr.io/nebari-dev/nebari-user-secrets}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
mkdir -p "$out"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cp -R chart "$work/user-secrets"
# Only the top-level image line, which has no indentation.
sed -i.bak -E "s#^image: .*#image: ${image}:${tag}#" "$work/user-secrets/values.yaml"
rm -f "$work/user-secrets/values.yaml.bak"
grep -q "^image: ${image}:${tag}\$" "$work/user-secrets/values.yaml" || {
  echo "release-assets: chart/values.yaml has no top-level image line to set" >&2
  exit 1
}
helm package "$work/user-secrets" --version "$version" --app-version "$tag" --destination "$out"

tar -czf "${out}/nebari-user-secrets-cluster-${tag}.tar.gz" --transform 's#^cluster#nebari-user-secrets-cluster#' cluster
