#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: bash scripts/release.sh VERSION}
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
[[ -z "$(git status --porcelain)" ]] || { printf 'release: working tree changed\n' >&2; exit 1; }
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOFLAGS=-mod=vendor
export GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=1
export GOPROXY=off GOSUMDB=off GOTELEMETRY=off
unset GOROOT GOEXPERIMENT
[[ "$(go version)" == "$(cat toolchain.txt)" ]] || exit 1
bash scripts/gate.sh
revision=$(git rev-parse HEAD)
build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
mkdir -p "$build_dir/cache1" "$build_dir/cache2"
ldflags="-X example.org/auguard/internal/buildinfo.Version=$version -X example.org/auguard/internal/buildinfo.Revision=$revision"
for n in 1 2; do
 GOCACHE="$build_dir/cache$n" go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "$build_dir/au-guard-$n" ./cmd/au-guard
done
cmp "$build_dir/au-guard-1" "$build_dir/au-guard-2"
release_dir="dist/au-guard-$version"
[[ ! -e "$release_dir" ]] || { printf 'release: output exists\n' >&2; exit 1; }
mkdir -p "$release_dir"
install -m 0755 "$build_dir/au-guard-1" "$release_dir/au-guard"
"$release_dir/au-guard" version > "$release_dir/version.json"
go version -m "$release_dir/au-guard" > "$release_dir/build.txt"
rpm -q golang gcc glibc-devel > "$release_dir/packages.txt"
(cd "$release_dir" && sha256sum au-guard > SHA256SUMS)
printf 'RELEASE OK %s\n' "$release_dir"
