#!/bin/sh
# Embed the exact local helper for this architecture. Nothing is fetched at runtime.
set -eu
go=${GO:-go}
arch=$1
out=$2
case "$arch" in amd64|arm64) ;; *) exit 2 ;; esac
export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
tmp=$(mktemp -d /tmp/clamav-build.XXXXXXXXXX)
trap 'rm -f "$tmp/guard" "$tmp/guard.gz" "$tmp/overlay.json"; rmdir "$tmp"' EXIT
"$go" build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$tmp/guard" ./cmd/clamav-guard
gzip -n -c "$tmp/guard" > "$tmp/guard.gz"
printf '{"Replace":{"internal/app/payload/guard":"%s/guard.gz"}}\n' "$tmp" > "$tmp/overlay.json"
"$go" build -overlay="$tmp/overlay.json" -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$out" .
