#!/bin/sh
# Run on a private directory containing the two .deb and .deb.sig files.
set -eu
dir=${1:?usage: verify-upstream.sh directory-with-official-packages}
tmp=$(mktemp -d)
trap 'rm -r -- "$tmp"' EXIT
key=5BADCA2665EF59DCF8A23D8B707F0DB480836771
curl --fail --silent --show-error --proto '=https' \
    https://raw.githubusercontent.com/Cisco-Talos/clamav-documentation/main/src/manual/cisco-talos.gpg \
    -o "$tmp/talos.asc"
gpg --batch --dearmor < "$tmp/talos.asc" > "$tmp/talos.gpg"
for arch in x86_64 aarch64
do
    file="$dir/clamav-1.5.5.linux.$arch.deb"
    gpgv --keyring "$tmp/talos.gpg" --status-fd 1 "$file.sig" "$file" > "$tmp/status"
    grep -F "[GNUPG:] VALIDSIG $key " "$tmp/status" >/dev/null
    sha256sum "$file"
done
CLAM_TEST_RELEASES="$dir" go test -count=1 ./internal/installer -run '^TestReleaseManifests$'
