#!/bin/sh
set -eu
go=${GO:-go}
notice() {
    printf '\n%s\n\n' "$1"
    cat "$2"
}

notice "Go $("$go" env GOVERSION)" "$("$go" env GOROOT)/LICENSE"
for module in github.com/egoist/mygo github.com/ebitengine/purego github.com/go-text/typesetting golang.org/x/image golang.org/x/text
do
    dir=$("$go" list -mod=readonly -m -f '{{.Dir}}' "$module")
    version=$("$go" list -mod=readonly -m -f '{{.Version}}' "$module")
    notice "$module $version" "$dir/LICENSE"
    if [ "$module" = github.com/egoist/mygo ]; then
        notice "MyGo internal/shader" "$dir/internal/shader/LICENSE"
    fi
done
