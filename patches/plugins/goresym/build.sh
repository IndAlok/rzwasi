#!/usr/bin/env bash
# compiles GoReSym with the compiler and the modules that `build_plugins.py fetch` got, without the network.
set -euo pipefail
export GOMODCACHE=$(git config remote.origin.url)/.go GOPROXY=off GOFLAGS=-mod=mod GOTOOLCHAIN=local CGO_ENABLED=0
go=("$GOMODCACHE"/golang.org/toolchain@*/bin/go)
[ -x "${go[0]}" ] || go=(go)
"${go[0]}" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$1" .
# what the terms of everything in it ask for.
mkdir -p licenses/go && cp "$("${go[0]}" env GOROOT)/LICENSE" licenses/go/
"${go[0]}" list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' . | sort -u | while read -r name folder; do
	mkdir -p "licenses/$name" && cp "$folder"/LICENSE* "licenses/$name/"
done
