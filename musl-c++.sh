#!/usr/bin/env bash
# a c++ compiler for musl. debian and ubuntu have one for c only, so the c++ of the native reference comes from alpine.
# a file it is asked for lies in the working directory afterwards. the programs of the container are not here.
set -euo pipefail
top=$(cd "$(dirname "$0")" && pwd)
image=rzweb-musl-cxx
exec 9< "$0"
flock 9
if ! docker image inspect "$image" > /dev/null 2>&1; then
    printf 'FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f\nRUN apk add --no-cache g++\n' | docker build --quiet --tag "$image" - >&2
fi
flock -u 9
inside=(docker run --rm --user "$(id -u):$(id -g)" --volume "$top:$top" --workdir "$PWD" "$image")
if [[ $# = 1 && $1 = -print-file-name=* ]]; then
    "${inside[@]}" sh -c 'cp "$(g++ "$1")" .' sh "$1"
    echo "$PWD/${1#*=}"
else
    exec "${inside[@]}" g++ "$@"
fi
