#!/bin/bash
# fuzz/coverage.sh <seeds> <output of run.sh> <reader>… : which lines of the engine the kept inputs of these readers reach, by source file in <output>/<reader>/coverage.txt.
set -euo pipefail
here=$(dirname "$(realpath "$0")") seeds=$(realpath "$1") output=$(realpath "$2"); shift 2
version=$(clang -dumpversion | cut -d. -f1)
tool() { command -v "$1-$version" || command -v "$1"; }
COVERAGE=1 bash "$here/build.sh" covered > "$output/build-coverage.log" 2>&1 || { tail -60 "$output/build-coverage.log"; exit 1; }
program=$(realpath covered/bin/fuzz)
for reader; do
    work=$(mktemp -d); cp "$seeds/sample" "$work/"
    # an input that ends the program takes only its own part of the counts with it.
    (cd "$work" && find "$output/$reader/corpus" "$seeds/$reader" -type f -print0 |
        TARGET=$reader LLVM_PROFILE_FILE="$work/%p.profraw" xargs -0 -n 100 -P "$(nproc)" timeout 600 "$program" < /dev/null > /dev/null 2>&1) || true
    "$(tool llvm-profdata)" merge -sparse "$work"/*.profraw -o "$work/all.profdata"
    "$(tool llvm-cov)" report "$program" -instr-profile="$work/all.profdata" -show-functions=false > "$output/$reader/coverage.txt"
    rm -rf "$work"
    printf '%s: %s\n' "$reader" "$(tail -1 "$output/$reader/coverage.txt" | tr -s ' ')"
done
