#!/bin/bash
# fuzz/coverage.sh <seeds> <output of run.sh> <reader>… : which lines of the engine the kept inputs of these readers reach, by source file in <output>/<reader>/coverage.txt.
# the reader sessions is <output>/sessions.jsonl, asked of functions.elf in <seeds>.
set -euo pipefail
here=$(dirname "$(realpath "$0")") seeds=$(realpath "$1") output=$(realpath "$2"); shift 2
version=$(clang -dumpversion | cut -d. -f1)
tool() { command -v "$1-$version" || command -v "$1"; }
COVERAGE=1 bash "$here/build.sh" covered > "$output/build-coverage.log" 2>&1 || { tail -60 "$output/build-coverage.log"; exit 1; }
for reader; do
    work=$(mktemp -d); mkdir -p "$output/$reader"
    if [ "$reader" = sessions ]; then
        program=$(realpath covered/bin/ask)
        python3 -c 'import json, sys
for at, made in enumerate(map(json.loads, sys.stdin)):
    if made["native"]: open(f"{sys.argv[1]}/{at}.steps", "w", encoding="utf8", errors="surrogateescape").write("".join(step.replace("\n", " ") + "\n" for step in made["steps"]))' "$work" < "$output/sessions.jsonl"
        # commands run without a network. a session that ends the program writes no counts.
        (cd "$work" && printf '%s\0' *.steps | sudo unshare -n sudo -u "$USER" "PATH=$PATH" "LLVM_PROFILE_FILE=$work/%4m.profraw" xargs -0 -I{} -P "$(nproc)" bash -c \
            'own=$(mktemp -d -p .) && cp "$1" "$own" && cd "$own" && timeout 900 "$0" 5 < "../$2" > /dev/null || echo "$2 ended with $?"' "$program" "$seeds/functions.elf" {} > "$output/$reader/coverage.log" 2>&1)
    else
        program=$(realpath covered/bin/fuzz)
        cp "$seeds"/{sample,modules.yar} "$work/"
        # a program that ends too early writes no counts, so its inputs run again one by one. each has a folder of its own for the files that a reader writes.
        (cd "$work" && find "$output/$reader/corpus" "$seeds/$reader" -type f -print0 |
            TARGET=$reader LLVM_PROFILE_FILE="$work/%4m.profraw" xargs -0 -n 100 -P "$(nproc)" bash -c \
                'own=$(mktemp -d -p .) && cp sample modules.yar "$own" && cd "$own" && timeout 600 "$0" "$@" || for input; do timeout 30 "$0" "$input"; done; true' "$program" > "$output/$reader/coverage.log" 2>&1)
    fi
    "$(tool llvm-profdata)" merge -sparse "$work"/*.profraw -o "$work/all.profdata"
    "$(tool llvm-cov)" report "$program" -instr-profile="$work/all.profdata" -show-functions=false > "$output/$reader/coverage.txt"
    rm -rf "$work"
    printf '%s: %s\n' "$reader" "$(tail -1 "$output/$reader/coverage.txt" | tr -s ' ')"
done
