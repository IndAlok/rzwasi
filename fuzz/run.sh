#!/bin/bash
# fuzz/run.sh <build> <seeds> <output> <seconds> <reader>… : one process for each reader, as many at once as the machine has processors.
# <output>/<reader> gets the inputs that reached something new, the faults and a log, <output>/report.txt the faults by place.
set -euo pipefail
here=$(dirname "$(realpath "$0")") build=$(realpath "$1") seeds=$(realpath "$2") output=$(realpath -m "$3") seconds=$4; shift 4
one() {
    local out=$output/$1 work
    mkdir -p "$out/corpus" "$out/faults"
    work=$(mktemp -d)
    cp "$seeds"/{sample,modules.yar} "$work/"
    cd "$work"
    local length words
    # a project of a small program is longer than the program, and decode reads no more.
    case $1 in project) length=200000;; decode) length=2050;; *) length=82000;; esac
    words=(); if [ -f "$seeds/$1.dict" ]; then words=("-dict=$seeds/$1.dict"); fi
    # a fault does not end the run. what the readers never free is given back with each process. the frames of each fault go to a file of its own.
    TARGET=$1 HISTORY=$out/faults ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=2048:handle_abort=1:log_path=$out/faults/report \
        "$build/bin/fuzz" -fork=1 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 -max_total_time="$seconds" -timeout=25 -rss_limit_mb=3000 -malloc_limit_mb=2048 \
        -max_len=$length -use_value_profile=1 -artifact_prefix="$out/faults/" "${words[@]}" "$out/corpus" "$seeds/$1" < /dev/null > "$out/log" 2>&1 || true
    cd /; rm -rf "$work"
}
export -f one; export output seeds build seconds
printf '%s\n' "$@" | xargs -P "$(nproc)" -I{} bash -c 'one {}'
python3 "$here/report.py" "$build" "$seeds" "$output" "$@" | tee "$output/report.txt"
