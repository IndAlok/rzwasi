#!/bin/bash
# fuzz/found.sh <build> <seeds> <log> : the inputs of fuzz/found once ended an engine or never came back. each one has to pass now.
set -uo pipefail
here=$(dirname "$(realpath "$0")") build=$(realpath "$1") seeds=$(realpath "$2") log=$(realpath -m "$3") bad=0 count=0
: > "$log"
for input in "$here"/found/*/*; do
    work=$(mktemp -d); cp "$seeds"/{sample,modules.yar} "$work/"; cd "$work" || exit 1
    reader=$(basename "$(dirname "$input")") steps=/dev/null
    command=("$build/bin/fuzz" -timeout=25 -rss_limit_mb=3000 "$input")
    # steps of a session, see ask.c
    if [ "$reader" = ask ]; then command=(timeout 60 "$build/bin/ask" 25) steps=$input; fi
    TARGET=$reader ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=2048 "${command[@]}" < "$steps" >> "$log" 2>&1 ||
        { echo "failed: ${input#"$here"/}"; bad=1; }
    count=$((count + 1)); cd /; rm -rf "$work"
done
echo "$count known inputs"
exit $bad
