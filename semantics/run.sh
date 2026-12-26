#!/bin/bash
# run.sh <package> <out> <target...> [option=value...] : compares targets, four parts at a time. needs python3-unicorn and gcc-multilib of ubuntu.
set -u
cd "$(dirname "$0")"
package=$(realpath "$1") out=$2
shift 2
targets=() options=()
for word in "$@"; do [[ $word == *=* ]] && options+=("$word") || targets+=("$word"); done
mkdir -p "$out"
gcc -O1 -static-pie -fPIE -o "$out/processor-64" processor.c && gcc -m32 -O1 -static-pie -fPIE -o "$out/processor-32" processor.c || exit 1
for target in "${targets[@]}"; do
  [[ $target == x86-* ]] && export REFERENCE=$out/processor-${target#x86-} || unset REFERENCE
  for part in 1 2 3 4; do
    node compare.cjs "$package" "$target" part=$part/4 out="$out" "${options[@]}" 2> "$out/$target-$part.log" &
  done
  wait
  tail -n 3 "$out/$target"-?.log | grep -v '^$' | cut -c1-300 | sort | uniq -c | sort -rn | head -12
done
