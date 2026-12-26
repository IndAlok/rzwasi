#!/bin/bash
# run.sh <package> <out> <target...> [share=1/4] [option=value...] : compares targets, four parts at a time. with a share only that part of the
# instructions, for a job beside others. needs python3-unicorn and gcc-multilib of ubuntu.
set -u
cd "$(dirname "$0")"
package=$(realpath "$1") out=$2
shift 2
targets=() options=() share=1/1
for word in "$@"; do
  case $word in share=*) share=${word#*=} ;; *=*) options+=("$word") ;; *) targets+=("$word") ;; esac
done
parts=$((${share#*/} * 4)) first=$(((${share%/*} - 1) * 4))
mkdir -p "$out"
for target in "${targets[@]}"; do
  unset REFERENCE
  if [[ $target == x86-* ]]; then
    bits=${target#x86-}
    export REFERENCE=$out/processor-$bits
    gcc "-m$bits" -O1 -static-pie -fPIE -o "$REFERENCE" processor.c || exit 1
  fi
  for part in $((first + 1)) $((first + 2)) $((first + 3)) $((first + 4)); do
    node compare.cjs "$package" "$target" "part=$part/$parts" out="$out" "${options[@]}" 2> "$out/$target-$part.log" &
  done
  wait
  tail -n 3 "$out/$target"-*.log | grep -v '^$' | cut -c1-300 | sort | uniq -c | sort -rn | head -12
done
