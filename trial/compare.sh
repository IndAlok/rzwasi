# compare.sh fixtures|programs : every pdg command on the largest functions of each file, in both builds
case $1 in
  fixtures) files=$(find -L "$RZWEB_FIXTURES" "$RZWEB_CONTAINERS" -maxdepth 2 -type f -size +100c ! -name '*.json' | sort);;
  programs) files=$(find -L "$SAMPLES/tmp/real" "$SAMPLES/work/s/fmt" "$SAMPLES/perf/same/programs" -maxdepth 2 -type f -size +1k | sort);;
  objects) files=$(ls "$SAMPLES"/tmp/real/{9p.ko,boxes1.o,many4.o} "$SAMPLES"/perf/same/programs/{aarch64,arm,ppc64le,thumb}.o 2>/dev/null || true);;
esac
echo "$files" | wc -l
mapfile -t files <<< "$files"
LIMIT=240 FUNCTIONS=${2:-6} timeout 2200 python3 test-ghidra.py "$OUT/$1" "${files[@]}" || true
# what is equal needs no copy
find "$OUT/$1" -name '*.said' -size -30c -delete; du -sh "$OUT/$1"
