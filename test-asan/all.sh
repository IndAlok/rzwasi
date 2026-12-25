# all.sh: builds with the series, runs, then again with repairs.diff when it is not empty
set -e
cd "$(dirname "$0")/.."; here=$PWD
pip3 install -q meson==1.7.0
bash test-asan-build.sh --native -o $here/patched > $OUT/build.log 2>&1 || { tail -60 $OUT/build.log; exit 1; }
link() { gcc -O1 -g1 -fsanitize=address -static-libasan -Ipatched/include/librz -Ipatched/include/librz/sdb test-asan/session.c patches/rzweb_session_api.c -Wl,--start-group patched/lib/librz_*.a -Wl,--end-group -pthread -ldl -lm -lrt -lutil -o patched/bin/$1; }
link session
PARTS=${PARTS:-first random stops raw calls}; has() { [[ " $PARTS " == *" $1 "* ]]; }
mkdir -p seq $OUT/bin
has first && { python3 test-asan/run.py patched/bin/session $OUT/first.json test-asan/fw.json test-asan/afm14.json > $OUT/first.txt; cat $OUT/first.txt; }
[ ! -s test-asan/repairs.diff ] || (cd .rizin-native && git apply $here/test-asan/repairs.diff && ninja -C build install > $OUT/build2.log 2>&1) || { tail -40 $OUT/build2.log; exit 1; }
link repaired
cp patched/bin/session patched/bin/repaired /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libm.so.6 $OUT/bin/
has first && { python3 test-asan/run.py patched/bin/repaired $OUT/repaired.json test-asan/fw.json test-asan/afm14.json test-asan/afm.json > $OUT/repaired.txt; cat $OUT/repaired.txt; }
has decoders && { gcc -O1 -g1 -fsanitize=address -static-libasan -Ipatched/include/librz -Ipatched/include/librz/sdb test-asan/decoders.c -Wl,--start-group patched/lib/librz_*.a -Wl,--end-group -pthread -ldl -lm -lrt -lutil -o patched/bin/decoders; python3 test-asan/decoders.py patched/bin/decoders $OUT/decoders.json ${COUNT:-400} ${SEED:-5000}; }
for kind in random stops raw calls bits; do has $kind || continue; mkdir -p $kind
for m in test-asan/meta/*.json; do n=$(basename $m .json); if [ $kind = bits ]; then node test-asan/gen3.cjs $m ${COUNT:-12} ${SEED:-5000} $kind/$n.json; elif [ $kind = random ]; then node test-asan/gen.cjs $m ${COUNT:-12} ${SEED:-5000} ${LENGTH:-10} $kind/$n.json; else node test-asan/gen2.cjs $kind $m ${COUNT:-12} ${SEED:-5000} $kind/$n.json; fi; done
python3 test-asan/run.py patched/bin/repaired $OUT/$kind.json $kind/*.json > $OUT/$kind.txt; cat $OUT/$kind.txt; done
