# all.sh: builds, runs, then again with the repairs of repairs.diff
set -e
cd "$(dirname "$0")/.."; here=$PWD
pip3 install -q meson==1.7.0
bash test-asan-build.sh --native -o $here/patched > $OUT/build.log 2>&1 || { tail -60 $OUT/build.log; exit 1; }
link() { gcc -O1 -g1 -fsanitize=address -static-libasan -Ipatched/include/librz -Ipatched/include/librz/sdb test-asan/session.c patches/rzweb_session_api.c -Wl,--start-group patched/lib/librz_*.a -Wl,--end-group -pthread -ldl -lm -lrt -lutil -o patched/bin/$1; }
link session
mkdir -p seq; for m in test-asan/meta/*.json; do n=$(basename $m .json); node test-asan/gen.cjs $m ${COUNT:-12} ${SEED:-5000} ${LENGTH:-10} seq/$n.json; done
python3 test-asan/run.py patched/bin/session $OUT/first.json test-asan/fw.json test-asan/afm14.json > $OUT/first.txt; cat $OUT/first.txt
(cd .rizin-native && git apply $here/test-asan/repairs.diff && ninja -C build install > $OUT/build2.log 2>&1) || { tail -40 $OUT/build2.log; exit 1; }
link repaired
python3 test-asan/run.py patched/bin/repaired $OUT/repaired.json test-asan/fw.json test-asan/afm14.json test-asan/afm.json > $OUT/repaired.txt; cat $OUT/repaired.txt
mkdir -p $OUT/bin; cp patched/bin/session patched/bin/repaired /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libm.so.6 $OUT/bin/
python3 test-asan/run.py patched/bin/repaired $OUT/random.json seq/*.json > $OUT/random.txt; cat $OUT/random.txt
for kind in stops raw calls; do mkdir -p $kind; for m in test-asan/meta/*.json; do node test-asan/gen2.cjs $kind $m ${COUNT:-12} ${SEED:-5000} $kind/$(basename $m .json).json; done
python3 test-asan/run.py patched/bin/repaired $OUT/$kind.json $kind/*.json > $OUT/$kind.txt; cat $OUT/$kind.txt; done
