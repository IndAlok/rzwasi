# repairs.sh : a command stopped at many of its questions and run again, then random sequences in the package with and without the repairs
cd "$(dirname "$0")"; P=$RZWEB_WASM_DIR; Q=$RZWEB_OLDER_WASM_DIR
sweep() { local p=$1 f=$2 x=$3 total from; total=$(TO=0 node --expose-gc sweep.cjs $p samples/$f "$x" 1 | tee /dev/stderr | sed -n 's/.* questions \([0-9]*\) .*/\1/p'); for ((i = 0; i < ${CHUNKS:-6}; i++)); do from=$((1 + total * i / ${CHUNKS:-6})); FROM=$from TO=$((total * (i + 1) / ${CHUNKS:-6})) timeout 600 node --expose-gc --max-old-space-size=3000 sweep.cjs $p samples/$f "$x" $((total / 90 + 1)) | tail -n +2 | cut -c1-300 || echo "ended with $?"; done; }
echo "== without"; sweep $Q thumb.o aa 2>&1 | grep -c "missing\|<>"
echo "== with"; for f in ${SAMPLES_OF:-thumb.o optimized tables a64.o}; do for x in aa aaa; do echo "-- $f $x"; sweep $P $f $x 2>&1; done; done
echo "== answers"; for m in meta/*.json; do n=$(basename $m .json); node gen.cjs $m ${COUNT:-10} ${SEED:-9100} 12 r.json; for k in old:$Q new:$P; do LIMIT=20000 timeout 900 node --expose-gc run.cjs ${k#*:} r.json r.${k%%:*} 2>&1 | tail -2; done; echo "-- $n"; SHOW=4 node diff.cjs r.json r.new r.old | cut -c1-600; done
