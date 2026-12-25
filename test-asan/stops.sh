# stops.sh <sample>… : every command stopped at several of its questions in the package, then the same questions as without the stop
cd "$(dirname "$0")"; for f in "$@"; do timeout 1500 node --expose-gc --max-old-space-size=4000 stop.cjs $RZWEB_WASM_DIR samples/$f ${POINTS:-6} > $OUT/stops-$f.txt 2>&1 || echo "$f ended with $?"; tail -3 $OUT/stops-$f.txt | cut -c1-300; done
