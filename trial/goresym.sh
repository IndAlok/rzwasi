# goresym in both engines on programs of several go versions. the answers come back in $OUT.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); R=$(dirname "$RZWEB_NATIVE")/../full/bin/rizin; [ -x "$R" ] || R=$NATIVE/full/bin/rizin
mkdir -p "$OUT/goresym" "$RUNNER_TEMP/h" && cd "$RUNNER_TEMP/h"
cat > main.go <<'G'
package main

import (
	"fmt"
	"sync/atomic"
)

type inner struct {
	small uint8
	wide  uint64
}
type point struct {
	x      int8
	y      int64
	names  [3]*string
	in     inner
	inner
	text   string
	list   []point
	any    interface{}
	next   *point
	flag   bool
	number int32
}

var counter int64

func main() { atomic.AddInt64(&counter, 1); fmt.Println(point{x: 1, y: 2}, inner{}) }
G
printf 'module h\n\ngo 1.12\n' > go.mod
for v in 1.12.17 1.16.15 1.17.13 1.18.10 1.20.14 1.26; do
	if [ $v = 1.26 ]; then go=go; else go install "golang.org/dl/go$v@latest" && "$(go env GOPATH)/bin/go$v" download > /dev/null 2>&1; go=$(go env GOPATH)/bin/go$v; fi
	for t in linux/amd64 linux/386 linux/arm64 windows/amd64; do
		f=h-$v-${t//\//-}; GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 GOTOOLCHAIN=local "$go" build -trimpath -ldflags='-s -w' -o "$OUT/goresym/$f" . || { echo "no $f"; continue; }
		echo "== $f"; for m in '*' j; do n=$f-${m/\*/star}; "$R" -N -q -c "goresym$m" "$OUT/goresym/$f" > "$OUT/goresym/$n.txt" 2> "$OUT/goresym/$n.err" || true; done
		time "$R" -N -q -c 'goresym;afl~?;afl~fcn.?;tsl~?;tsc main_point;goresym;ts~?' "$OUT/goresym/$f" 2>&1 | tail -40
		node "$here/L.cjs" "$RZWEB_WASM_DIR" "/h=$OUT/goresym/$f" -- 'open /h' 'goresym' 'afl~?' 'tsl~?' 'tsc main_point' 'goresym*~?' 2>&1 | tail -30 || true
	done
done
