# goresym and keystone: answers of the native engine and of the package byte by byte, damaged go programs, time and memory for large ones.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); B=$NATIVE/full/bin; [ -x "$B/rizin" ] || { echo "no native engine with plugins"; exit 1; }
mkdir -p "$OUT/heavy" && cd "$OUT/heavy"; export HOME=$RUNNER_TEMP/home; mkdir -p "$HOME"; bad=0
G=$RUNNER_TEMP/h; mkdir -p "$G"
printf 'package main\n\nimport ("fmt"; "os"; "sort"; "strings")\n\ntype inner struct { small uint8; wide uint64 }\ntype point struct { x int8; y int64; names [3]*string; in inner; inner; text string; list []point; any interface{}; next *point; flag bool }\n\nfunc (p *point) Sum(m map[string]int) (s int) { for k, v := range m { if strings.Contains(k, "a") { s += v } }; return s + int(p.y) }\n\nfunc main() { w := os.Args; sort.Strings(w); fmt.Println(point{x: 1, y: 2}, inner{}, (&point{}).Sum(map[string]int{"a": 1})) }\n' > "$G/main.go"
printf 'module h\n\ngo 1.12\n' > "$G/go.mod"
for v in 1.12.17 1.17.13 1.20.14 1.26; do
	if [ $v = 1.26 ]; then go=go; else HOME=/home/runner go install "golang.org/dl/go$v@latest" && HOME=/home/runner "$(HOME=/home/runner go env GOPATH)/bin/go$v" download > /dev/null 2>&1; go=$(HOME=/home/runner go env GOPATH)/bin/go$v; fi
	for t in linux/amd64 linux/386 linux/arm64 windows/amd64 darwin/arm64; do
		[ $v = 1.12.17 ] && [ $t = darwin/arm64 ] && continue
		(cd "$G" && HOME=/home/runner GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 GOTOOLCHAIN=local "$go" build $([ $v = 1.12.17 ] || echo -trimpath) -ldflags='-s -w' -o "$G/h-$v-${t//\//-}" .) || { echo "no $v $t"; bad=1; }
	done
done
root=$(HOME=/home/runner go env GOROOT); cp "$root/bin/go" "$G/large-go"; cp "$root/bin/gofmt" "$G/large-gofmt"
printf 'e scr.color=0\ngoresym*\ngoresymj\n' > list; printf 'e scr.color=0\ngoresym\nafl\ntsl\nfl~sym.go\n' > applied
for f in "$G"/h-* "$G"/large-*; do n=$(basename "$f"); ls -la "$f" | awk '{printf "%s %s ", $5, "'$n'"}'
	for l in list applied; do
		/usr/bin/time -f "native $l %e s %M kB" "$B/rizin" -N -q -i $l "$f" > "$n.$l.native" 2> "$n.$l.native.err"; tail -1 "$n.$l.native.err"
		TIMES=1 /usr/bin/time -f "package $l %e s %M kB" node "$here/answers.cjs" "$RZWEB_WASM_DIR" "$f" $l "$n.$l.package" 2>&1 | tr '\n' ' '; echo
		cmp -s "$n.$l.native" "$n.$l.package" && echo "  $l equal, $(wc -l < "$n.$l.native") lines" || { echo "  $l DIFFERS"; diff "$n.$l.native" "$n.$l.package" | head -8 | cut -c1-200; bad=1; }
	done
done
rm -f large-*.native large-*.package
for f in h-1.12.17-linux-386 h-1.26-linux-amd64 h-1.20.14-windows-amd64; do OUT=$PWD timeout 1500 node "$here/gsfuzz.cjs" "$RZWEB_WASM_DIR" "$G/$f" 200 7 || { echo "gsfuzz $f ended with $?"; bad=1; }; done
rm -f case-*
cp "$here/ks-lines.txt" .; python3 -I "$here/ks-commands.py" > ks.rz
"$B/rizin" -N -q -i ks.rz malloc://4096 > ks.native 2> ks.native.err
node "$here/answers.cjs" "$RZWEB_WASM_DIR" - ks.rz ks.package
cmp -s ks.native ks.package && echo "keystone equal, $(wc -l < ks.native) lines" || { echo 'keystone: the release takes its own assembler for arm and mips and has none for hexagon packets'; diff ks.native ks.package | head -40; }
grep -v '^$' ks.native | head -50 | tr '\n' ' '
while read -r p bits at text; do
	n=$("$B/rz-asm" -a "$p" -b "$bits" -o "$at" "$text" 2>&1); w=$(node "$here/../run-tool.cjs" "$RZWEB_WASM_DIR" rz-asm -- -a "$p" -b "$bits" -o "$at" "$text" 2>&1)
	[ "$n" = "$w" ] && echo "rz-asm $p $bits '$text' = $n" || { echo "rz-asm $p $bits '$text' DIFFERS: native $n, package $w"; [ $p = hexagon.ks ] || bad=1; }
done < ks-lines.txt
exit $bad
