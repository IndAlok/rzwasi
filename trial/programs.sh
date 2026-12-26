# keystone and goresym as programs of their own: size, time and memory. the results come back in $OUT.
. "$(dirname "$0")/common.sh"
mkdir -p "$OUT/programs" && cd "$RUNNER_TEMP"
export CMAKE_POLICY_VERSION_MINIMUM=3.5 # also for the native build that llvm starts by itself
curl -sSfL -o keystone.tar.gz https://github.com/keystone-engine/keystone/archive/0.9.2.tar.gz
echo "c9b3a343ed3e05ee168d29daf89820aff9effb2c74c6803c2d9e21d55b5b7c24  keystone.tar.gz" | sha256sum -c -
tar xf keystone.tar.gz; K=$PWD/keystone-0.9.2
find "$K" -name CMakeLists.txt -exec sed -i -E 's/cmake_policy\(SET (CMP[0-9]+) OLD\)/cmake_policy(SET \1 NEW)/' {} +
mkdir k && (cd k && emcmake cmake "$K" -DCMAKE_BUILD_TYPE=Release -DBUILD_LIBS_ONLY=ON -DBUILD_SHARED_LIBS=OFF -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DLLVM_TARGETS_TO_BUILD="AArch64;ARM;Hexagon;Mips;PowerPC;Sparc;SystemZ;X86" -DPYTHON_EXECUTABLE="$(which python3)" -G Ninja > "$OUT/keystone-cmake.log" 2>&1 || { tail -40 "$OUT/keystone-cmake.log"; exit 1; }; time ninja > "$OUT/keystone-build.log" 2>&1 || { tail -40 "$OUT/keystone-build.log"; exit 1; })
L=$(find k -name libkeystone.a); ls -la $L
em++ -O2 -std=c++17 -I"$K/include" "$here/keystone_program.cpp" $L -sSTANDALONE_WASM --no-entry -sALLOW_MEMORY_GROWTH=1 -sTOTAL_STACK=1048576 -o "$OUT/programs/keystone.wasm"
go version
curl -sSfL -o goresym.tar.gz https://github.com/mandiant/GoReSym/archive/c12751d0abda8eab15dd2463f66a638d8f400285.tar.gz; tar xf goresym.tar.gz; cd GoReSym-*
time GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -buildid=' -o "$OUT/programs/goresym.wasm" .
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -buildid=' -o "$OUT/programs/goresym.native" .
cat > hello.go <<'G'
package main

import "fmt"

type point struct{ x, y int }

func main() { fmt.Println(point{1, 2}) }
G
mkdir h && mv hello.go h/main.go && (cd h && go mod init h 2>/dev/null; for t in linux/amd64 linux/arm64 windows/amd64 darwin/arm64 linux/386; do GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$OUT/programs/hello-${t//\//-}" .; done)
ls -la "$OUT/programs"; for f in "$OUT"/programs/*.wasm; do echo "$f gzip $(gzip -9c "$f" | wc -c) br $(brotli -c "$f" 2>/dev/null | wc -c)"; imports "$f" | tr '\n' ' '; echo; done
