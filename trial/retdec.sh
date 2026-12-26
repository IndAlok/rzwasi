# retdec as a program: retdec.sh wasm or retdec.sh native. size, time and memory, and its answers for functions of three sizes.
. "$(dirname "$0")/common.sh"
way=$1; mkdir -p "$OUT/retdec" && cd "$RUNNER_TEMP"
export CMAKE_POLICY_VERSION_MINIMUM=3.5 CXXFLAGS='-include cstdint' # newer c++ libraries do not bring it along
get() { curl -sSfL "$1" | tar xz; }
get https://github.com/rizinorg/retdec/archive/8272d0355794f8b8a63d8611b1dea50b4f2d87c3.tar.gz; R=$(ls -d "$PWD"/retdec-*)
get https://github.com/avast/llvm/archive/a776c2a976ef64d9cd84d7ee71d0e4a04aa117a1.tar.gz; V=$(ls -d "$PWD"/llvm-*)
find "$V" "$R" -name CMakeLists.txt -exec sed -i -E 's/cmake_policy\(SET (CMP[0-9]+) OLD\)/cmake_policy(SET \1 NEW)/' {} +
cat "$R/LICENSE" "$R/LICENSE-THIRD-PARTY" > "$OUT/retdec/licenses.txt"; du -sh "$R"/support/*
sudo apt-get install -y -q ninja-build libssl-dev zlib1g-dev autoconf automake libtool time > /dev/null
run() { local log=$OUT/retdec/$1.log; shift; "$@" > "$log" 2>&1 || { grep -n -i -A8 'error' "$log" | head -60; tail -30 "$log"; exit 1; }; }
MORE=(-DLLVM_LOCAL_DIR="$V" -DCMAKE_HAVE_LIBC_PTHREAD=1 -DRETDEC_COMPILE_YARA=OFF -DRETDEC_ENABLE=retdec-decompiler)
if [ "$way" = wasm ]; then
  run tblgen-configure cmake -S "$V" -B tb -G Ninja -DCMAKE_BUILD_TYPE=Release -DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_BENCHMARKS=OFF -DLLVM_INCLUDE_TOOLS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_ENABLE_ZLIB=OFF -DLLVM_ENABLE_TERMINFO=OFF
  run tblgen ninja -C tb llvm-tblgen
  sed -i "s|-DLLVM_TARGETS_TO_BUILD=X86|-DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_TABLEGEN=$PWD/tb/bin/llvm-tblgen -DLLVM_ENABLE_THREADS=OFF -DLLVM_ENABLE_ZLIB=OFF -DLLVM_HOST_TRIPLE=x86_64-unknown-linux-gnu -DLLVM_DEFAULT_TARGET_TRIPLE=x86_64-unknown-linux-gnu|" "$R/deps/llvm/CMakeLists.txt"
  sed -i 's|--without-crypto|--without-crypto --host=wasm32-unknown-emscripten AR=emar RANLIB=emranlib NM=emnm|' "$R/deps/yara/CMakeLists.txt"
  # the memory of the machine is not known here, 4 gb is what the program can have.
  sed -i 's/^\s*#include <sys\/sysinfo.h>/struct sysinfo { unsigned long totalram, mem_unit; };\nstatic int sysinfo(struct sysinfo *i) { i->totalram = 4294901760; i->mem_unit = 1; return 0; }/' "$R/src/utils/memory.cpp"; grep -n 'sysinfo' "$R/src/utils/memory.cpp"
  sed -i 's|set(YARA_BUILD_COMMAND ${YARA_MAKE_PROGRAM} -j|set(YARA_BUILD_COMMAND ${YARA_MAKE_PROGRAM} -C libyara -j|' "$R/deps/yara/CMakeLists.txt"
  grep -q 'C libyara' "$R/deps/yara/CMakeLists.txt"
  sed -i 's/return !!(STATVFS_F_FLAG(Vfs) & MNT_LOCAL);/return true;/' "$V/lib/Support/Unix/Path.inc"; grep -n 'MNT_LOCAL' "$V/lib/Support/Unix/Path.inc" || true
  sed -i 's/defined(__linux__)/(defined(__linux__) || defined(__EMSCRIPTEN__))/' "$R/deps/whereami/whereami/whereami.c"
  export EMCC_CFLAGS=-fwasm-exceptions
  embuilder build zlib > /dev/null 2>&1; Z=$(em-config CACHE)/sysroot
  curl -sSfL -o openssl.tar.gz https://github.com/openssl/openssl/releases/download/openssl-3.0.15/openssl-3.0.15.tar.gz; sha256sum openssl.tar.gz; tar xf openssl.tar.gz; O=$PWD/openssl-3.0.15
  (cd "$O"; export CC=emcc AR=emar RANLIB=emranlib
    run openssl-configure ./Configure linux-generic32 no-asm no-shared no-threads no-tests no-engine no-dso no-sock no-ui-console no-secure-memory no-afalgeng -DNO_SYSLOG
    run openssl make -j"$(nproc)" build_generated libcrypto.a)
  export CMAKE_TOOLCHAIN_FILE; CMAKE_TOOLCHAIN_FILE=$(em-config EMSCRIPTEN_ROOT)/cmake/Modules/Platform/Emscripten.cmake
  touch "$O/libssl.a"
  MORE+=(-DOPENSSL_CRYPTO_LIBRARY="$O/libcrypto.a" -DOPENSSL_SSL_LIBRARY="$O/libssl.a" -DOPENSSL_INCLUDE_DIR="$O/include" -DZLIB_LIBRARY="$Z/lib/wasm32-emscripten/libz.a" -DZLIB_INCLUDE_DIR="$Z/include"
    "-DCMAKE_EXE_LINKER_FLAGS=-sINITIAL_MEMORY=64MB -sALLOW_MEMORY_GROWTH=1 -sMAXIMUM_MEMORY=4GB -sSTACK_SIZE=16MB -sNODERAWFS=1 -sEXIT_RUNTIME=1")
fi
# the program of the plug-in, linked like retdec-decompiler.
cp "$here/retdec/retdec_program.cpp" "$R/src/retdec-decompiler/"
{ printf 'static const char settings[] = R"JSON('; cat "$R/src/retdec-decompiler/decompiler-config.json"; echo ')JSON";'; } > "$R/src/retdec-decompiler/settings.h"
cat >> "$R/src/retdec-decompiler/CMakeLists.txt" <<'M'
add_executable(retdec-program retdec_program.cpp)
target_compile_features(retdec-program PUBLIC cxx_std_17)
target_link_libraries(retdec-program retdec::retdec retdec::config retdec::deps::rapidjson
	-Wl,--whole-archive retdec::bin2llvmir -Wl,--no-whole-archive
	-Wl,--whole-archive retdec::llvmir2hll -Wl,--no-whole-archive)
M
run configure cmake -S "$R" -B rd -G Ninja -DCMAKE_BUILD_TYPE=Release "${MORE[@]}"
SECONDS=0
run llvm-configure ninja -C rd external/src/llvm-project-stamp/llvm-project-configure
run llvm ninja -k 0 -C rd/external/src/llvm-project-build # all its errors at once
run build ninja -k 0 -C rd retdec-decompiler retdec-program; echo "built in $SECONDS s"
found=$(find rd/src/retdec-decompiler -name 'retdec-*' -type f \( -name '*.wasm' -o -name '*.js' -o -perm -u+x \)); cp $found "$OUT/retdec/"; ls -la "$OUT/retdec"
for f in "$OUT"/retdec/*.wasm; do [ -f "$f" ] && echo "gzip $(gzip -9c "$f" | wc -c)" && imports "$f" | tr '\n' ' '; done || true
# three functions, 5, 60 and 1,500 blocks, for the processors that gcc is here for.
python3 - > f.c <<'P'
print('#include <stdio.h>\n#include <string.h>\nint small(int n) { int s = 0; for (int i = 0; i < n; i++) s += i * i; return s; }')
for name, count in ('medium', 30), ('large', 750):
    print(f'int {name}(int a, int b, const char *t) {{ int r = 0;')
    for i in range(count):
        print(f' if ((a ^ {i * 7919 % 1000}) > b) {{ r += b * {i + 3}; t++; }} else r ^= a >> {i % 7};')
    print(' return r + (int)strlen(t); }')
print('int main(int c, char **v) { printf("%d %d %d\\n", small(c), medium(c, 2, v[0]), large(c, 3, v[0])); return 0; }')
P
gcc -O1 -o f-x64 f.c; clang -O1 -c --target=aarch64-linux-gnu -ffreestanding -o /dev/null f.c 2>/dev/null || true; gcc -m32 -O1 -o f-x86 f.c 2>/dev/null || true
mkdir -p bin share/retdec; cp "$OUT"/retdec/retdec-{decompiler,program}* bin/ # it reads its settings only from ../share/retdec
python3 - "$R" share/retdec/decompiler-config.json <<'P'
import json, sys
root = sys.argv[1] + '/support'
c = json.load(open(sys.argv[1] + '/src/retdec-decompiler/decompiler-config.json'))
p = c['decompParams']
p['ordinalNumDirectory'] = root + '/ordinals/'
p['staticSignPaths'] = []
p['cryptoPatternPaths'] = []
p['libraryTypeInfoPaths'] = [f'{root}/types/{n}.json' for n in ('arm', 'cstdlib', 'linux', 'windows', 'windrivers')]
json.dump(c, open(sys.argv[2], 'w'), indent=1)
P
ls "$R"/support/types | head -20
[ "$way" = wasm ] && P=(node bin/retdec-decompiler.js) || P=(bin/retdec-decompiler)
[ "$way" = wasm ] && Q=(node bin/retdec-program.js) || Q=(bin/retdec-program)
for file in f-x64 f-x86; do [ -f $file ] || continue
  for name in small medium large; do
    timeout 900 /usr/bin/time -f "$way $file $name: %e s, %M kB" "${P[@]}" --no-memory-limit --select-decode-only --select-functions $name -f json-human -o "$OUT/retdec/$file-$name.json" $file > "$OUT/retdec/$file-$name.log" 2> err || echo "$file $name failed"
    tail -3 err
  done
done
for name in small medium; do # the request that the plug-in would send
  python3 - f-x64 $name > request.json <<'P'
import json, subprocess, sys
file, name = sys.argv[1:]
rows = [r.split() for r in subprocess.check_output(['nm', '-S', '--defined-only', file], text=True).splitlines()]
functions = [{'name': r[3], 'startAddr': hex(int(r[0], 16)), 'endAddr': hex(int(r[0], 16) + int(r[1], 16)), 'fncType': 'userDefined'} for r in rows if len(r) == 4 and r[2] in 'tT']
one = next(f for f in functions if f['name'] == name)
json.dump({'file': file, 'functions': functions, 'globals': [], 'ranges': [{'start': int(one['startAddr'], 16), 'end': int(one['endAddr'], 16)}]}, sys.stdout)
P
  timeout 900 /usr/bin/time -f "$way program $name: %e s, %M kB" "${Q[@]}" < request.json > "$OUT/retdec/program-$name.json" 2> err || echo "program $name failed"
  tail -5 err; head -c 600 "$OUT/retdec/program-$name.json"; echo
done
cp f.c f-x64 "$OUT/retdec/"; ls -la "$OUT/retdec"
