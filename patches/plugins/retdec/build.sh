#!/usr/bin/env bash
# compiles retdec with everything that it needs as one program: build.sh wasm|js|native <output>, in the folder of the plug-in, without the network.
# build.sh ordinals packs the lists of numbered functions.
# js is for browsers whose webassembly has no exceptions.
set -euo pipefail
if [ "$1" = ordinals ]; then
	# one file for each processor instead of 1,393: where each library lies, an empty line, their lines.
	python3 - <<'P'
from pathlib import Path
for arch in 'arm', 'x86':
    files = [(p.stem, p.read_bytes().rstrip(b'\n') + b'\n') for p in sorted(Path(f'retdec/support/ordinals/{arch}').glob('*.ord'))]
    at, head = 0, []
    for name, body in files:
        head.append(f'{name} {at} {len(body)}\n'); at += len(body)
    Path(f'{arch}.ord').write_bytes(''.join(head).encode() + b'\n' + b''.join(body for _, body in files))
P
	exit
fi
way=$1 out=$2 top=$PWD
unset CC CXX AR CFLAGS LDFLAGS
export CMAKE_POLICY_VERSION_MINIMUM=3.5 SOURCE_DATE_EPOCH=1 CXXFLAGS='-include cstdint' # newer c++ libraries do not bring it along
find llvm retdec capstone -name CMakeLists.txt -exec sed -i -E 's/cmake_policy\(SET (CMP[0-9]+) OLD\)/cmake_policy(SET \1 NEW)/' {} +
# yara brings its parsers along. a file that git wrote a moment before its grammar would be made again, by the bison of this computer.
touch -c yara/libyara/{,hex_,re_}{grammar,lexer}.[ch]
more=(-DLLVM_LOCAL_DIR="$top/llvm" -DCAPSTONE_LOCAL_DIR="$top/capstone" -DYARA_LOCAL_DIR="$top/yara" -DCMAKE_HAVE_LIBC_PTHREAD=1 -DRETDEC_COMPILE_YARA=OFF -DRETDEC_ENABLE=retdec-decompiler)
crypto=(no-asm no-shared no-threads no-tests no-engine no-dso no-sock no-ui-console no-secure-memory no-afalgeng -DNO_SYSLOG)
if [ "$way" != native ]; then
	# this one runs here.
	cmake -S llvm -B tables -G Ninja -DCMAKE_BUILD_TYPE=Release -DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_BENCHMARKS=OFF -DLLVM_INCLUDE_TOOLS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_INCLUDE_DOCS=OFF -DLLVM_ENABLE_ZLIB=OFF -DLLVM_ENABLE_TERMINFO=OFF
	ninja -C tables llvm-tblgen
	more+=(-DLLVM_TABLEGEN="$top/tables/bin/llvm-tblgen")
	sed -i 's/return !!(STATVFS_F_FLAG(Vfs) & MNT_LOCAL);/return true;/' llvm/lib/Support/Unix/Path.inc
	export EMCC_CFLAGS="-ffile-prefix-map=$top=retdec"
	embuilder build zlib; system=$(em-config CACHE)/sysroot
	[ -f openssl/Makefile ] || (cd openssl; CC=emcc AR=emar RANLIB=emranlib ./Configure linux-generic32 "${crypto[@]}")
	export CMAKE_TOOLCHAIN_FILE; CMAKE_TOOLCHAIN_FILE=$(em-config EMSCRIPTEN_ROOT)/cmake/Modules/Platform/Emscripten.cmake
	more+=(-DZLIB_LIBRARY="$system/lib/wasm32-emscripten/libz.a" -DZLIB_INCLUDE_DIR="$system/include")
else
	(cd openssl; ./Configure linux-x86_64 "${crypto[@]}")
fi
make -C openssl -j"$(nproc)" build_generated libcrypto.a; touch openssl/libssl.a
more+=(-DOPENSSL_CRYPTO_LIBRARY="$top/openssl/libcrypto.a" -DOPENSSL_SSL_LIBRARY="$top/openssl/libssl.a" -DOPENSSL_INCLUDE_DIR="$top/openssl/include")
if [ "$way" != native ]; then
	# llvm is made without exceptions, as natively. they pass through it.
	throws=-fwasm-exceptions; if [ "$way" = js ]; then throws=-fexceptions; fi
	export CXXFLAGS="$CXXFLAGS $throws" CFLAGS=$throws LDFLAGS=$throws
fi
cmake -S retdec -B "made-$way" -G Ninja -DCMAKE_BUILD_TYPE=Release "${more[@]}"
ninja -C "made-$way" retdec-program
cp "$(find "made-$way" -name 'retdec-program*' -type f \( -name '*.wasm' -o -perm -u+x \) | head -1)" "$out"
