#!/bin/bash
# fuzz/build.sh <output> : the sources of the package with the address sanitizer and the counters of libfuzzer, and the fuzzer itself. needs clang and meson.
# COVERAGE=1 builds for a report of llvm-cov instead of the counters. BITS=32 builds for sizes of 32 bits, which the package has.
set -euo pipefail
here=$(dirname "$(realpath "$0")") output=$(realpath -m "$1")
if [ -n "${COVERAGE:-}" ]; then flags='-fprofile-instr-generate -fcoverage-mapping' last=$flags
else flags='-fsanitize=address,fuzzer-no-link' last='-fsanitize=address,fuzzer'; fi
if [ -n "${BITS:-}" ]; then flags="-m$BITS $flags" last="-m$BITS $last"; fi
clang=${CLANG:-clang}
# the build of the native programs, with another compiler and the libraries of the system. expressions are interpreted, as in the package: compiled ones cannot be stopped, and there is no debugger.
sed -e 's|^SCRIPT_DIR=.*|SCRIPT_DIR="$FUZZ_ROOT"|' -e 's|env -u CC ||; s| --native-file native.ini||; s| -Dstatic_runtime=true| -Ddebugger=false|; s|--buildtype=release|--buildtype=plain -Db_lundef=false|' \
    -e "/meson setup build /i sed -i 's/^cpu_jit_supported = .*/cpu_jit_supported = []/' meson.build" \
    -e '/mkdir kernel$/d; /ln -s .* kernel\/$/d; /> native.ini$/d' "$here/../build.sh" > "$here/build-native.sh"
trap 'rm -f "$here/build-native.sh"' EXIT
FUZZ_ROOT=$(dirname "$here") CC=$clang CXX=${clang/clang/clang++} CFLAGS="-O1 -gline-tables-only -fno-omit-frame-pointer $flags" LDFLAGS=$flags \
    bash "$here/build-native.sh" --patched -o "$output"
main=()
if [ -n "${COVERAGE:-}" ]; then main=("$here/replay.c"); fi
"$clang" -O1 -gline-tables-only -fno-omit-frame-pointer $last -I"$output/include/librz" -I"$output/include/librz/sdb" "$here/targets.c" "${main[@]}" \
    "$here/../patches/rzweb_session_api.c" "$output/full/rizin.o" -Wl,--start-group "$output"/lib/librz_*.a "$output/full/librz_plugins.a" -Wl,--end-group -pthread -ldl -lm -lrt -lutil -o "$output/bin/fuzz"
"$clang" -O1 -gline-tables-only -fno-omit-frame-pointer ${last/,fuzzer/} -I"$output/include/librz" -I"$output/include/librz/sdb" "$here/ask.c" \
    "$here/../patches/rzweb_session_api.c" "$output/full/rizin.o" -Wl,--start-group "$output"/lib/librz_*.a "$output/full/librz_plugins.a" -Wl,--end-group -pthread -ldl -lm -lrt -lutil -o "$output/bin/ask"
