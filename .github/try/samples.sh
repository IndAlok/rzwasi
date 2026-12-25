#!/usr/bin/env bash
# larger samples for the byte comparison below $SAMPLES: programs of this machine and small sources compiled here.
# what cannot be made is left out, share.cjs names the jobs that need it.
set -uo pipefail
here=$(dirname "$(realpath "$0")")
real=$SAMPLES/tmp/real windows=$SAMPLES/work/s/fmt programs=$SAMPLES/perf/same/programs
mkdir -p "$real" "$windows" "$programs" "$SAMPLES/perf/limits/files"
cp -L "$(command -v gnuls ls | head -1)" "$real/ls.bin"
cp -L "$(command -v bash)" "$SAMPLES/perf/limits/files/bash.elf"
cp -L "$(cc -print-file-name=libz.so.1)" "$real/libz.so" || cp -L /lib/x86_64-linux-gnu/libz.so.1 "$real/libz.so"
cp -L "$(cc -print-file-name=libm.so.6)" "$real/libm.so"
module=$(find /lib/modules /usr/lib/modules -name '9p.ko*' 2> /dev/null | head -1)
case $module in
*.zst) zstd -qdf "$module" -o "$real/9p.ko" ;;
*.xz) xz -dc "$module" > "$real/9p.ko" ;;
?*) cp "$module" "$real/9p.ko" ;;
esac
cc -O0 -g "$here/many.c" -o "$real/many0" -lm
cc -O1 -g3 "$here/many.c" -o "$real/many1" -lm
cc -O2 -g "$here/many.c" -o "$real/many2" -lm
cc -O2 -gdwarf-4 -c "$here/many.c" -o "$real/many4.o"
g++ -O0 -g "$here/boxes.cpp" -o "$real/boxes0"
g++ -O1 -g -c "$here/boxes.cpp" -o "$real/boxes1.o"
g++ -O2 -g "$here/boxes.cpp" -o "$real/boxes2"
rustc -O "$here/shapes.rs" -o "$real/shapes2"
# start programs for windows that come with pip.
launchers=$(find /usr/lib/python3* /usr/local/lib /opt -path '*/distlib/t64-arm.exe' -printf '%h\n' 2> /dev/null | head -1)
cp "$launchers/t32.exe" "$windows/cli-32.exe"
cp "$launchers/t64.exe" "$windows/cli-64.exe"
cp "$launchers/t64-arm.exe" "$windows/cli-arm64.exe"
# the core library of rust as one object for each processor, and once as arm and as thumb code in one program.
rustup component add rust-src 2>&1 | tail -1
root=$(rustc --print sysroot)
core() {
    local output=$1 target=$2
    shift 2
    RUSTC_BOOTSTRAP=1 rustc --edition 2024 --crate-name core --crate-type lib --target "$target" -O -C codegen-units=1 -C relocation-model=static \
        -Z function-sections=no --cap-lints allow --emit=obj="$output" "$@" "$root/lib/rustlib/src/rust/library/core/src/lib.rs" 2>&1 | tail -3
}
parts=$(mktemp -d)
core "$programs/thumb.o" thumbv7m-none-eabi &
core "$programs/mips.o" mips-unknown-linux-gnu &
core "$programs/arm.o" armv7-unknown-linux-gnueabi &
core "$programs/ppc64le.o" powerpc64le-unknown-linux-gnu &
core "$programs/aarch64.o" aarch64-unknown-linux-gnu &
core "$parts/a32.o" armv7-unknown-linux-gnueabi -C metadata=a32 &
core "$parts/t32.o" armv7-unknown-linux-gnueabi -C metadata=t32 -C target-feature=+thumb-mode &
wait
"$root"/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld -flavor gnu -m armelf_linux_eabi -e 0x10000 --unresolved-symbols=ignore-all \
    -o "$programs/mixed.elf" "$parts/a32.o" "$parts/t32.o" 2>&1 | tail -3
find "$SAMPLES" -type f -size 0 -delete
find "$SAMPLES" -type f -printf '%s %P\n' | sort -k2
