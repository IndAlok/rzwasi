#!/bin/bash
# fuzz/asked.sh <package|sanitized> <words of sessions.py>, or options <seed> <count> : asks these sessions, or random options of the programs, of the package and of native Rizin, or of a build with the address sanitizer.
# fuzz/asked.sh same <words of sessions.py> : asks the package and a native build with the same patches, so what differs comes from the port or the machine. patched/bin/rizin is that build.
# fuzz/asked.sh covered <words of sessions.py> : which lines of the engine these sessions reach.
# for a machine of github, without a network. $NATIVE is the native reference, RZWEB_WASM_DIR the package.
set -euo pipefail
cd "$(dirname "$0")/.."
which=$1; shift
official=(-DUNPATCHED -Wl,--wrap=rz_interrupt_is_breaked)
if [ "$which" = same ]; then
    bash fuzz/prepare.sh
    sudo apt-get install -y -q ninja-build musl-tools autoconf automake libtool zlib1g-dev > /dev/null
    ./build.sh --patched --stock > "$OUT/patched.log" 2>&1 || { tail -60 "$OUT/patched.log"; exit 1; }
    which=package NATIVE=$PWD/patched official=()
fi
asks() { sudo unshare -n sudo -u "$USER" "PATH=$PATH" "RZWEB_FIXTURES=$RZWEB_FIXTURES" python3 "$@"; }
# rz-find looks for its magic files where the reference was built.
if [ -n "${NATIVE:-}" ] && built=$(strings "$NATIVE/bin/rz-find" | grep -m1 -E '^/.+/native$') && [ ! -e "$built" ]; then mkdir -p "$(dirname "$built")" && ln -s "$NATIVE" "$built"; fi
if [ "$1" != options ]; then python3 fuzz/sessions.py "$@" > "$OUT/sessions.jsonl"; fi
if [ "$which $1" = 'package options' ]; then
    asks fuzz/options.py --package "$RZWEB_WASM_DIR" --reference "$NATIVE/bin" "$OUT" "${@:2}"
    exit
fi
if [ "$which" = covered ]; then
    bash fuzz/prepare.sh
    bash fuzz/coverage.sh "$RZWEB_FIXTURES" "$OUT" sessions
    exit
fi
if [ "$which" = package ]; then
    command -v musl-gcc > /dev/null || sudo apt-get install -y -q musl-tools > /dev/null
    musl-gcc -static -O2 -w "${official[@]}" -I"$NATIVE/include/librz" -I"$NATIVE/include/librz/sdb" fuzz/ask.c patches/rzweb_session_api.c \
        -Wl,--start-group "$NATIVE"/lib/librz_*.a -Wl,--end-group -pthread -ldl -lm -lrt -lutil -o "$NATIVE/bin/ask"
    engines=(--package "$RZWEB_WASM_DIR" --reference "$NATIVE/bin/ask")
else
    bash fuzz/prepare.sh
    bash fuzz/build.sh fuzzed > "$OUT/build.log" 2>&1 || { tail -60 "$OUT/build.log"; exit 1; }
    engines=(--sanitized fuzzed/bin/ask)
fi
if [ "$1" = options ]; then asks fuzz/options.py --sanitized fuzzed/bin "$OUT" "${@:2}"
else asks fuzz/answers.py "${engines[@]}" "$OUT" "$OUT/sessions.jsonl"; fi
