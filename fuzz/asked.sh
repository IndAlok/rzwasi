#!/bin/bash
# fuzz/asked.sh <package|sanitized> <words of sessions.py> : asks these sessions of the package and of native Rizin, or of a build with the address sanitizer.
# for a machine of github, without a network. $NATIVE is the native reference, RZWEB_WASM_DIR the package.
set -euo pipefail
cd "$(dirname "$0")/.."
which=$1; shift
python3 fuzz/sessions.py "$@" > "$OUT/sessions.jsonl"
if [ "$which" = package ]; then
    command -v musl-gcc > /dev/null || sudo apt-get install -y -q musl-tools > /dev/null
    musl-gcc -static -O2 -w -DUNPATCHED -I"$NATIVE/include/librz" -I"$NATIVE/include/librz/sdb" fuzz/ask.c patches/rzweb_session_api.c \
        -Wl,--wrap=rz_interrupt_is_breaked -Wl,--start-group "$NATIVE"/lib/librz_*.a -Wl,--end-group -pthread -ldl -lm -lrt -lutil -o "$NATIVE/bin/ask"
    engines=(--package "$RZWEB_WASM_DIR" --reference "$NATIVE/bin/ask")
else
    bash fuzz/prepare.sh
    bash fuzz/build.sh fuzzed > "$OUT/build.log" 2>&1 || { tail -60 "$OUT/build.log"; exit 1; }
    engines=(--sanitized fuzzed/bin/ask)
fi
sudo unshare -n sudo -u "$USER" "PATH=$PATH" python3 fuzz/answers.py "${engines[@]}" --samples "$RZWEB_FIXTURES" "$OUT" "$OUT/sessions.jsonl"
