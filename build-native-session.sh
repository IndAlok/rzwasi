#!/usr/bin/env bash
# the reference of `build.sh --native` has static musl libraries. the driver stays
# next to bin/rizin, so the portable prefix finds the same installed data.
set -euo pipefail
root=$(realpath "${1:?usage: build-native-session.sh reference}")
cd "$(dirname "$0")"
headers="$root/include/librz"
extra=()
driver=rzweb-native-session
if [[ -n ${JSDEC_DIR:-} ]]; then
    jsdec=$(realpath "$JSDEC_DIR")
    qjs="$jsdec/subprojects/libquickjs"
    test -s "$jsdec/.gen/js/bytecode.h" || { echo "Run build.sh --jsdec first" >&2; exit 1; }
    driver=rzweb-native-jsdec
    extra=(-DCORELIB -DRZWEB_ENABLE_JSDEC -D_GNU_SOURCE
        -I"$jsdec/c" -I"$jsdec/include" -I"$qjs" -I"$jsdec/.gen"
        "$jsdec"/c/{jsdec,jsdec-plugin}.c
        "$qjs"/{cutils,libbf,libregexp,libunicode,quickjs}.c)
fi
"${CC:-musl-gcc}" -static -O2 -I"$headers" -I"$headers/sdb" \
    native-session.c patches/rzweb_session_api.c "${extra[@]}" \
    -Wl,--wrap=rz_interrupt_is_breaked \
    -Wl,--start-group "$root"/lib/librz_*.a -Wl,--end-group \
    -pthread -ldl -lm -lrt -lutil -o "$root/bin/$driver"
