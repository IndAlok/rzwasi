#!/usr/bin/env bash
# the reference of `build.sh --native` has static musl libraries. each driver stays next to
# its bin/rizin, so the portable prefix finds the same installed data.
set -euo pipefail
root=$(realpath "${1:?usage: build-native-session.sh reference}")
cd "$(dirname "$0")"
headers="$root/include/librz"
# driver <program> [objects and archives of the plugins]
driver() {
    "${CC:-musl-gcc}" -static -O2 -I"$headers" -I"$headers/sdb" \
        native-session.c patches/rzweb_session_api.c "${@:2}" \
        -Wl,--wrap=rz_interrupt_is_breaked -Wl,--eh-frame-hdr \
        -Wl,--start-group "$root"/lib/librz_*.a -Wl,--end-group \
        -pthread -ldl -lm -lrt -lutil -o "$1"
}
driver "$root/bin/rzweb-native-session"
if [[ -d $root/full ]]; then driver "$root/full/bin/rzweb-native-session" "$root"/full/{rizin.o,librz_plugins.a}; fi
