#!/usr/bin/env bash
# the last handle still gives a session, the next one is refused with the reason.
set -euo pipefail
root=$(realpath "${1:?usage: test-handles.sh extracted-release}")
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/test.c" <<'C'
#include <limits.h>
#include <stdio.h>
#include <string.h>
int rzweb_create_session(void);
int rzweb_close_session(int id);
const char *rzweb_cmd(int id, const char *cmd);
const char *rzweb_get_last_error(int id);

int main(void) {
	const int last = rzweb_create_session();
	if (last != INT_MAX || strcmp(rzweb_cmd(last, "echo works"), "works\n") || !rzweb_close_session(last)) {
		return puts("the last session does not work"), 1;
	}
	if (rzweb_create_session() || strcmp(rzweb_get_last_error(0), "Session handles exhausted. Reload the module")) {
		return printf("not refused: %s\n", rzweb_get_last_error(0)), 1;
	}
	return puts("the last handle works, the next one is refused"), 0;
}
C
headers="$root/include/librz"
"${CC:-musl-gcc}" -static -O1 -DRZWEB_LAST_HANDLE=2147483646 -I"$headers" -I"$headers/sdb" \
    "$work/test.c" patches/rzweb_session_api.c \
    -Wl,--start-group "$root"/lib/librz_*.a -Wl,--end-group \
    -pthread -ldl -lm -lrt -lutil -o "$work/test"
"$work/test" 2> "$work/log" || { cat "$work/log" >&2; exit 1; }
