#!/usr/bin/env bash
# check a package against the pinned native release and the session driver built from its libraries.
set -euo pipefail
# fixture order comes from globs, and globs sort by locale.
export LC_ALL=C
port=$(cd "$(dirname "$0")" && pwd)
RZWEB_NATIVE=$(realpath "${1:?native bin/rizin required}")
RZWEB_WASM_DIR=$(realpath "${2:?runtime directory required}")
mkdir -p "${3:?reports directory required}"
reports=$(realpath "$3")
echo "Native reports in $reports"
export RZWEB_FIXTURES="$reports/fixtures"
export RZWEB_TEST_ELF="$RZWEB_FIXTURES/tiny"
export RZWEB_CONTAINERS="$reports/containers"
native_data=$(dirname "$RZWEB_NATIVE")/../share/rizin
driver="$(dirname "$RZWEB_NATIVE")/rzweb-native-session"
if [[ $(node -p "require(process.argv[1]).variant" "$RZWEB_WASM_DIR/manifest.json") == jsdec ]]; then
    driver="$(dirname "$RZWEB_NATIVE")/rzweb-native-jsdec"
fi
if [[ ! -x $driver ]]; then
    echo "Missing native session driver $driver" >&2
    exit 1
fi

# run one part with its messages in a log, and say how long it took.
part() {
    local name=$1 log="$reports/$1.log" start=$SECONDS
    shift
    if ! "$@" 2> "$log"; then
        echo "$name failed after $((SECONDS - start)) s, see $log" >&2
        tail -c 2048 "$log" >&2
        return 1
    fi
    echo "$name passed in $((SECONDS - start)) s" >&2
}

part verify python3 "$port/verify_runtime.py" "$RZWEB_WASM_DIR" --native-data "$native_data"
part fixtures python3 "$port/fixtures.py" "$RZWEB_FIXTURES" --manifest "$reports/fixtures.json"
part containers python3 "$port/containers.py" "$RZWEB_FIXTURES" "$RZWEB_CONTAINERS"

# every other part runs, whatever the ones before it found.
failed=0
RZWEB_SMOKE_EVIDENCE="$reports/smoke.json" part smoke \
    node "$port/smoke.cjs" "$RZWEB_WASM_DIR" "$RZWEB_TEST_ELF" "$native_data" "$driver" &
smoke=$!
RZWEB_TOOL_EVIDENCE="$reports/tools.json" part tools \
    node "$port/test-tools.cjs" "$RZWEB_WASM_DIR" "$RZWEB_TEST_ELF" "$(dirname "$RZWEB_NATIVE")" || failed=1
wait "$smoke" || failed=1
part patches node "$port/test-patches.cjs" "$RZWEB_WASM_DIR" "$RZWEB_TEST_ELF" > "$reports/patches.txt" || failed=1
compare() {
    python3 "$port/compare.py" "$@" "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" "$RZWEB_FIXTURES"/*
}
part reports compare --suite reports > "$reports/matrix.jsonl" || failed=1
part projects compare --suite edits --suite resume >> "$reports/matrix.jsonl" || failed=1
part others compare --suite own --suite debug --suite writes --suite settings --suite completion >> "$reports/matrix.jsonl" || failed=1
part samples python3 "$port/kinds.py" "$reports/kinds" || failed=1
part kinds python3 "$port/compare.py" --suite kinds "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" \
    "$reports"/kinds/* "$RZWEB_FIXTURES"/* "$RZWEB_CONTAINERS/universal" > "$reports/kinds.jsonl" || failed=1
part commands python3 "$port/commands.py" "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" \
    "$RZWEB_FIXTURES"/{functions.elf,tiny,pe64.exe} > "$reports/commands.jsonl" || failed=1
options=()
# a prefix of build.sh --patched with its own driver. what still differs from it comes from the browser and not from a patch.
if [[ -n ${RZWEB_PATCHED:-} ]]; then
    part patched python3 "$port/compare.py" --patched --suite reports --suite edits --suite resume --suite own --suite debug \
        --suite writes --suite settings --suite completion "$RZWEB_PATCHED/bin/rizin" "$RZWEB_WASM_DIR" "$RZWEB_FIXTURES"/* \
        > "$reports/patched.jsonl" || failed=1
    part patched-commands python3 "$port/commands.py" --patched "$RZWEB_PATCHED/bin/rizin" "$RZWEB_WASM_DIR" \
        "$RZWEB_FIXTURES"/{functions.elf,tiny,pe64.exe} >> "$reports/patched.jsonl" || failed=1
    options+=(--patched "$reports/patched.jsonl")
fi
part coverage python3 "$port/matrix.py" "$reports/matrix.jsonl" "$reports/commands.jsonl" \
    --manifest "$reports/fixtures.json" --baseline "$port/baseline.json" --tables "$reports" "${options[@]}" || failed=1
options=()
if [[ -n ${RZWEB_PREVIOUS_INVENTORY:-} ]]; then
    options+=(--previous "$RZWEB_PREVIOUS_INVENTORY")
fi
part inventory python3 "$port/inventory.py" "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" "$RZWEB_FIXTURES" "$reports" \
    "$reports/inventory.json" "${options[@]}" || failed=1
exit "$failed"
