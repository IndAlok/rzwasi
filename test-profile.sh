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
if [[ $(node -p "require(process.argv[1]).variant" "$RZWEB_WASM_DIR/manifest.json") == full ]]; then
    driver="$(dirname "$RZWEB_NATIVE")/../full/bin/rzweb-native-session"
fi
if [[ ! -x $driver ]]; then
    echo "Missing native session driver $driver" >&2
    exit 1
fi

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
part start node "$port/test-start.cjs" "$RZWEB_WASM_DIR" "$RZWEB_NATIVE" "$RZWEB_FIXTURES"/{tiny,debug-pie,pe64.exe,raw.bin} > "$reports/start.txt" || failed=1
part patches node "$port/test-patches.cjs" "$RZWEB_WASM_DIR" "$RZWEB_TEST_ELF" > "$reports/patches.txt" || { failed=1; grep -v '^passed ' "$reports/patches.txt" >&2; }
compare() {
    python3 "$port/compare.py" "$@" "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" "$RZWEB_FIXTURES"/*
}
part reports compare --suite reports > "$reports/matrix.jsonl" || failed=1
part projects compare --suite edits --suite resume >> "$reports/matrix.jsonl" || failed=1
part others compare --suite own --suite debug --suite writes --suite settings --suite completion >> "$reports/matrix.jsonl" || failed=1
part samples python3 "$port/kinds.py" "$reports/kinds" || failed=1
part kinds python3 "$port/compare.py" --suite kinds "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" \
    "$reports"/kinds/* "$RZWEB_FIXTURES"/* "$RZWEB_CONTAINERS/universal" > "$reports/kinds.jsonl" || failed=1
part own python3 "$port/own_files.py" "$RZWEB_FIXTURES" "$reports/own" &&
    part own-files python3 "$port/compare.py" "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" "$reports"/own/* > "$reports/own.jsonl" || failed=1
part commands python3 "$port/commands.py" "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" \
    "$RZWEB_FIXTURES"/{functions.elf,tiny,pe64.exe} > "$reports/commands.jsonl" || failed=1
if [[ $driver == */full/bin/* ]]; then
    export DRIVER=$driver RZWEB_WASM_DIR
    part decompiler python3 "$port/test-ghidra.py" "$reports/ghidra" "$RZWEB_FIXTURES"/* > "$reports/ghidra.log" || failed=1
    part descriptions python3 "$port/test-ghidra.py" "$reports/ghidra" languages >> "$reports/ghidra.log" || failed=1
    part decompiled-project python3 "$port/test-ghidra.py" "$reports/ghidra" project "$RZWEB_FIXTURES/i386.o" >> "$reports/ghidra.log" || failed=1
fi
options=()
# again <name> <native program> <option>: all of the above once more, with another engine on one side.
again() {
    local name=$1 native=$2 option=$3
    part "$name" python3 "$port/compare.py" "$option" --suite reports --suite edits --suite resume --suite own --suite debug \
        --suite writes --suite settings --suite completion "$native" "$RZWEB_WASM_DIR" "$RZWEB_FIXTURES"/* > "$reports/$name.jsonl" || failed=1
    part "$name-commands" python3 "$port/commands.py" "$option" "$native" "$RZWEB_WASM_DIR" \
        "$RZWEB_FIXTURES"/{functions.elf,tiny,pe64.exe} >> "$reports/$name.jsonl" || failed=1
    options+=("$option" "$reports/$name.jsonl")
}
# a prefix of build.sh --patched with its own driver. what still differs from it comes from the browser and not from a patch.
if [[ -n ${RZWEB_PATCHED:-} ]]; then
    again patched "$RZWEB_PATCHED/bin/rizin" --patched
fi
# what the databases of the package are good for, in side-by-side.csv.
if [[ -n ${RZWEB_WITHOUT_DATA:-} ]]; then
    again bare "$RZWEB_NATIVE" --bare
fi
part coverage python3 "$port/matrix.py" "$reports/matrix.jsonl" "$reports/commands.jsonl" \
    --manifest "$reports/fixtures.json" --baseline "$port/baseline.json" --tables "$reports" "${options[@]}" || failed=1
part inventory python3 "$port/inventory.py" "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" "$RZWEB_FIXTURES" "$reports" \
    "$reports/inventory.json" ${RZWEB_PREVIOUS_INVENTORY:+--previous "$RZWEB_PREVIOUS_INVENTORY"} > "$reports/changes.txt" || failed=1
exit "$failed"
