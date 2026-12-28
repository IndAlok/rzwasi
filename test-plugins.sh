#!/usr/bin/env bash
# compare the plugins beyond the small programs of test-profile.sh: the tests of rz-ghidra, goresym on programs of go, keystone, and retdec
# on the programs that test-profile.sh left in the reports.
# needs the network, go, and the sources of rz-ghidra that build.sh left in .plugins-src.
set -euo pipefail
port=$(cd "$(dirname "$0")" && pwd)
DRIVER=$(realpath "${1:?native reference required}")/full/bin/rzweb-native-session
RZWEB_WASM_DIR=$(realpath "${2:?runtime directory required}")
mkdir -p "${3:?reports directory required}"
reports=$(realpath "$3")
export DRIVER RZWEB_WASM_DIR
TESTBINS=5cbc0b867ecdd1d60939e7fef58be2f036b13f46

tests=$(realpath "$port"/.plugins-src/rz-ghidra-*/test)
bins="$tests/rizin-testbins"
git init -q "$bins"
git -C "$bins" config remote.origin.url https://github.com/rizinorg/rizin-testbins
git -C "$bins" fetch -q --depth 1 --filter=blob:none origin "$TESTBINS"
# only the programs that the tests name, with their debug information.
grep -h '^FILE=rizin-testbins' "$tests"/db/extras/* | sed 's/^FILE=rizin-testbins//; p; s/$/.dSYM/' | sort -u | git -C "$bins" sparse-checkout set --no-cone --stdin
git -C "$bins" checkout -q FETCH_HEAD

cd "$port"
python3 test-ghidra.py "$reports/ghidra-tests" tests "$tests"
python3 test-programs.py "$reports/goresym" goresym
python3 test-programs.py "$reports/keystone" keystone
python3 test-programs.py "$reports/retdec" retdec "$reports"/fixtures/*
