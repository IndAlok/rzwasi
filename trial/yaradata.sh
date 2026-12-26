# yara's own test files, asked with every module in the package and in the native reference.
set -e
top=$PWD; mkdir -p "$OUT/yara"; work=$(mktemp -d); cd "$work"
git init -q yara; git -C yara fetch -q --depth 1 https://github.com/VirusTotal/yara.git a7f351aab0fbad6713e9091b8e012cc7e870ec76; git -C yara checkout -q FETCH_HEAD
find yara/tests/data yara/tests/oss-fuzz -type f 2>/dev/null | wc -l
cd "$top"; PYTHONPATH="$top" python3 trial/yaradata.py "$RZWEB_NATIVE" "$RZWEB_WASM_DIR" "$work"/yara/tests/data > "$OUT/yara/rows.jsonl"
