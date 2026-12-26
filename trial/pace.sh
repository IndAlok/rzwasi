set -e
cp -r "$RZWEB_WASM_DIR" /tmp/again
grep -h -m1 "\"variant\"" "$RZWEB_WASM_DIR/manifest.json" "$RZWEB_OLDER_WASM_DIR/manifest.json"
for pair in "$RZWEB_WASM_DIR:/tmp/again" "$RZWEB_WASM_DIR:$RZWEB_OLDER_WASM_DIR" "$RZWEB_WASM_DIR:$RZWEB_OLDER_WASM_DIR"; do
    echo "== $pair"; node trial/pace.cjs "$pair" "$RZWEB_FIXTURES/tiny" "$RZWEB_FIXTURES/pe64.exe" "$RZWEB_FIXTURES/libexample.so"
done
