set -e
grep -h -m1 '"variant"' "$RZWEB_WASM_DIR/manifest.json" "$RZWEB_OLDER_WASM_DIR/manifest.json"
cp -r "$RZWEB_WASM_DIR" /tmp/full; cp -r "$RZWEB_OLDER_WASM_DIR" /tmp/stock
node --version; nproc
for k in 1 2; do node trial/parts.cjs 40 /tmp/stock /tmp/full "$RZWEB_OLDER_WASM_DIR" "$RZWEB_WASM_DIR"; done
node trial/prof.cjs 20 /tmp/stock /tmp/full
mkdir -p "$OUT/stock" && cp /tmp/stock/rizin.* /tmp/stock/manifest.json "$OUT/stock/"
