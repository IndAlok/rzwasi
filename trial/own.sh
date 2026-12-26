# own.sh: the tests of rz-ghidra itself, in both builds
set -e
commit=$(python3 -c "import json; print(json.load(open('plugins/ghidra.json'))['commit'])"); w=$PWD/.own; mkdir -p "$w"; cd "$w"
git init -q g && cd g && git fetch -q --depth 1 https://github.com/rizinorg/rz-ghidra.git $commit && git checkout -q FETCH_HEAD -- test && cd ..
git clone -q --depth 1 --filter=blob:none --no-checkout https://github.com/rizinorg/rizin-testbins g/test/rizin-testbins; cd g/test/rizin-testbins; git rev-parse HEAD
git checkout -q HEAD -- $(grep -h '^FILE=rizin-testbins' ../db/extras/* | sed 's/^FILE=rizin-testbins.//' | sort -u)
cd "$w/.."; python3 test-ghidra.py "$OUT/own" tests "$w/g/test" || true
python3 test-ghidra.py "$OUT/languages" languages || true
