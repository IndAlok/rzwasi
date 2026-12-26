#!/usr/bin/env bash
# rizin as everybody builds it, with the plugin as a library beside it.
set -euo pipefail
top=$PWD; source <(sed -n '/^fetch_commit() {/,/^}/p' build.sh)
pip3 install -q meson==1.7.0
sudo apt-get install -y -q ninja-build cmake flex bison zstd > /dev/null
fetch_commit https://github.com/rizinorg/rizin.git "$(cat COMMIT)" "$HOME/rizin"
cd ~/rizin
while read -r patch; do git apply "$top/patches/$patch"; done < "$top/patches/reference"
P=$HOME/ghidra-native
meson setup build --prefix="$P" --libdir=lib --buildtype=release -Denable_tests=false -Denable_rz_test=false -Dportable=true -Dregenerate_cmds=disabled > "$OUT/meson.log" 2>&1 || { tail -40 "$OUT/meson.log"; exit 1; }
ninja -C build install > "$OUT/ninja.log" 2>&1 || { tail -40 "$OUT/ninja.log"; exit 1; }
"$P/bin/rizin" -v
cd ~ && git clone --quiet https://github.com/rizinorg/rz-ghidra.git && cd rz-ghidra
git submodule update --init --recursive --depth 1
mkdir b && cd b
PKG_CONFIG_PATH=$P/lib/pkgconfig cmake .. -GNinja -DCMAKE_PREFIX_PATH="$P" -DCMAKE_INSTALL_PREFIX="$P" -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DBUILD_CUTTER_PLUGIN=OFF > "$OUT/cmake.log" 2>&1 || { cat "$OUT/cmake.log"; exit 1; }
start=$SECONDS
ninja -k 0 > "$OUT/plugin.log" 2>&1 || { grep -n -A12 'error:' "$OUT/plugin.log" | head -150; exit 1; }
ninja install > "$OUT/install.log"; echo "built in $((SECONDS - start)) s"
cp compile_commands.json "$OUT/"
"$P/bin/rizin" -qc 'Lc; La~ghidra; LD?; pdg?' - > "$OUT/lists.txt" 2>&1 || true
"$P/bin/rizin" -AA -qc 'afl; s main; pdg' "$RZWEB_FIXTURES/functions.elf" 2>&1 | tail -60
strip "$P"/bin/* "$P"/lib/*.so* 2>/dev/null || true
tar -I 'zstd -10 -T0 --long=27' -cf "$OUT/ghidra-native.tar.zst" -C "$HOME" ghidra-native
ls -la "$OUT"
