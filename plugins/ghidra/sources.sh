#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$OUT/src" src && cd src
git clone --quiet https://github.com/rizinorg/rz-ghidra.git
cd rz-ghidra
git log -40 --format='%H %cI %s' > "$OUT/log.txt"
git tag -l --sort=-creatordate | head -20 > "$OUT/tags.txt"
git branch -r > "$OUT/branches.txt"
git submodule status > "$OUT/submodules.txt"; cat .gitmodules >> "$OUT/submodules.txt"
git submodule update --init --recursive --depth 1
git submodule status --recursive >> "$OUT/submodules.txt"
for sub in $(git submodule --quiet foreach --recursive pwd); do git -C "$sub" log -1 --format="$sub %H %cI %s"; done >> "$OUT/submodules.txt"
du -sh . ghidra/* 2>/dev/null > "$OUT/sizes.txt"
G=$(git submodule --quiet foreach pwd | grep -i ghidra | head -1); echo "$G" >> "$OUT/sizes.txt"
find "$G" -maxdepth 2 >> "$OUT/sizes.txt"
du -sh "$G"/Ghidra/Processors/* >> "$OUT/sizes.txt" || true
# only what is read here: the plugin without the ghidra tree, the decompiler, the processor descriptions, the licenses.
tar -I 'zstd -19 -T0' -cf "$OUT/src/plugin.tar.zst" --exclude=.git --exclude="./$(realpath --relative-to=. "$G")" .
cd "$G"
tar -I 'zstd -19 -T0' -cf "$OUT/src/ghidra.tar.zst" --exclude=.git $(ls -d LICENSE NOTICE licenses GPL Ghidra/Features/Decompiler/src/decompile Ghidra/Processors/*/data Ghidra/Processors/*/certification.manifest Ghidra/Processors/*/Module.manifest *.md 2>/dev/null)
ls -la "$OUT/src"
