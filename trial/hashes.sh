# the whole hashes of the tags that retdec names, and its sources at their commits for reading.
set -e; mkdir -p "$OUT/hashes"; cd "$OUT/hashes"
{ for r in 'capstone-engine/capstone 5.0-rc2' 'VirusTotal/yara v4.2.0-rc1' 'openssl/openssl openssl-3.0.15' 'rizinorg/retdec HEAD' 'rizinorg/rz-retdec HEAD'; do set -- $r; echo "$1 $2"; git ls-remote "https://github.com/$1.git" "$2" "refs/tags/$2" "refs/tags/$2^{}" | sort -u; done; } | tee hashes.txt
get() { git init -q "$RUNNER_TEMP/$2" && git -C "$RUNNER_TEMP/$2" fetch -q --depth 1 "https://github.com/$1.git" "$3" && git -C "$RUNNER_TEMP/$2" checkout -q FETCH_HEAD; }
get rizinorg/retdec retdec 8272d0355794f8b8a63d8611b1dea50b4f2d87c3
get avast/llvm llvm a776c2a976ef64d9cd84d7ee71d0e4a04aa117a1
get VirusTotal/yara yara refs/tags/v4.2.0-rc1
get capstone-engine/capstone capstone refs/tags/5.0-rc2
get openssl/openssl openssl refs/tags/openssl-3.0.15
cd "$RUNNER_TEMP"; du -sh retdec llvm yara capstone openssl; for d in retdec llvm yara capstone openssl; do echo "$d $(git -C $d rev-parse HEAD)"; done
tar czf "$OUT/hashes/retdec.tar.gz" --exclude=support --exclude=tests --exclude=.git retdec
tar czf "$OUT/hashes/others.tar.gz" llvm/CMakeLists.txt llvm/LICENSE.TXT llvm/lib/Support llvm/cmake llvm/include/llvm/Support yara/configure.ac yara/Makefile.am yara/libyara/Makefile.am yara/bootstrap.sh yara/COPYING capstone/CMakeLists.txt capstone/LICENSE* openssl/LICENSE.txt
