# the whole hashes of the tags that retdec names, and the checksums of its archives.
set -e; mkdir -p "$OUT/hashes"; cd "$OUT/hashes"
{ for r in 'capstone-engine/capstone 5.0-rc2' 'VirusTotal/yara v4.2.0-rc1' 'openssl/openssl openssl-3.0.15' 'rizinorg/retdec HEAD' 'rizinorg/rz-retdec HEAD'; do set -- $r; echo "$1 $2"; git ls-remote "https://github.com/$1.git" "$2" "refs/tags/$2" "refs/tags/$2^{}" | sort -u; done; } | tee hashes.txt
