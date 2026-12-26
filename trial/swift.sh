# the swift demangler that rizin has of its own against the plugin rz-libswift: the same names, whole and damaged.
set -e
top=$PWD; mkdir -p "$OUT/swift"; cd "$(mktemp -d)"
get() { mkdir -p "$1"; git -C "$1" init -q; git -C "$1" fetch -q --depth 1 ${4:-} "$2" "$3"; git -C "$1" config advice.detachedHead false; [ -z "${5:-}" ] || git -C "$1" sparse-checkout set --no-cone "$5"; git -C "$1" checkout -q FETCH_HEAD; echo "$1 $(git -C "$1" rev-parse HEAD)"; }
get plugin https://github.com/rizinorg/rz-libswift.git e998c7c2237af9140a0fda3eab6f35b5e4c8ed1d
get own https://github.com/rizinorg/rz-libdemangle.git a3a09f8992d0342d99eaed1120ba2081547c120c
mkdir apple; git -C apple init -q; git -C apple remote add origin https://github.com/swiftlang/swift.git
git -C apple config remote.origin.promisor true; git -C apple config remote.origin.partialclonefilter blob:none
git -C apple sparse-checkout set --no-cone '/test/Demangle/Inputs/*'
git -C apple fetch -q --depth 1 --filter=blob:none origin bc0760083da77a8b90c8618b6887316c9538b00d && git -C apple checkout -q FETCH_HEAD && ls apple/test/Demangle/Inputs || echo "no names of apple"
python3 -I "$top/trial/names.py" plugin/tests.sh own/test/test_swift.c apple/test/Demangle/Inputs/*.txt > names.txt
wc -l names.txt; cp names.txt "$OUT/swift/"; cp -r apple/test/Demangle/Inputs "$OUT/swift/apple" 2>/dev/null || true
cc -g -O1 -fsanitize=address,undefined -c -Iown/include -Iown/src -Iown/src/swift own/src/swift/*.c own/src/demangler_util.c
mkdir theirs; (cd theirs; c++ -std=c++17 -g -O2 -w -I../plugin -I../plugin/src -c ../plugin/src/*.cpp; size -t *.o | tail -1)
c++ -std=c++17 -g -O1 -w -fsanitize=address,undefined -Iplugin -Iplugin/src -o both "$top/trial/both.cpp" theirs/*.o ./*.o
ulimit -s 262144
ASAN_OPTIONS=detect_leaks=1 ./both < names.txt > "$OUT/swift/answers.txt" 2> "$OUT/swift/errors.txt" || echo "ended with $?"
grep -vE "^(whole|broken)\s.*\s|^\s" "$OUT/swift/answers.txt" | tail -14; head -c 3000 "$OUT/swift/errors.txt"; head -c 2000000 "$OUT/swift/answers.txt" > "$OUT/swift/cut.txt"; rm "$OUT/swift/names.txt"
