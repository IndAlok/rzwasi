# grown.sh <folder> : a library with functions of 10 to 5,000 blocks
mkdir -p "$1"; for n in 10 30 100 300 1000 2500 5000; do python3 "$(dirname "$0")/grow.py" $n; done | sed '2,$ { /^#include\|^struct item {\|^extern/d }' > "$1/grown.c"
sed -i '1a struct item { int kind, size; struct item *next; double weight; char name[16]; };\nextern int look(const char *, int); extern void keep(struct item *, long);' "$1/grown.c"
gcc -O1 -fno-jump-tables -shared -fPIC -w -o "$1/grown.so" "$1/grown.c"
