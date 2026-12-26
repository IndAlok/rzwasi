set -e
cd tmp-parallel; lscpu | grep -E 'Model name|^CPU\(s\)'; free -m | sed -n 2p
f=$(readlink -f /usr/bin/python3); ls -l $f; node --version
python3 native.py $f $RZWEB_FIXTURES/bios.rom
node pages.cjs $f
emcc -O2 -sALLOW_MEMORY_GROWTH -sMAXIMUM_MEMORY=4GB w.c -o a.js; emcc -O2 -pthread -sALLOW_MEMORY_GROWTH -sMAXIMUM_MEMORY=4GB w.c -o b.js 2>&1 | tail -2
for i in 1 2; do echo plain; node a.js; echo shared; node b.js; done
