#!/bin/bash
# fuzz/prepare.sh : what build.sh needs on a machine of github, with BITS=32 also the libraries of that size.
set -euo pipefail
pip3 install -q meson==1.7.0
if [ ! -f "$(clang -print-file-name=libclang_rt.fuzzer.a)" ] && [ ! -f "$(clang -print-file-name=libclang_rt.fuzzer-x86_64.a)" ]; then
    sudo apt-get install -y -q "libclang-rt-$(clang -dumpversion | cut -d. -f1)-dev" > /dev/null
fi
if [ "${BITS:-}" = 32 ]; then
    sudo apt-get update -q > /dev/null
    sudo apt-get install -y -q gcc-multilib g++-multilib > /dev/null
    [ -f "$(clang -m32 -print-file-name=libclang_rt.fuzzer.a)" ] || [ -f "$(clang -print-file-name=libclang_rt.fuzzer-i386.a)" ] || { echo 'clang has no libfuzzer for 32 bits here'; exit 1; }
fi
