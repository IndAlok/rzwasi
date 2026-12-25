#!/bin/bash
# fuzz/prepare.sh : what build.sh needs on a machine of github.
set -euo pipefail
pip3 install -q meson==1.7.0
if [ ! -f "$(clang -print-file-name=libclang_rt.fuzzer.a)" ] && [ ! -f "$(clang -print-file-name=libclang_rt.fuzzer-x86_64.a)" ]; then
    sudo apt-get install -y -q "libclang-rt-$(clang -dumpversion | cut -d. -f1)-dev" > /dev/null
fi
