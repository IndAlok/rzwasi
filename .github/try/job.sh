#!/usr/bin/env bash
# what the jobs of try.yml run: `package`, `verify`, `native` and `checks`.
# a check ends with a line of its own that says how. without that line it did not run.
set -euo pipefail
export LC_ALL=C
cd "${GITHUB_WORKSPACE:?}"
tools=$PWD/.github/try
export RZWEB_WASM_DIR=$HOME/package/files RZWEB_OLDER_WASM_DIR=$HOME/old/files SAMPLES=$HOME/bench/samples
export NATIVE=$HOME/bench/native RZWEB_NATIVE=$HOME/bench/native/bin/rizin
export RZWEB_FIXTURES=$HOME/bench/fixtures RZWEB_CONTAINERS=$HOME/bench/containers RZWEB_TEST_ELF=$HOME/bench/fixtures/tiny

install() {
    local log=$RUNNER_TEMP/apt.log
    sudo apt-get install -y -q "$@" > "$log" 2>&1 && return
    { sudo apt-get update -q && sudo apt-get install -y -q "$@"; } > "$log" 2>&1 || { cat "$log"; return 1; }
}

case $1 in
package)
    install ccache
    pip3 install -q meson==1.7.0
    mkdir -p ~/compiled
    # the version of emscripten names its compiler, so no process has to look at the program.
    export EM_COMPILER_WRAPPER=ccache CCACHE_DIR=$HOME/compiled CCACHE_MAXSIZE=500M CCACHE_COMPILERCHECK="string:$(emcc -dumpversion)"
    ccache --zero-stats > /dev/null
    read -ra words <<< "$ARGS"
    settings=()
    while [[ ${words[0]-} =~ ^[A-Z][A-Z0-9_]*= ]]; do
        settings+=("${words[0]}")
        words=("${words[@]:1}")
    done
    status=0
    env "${settings[@]}" bash build.sh -o ~/package/files "${words[@]}" || status=$?
    ccache --print-stats | awk '/^(cache_miss|direct_cache_hit|preprocessed_cache_hit)\t/ { print "compiled files, " $1 ": " $2 }'
    if [ "$(ccache --print-stats | awk '$1 == "cache_miss" { print $2 }')" -gt 100 ]; then echo compiled=much >> "$GITHUB_OUTPUT"; fi
    [ $status = 0 ] || exit $status
    # the native decompiler is built from the same sources.
    if [ -d .jsdec-src/.gen ]; then
        mkdir -p ~/package/jsdec/subprojects
        cp -R .jsdec-src/{c,include,.gen} ~/package/jsdec/
        cp -R .jsdec-src/subprojects/libquickjs ~/package/jsdec/subprojects/
        rm -rf ~/package/jsdec/subprojects/libquickjs/.git
    fi
    python3 verify_runtime.py ~/package/files "$RUNNER_TEMP/repacked.zip"
    cmp ~/package/*.zip "$RUNNER_TEMP/repacked.zip"
    rm ~/package/*.zip
    ;;
verify)
    options=(--check-sources)
    if [[ $ARGS == *JSDEC_* ]]; then options+=(--unpinned); fi
    python3 verify_runtime.py ~/package/files "${options[@]}"
    (cd ~/package/files && sha256sum manifest.json rizin.js rizin.wasm)
    ;;
native)
    install libllvm19 musl-tools
    if [ ! -d ~/native ]; then
        if [ -f COMMIT ]; then
            pip3 install -q meson==1.7.0
            bash build.sh --native -o ~/native
        elif [ "$(tr -d '\r\n' < VERSION)" = 0.9.1 ]; then
            curl --fail --location --retry 3 -sS -o "$RUNNER_TEMP/native.tar.xz" https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-v0.9.1-static-x86_64.tar.xz
            echo "9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf  $RUNNER_TEMP/native.tar.xz" | sha256sum -c -
            mkdir ~/native
            tar -xf "$RUNNER_TEMP/native.tar.xz" -C ~/native
        else
            echo "no native release is known for $(cat VERSION)"
            exit 1
        fi
    fi
    mkdir -p ~/bench
    cp -al ~/native "$NATIVE"
    CC=musl-gcc bash build-native-session.sh "$NATIVE"
    python3 fixtures.py "$RZWEB_FIXTURES" --manifest ~/bench/fixtures.json
    python3 containers.py "$RZWEB_FIXTURES" "$RZWEB_CONTAINERS"
    bash "$tools/samples.sh"
    ;;
checks)
    mkdir -p out "$SAMPLES"/{tmp/real,work/s/fmt,perf/same/programs,perf/limits/files}
    ln -sfn "$RZWEB_FIXTURES" "$SAMPLES/$(grep -om1 'fixtures-[0-9]*' "$tools/same/plan.cjs")"
    export OUT=$PWD/out DRIVER=$NATIVE/bin/rzweb-native-session
    # the package with all plugins is compared with the reference that has the same ones.
    if [ -x "$NATIVE/full/bin/rzweb-native-session" ] && ! grep -qE '"variant": *"stock"' "$RZWEB_WASM_DIR/manifest.json" 2> /dev/null; then
        DRIVER=$NATIVE/full/bin/rzweb-native-session
    fi
    if [ -d ~/package/jsdec ] && [ -d "$NATIVE" ]; then
        install musl-tools
        JSDEC_DIR=$HOME/package/jsdec CC=musl-gcc bash build-native-session.sh "$NATIVE"
        DRIVER=$NATIVE/bin/rzweb-native-jsdec
    fi
    failed=0
    while read -r row; do
        name=$(jq -r '.[0]' <<< "$row") start=$SECONDS answer=passed
        echo "begin of $name"
        bash -eo pipefail -c "$(jq -r '.[1]' <<< "$row")" < /dev/null || { answer=failed; failed=1; }
        echo "check $name: $answer in $((SECONDS - start)) s"
    done < <(jq -c '.[]' <<< "$CHECKS")
    exit $failed
    ;;
esac
