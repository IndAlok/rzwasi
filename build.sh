#!/bin/bash
# SPDX-FileCopyrightText: 2024 IndAlok
# SPDX-License-Identifier: LGPL-3.0-only

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_VERSION=$(cat "${SCRIPT_DIR}/VERSION" 2>/dev/null | tr -d '\r\n' || echo "0.10.0")
RIZIN_VERSION="${RIZIN_VERSION:-$DEFAULT_VERSION}"
# without this file the release tag of VERSION is built.
PINNED_COMMIT=$(tr -d '\r\n' 2>/dev/null < "${SCRIPT_DIR}/COMMIT" || true)
OUTPUT_DIR="${OUTPUT_DIR:-}"
BUILD_JOBS="${BUILD_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"
EMSDK_VERSION="${EMSDK_VERSION:-3.1.50}"

# Optional jsdec decompiler (rizinorg/jsdec -> the `pdd` command). OFF by default.
# jsdec has no release for this rizin. its dev branch follows the one of rizin.
ENABLE_JSDEC="${ENABLE_JSDEC:-0}"
JSDEC_PIN=f10b8c1b3eafa4ce2eadbc40f9e0e3d0ddffaf7e
JSDEC_COMMIT="${JSDEC_COMMIT:-$JSDEC_PIN}"

# the signatures of the official release. its wrap names a branch.
SIGDB_PIN=4addbed50cd3b50eeef5a41d72533d079ebbfbf8

print_status() { echo -e "\033[1;34m==>\033[0m $1"; }
print_error() { echo -e "\033[1;31mError:\033[0m $1" >&2; }
print_success() { echo -e "\033[1;32mok\033[0m $1"; }
fetch_commit() {
    git init --quiet "$3" # changes nothing in a folder that is one already
    git -C "$3" fetch --quiet --depth 1 "$1" "$2"
    git -C "$3" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
}

apply_patches() {
    print_status "Applying patches..."
    local patch
    while read -r patch; do
        if ! git apply "${SCRIPT_DIR}/patches/${patch}"; then
            print_error "${patch} does not apply to this source."
            exit 1
        fi
    done < <(tr -d '\r' < "${SCRIPT_DIR}/patches/$1")
    print_success "Patches applied"
}

# fetch_jsdec: everything of the decompiler that needs the network.
fetch_jsdec() {
    if [ ! -d "${JSDEC_DIR}/.git" ] || [ "$(git -C "$JSDEC_DIR" rev-parse HEAD)" != "$JSDEC_COMMIT" ]; then
        print_status "Fetching jsdec ${JSDEC_COMMIT}..."
        rm -rf "${JSDEC_DIR}/subprojects/libquickjs"
        fetch_commit https://github.com/rizinorg/jsdec.git "$JSDEC_COMMIT" "$JSDEC_DIR"
    fi
    (cd "$JSDEC_DIR" && meson subprojects download)
}

# build_jsdec_wasm: compile the jsdec decompiler into ${JSDEC_STATIC_LIB}.
build_jsdec_wasm() {
    print_status "Building jsdec decompiler (experimental)..."
    fetch_jsdec

    if [ "$(git -C "$JSDEC_DIR" rev-parse HEAD)" != "$JSDEC_COMMIT" ]; then
        print_error "The jsdec source is not ${JSDEC_COMMIT}. JSDEC_COMMIT has to be a whole hash."
        exit 1
    fi
    local gen_dir="${JSDEC_DIR}/.gen"
    local native_build="${JSDEC_DIR}/.build-native"
    local wasm_obj="${BUILD_DIR}/jsdec-objects"
    local qjs_dir="${JSDEC_DIR}/subprojects/libquickjs"

    (
        cd "${JSDEC_DIR}"

        if [ "$JSDEC_COMMIT" = "$JSDEC_PIN" ] && [ "$(git -C "$qjs_dir" rev-parse HEAD)" != "482291286b9960c255ff8765d18a618cc87d89a2" ]; then
            print_error "Expected quickjs-ng v0.8.0 for this jsdec."
            exit 1
        fi
        # the tree of an earlier build has the patches already.
        for patch in $(tac "${SCRIPT_DIR}/patches/jsdec" | tr -d '\r'); do
            git apply -R "${SCRIPT_DIR}/patches/${patch}" 2>/dev/null || true
        done
        for repo in "$JSDEC_DIR" "$qjs_dir"; do
            if [ -n "$(git -C "$repo" status --porcelain --untracked-files=no)" ]; then
                print_error "Local changes in ${repo}. The build uses the pinned jsdec with patches/jsdec only. Remove the folder to get it again."
                exit 1
            fi
        done
        apply_patches jsdec

        # Native codegen tools only. build_type=standalone avoids any rizin dep.
        print_status "jsdec: building native qjsc + modjs_gen..."
        rm -rf "${native_build}"
        CC=cc CC_FOR_BUILD=cc meson setup "${native_build}" -Dbuild_type=standalone >/dev/null
        ninja -C "${native_build}" qjsc modjs_gen

        print_status "jsdec: generating bytecode headers..."
        mkdir -p "${gen_dir}/js"
        "${native_build}/qjsc" -m -N main_bytecode -o "${gen_dir}/js/bytecode.h" "js/jsdec-plugin.js"
        "${native_build}/modjs_gen" "${gen_dir}/js/bytecode.h" "${gen_dir}/js/bytecode_mod.h"
    )

    # Reuse rizin's exact -I/-D flags so jsdec sees the same rizin headers.
    print_status "jsdec: collecting rizin compile flags..."
    local rizin_flags=()
    python3 - "${BUILD_DIR}/compile_commands.json" >"$BUILD_DIR/jsdec-flags" <<'PY'
import json, os, shlex, sys

with open(sys.argv[1]) as f:
    entries = json.load(f)

# Pick any core/librz object so we inherit the full rizin include + define set.
chosen = None
for e in entries:
    f = e.get("file", "")
    if "/librz/" in f.replace("\\", "/"):
        chosen = e
        if "/librz/core/" in f.replace("\\", "/"):
            break
if not chosen:
    chosen = entries[0]

directory = chosen.get("directory", ".")
args = chosen.get("arguments") or shlex.split(chosen.get("command", ""))

out = []
i = 0
while i < len(args):
    a = args[i]
    if a.startswith("-I"):
        val = a[2:] or (args[i + 1] if i + 1 < len(args) else "")
        if a == "-I":
            i += 1
        if val and not os.path.isabs(val):
            val = os.path.normpath(os.path.join(directory, val))
        out.append("-I" + val)
    elif a.startswith("-D"):
        out.append(a)
    i += 1

# De-dup, preserve order.
for x in dict.fromkeys(out):
    print(x)
PY
    while IFS= read -r flag; do
        rizin_flags+=("$flag")
    done < "$BUILD_DIR/jsdec-flags"

    rm -rf "${wasm_obj}"
    mkdir -p "${wasm_obj}"

    # quickjs-ng core. NOTE (experimental): single-threaded emscripten, the JS
    # engine is compiled without -pthread
    local prefix_map="-ffile-prefix-map=$JSDEC_DIR=jsdec"
    local qjs_args=(-O2 -D__EMSCRIPTEN__=1 -D_GNU_SOURCE=1 -fvisibility=hidden -Wno-implicit-fallthrough -Wno-sign-compare -Wno-unused-parameter "-I$qjs_dir")
    print_status "jsdec: compiling quickjs-ng (wasm)..."
    for src in cutils libbf libregexp libunicode quickjs; do
        emcc "$prefix_map" "${qjs_args[@]}" -c "${qjs_dir}/${src}.c" -o "${wasm_obj}/qjs_${src}.o"
    done

    # jsdec C sources. -DCORELIB drops the dlopen `rizin_plugin` struct, leaving
    # rz_core_plugin_jsdec for static linking. gen_dir provides "js/bytecode*.h".
    local jsdec_inc=("-I$JSDEC_DIR" "-I$JSDEC_DIR/c" "-I$JSDEC_DIR/include" "-I$qjs_dir" "-I$gen_dir")
    print_status "jsdec: compiling plugin sources (wasm)..."
    for src in jsdec jsdec-plugin; do
        emcc "$prefix_map" -O2 -D__EMSCRIPTEN__=1 -DCORELIB "${jsdec_inc[@]}" "${rizin_flags[@]}" \
            -c "${JSDEC_DIR}/c/${src}.c" -o "${wasm_obj}/jsdec_${src//-/_}.o"
    done

    print_status "jsdec: archiving ${JSDEC_STATIC_LIB##*/}..."
    rm -f "${JSDEC_STATIC_LIB}"
    emar rcs "${JSDEC_STATIC_LIB}" "${wasm_obj}"/*.o
    print_success "jsdec static library ready"
}

NATIVE=
DOWNLOAD=0
while [[ $# -gt 0 ]]; do
    case $1 in
        -v|--version) RIZIN_VERSION="$2"; shift 2 ;;
        -o|--output) OUTPUT_DIR="$2"; shift 2 ;;
        -j|--jobs) BUILD_JOBS="$2"; shift 2 ;;
        -c|--clean) shift ;; # every run starts clean
        --jsdec) ENABLE_JSDEC=1; shift ;;
        --native) NATIVE=reference; shift ;; # what the comparisons take as right
        --patched) NATIVE=series; shift ;; # the sources of the package as native programs, for the comparisons
        --sources) DOWNLOAD=1; shift ;; # everything that needs the network, no build
        -h|--help) echo "Usage: $0 [-v VER] [-o DIR] [-j N] [-c] [--jsdec|--native|--patched|--sources] [-h]"; exit 0 ;;
        *) print_error "Unknown option: $1"; exit 1 ;;
    esac
done

# another version is always a release or the newest state.
if [ "$RIZIN_VERSION" != "$DEFAULT_VERSION" ]; then PINNED_COMMIT=; fi

if [ -z "$OUTPUT_DIR" ]; then
    OUTPUT_DIR="$SCRIPT_DIR/dist"
    if [ "$ENABLE_JSDEC" = 1 ]; then OUTPUT_DIR="$SCRIPT_DIR/dist-jsdec"; fi
    if [ "$NATIVE" = reference ]; then OUTPUT_DIR="$SCRIPT_DIR/reference"; fi
    if [ "$NATIVE" = series ]; then OUTPUT_DIR="$SCRIPT_DIR/patched"; fi
fi
OUTPUT_DIR=$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve())' "$OUTPUT_DIR")

# upstream sources and downloads. builds only read them.
SOURCE_DIR="${SCRIPT_DIR}/.rizin-src"
if [ "$RIZIN_VERSION" = nightly ]; then SOURCE_DIR="${SCRIPT_DIR}/.rizin-nightly"; fi
variant=stock
if [ "${ENABLE_JSDEC}" = "1" ]; then variant=jsdec; fi
# the patched copy, made again by every run. builds that differ in anything can run side by side.
RIZIN_DIR="${SCRIPT_DIR}/$(python3 "${SCRIPT_DIR}/package_runtime.py" --folder "$RIZIN_VERSION" "$variant" "$EMSDK_VERSION" "$JSDEC_COMMIT" "$PINNED_COMMIT")"
if [ -n "$NATIVE" ]; then RIZIN_DIR="${SCRIPT_DIR}/.rizin-native"; fi
if [ "$DOWNLOAD" = 1 ]; then RIZIN_DIR="${SCRIPT_DIR}/.rizin-download"; fi
BUILD_DIR="${RIZIN_DIR}/build-wasm"
JSDEC_DIR="${SCRIPT_DIR}/.jsdec-src"
# Static archive the jsdec WASM objects are bundled into; the rizin link step
# pulls it in.
JSDEC_STATIC_LIB="${BUILD_DIR}/libjsdec.a"

print_status "rzwasi - Build Rizin for WebAssembly"
echo "Version: ${RIZIN_VERSION} | Jobs: ${BUILD_JOBS}"
if [ "${ENABLE_JSDEC}" = "1" ]; then
    echo "jsdec decompiler: ENABLED (${JSDEC_COMMIT}, experimental)"
else
    echo "jsdec decompiler: disabled (set ENABLE_JSDEC=1 or pass --jsdec)"
fi
echo ""

if [ "$NATIVE$DOWNLOAD" = 0 ]; then
    if ! command -v emcc &> /dev/null; then
        print_error "Emscripten not found. Install emsdk first."
        exit 1
    fi
    print_status "Emscripten: $(emcc --version | head -1)"
    if [ "$(emcc -dumpversion | tr -d '\r')" != "$EMSDK_VERSION" ]; then
        print_error "Expected Emscripten ${EMSDK_VERSION}. Run ./setup.sh install, or set EMSDK_VERSION to build with another one."
        exit 1
    fi
fi

if [ ! -d "${SOURCE_DIR}/.git" ]; then
    if [ "$RIZIN_VERSION" = "nightly" ]; then
        print_status "Cloning Rizin (nightly/HEAD)..."
        git clone --depth 1 https://github.com/rizinorg/rizin.git "${SOURCE_DIR}"
    elif [ -n "$PINNED_COMMIT" ]; then
        print_status "Fetching Rizin ${PINNED_COMMIT}..."
        fetch_commit https://github.com/rizinorg/rizin.git "$PINNED_COMMIT" "$SOURCE_DIR"
    else
        print_status "Cloning Rizin v${RIZIN_VERSION}..."
        git clone --depth 1 --branch "v${RIZIN_VERSION}" \
            https://github.com/rizinorg/rizin.git "${SOURCE_DIR}"
    fi
fi

if [ -n "$PINNED_COMMIT" ]; then
    if [ "$(git -C "$SOURCE_DIR" rev-parse HEAD)" != "$PINNED_COMMIT" ]; then
        print_status "Fetching Rizin ${PINNED_COMMIT}..."
        fetch_commit https://github.com/rizinorg/rizin.git "$PINNED_COMMIT" "$SOURCE_DIR"
    fi
elif [ "$RIZIN_VERSION" != "nightly" ] && ! git -C "$SOURCE_DIR" describe --tags --exact-match --match "v${RIZIN_VERSION}" HEAD >/dev/null 2>&1; then
    print_error "Cached source does not match v${RIZIN_VERSION}. Use a fresh source directory."
    exit 1
fi

copy_repository() { git -c advice.detachedHead=false -c init.defaultBranch=main clone --quiet "$1" "$2"; }
wrap_value() { sed -n "s/^$2 *= *//p" "$1" | tr -d '\r' | head -1; }

print_status "Preparing a clean source tree..."
rm -rf "$RIZIN_DIR"
copy_repository "$SOURCE_DIR" "$RIZIN_DIR"
cd "$RIZIN_DIR"
archives=()
for wrap in subprojects/*.wrap; do
    name=$(basename "$wrap" .wrap)
    # the signatures have a commit of their own. not part of the runtime: the style of the api pages and capstone versions that the default build leaves out.
    case "$name" in sigdb|doxygen-awesome-css|capstone-v*) continue ;; esac
    directory=$(wrap_value "$wrap" directory)
    # some dependencies live in rizin's own repository.
    if [ -d "subprojects/${directory:=$name}" ]; then continue; fi
    cached="${SOURCE_DIR}/subprojects/${directory}"
    archive=$(wrap_value "$wrap" source_filename)
    if [ -n "$archive" ]; then
        archives+=("$name")
        cached="${SOURCE_DIR}/subprojects/packagecache/${archive}"
    fi
    revision=$(wrap_value "$wrap" revision)
    # a newer rizin can pin another commit than the one that is here.
    if [ -z "$archive" ] && [[ "$revision" =~ ^[0-9a-f]{40}$ ]] && [ -d "$cached" ] && [ "$(git -C "$cached" rev-parse HEAD)" != "$revision" ]; then
        rm -rf "$cached"
    fi
    if [ ! -e "$cached" ]; then
        print_status "Downloading ${name}..."
        (cd "$SOURCE_DIR" && meson subprojects download "$name")
    fi
    if [ -n "$archive" ]; then continue; fi
    copy_repository "$cached" "subprojects/${directory}"
    if [[ "$revision" =~ ^[0-9a-f]{40}$ ]] && [ "$(git -C "subprojects/${directory}" rev-parse HEAD)" != "$revision" ]; then
        print_error "Cached ${name} does not match its pinned revision. Remove ${cached}."
        exit 1
    fi
    overlay=$(wrap_value "$wrap" patch_directory)
    if [ -n "$overlay" ]; then cp -R "subprojects/packagefiles/${overlay}/." "subprojects/${directory}/"; fi
done
signatures="${SOURCE_DIR}/subprojects/sigdb"
if [ "$(git -C "$signatures" rev-parse HEAD 2>/dev/null)" != "$SIGDB_PIN" ]; then
    print_status "Fetching the signatures ${SIGDB_PIN}..."
    rm -rf "$signatures"
    fetch_commit https://github.com/rizinorg/sigdb.git "$SIGDB_PIN" "$signatures"
fi
copy_repository "$signatures" subprojects/sigdb
# meson refuses a commit that the wrap does not name.
sed -i "s/^revision *=.*/revision = ${SIGDB_PIN}/" subprojects/sigdb.wrap
# meson checks each archive against its recorded hash while unpacking.
mkdir -p subprojects/packagecache
cp "${SOURCE_DIR}"/subprojects/packagecache/* subprojects/packagecache/
for name in "${archives[@]}"; do meson subprojects download "$name" >/dev/null; done
if [ "$DOWNLOAD" = 1 ]; then
    if [ "$ENABLE_JSDEC" = 1 ]; then fetch_jsdec; fi
    rm -rf "$RIZIN_DIR"
    print_success "Sources are in ${SOURCE_DIR}"
    exit 0
fi
print_success "Source tree ready"

# static programs with their libraries and headers, so the session driver links with them too. the reference has only
# the patches that take back a mistake of the pinned commit which ends the program or shows in the answers for most files.
if [ -n "$NATIVE" ]; then
    apply_patches "$NATIVE"
    print_status "Building the native programs..."
    # musl has no headers of the kernel.
    mkdir kernel
    ln -s /usr/include/linux /usr/include/asm-generic "/usr/include/$(uname -m)-linux-gnu/asm" kernel/
    printf "[binaries]\nc = '%s'\n[built-in options]\nc_args = ['-isystem', '%s']\n" "${CC:-musl-gcc}" "$PWD/kernel" > native.ini
    # libraries of the system are built for another c library.
    env -u CC PKG_CONFIG_LIBDIR=/nonexistent meson setup build --native-file native.ini --prefix="$OUTPUT_DIR" --libdir=lib \
        --buildtype=release --default-library=static -Dstatic_runtime=true -Dportable=true -Dregenerate_cmds=disabled \
        -Dinstall_sigdb=true -Denable_tests=false -Denable_rz_test=false
    ninja -C build -j"$BUILD_JOBS" install
    print_success "Native programs: ${OUTPUT_DIR}"
    exit 0
fi

apply_patches series

CROSS_FILE="${RIZIN_DIR}/wasm32-emscripten.txt"
cp "${SCRIPT_DIR}/patches/rzweb_mmap.js" "${RIZIN_DIR}/"
cat > "${CROSS_FILE}" <<'EOF'
[binaries]
c = 'emcc'
cpp = 'em++'
ar = 'emar'
strip = 'emstrip'
ranlib = 'emranlib'

[built-in options]
c_args = ['-O2', '-DHAVE_PTY=0', '-DHAVE_FORK=0', '-D__EMSCRIPTEN__=1']
c_link_args = ['-sALLOW_MEMORY_GROWTH=1', '-sINITIAL_MEMORY=67108864', '-sMAXIMUM_MEMORY=4294967296', '-sTOTAL_STACK=8388608', '-sERROR_ON_UNDEFINED_SYMBOLS=1', '-sEMULATE_FUNCTION_POINTER_CASTS=1', '-sMODULARIZE=0', '-sEXPORT_ES6=0', '-sEXPORTED_RUNTIME_METHODS=FS,callMain,ccall,cwrap,setValue,getValue', '-sEXPORTED_FUNCTIONS=_main,_malloc,_free', '-sINVOKE_RUN=0', '-sFORCE_FILESYSTEM=1', '-sEXIT_RUNTIME=0', '-sASSERTIONS=0', '-sBINARYEN_EXTRA_PASSES=--simplify-globals,--precompute,--optimize-instructions,--vacuum,--memory-packing', '--js-library=@DIRNAME@/rzweb_mmap.js']

[host_machine]
system = 'emscripten'
cpu_family = 'wasm32'
cpu = 'wasm32'
endian = 'little'
EOF

# Meson on Windows cannot spawn the extensionless emcc shell script.
if [ -n "${WINDIR:-}" ]; then
    sed -i "s/c = 'emcc'/c = 'emcc.bat'/" "$CROSS_FILE"
    sed -i "s/cpp = 'em++'/cpp = 'em++.bat'/" "$CROSS_FILE"
    sed -i "s/ar = 'emar'/ar = 'emar.bat'/" "$CROSS_FILE"
    sed -i "s/strip = 'emstrip'/strip = 'emstrip.bat'/" "$CROSS_FILE"
    sed -i "s/ranlib = 'emranlib'/ranlib = 'emranlib.bat'/" "$CROSS_FILE"
fi

print_status "Adding the session functions..."
SESSION_API_SRC="${SCRIPT_DIR}/patches/rzweb_session_api.c"
SESSION_API_DEST="${RIZIN_DIR}/binrz/rizin/rzweb_session_api.c"
STUBS_SRC="${SCRIPT_DIR}/patches/rzweb_emscripten_stubs.c"
STUBS_DEST="${RIZIN_DIR}/binrz/rizin/rzweb_emscripten_stubs.c"
RIZIN_MESON="${RIZIN_DIR}/binrz/rizin/meson.build"
RZWEB_EXPORTED_FUNCTIONS=$(python3 - "$SCRIPT_DIR/session-abi.json" <<'PYTHON'
import json, sys
with open(sys.argv[1]) as source:
    functions = json.load(source)['functions']
print(','.join(['_main', '_malloc', '_free', *('_' + name for name in functions)]))
PYTHON
)

if [ -f "$SESSION_API_SRC" ]; then
    cp "$SESSION_API_SRC" "$SESSION_API_DEST"
    cp "$STUBS_SRC" "$STUBS_DEST"
    JSDEC_LINK_LIB=""
    if [ "${ENABLE_JSDEC}" = "1" ]; then
        JSDEC_LINK_LIB="${JSDEC_STATIC_LIB}"
    fi
    python3 - "$RIZIN_MESON" "$RZWEB_EXPORTED_FUNCTIONS" "$JSDEC_LINK_LIB" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
exports = sys.argv[2]
jsdec_lib = sys.argv[3] if len(sys.argv) > 3 else ""
text = path.read_text()
original = text

single_source = "rizin_exe = executable('rizin', 'rizin.c',"
wrapped_sources = "rizin_exe = executable('rizin', ['rizin.c', 'rzweb_session_api.c', 'rzweb_emscripten_stubs.c'],"

if single_source in text:
    text = text.replace(single_source, wrapped_sources, 1)
elif wrapped_sources not in text:
    raise SystemExit("Could not find rizin executable definition to patch")

target_start = text.find("rizin_exe = executable('rizin'")
if target_start == -1:
    raise SystemExit("Could not locate rizin executable block")

target_end = text.find("\n)\n", target_start)
if target_end == -1:
    raise SystemExit("Could not find end of rizin executable block")

block = text[target_start:target_end + 3]

# When jsdec is enabled, append its prebuilt static archive to the link line and
# define RZWEB_ENABLE_JSDEC so rzweb_session_api.c registers the plugin.
link_items = [f"'-sEXPORTED_FUNCTIONS={exports}'", "'-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc'"]
if jsdec_lib:
    link_items.append(repr(jsdec_lib))
link_args_line = f"  link_args: [{', '.join(link_items)}],\n"

if "link_args:" in block:
    block = re.sub(r"  link_args: \[[^\n]*\],\n", link_args_line, block, count=1)
else:
    marker = "  install: true,\n"
    if marker not in block:
        raise SystemExit("Could not find install marker in rizin executable block")
    block = block.replace(marker, link_args_line + marker, 1)

c_args_line = "  c_args: ['-DRZWEB_ENABLE_JSDEC'],\n"
if not jsdec_lib:
    block = block.replace(c_args_line, "")
elif "RZWEB_ENABLE_JSDEC" not in block:
    marker = "  install: true,\n"
    if marker not in block:
        raise SystemExit("Could not enable jsdec in the rizin executable block")
    block = block.replace(marker, c_args_line + marker, 1)

if block != text[target_start:target_end + 3]:
    text = text[:target_start] + block + text[target_end + 3:]

if text != original:
    path.write_text(text)
PY
    print_success "Patched rizin target for rzweb persistent session exports"
else
    print_error "Could not find rzweb_session_api.c"
    exit 1
fi

print_status "Editing sources..."
cp "${SCRIPT_DIR}/patches/rz_emscripten_thread_stubs.h" "${RIZIN_DIR}/librz/include/"
python3 "${SCRIPT_DIR}/patches/edit_sources.py" "$RIZIN_DIR"
python3 "${SCRIPT_DIR}/patches/patch_threads.py" "$RIZIN_DIR"
print_success "Sources ready"

print_status "Configuring Rizin..."
# the command table comes with the sources. where python has yaml, meson would write it again below another path,
# and the package would differ from machine to machine.
meson setup "${BUILD_DIR}" \
    --cross-file "${CROSS_FILE}" \
    --buildtype=release \
    --default-library=static \
    --prefer-static \
    -Dstatic_runtime=true \
    -Duse_sys_capstone=disabled \
    -Duse_sys_magic=disabled \
    -Duse_sys_libzip=disabled \
    -Duse_sys_zlib=disabled \
    -Duse_sys_lz4=disabled \
    -Duse_sys_xxhash=disabled \
    -Duse_sys_openssl=disabled \
    -Duse_sys_tree_sitter=disabled \
    -Duse_sys_pcre2=disabled \
    -Duse_sys_lzma=disabled \
    -Duse_sys_libzstd=disabled \
    -Duse_lzma=true \
    -Duse_zlib=true \
    -Denable_tests=false \
    -Denable_rz_test=false \
    -Dinstall_sigdb=true \
    -Dcli=enabled \
    -Dportable=true \
    -Dregenerate_cmds=disabled \
    -Ddebugger=false

python3 "${SCRIPT_DIR}/patches/edit_sources.py" --generated "$BUILD_DIR"

# jsdec must be built here, after meson setup (rizin gen headers +
# compile_commands.json exist, userconf is edited) and before ninja links rizin.
if [ "${ENABLE_JSDEC}" = "1" ]; then
    build_jsdec_wasm
fi

print_status "Building Rizin..."
cd "${BUILD_DIR}"
ninja -j${BUILD_JOBS}

print_status "Packaging..."
mkdir -p "${OUTPUT_DIR}"
for tool in rizin rz-bin rz-asm rz-hash rz-diff rz-find rz-ax; do
    for ext in wasm js; do
        src="binrz/${tool}/${tool}.${ext}"
        if [ ! -f "$src" ]; then
            print_error "Missing build output $src"
            exit 1
        fi
        cp "$src" "${OUTPUT_DIR}/"
        print_success "${tool}.${ext}"
    done
done
echo "${RIZIN_VERSION}" > "${OUTPUT_DIR}/VERSION"
JSDEC_DIR="$JSDEC_DIR" python3 "${SCRIPT_DIR}/package_runtime.py" "${BUILD_DIR}" "${OUTPUT_DIR}" "$variant"

ZIP_NAME="rizin-${RIZIN_VERSION}-wasm.zip"
if [ "$variant" = jsdec ]; then ZIP_NAME="rizin-${RIZIN_VERSION}-jsdec-wasm.zip"; fi
checks=(--check-sources)
# other tool versions can be tried, but only the pinned ones make a release.
if [ "$EMSDK_VERSION" != 3.1.50 ] || [ "$JSDEC_COMMIT" != "$JSDEC_PIN" ]; then checks+=(--unpinned); fi
python3 "${SCRIPT_DIR}/verify_runtime.py" "${checks[@]}" "${OUTPUT_DIR}" "${OUTPUT_DIR}/../${ZIP_NAME}"
print_success "Created ${ZIP_NAME}"

echo ""
print_success "Build complete! Output: ${OUTPUT_DIR}"
