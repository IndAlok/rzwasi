# Building and comparing

## Requirements

- Linux, Python 3.8 or newer, Node 22, Git, Meson and Ninja
- Emscripten SDK 3.1.50, exactly. `./setup.sh install` gets it. `EMSDK_VERSION` selects another one, and that package is not a release
- For the plugins: a C and C++ compiler, Make, CMake, Perl, Go 1.21 or newer, Autoconf, Automake, Libtool and pkg-config
- For `--native`: musl-tools, and for its plugins the zlib headers and a Docker that works without `sudo`

On Ubuntu 24.04:

```sh
sudo apt-get install -y git gcc g++ make cmake perl pkg-config golang-go autoconf automake libtool zlib1g-dev docker.io pipx ninja-build musl-tools
pipx install meson==1.7.0
```

## Build

```sh
./setup.sh install
(source ~/.emsdk/emsdk_env.sh && ./build.sh)
```

The brackets keep the older Node of Emscripten out of your shell.

| Command | Result |
|---|---|
| `./build.sh` | the package in `dist` |
| `./build.sh --stock` | the package without plugins in `dist-stock`, for comparisons |
| `./build.sh --native -o reference` | native programs of the same commit: `reference/bin` without plugins, `reference/full/bin` with them |
| `./build.sh --patched` | native programs with every patch in `patched` |

Each build works in `.rizin-build-<version>-<variant>-<digest>`, where the digest covers the scripts, patches and tool versions. Different builds can run at the same time. Delete old folders when you need the space.

A page with its own `Module.instantiateWasm` has to pass the compiled module to the callback as second argument, because the glue reads the installed databases from it.

## Run and check a package

```sh
node run-tool.cjs dist rz-bin ./tiny -- -Ij /input/0
node smoke.cjs dist ./tiny
node test-tools.cjs dist ./tiny
python3 verify_runtime.py dist rizin-0.10.0-wasm.zip
```

`tiny` is any small x86-64 ELF program. `run-tool.cjs` puts each input file into memory as `/input/0`, `/input/1` and so on. The last command packs `dist` again and checks the archive. Two builds of one commit have the same bytes, `--compare /path/to/second/dist` proves it.

## Compare files of your own

On x86-64 Linux, with `dist` from a release or your own build:

```sh
./build.sh --native -o reference
CC=musl-gcc ./build-native-session.sh reference
python3 compare.py reference/bin/rizin dist ./program ./firmware.bin > rows.jsonl
```

The screen shows one line per file: what was compared, what differs on purpose and why, and what differs `without a reason`. The command ends with 0 when nothing differs without a reason. `rows.jsonl` has one row per report.

- Rename files called like a sample, such as `tiny` or `classes`. They would be compared with the recorded answers of that sample.
- In programs with more than 30 functions, each report about one function runs on 30 of them. Large programs take up to an hour.
- Object files with relocations and modules of Python 3.11 or newer show differences `without a reason`. They come from `object-relocations`, `macho-relocations` and `python-functions` in [the patches](../patches/README.md).
- `--suite` limits the comparison to one suite, for example `--suite debug`.

## Native comparison matrix

The full comparison needs GCC, GNU binutils, libLLVM 19, the lld that comes with Rust, and the native reference from above with its session adapter.

```sh
native_bin=$PWD/reference/bin
./test-profile.sh "$native_bin/rizin" dist "$PWD/reports"
python3 verify_runtime.py dist --native-data "$native_bin/../share/rizin" --check-sources
python3 verify_runtime.py dist package.zip --inventory reports/inventory.json
```

`fixtures.py` generates the samples, `compare.py` and `commands.py` ask both sides, and `matrix.py` judges the rows. The last command puts the inventory into the package as `inventory.bin`.

| Status | Meaning |
|---|---|
| `equal` | the same data |
| `expected` | differs on purpose, with a reason in `expected.json` |
| `empty` | both have a list without rows |
| `unavailable` | neither prints anything |
| `different` | anything else, and the run fails |

A reason in `expected.json` names its `owner` (a patch, the `browser` or the `release`) and the Rizin version for its next `review`. The run also fails when an item is worse than in `released.json`. After a release, update that file with `python3 released.py reports/inventory.json stock-reports/inventory.json`.

To find out if a patch or the browser causes a difference, build with `--patched`, run `CC=musl-gcc ./build-native-session.sh patched` and set `RZWEB_PATCHED="$PWD/patched"` for `test-profile.sh`.

## Native session adapter

```sh
CC=musl-gcc ./build-native-session.sh reference
```

This builds the session functions of the WebAssembly module against the native libraries. The comparison uses it for command statuses and completion, which the Rizin program does not print.

## Fuzzing and instruction results

```sh
OUT=$PWD/out RZWEB_FIXTURES=$PWD/fixtures RZWEB_CONTAINERS=$PWD/containers fuzz/all.sh 3600 bin pdb
semantics/run.sh dist out mips-32-be ppc-64-be
node semantics/report.cjs out
```

`fuzz/all.sh` changes small files and texts for the readers of the engine and writes the faults to `out/report.txt`. Run it on a machine without valuable data, because it executes random commands. `semantics/run.sh` compares emulated instructions with the real x86 processor, QEMU, mspdebug and cc65. It needs `python3-unicorn`, `gcc-multilib`, `mspdebug` and `cc65`. Both run weekly on GitHub.

## Follow Rizin

```sh
python3 follow.py
```

This moves `COMMIT`, `VERSION` and `patches/` to the newest Rizin commit that passes everything, in one local commit, and pushes nothing. It works in `.follow`, needs up to 8 GB there and 20 to 35 minutes per Rizin commit on a GitHub runner, plus 1.5 hours the first time for RetDec. `--builds 5` tries up to five commits instead of three.

It ends with 0 after a search and with 2 when it could try nothing. `.follow/report.md` has the details. When a patch clashes, change the patch by hand, commit it and start again. GitHub disables weekly workflows after 60 days without activity in the repository, and **Enable workflow** under **Actions** turns them on again.

## When something fails

| Message | What to do |
|---|---|
| `Expected Emscripten 3.1.50.` | Run `./setup.sh install`, then `source ~/.emsdk/emsdk_env.sh`. |
| `Cached source does not match v` | `.rizin-src` has another version. Move it away and build again. |
| `does not apply to this source.` | Check `VERSION`. On a newer Rizin, run the patch's check in `test-patches.cjs` without the patch, and drop the patch when it passes. |
| `files match` or `has no` after `edit` | Rizin changed a place that `patches/edit_sources.py` edits. Correct the text there. |
| `inputs differ` | The package comes from other scripts or patches. Build it again, or leave out `--check-sources`. |
| `Missing native session driver` | Build the [session adapter](#native-session-adapter). |
| a comparison is `different` | The row in `matrix.jsonl` or `commands.jsonl` names the file, the command and the first difference. |
