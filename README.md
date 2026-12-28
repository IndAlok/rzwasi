# rzwasi

[Rizin](https://rizin.re) compiled to WebAssembly, with its decompilers and plugins, for web pages and Node.

The engine is Rizin 0.10.0 from the development branch, commit [`821186b0`](https://github.com/rizinorg/rizin/commit/821186b09984672b78a4c1c16eda7077e670b7c9). [RzWeb](https://github.com/IndAlok/rzweb) runs it in the browser, and any other page can load the same files.

[![Control flow graph in RzWeb](https://raw.githubusercontent.com/IndAlok/rzweb/main/public/Graph.png)](https://github.com/IndAlok/rzweb)

## What is in the package

A package is one folder. It has the seven programs, `VERSION`, `manifest.json`, `LICENSES.txt`, `data/`, `plugin-kit.zip`, and `inventory.bin` when the comparison was added.

| Part | Content |
|---|---|
| `rizin` | the engine, as a command line program and with the [session API](docs/session-api.md) |
| `rz-asm`, `rz-ax`, `rz-bin`, `rz-diff`, `rz-find`, `rz-hash` | Rizin's helper programs, each with a `.js` and a `.wasm` file |
| `data/` | the signature database of the official release (76 files, 49.8 MB) and the large plugins, read at first use |
| `manifest.json` | the size and SHA-256 of each file, the commit of each source, the license of each plugin |
| `plugin-kit.zip` | headers, compiler options and examples for [a plugin of your own](#add-a-plugin) |

### Plugins

| Plugin | What it adds | License |
|---|---|---|
| [ghidra](https://github.com/rizinorg/rz-ghidra) | decompiler `pdg`, and 195 processor descriptions for `asm.arch=ghidra` | LGPL-3.0-or-later, Apache-2.0, MIT |
| [jsdec](https://github.com/rizinorg/jsdec) | decompiler `pdd` | BSD-3-Clause, MIT |
| [retdec](https://github.com/rizinorg/rz-retdec) | decompiler `pdz` for x86, ARM, MIPS and PowerPC | LGPL-3.0-only, MIT, NCSA, BSD-3-Clause, Apache-2.0 |
| [goresym](https://github.com/doomedraven/rz-goresym) | `goresym` restores function names and structs of Go programs | MIT, BSD-3-Clause |
| [yara](https://github.com/rizinorg/rz-libyara) | `yaral` and `yarad` search with YARA rules, `yarac` makes one from the open file | LGPL-3.0-only, BSD-3-Clause, Apache-2.0 |
| [keystone](https://github.com/rizinorg/rizin-extras) | assembler for x86, ARM, MIPS, PowerPC, SPARC, SystemZ and Hexagon | GPL-3.0-or-later, GPL-2.0-only |
| [svd](https://github.com/rizinorg/rizin-extras) | `svd` names microcontroller registers from a CMSIS-SVD file | LGPL-3.0-only, MIT |
| [kvx](https://github.com/rizinorg/rizin-extras) | processor of Kalray | LGPL-3.0-only, GPL-2.0-or-later |
| [mc7](https://github.com/rizinorg/rz-libmc7) | processor and block files of Siemens S7-300 and S7-400 | LGPL-3.0-only |
| [zpu](https://github.com/rizinorg/rizin-extras) | disassembler for the ZPU | LGPL-3.0-only |
| [jaguar-gpu](https://github.com/rizinorg/rizin-extras) | disassembler for the GPU of the Atari Jaguar | LGPL-3.0-only |

The files in [`plugins/`](plugins) pin the exact sources, for example jsdec, commit f10b8c1. With all plugins the engine starts in 128.5 ms, without them in 124.4 ms (medians in Node 22 on a GitHub runner).

Three plugins of Rizin's catalog are missing. rz-frida attaches to running programs and rz-silhouette needs its own server connection, which a page cannot offer. rz-libswift finds fewer names than the Swift demangler that Rizin has now.

## Quick use

### Download

`rizin-nightly-wasm.zip` from the [nightly release](https://github.com/IndAlok/rzwasi/releases/tag/nightly) has the whole package. The two main files are also on GitHub Pages:

```text
https://indalok.github.io/rzwasi/rizin.js
https://indalok.github.io/rzwasi/rizin.wasm
```

These two change when `main` gets another engine. A page that needs a fixed one loads `https://indalok.github.io/rzwasi/engine/<id>/`, where `<id>` is the first 16 digits of the SHA-256 of `manifest.json`. That folder never changes.

Host `rizin.js`, `rizin.wasm`, `manifest.json` and `data/` together. Without `data/` the engine runs, but signatures and large plugins are missing.

### Build

On Linux, with Emscripten SDK 3.1.50, exactly:

```sh
git clone https://github.com/IndAlok/rzwasi
cd rzwasi
./setup.sh install
(source ~/.emsdk/emsdk_env.sh && ./build.sh)
```

The package lands in `dist/`. [docs/building.md](docs/building.md) lists the required tools and the other build variants.

### Verify

```sh
python3 verify_runtime.py dist
python3 verify_runtime.py rizin-0.10.0-wasm.zip
node run-tool.cjs dist rz-ax -- 42
```

The first two commands check every file against the manifest. The third runs a helper program in Node 22. To compare every packaged file of two builds, run `python3 verify_runtime.py dist --compare /path/to/second/dist`.

### Use it in a page

```javascript
const createSession = Module.cwrap('rzweb_create_session', 'number', []);
const openFile = Module.cwrap('rzweb_open_file', 'number', ['number', 'string', 'number', 'number']);
const cmd = Module.cwrap('rzweb_cmd', 'string', ['number', 'string']);

Module.FS.writeFile('/work/sample.bin', binaryData);
const session = createSession();
openFile(session, '/work/sample.bin', 0, 1);
console.log(cmd(session, 'aaa; aflj'));
```

[docs/session-api.md](docs/session-api.md) describes all functions. `Module.callMain()` still works for single runs.

## How it relates to RzWeb

rzwasi is the engine, [RzWeb](https://github.com/IndAlok/rzweb) is the interface and the MCP server around it. The file `engine.json` in RzWeb pins one engine by the digest of its manifest, so everybody who opens RzWeb gets the same tested build.

## Compared with native Rizin

Each package is compared with a native build of the same Rizin commit and the same plugins. The tests ask both sides the same questions about generated programs, objects and data files and compare the answers byte for byte. An answer that differs on purpose needs a recorded reason, and any other difference fails the build.

| Rizin 0.10.0, `821186b0` | Same as native | Differs on purpose or has no data | Name checked only | Cannot run in a browser |
|---|---|---|---|---|
| commands | 1,565 | 314 | 153 | 148 |
| settings | 597 | 16 | 20 | 3 |
| data files | 842 | 0 | 0 | 0 |
| everything, with formats, processors and API | 3,278 | 393 | 177 | 186 |

`inventory.bin` holds the state and reason of each entry. Most deliberate differences are repairs, listed in [patches/README.md](patches/README.md). To compare your own files, see [docs/building.md](docs/building.md#compare-files-of-your-own).

### Limits

- A page has no debugger, no processes and no network connections for Rizin.
- One module holds one session on one thread. Use a worker for each open project.
- Memory ends at 4 GiB.
- RetDec reads the file as it was opened, without later edits.

## Weekly update

The workflow [Follow Rizin dev](.github/workflows/dev.yml) looks at Rizin's `dev` branch every Saturday. It builds the newest commit, carries the patches over and runs the full comparison. When everything passes, it updates `COMMIT`, `VERSION` and `patches/` and publishes the engine in a new `engine/<id>/` folder. If the newest commit fails, it searches for the newest one in between that passes. The report names each failed commit and step, and without a passing commit nothing changes. RzWeb moves to the new engine only after its own tests pass.

## Add a plugin

**To the package:** write `plugins/<name>.json` with the repository, commit, license, source files and commands, and use an existing file as the template. Patches go to `patches/plugins/<name>/` and get a row in [patches/README.md](patches/README.md). `build.sh` fetches and compiles the rest.

**For yourself:** unpack `plugin-kit.zip`, compile with `emcc @options hello.c -o hello.so` and load the file with `L`, or add it in the settings of RzWeb. The [kit's guide](plugin-kit/README.md) covers C++ and larger plugins.

## Documents

| Document | For |
|---|---|
| [docs/building.md](docs/building.md) | building, comparing with native Rizin, error messages |
| [docs/session-api.md](docs/session-api.md) | calling the engine from JavaScript |
| [patches/README.md](patches/README.md) | what each patch repairs |
| [CONTRIBUTING.md](CONTRIBUTING.md) | sending a change |
| [CHANGELOG.md](CHANGELOG.md) | what is new in this version |
| [SECURITY.md](SECURITY.md) | reporting a vulnerability |

## License

This repository's own code is under [LGPL-3.0-only](LICENSE), which builds on the [GPL-3.0](COPYING). A patch has the license of the file it changes. The built programs carry several licenses:

| Program or part | License | What that means here |
|---|---|---|
| `rizin` and the `rz-` programs, as a whole | GPL-3.0-only | They link LGPL code with GPL parts (the kvx instruction table, the Keystone plugin), so the GPL counts for the whole program |
| Rizin and most plugins | LGPL-3.0 | Sources, patches and build scripts are here, so anybody can build with a changed version |
| `keystone.wasm` | [GPL-2.0-only](LICENSES/GPL-2.0-only.txt) with Keystone's exception | A separate program with its own memory. It exchanges only text with Rizin |
| Ghidra's decompiler and processor descriptions, OpenSSL | [Apache-2.0](LICENSES/Apache-2.0.txt) | Notices are included, changes are listed in `patches/` |
| jsdec, GoReSym, YARA, RetDec with LLVM and Capstone | MIT, BSD-3-Clause, NCSA | Notices are included |

`LICENSES.txt` in each package holds every text, and `manifest.json` names the exact commit of every source. If you pass a package on, keep both files with it and point to this repository at the commit of the build.


Built by [IndAlok](https://github.com/IndAlok), based on [Rizin](https://rizin.re) by the Rizin Organization.
