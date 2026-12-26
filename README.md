# rzwasi

`rzwasi` builds [Rizin](https://rizin.re) for browser environments with Emscripten. The generated `rizin.js` and `rizin.wasm` artifacts are consumed by [RzWeb](https://github.com/IndAlok/rzweb) and any other frontend that wants a browser-native reverse engineering core.

## Purpose

This repository is the WebAssembly build layer for Rizin. It keeps the browser build reproducible, applies the portability patches needed for Emscripten, and exports the additional `rzweb_*` ABI used by RzWeb for persistent sessions, project snapshots, command autocomplete, and command catalog lookups.

## Hosted Files

Prebuilt artifacts are published from GitHub Pages:

```text
https://indalok.github.io/rzwasi/rizin.js
https://indalok.github.io/rzwasi/rizin.wasm
```

The root has the engine that `VERSION` and `COMMIT` name. A build of any other version goes to `nightly/`. `engine/<first 16 digits of the manifest digest>/` never changes, so pin that one.

## What The Build Supports

- Disassembly across the architectures and formats supported by the bundled Rizin version
- Parsing for ELF, PE, Mach-O, WebAssembly and every other format that Rizin lists, and raw binaries
- Analysis data such as functions, strings, imports, exports, sections, and graphs
- Write-enabled in-memory sessions when the caller opts into write mode
- Persistent `RzCore` sessions for browser apps that use the `rzweb_*` API instead of only `callMain()`

## RzWeb In Action

**Terminal**

![RzWeb Terminal](https://raw.githubusercontent.com/IndAlok/rzweb/main/public/Terminal.png)

**Control Flow Graph**

![RzWeb Graph](https://raw.githubusercontent.com/IndAlok/rzweb/main/public/Graph.png)

**Imports**

![RzWeb Imports](https://raw.githubusercontent.com/IndAlok/rzweb/main/public/Imports.png)

**Binary Info**

![RzWeb Binary Info](https://raw.githubusercontent.com/IndAlok/rzweb/main/public/BinInfo.png)

## Building

Use a Linux environment with Emscripten installed. Ubuntu 22.04 or newer is a good baseline.

### Requirements

- Emscripten SDK 3.1.50, exactly. Another version needs `EMSDK_VERSION` and makes a package that is not a release
- Python 3.8 or newer
- Meson and Ninja
- Git

### Steps

```bash
git clone https://github.com/IndAlok/rzwasi
cd rzwasi

./setup.sh install
(source ~/.emsdk/emsdk_env.sh && ./build.sh)
```

the brackets keep the older node of emscripten out of your shell.

The compiled artifacts are written to `dist/`. Ship `rizin.js` and `rizin.wasm` together with `manifest.json`. The manifest records the Rizin source commit, the plugins, installed data files, sizes and SHA-256 digests. Each `.wasm` file carries the installed databases it needs in a section named `rizin-data`, and its glue mounts them in MEMFS before the program starts. A page with its own `Module.instantiateWasm` hands the compiled module to the callback as second argument, because the glue reads the section from it. The standalone helper programs use their own glue.

On Linux x86-64, check the packaged runtime with Node.js 22 using a local sample.

```sh
sample=$(mktemp)
echo 'static int inc(int x){return x+1;} int main(void){return inc(2);}' | cc -O0 -no-pie -x c - -o "$sample"
node smoke.cjs dist "$sample"
rm "$sample"
```

to compare your own files with the [native reference](#native-reference), build the [session adapter](#native-session-adapter) and run `python3 compare.py /path/to/native/bin/rizin dist sample1 sample2`. it prints one JSON line for each report, then the counts of each file and every difference. a difference or an engine that stops makes it fail. a program with debug information is best compared where its sources are missing: native shows their lines, a package cannot see them. the output says when that happened.

The session opens at the CLI entry point. Files without architecture metadata start with the Linux reference default of x86-64. Check the target settings for raw inputs.

Use one live core per module. A separate worker or module instance isolates each open project.

### Plugins

the package has the plugins of Rizin's catalog that can run in a browser. each has a file in `plugins/` with its repository, the exact commit, its license, the files to compile and its commands. the manifest names the same. small plugins are linked into the programs that use them. the code of large ones lies in `data/` like the signatures and is read at its first use: `jsdec.so` is linked to the running engine then, keystone, GoReSym and retdec are programs of their own with their own memory. ghidra and retdec are there twice, the second file (`-js`) is for browsers whose WebAssembly has no exceptions.

| plugin | what it adds | license | compared with the same plugin in the native reference |
|---|---|---|---|
| ghidra, rz-ghidra 2f54271 with ghidra 3e5d774 | the decompiler `pdg`, and the processor `ghidra` that disassembles and analyzes with its 195 descriptions | LGPL-3.0-or-later, ghidra Apache-2.0, pugixml MIT | equal in `pdg pdgo pdgj pdg* pdgx pdgd pdgs pdgsd pdga` and in the lists of the processor, on 87 samples, on random bytes with each description, and in the 63 tests of the plugin itself |
| jsdec, commit f10b8c1 | the decompiler `pdd` | BSD-3-Clause, quickjs-ng MIT | 86 of 88 samples with functions are equal. two WebAssembly samples differ, because their functions have other bounds or operands here |
| goresym, rz-goresym 19d4623 with GoReSym c12751d | `goresym` names the functions of a go program and adds its structs, `goresymj` prints what it found | MIT, go and its modules BSD-3-Clause | equal in `goresym* goresymj` and, after `goresym`, in `afl tsl` and the flags except those of strings, on 21 programs of go 1.12 to 1.26 for x86, x86-64 and arm64 on linux, windows and macos, the largest with 15 MB. 600 damaged copies end with an answer or a reason |
| jaguar-gpu, rizin-extras b758e6b | the processor `jaguar-gpu` of the Atari Jaguar | LGPL-3.0-only | equal in `pi pd pdj aoj af afbj pdfj agf`, on random bytes and on code, with both byte orders |
| keystone, rizin-extras b758e6b with keystone dc7932e | a second assembler for x86, arm and mips, the first one for ppc, sparc, sysz and hexagon: `e asm.assembler=x86.ks`, `rz-asm -a x86.ks` | GPL, the engine of keystone GPL-2.0-only with an exception | equal through `rz-asm` on 682 lines for the seven processors, most of them what rizin prints for random bytes: status, bytes and messages. hexagon lines with `=` or a packet are the exception, `hexagon-assembler.patch` lets rizin read them. in a session natively `asm.assembler` is ignored for arm and mips, `chosen-assembler.patch` ends that |
| kvx, rizin-extras b758e6b | the processor `kvx` of Kalray, long instruction words | LGPL-3.0-only, its instruction table GPL-2.0-or-later | equal in `pi pd pdj aoj af afbj pdfj agf`, on random bytes and on code, with 32 and 64 bits. big endian is refused alike |
| mc7, rz-libmc7 111b189 | the processor `mc7` and block files of Siemens S7-300 and S7-400 | LGPL-3.0-only | equal in `pi pd pdj aoj af afbj pdfj agf`, on random bytes and on code, with both byte orders. a block as an open file is equal in the lists of `i` and after `aa` |
| retdec, rz-retdec 4ac6b29 with retdec 8272d03 and its own llvm, capstone, yara and openssl | the decompiler `pdz` for x86, arm, mips and powerpc. it reads the file as it was opened, not what a session wrote into it | LGPL-3.0-only, retdec MIT, llvm NCSA, capstone and yara BSD-3-Clause, openssl Apache-2.0 | RETDEC |
| svd, rizin-extras b758e6b with yxml | `svd <file>` gives the registers of a microcontroller their names, from its CMSIS-SVD file | LGPL-3.0-only, yxml MIT | equal flags, comments and errors for a whole file and eleven unusual or damaged ones |
| yara, rz-libyara a4c4ead with yara a7f351a and openssl 3.5.10 | `yaral` and `yarad` search a file with rules, `yaraM` lists the matches, `yaras`, `yaram` and `yarac` make a rule out of the open file | LGPL-3.0-only, yara BSD-3-Clause, openssl Apache-2.0 | equal matches, flags, values of the modules `pe`, `elf`, `macho`, `dex`, `dotnet`, `hash`, `math` and `string`, made rules and errors on twelve files, and equal values of all modules on the 37 test files of yara itself |
| zpu, rizin-extras b758e6b | the processor `zpu` | LGPL-3.0-only | equal in `pi pd pdj aoj af afbj pdfj agf`, on random bytes and on code, with both byte orders |

two plugins of the catalog cannot run in a browser: rz-frida attaches to running programs (`plugin/rizin` opens a device of Frida), and rz-silhouette asks a server over a connection of its own (`src/sil_client.c`). their commands say so.

rz-libswift is left out for its answers. Rizin has a Swift demangler of its own now, and a loaded plugin takes its place. of 22,933 names, from the tests of Apple and of both demanglers with damaged ones among them, the plugin knows none that Rizin does not know, misses 176, writes 17 differently and ends the program at one.

`build_plugins.py` fetches each commit, applies `patches/plugins/<name>/`, runs what a plugin generates on this computer, and compiles it with the flags of rizin's own core. `rz_lib` opens the linked plugins where it looks for the ones on disk, so `-N` and `L` treat them alike. `libraries` of a plugin come out of their own build with the same compiler. what is marked `later` lies in `data/` as a file of its own and is linked at the first call into it: jsdec, and yara with openssl, 5.4 MB that nobody loads without using them. rizin has functions named `SHA256_Init` and the like of its own, so those of openssl get another name.

`./build.sh --stock` leaves them out and writes `dist-stock`. that package is only there to compare with the official program, nothing of it is published. `./build.sh --native` builds the reference twice from one source: `reference/bin` is the official program, `reference/full/bin` has the plugins too.

#### Licenses

`LICENSES.txt` in the package has every text. for each license: what it asks when the package is passed on, and how the package does it.

| license | what has it | what it asks | here |
|---|---|---|---|
| LGPL-3.0-only | Rizin, jaguar-gpu, kvx, mc7, rz-retdec, svd, zpu | the text, the source, and that a person can build the program with a changed library | the manifest names every commit, `patches/` every change, `build.sh` builds the same bytes from them |
| BSD-3-Clause, MIT, NCSA, Apache-2.0 | jsdec, quickjs-ng, yxml, rz-goresym, GoReSym, go, retdec with llvm, capstone, yara and openssl | the notice and the text | `LICENSES.txt` |
| GPL-2.0-or-later, GPL | the instruction table of kvx, the part of keystone that is linked into the engine | the whole program that has it is passed on under the GPL, with its source | the programs of the package are passed on under GPL-3.0, which LGPL-3.0 allows. nothing of the package without plugins needs that |
| GPL-2.0-only | the engine of keystone | the same, and no code under GPL-3.0 in one program with it. its exception for free software allows LGPL-3.0, but no other work under the GPL | a program of its own, `keystone.wasm`. it has its own memory, takes a line of text and returns bytes |

### A plugin of your own

`plugin-kit.zip` in the package has the headers of that rizin, the options for emscripten and an example with its source. `emcc @options hello.c -o hello.so` compiles it, `L /hello.so` loads it. As on a computer, every session opens what lies in the plugin folder of the home folder, `/home/web_user/.local/lib/rizin/plugins`, before it opens a file. `Module.ownPlugins` then has each file with an empty text, or with the reason why it was not loaded. `plugin-kit/README.md` says what a plugin can be, what it can use and what it reaches. the package is linked as an ordinary program: `patches/rzweb_plugins.js` gives a plugin the functions that the headers name.

## Signatures

The signature database of the official release, 76 files with 49.8 MB, belongs to the package. `aaa`, `Fa` and `Fl` use it as the native programs do. The files lie in `data/`, each under its SHA-256, and are read when Rizin opens them, so an engine starts without them. `manifest.json` maps their names to digest and size under `later`. The commit is `SIGDB_PIN` in `build.sh`.

In Node the module reads `data/` beside its script. Everywhere else, and where the digest has to be checked, give the module the function `readLater(digest, name, bytes)`. It returns the file as a `Uint8Array` before it ends, for example from a synchronous request in a worker. When it throws, Rizin reports the file and goes on without it. On the site, a folder of `engine/` finds the files in `engine/data/`, which all engines share.

An analysis of a small program takes longer with signatures. Natively each file is built into a whole tree. The package reads the same files but keeps only the patterns that fit a function of the program (`patches/signature-memory.patch`), so the additional time and memory are smaller. The names are the same. Median of five `aaa` without and with them, in the page from opening to the end, with the peak memory of the whole browser:

| Sample | Native | Memory | Chromium | Memory | Firefox | Memory |
|---|---|---|---|---|---|---|
| `tiny` (ELF x86-64) | 0.05 s, 1.07 s | 13 MB, 239 MB | 0.41 s, 0.47 s | 721 MiB, 696 MiB | 0.49 s, 0.57 s | 906 MiB, 955 MiB |
| `pe64.exe` | 0.16 s, 2.61 s | 18 MB, 172 MB | 0.66 s, 0.90 s | 760 MiB, 745 MiB | 0.85 s, 1.15 s | 927 MiB, 1,017 MiB |
| `pe32.exe` | | | 0.65 s, 0.94 s | 762 MiB, 767 MiB | 0.84 s, 1.16 s | 994 MiB, 1,007 MiB |

In Node, median of seven, `tiny` takes 0.29 s without and 0.35 s with signatures, `pe64.exe` 0.32 s and 0.52 s, with 259 MB and 265 MB of memory at most.

What remains is reading, unpacking and checking the files.

`package_data.py` makes a pack of your own files. RzWeb and its MCP server apply the pack to a project on request. The license of the files is yours to check and to name.

```sh
python3 package_data.py own-x86-64.zip /path/to/rizin/data sigdb/elf/x86/64 --name "own x86-64" --version 1 --license LGPL-3.0-only
```

## Verify and run packaged tools

Use Node 22 or later and a trusted local distribution. The runner verifies the selected tool's JavaScript and Wasm against the local manifest, stages each input in memory as `/input/0`, `/input/1` and so on, and passes arguments after `--` to the CLI. Each invocation starts a fresh process. The manifest detects inconsistent files and cannot authenticate a download on its own.

```sh
python3 verify_runtime.py dist
python3 -m unittest test_verify_runtime
node run-tool.cjs dist rz-ax -- 42
node run-tool.cjs dist rz-bin ./tiny -- -Ij /input/0
node test-tools.cjs dist ./tiny
node smoke.cjs dist ./tiny
```

Use the Linux x86-64 ELF fixture from the [package workflow](.github/workflows/package.yml) for the last three commands. The CLI tests run every case twice in fresh processes, with working and with refused arguments, and compare status, output and errors with native Rizin when its folder is the third argument. They also check that the host input is unchanged and that mismatched assets are refused. The session smoke test also checks the embedded type and calling convention data.

The build verifies both the distribution and a newly written archive before replacing a previous ZIP. To repackage an existing build, run `python3 verify_runtime.py dist rizin-0.10.0-wasm.zip`. Only the seven tool pairs, signatures, manifest, licenses and version are included. ZIP entries use fixed timestamps and modes for reproducible packaging. Verify the archive directly with `python3 verify_runtime.py rizin-0.10.0-wasm.zip`.

Rizin has five more programs, which are built but not packaged:

| program | reason |
|---|---|
| `rz-ar` | RzWeb opens the members of archives itself |
| `rz-gg` | writes small programs for injection, which is outside of this port |
| `rz-run` | starts programs of the computer |
| `rz-sign` | the session commands `Fc`, `Fd` and `Fs` create, show and apply signatures |
| `rz-test` | runs the tests of the Rizin sources |

A session has the work of the packaged tools as commands: `%` for `rz-ax`, `ph` for `rz-hash`, `pa` and `pad` for `rz-asm`, `/` for `rz-find` and `i` for `rz-bin`. RzWeb needs no second module for them.

## Exported Browser APIs

### Traditional CLI entrypoint

The standard Emscripten entrypoint still works:

```javascript
Module.FS.writeFile('/work/binary', binaryData);
Module.callMain(['-q', '-c', 'afl', '/work/binary']);
```

`callMain()` remains stateless, which is useful for one-shot invocations and compatibility.

### Persistent session API used by RzWeb

[Session ABI v2](session-abi.json) defines all exports, ordered parameters and result types. The build derives its export list from the schema. The Python tests compare it with C declarations and the runtime test calls every export. Pass UTF-8 parameters as `string` and integers, doubles and byte pointers as `number` in Emscripten. The `contract` part of the file says for each function since which version it exists, who owns the result and how long it is valid. The table is made from it with `python3 package_runtime.py --abi-table`. All names begin with `rzweb_`. A returned pointer is valid until the next call with that session, so copy the data at once, and read `HEAPU8` after the call because memory can grow, up to 4 GiB where the browser allows it. JavaScript gets a pointer above 2 GiB as a negative number, `pointer >>> 0` is its address.

| function | since | returns | contract |
|---|---|---|---|
| `create_session` | 1 | a new positive handle, or 0 | Starts the one live core of a module. After 0 read `get_last_error(0)`. A handle is never used twice. Load the module again when the handles run out. |
| `close_session` | 1 | 1, or 0 for an unknown handle | Frees the core and every text it returned. The handle is stale afterwards, and calls with it fail. |
| `get_last_error` | 1 | text of the session | Why the last call failed. It is also set when a command logged an error and still reports success, such as a refused `e`. |
| `open_file` | 1 | 1 or 0 | Opens a path of MEMFS and detects its format. It resets the core. |
| `open_with` | 2 | 1 or 0 | Opens a file as the official program does with these options, one in each line, the letter and then the value: `aarm`, `ebin.strings=false`, `n`. It knows `a b B e E f F I k m M n s u x X z`. A value that Rizin does not take is refused with the name of its option. |
| `open_raw` | 2 | 1 or 0 | Opens a path as raw data with architecture, bits, byte order and base. It resets the core. Use `open_raw64` for a base above 2^53. |
| `map_raw` | 2 | 1 or 0 | Maps a slice of the raw file. A slice with offset zero resizes the first mapping. Use `map_raw64` for addresses above 2^53. |
| `set_write_mode` | 1 | 1 or 0 | Opens the file for writing, or for reading again. |
| `commit_changes` | 1 | 1 or 0 | Writes the cached changes into the file. |
| `file_changed` | 2 | 1 or 0 | Drops cached code and views. Call it after the page itself wrote to the open file in MEMFS. |
| `get_file_size` | 1 | the size, or 0 | The size of the open file. Use `get_file_size64` above 2 GiB. |
| `cmd` | 1 | text of the session | Runs a command and returns its whole output. An empty text does not tell failure from silence, `get_command_status` does. |
| `get_seek` | 1 | text of the session | The current address. |
| `autocomplete` | 1 | text of the session | JSON with the completions. Positions are offsets in UTF-8 bytes. A limit below 1 means 12. |
| `get_command_catalog` | 1 | text of the session | JSON with every command and its help. |
| `save_project` | 1 | 1 or 0 | Saves the project to a path of MEMFS, compressed on request. |
| `load_project` | 1 | 1 or 0 | Resets the core and loads a project (`Po`). With `load_bin_io` it opens the file of the project too. |
| `apply_project` | 1 | 1 or 0 | Puts a project onto the file that is open (`Poo`). It keeps the core. |
| `open_raw64` | 2 | 1 or 0 | `open_raw` with the base as decimal or 0x text. An empty architecture opens the detected format at that base, like `rizin -B`. |
| `map_raw64` | 2 | 1 or 0 | `map_raw` with the address as decimal or 0x text. The whole mapping has to fit into 64 bits. |
| `abi_version` | 2 | the number | The version of this file. A module without it has only the functions since 1, and the status of a command is unknown there. |
| `get_file_size64` | 2 | text of the session, empty on failure | The size as decimal text. |
| `get_command_status` | 2 | a number of `commandStatus` | The status of the last command. |
| `get_output_size` | 2 | the bytes, or -1 | The size of the last output before it was cut. The limit does not make the allocation inside of rizin smaller. |
| `cmd_checked` | 2 | bytes of the session, or a null pointer | Runs a command and returns at most `max_bytes` of its output. Copy `min(limit, size)` bytes with `get_output_size`, because the output can contain zeroes. It is cut when the size is larger. |
| `query` | 2 | bytes of the session, or a null pointer | `cmd_checked` for a read. It restores `asm.arch`, `asm.bits` and `io.va`, which decoding an address with a hint changes. |
| `Module.breakRequested` | 2 | 1 to stop | Called where rizin would notice ctrl-c. Some commands, such as `izzj` and `aflj`, never ask. |

Close, open, map, permission, commit and project operations return one for success and zero on failure. Use integer flags. A checked command returns a null pointer on bridge failure. After a successful call, copy `min(limit, size)` bytes, preserving embedded zeroes. Report truncation when `size > limit` and decode only complete UTF-8 sequences. Status codes 0 through 5 mean success, incorrect arguments, error, invalid command, unknown command and exit.

`rzweb_load_project` resets the core then loads (`Po` when `load_bin_io` is set). `rzweb_apply_project` applies a `.rzdb` onto a binary already opened with `rzweb_open_file` (`Poo`) and does not reset the core.

an allocation below 1 GiB that fails ends the call with an "out of memory" exception. after any exception from a call the module is not usable any more, so load a new one. a session looks for strings in regions of up to 512 MiB when it opens a file, because one thread reads all of it. `izz` has no such limit. the strings of a region above 100 MiB may take 64 MiB of memory, or 1 GiB for `izz`, then a warning tells where the search ended.

Minimal example:

```javascript
const createSession = Module.cwrap('rzweb_create_session', 'number', []);
const openFile = Module.cwrap('rzweb_open_file', 'number', ['number', 'string', 'number', 'number']);
const cmd = Module.cwrap('rzweb_cmd', 'string', ['number', 'string']);

Module.FS.writeFile('/work/sample.bin', binaryData);

const session = createSession();
openFile(session, '/work/sample.bin', 0, 1);
cmd(session, 'aaa');
console.log(cmd(session, 'aflj'));
```

## Build Patches

`build.sh` applies the files named in `patches/series` to the sources of the pinned commit. [patches/README.md](patches/README.md) says what goes wrong without each of them, and `node test-patches.cjs dist tiny` checks them one by one.

The small edits for Emscripten are in `patches/edit_sources.py` and `patches/patch_threads.py`, with a reason for each in the same README. Only the `rizin` program gets the `rzweb_*` functions.

Each build works in its own folder, `.rizin-build-<version>-<variant>-<digest>`. The digest covers the script, the patches and the tool versions, so different builds can run at the same time and only the same one is replaced. Delete old folders when you need the space.

## Follow Rizin

`COMMIT` names the state of rizin's dev branch that is built, `VERSION` what it calls itself. without a `COMMIT` file the release tag `VERSION` is built.

```sh
python3 follow.py             # --builds 5: try up to five states, three without it
```

moves both to the newest state that passes everything. the patches are carried over with a three-way merge. then the package and the native reference are built and compared in `.follow/tree`, like in [Profile verification](#profile-verification), and after that the package without plugins. only when all of it passes, `COMMIT`, `VERSION` and `patches/` change here, in one commit. it pushes and publishes nothing.

when the newest state fails, the newest passing one between it and the present one is searched. `.follow/report.md` names each commit that failed, the step, what it said and the change in rizin that touched the file. a patch that clashes needs a person. if it can be written so that it fits both states, change it, commit and start again. if not, port the series to the new commit, write that into `COMMIT` and `VERSION`, and check it like any change of a patch. a second start goes on where the first one ended and doesn't build again what failed.

| ends with | means |
|---|---|
| 0 | `COMMIT` names the newest state |
| 1 | the newest state doesn't pass, read the report. `COMMIT` may still have moved to an older one |
| 2 | nothing was tried, for example without network |

it needs what a build and the comparison need, and 4.7 gb below `.follow`. one state takes 20 to 35 minutes on a machine of github, that depends on the machine. the workflow `Follow Rizin dev` runs the same command by hand on github and keeps the report and the new commit as an artifact, apply it with `git am`. with `--rows <rzweb>/mcp/test/commands.json` the report names the commands that the tests of rzweb do not type yet, the workflow does that too.

## When something fails

| message | cause and what to do |
|---|---|
| `Expected Emscripten 3.1.50.` | Another compiler is active. Run `./setup.sh install`, then `source ~/.emsdk/emsdk_env.sh`. |
| `Cached source does not match v` | `.rizin-src` has another version. Move it away, the build downloads the right one. |
| `does not apply to this source.` | The sources are not the ones the patch was made for. Check `VERSION`. For a newer Rizin, run the patch's check in `test-patches.cjs` without the patch. If it passes, drop the patch from `patches/series`. |
| `files match` or `has no` after `edit` | Rizin changed a place that `edit_sources.py` edits. Compare it with the reason in `patches/README.md` and correct the text there. |
| `inputs differ` | The package was built from other scripts or patches than the ones here. Build it again, or check it without `--check-sources`. |
| `Missing native session driver` | Build the [session adapter](#native-session-adapter) first. |
| a comparison is `different` | The row in `matrix.jsonl` or `commands.jsonl` in the report directory names the file, the command and the first difference. Each part has a `.log` file beside it. |

## Limitations

- No debugger support in browser sandboxes
- No traditional networking workflows inside the browser runtime
- Single-threaded analysis and UI responsiveness still depend on browser and device limits
- Emulated code (`ae` commands) writes to a file opened for writing, like with `rizin -w`
- Apps that rely only on `callMain()` remain stateless by design until they adopt the persistent session ABI

## Credits

Built by [IndAlok](https://github.com/IndAlok)

Based on [Rizin](https://rizin.re) by the Rizin Organization.

### Native comparison matrix

use node 22 or later, gcc, gnu binutils, libLLVM 19, the lld that comes with rust, and the [native reference](#native-reference). build the [session adapter](#native-session-adapter), set `native_bin` to the bin directory of the reference and run everything with `./test-profile.sh "$native_bin/rizin" dist reports`. the parts also run on their own.

```bash
python3 fixtures.py samples --manifest samples.json
python3 verify_runtime.py dist --native-data "$native_bin/../share/rizin"
node smoke.cjs dist samples/tiny "$native_bin/../share/rizin" "$native_bin/rzweb-native-session"
node test-tools.cjs dist samples/tiny "$native_bin"
node test-start.cjs dist "$native_bin/rizin" samples/{tiny,debug-pie,pe64.exe,raw.bin}
python3 compare.py "$native_bin/rizin" dist samples/* > matrix.jsonl
python3 commands.py "$native_bin/rizin" dist samples/{functions.elf,tiny,pe64.exe} > commands.jsonl
python3 matrix.py matrix.jsonl commands.jsonl --manifest samples.json --baseline baseline.json --tables .
python3 -m unittest test_matrix test_inventory test_containers
```

the resource check requires the same filenames and bytes under arch, asm, cons, flag, format, fortunes, hud, magic, opcodes, reg, sigdb, syscall and types, and the build identifier in gittip. the smoke test also reads each of these files through the filesystem of the module.

`fixtures.py` makes small programs, objects and data files. some are written byte by byte and are the same everywhere. the others depend on a compiler, so the manifest records the versions that made them.

`python3 programs.py DIR` builds the samples that the tests of RzWeb share: C++ classes and templates, C data layouts, variables with debug information and a Windows program with version strings. the pinned release loses types of C++ when it opens a project, and ends at `aflj` on `templates`. there each record has to be what it showed before saving or after opening, and the saved project has to come back unchanged.

the manifest has the source, the license and the facts of each sample. the facts are the architecture, bits, byte order, entry and function names that the source states. they are written down in `fixtures.py` before an engine reads the file.

every answer is compared byte for byte with the one of the official program. `--suite` limits `compare.py` to one line of this table.

| suite | what it compares |
| --- | --- |
| `reports` | the packaged program (`matrix`), a browser session (`session`) and the native adapter (`adapter`). they answer the same reports as text and JSON on opening, after `aa`, `aaa`, `aaaa` and another `aaa`, with searches, charts and every function. on some files also what an analysis says while it runs (`progress`), and for one WebAssembly file whether the browser finds the functions and instructions that were written into it (`known`) |
| `facts` | the stated facts against each engine, because both can agree on something wrong. it runs with `reports` |
| `targets` | random bytes, decoded for every architecture, width, byte order and processor. it runs with `reports` |
| `plugins` | every hash on five ranges, every cipher and encoding with a key, both ways, known, long and broken names for every demangler, and every parser of pseudo code on random bytes and on the first functions of each sample. every assembler gets the instructions that its disassembler reads from random bytes. every way to open a source (`ihex://`, `zip://` and the others) is read, changed and read again, and the ones that need a network or a process have to refuse. it runs with `reports`. `plugins.py` has the questions, and `facts` compares each engine with the examples of the standards and with the checksums of python |
| `edits` | names, comments, flags, marks, types, hints, variables and references set by hand, the reports that show them, the saved project and the same reports after loading it |
| `resume` | a project saved after `aa`, loaded again and analyzed further |
| `debug` | debug information with full source paths, of a file opened at another base, and after a command that crashes the pinned release |
| `writes` | bytes changed in the cache, and the file after a commit |
| `settings` | the first value of every setting, and what a change leaves |
| `completion` | what completion offers |
| `kinds` | a file for each format that the engine lists, opened by the packaged program and a session. `kinds.py` writes the files |
| `own` | commands that differ on purpose |

`commands.py` runs the examples of the command help. a command that prints nothing is judged by the project and the bytes it leaves.
commands whose effect only shows in a prepared session have one in `scenes.py`: a call, and the question that gets another answer after it.

| status | meaning |
| --- | --- |
| `equal` | the same data |
| `expected` | another answer on purpose, with its reason. the answer is in `expected.json` or follows from what the official program prints elsewhere |
| `empty` | both have a list or table without rows |
| `unavailable` | neither prints anything, or only that there is nothing to show |
| `different` | anything else. the row names the first difference, and the run fails |

each reason in `expected.json` has an `owner`, which is the patch behind it, the `browser` or the pinned `release`, and a `review`, the Rizin version to look at it again. `matrix.py --baseline` names the reasons that are due and the ones that no report needs any more. `matrix.py --tables` writes `differences.csv` with the place and both values of every accepted difference. add an entry with `owner`, `review` and `answers` before you record its answers with `--accept`. answers under the sample `*` hold for every sample that has none of its own.

`matrix.py` fails if a report that has data in `baseline.json` is missing or empty, if the browser runs a debugger command that it refused, or if a function has no listing or graph. digests of compiled samples count only if the same tools made them. after a wanted change, write the file again with `--write-baseline baseline.json`. `--accept 'the reason' 'pattern'` records the new answers of a package on the files that need no compiler.

### Native reference

rizin has no release for a commit of its development branch, so `build.sh` also makes the native side. on x86-64 linux with musl-tools, this builds the same sources as static programs, with their libraries and headers:

```sh
./build.sh --native -o reference
```

of the patches it takes only those in `patches/reference`. they take back mistakes of the pinned commit that end the program or change the answers for most files, and each has its own check in `test-patches.cjs`: `f.l*` and `/p` crash, x86 object modules are refused or read wrongly, a new flag moves another one with that real name, strings of a fat mach-o file come from another slice, and constants get names of things without an address. everything else is compared with the sources as they are.

`compare.py` refuses a program that names another version or commit than the package. below it is called the official program.

### Native session adapter

build the session adapter of the WebAssembly module against the libraries of the reference. the runner lives next to the native executable, so both find the same data directory.

```sh
CC=musl-gcc ./build-native-session.sh reference
```

the official program is the reference wherever it can answer. the runner adds what the program does not tell, which is the status of each command and the completion list. its own answers form the `adapter` suite. they check the adapter and say nothing about the package.

### Native programs with the patches

`./build.sh --patched` builds the sources with every patch of `patches/series` as static native programs in `patched`. it needs musl-tools and the kernel headers, but no emscripten. the official program stays the reference. these programs only show why an accepted difference exists: one that they share with the package comes from a patch, one that only the package has comes from the browser.

```sh
./build.sh --patched
CC=musl-gcc ./build-native-session.sh patched
RZWEB_PATCHED="$PWD/patched" ./test-profile.sh "$native_bin/rizin" dist reports
```

`compare.py --patched` and `commands.py --patched` take `patched/bin/rizin` instead of the official program and expect no recorded answers. name the suites with `--suite`, as `test-profile.sh` does, because `kinds` has rows of its own file. `matrix.py --patched` reads their rows and fills the column `cause` of `differences.csv`. it fails when a cause is not the `owner` in `expected.json`, or when the patches change an answer natively that the package has like the release.

### Damaged files and senseless input

`fuzz/all.sh` builds the patched sources with the address sanitizer of clang and libfuzzer, then changes small files and texts for each reader of the engine: file formats, pdb, projects, signatures, magic files, certificates, packed data, names, regular expressions, databases, c types, esil, instructions of every processor and every description of ghidra, functions for its decompiler, `pf` formats and command lines. it needs a linux without anything of value, because the readers get random commands.

```sh
OUT=$PWD/out RZWEB_FIXTURES=$PWD/fixtures RZWEB_CONTAINERS=$PWD/containers fuzz/all.sh 3600 bin pdb
```

`out/report.txt` has the faults by their place in the sources, each with its smallest input in `out/<reader>`. with `COVER=1`, `coverage.txt` says how much of each source file the inputs reach. the inputs of `fuzz/found` once ended an engine and run first. [this workflow](.github/workflows/fuzz.yml) does it every week and starts from the inputs of the week before.

`fuzz/asked.sh` asks the package and native Rizin for the same sessions: `commands` gives senseless arguments to every command, `orders` mixes them, every other time in a file opened for writing, and `options` starts the packaged programs with random options. it reports a session that ended, a command that did not stop, a second answer that differs from the first and an answer that differs from the native one.

### The package without its databases

`compare.py --bare` and `commands.py --bare` ask the packaged engine after its databases were taken out. `matrix.py --bare ROWS --tables DIR` puts both next to each other in `side-by-side.csv`: how many answers are the same as in the official release, differ on purpose or differ, for each suite and for each command that is not the same everywhere. `RZWEB_WITHOUT_DATA=1` makes `test-profile.sh` do this.

### Project restore comparison

the reference for a saved project is the file that `Ps` of the official program writes after the same commands. both programs then load the project of the browser, save it again and answer the same reports.

a project of this build has more in it than one of the pinned release. it keeps every argument of a function type with its own name, where the pinned release keeps the last one. it notes which names and types were set by hand and which functions have debug information, and some settings have the value of the browser. the comparison knows what each of these has to be, the arguments from `tfj` of the official program, and allows nothing else. projects saved with missing arguments need another analysis to get them back.

the pinned release drops the signature from debug information when a function is renamed. when it opens a project it forgets debug information, and an unknown return type becomes `void`. the answer of the browser is `expected` if it shows what the official program showed before.

### Compare two runtime builds

Run `python3 verify_runtime.py dist --compare /path/to/second/dist` to validate both directories and compare all 17 packaged files, including the manifest, the licenses and the version. To check the archive container too, run `cmp rizin-0.10.0-wasm.zip /path/to/second/rizin-0.10.0-wasm.zip`. Use a separate source checkout and build directory for the second run. Record any shared dependency sources or compiler caches when reporting results.

### Object selection fixtures

Run `python3 containers.py fixtures containers` after generating the comparison fixtures. Keep the two directories separate so the fixed suite retains its original coverage. On x86-64 Linux, the compiler also creates `high.elf` with an entry at `0xffff800000001000`. The web tests compare bytes and an instruction one byte past that entry with native Rizin. GNU ar combines the 64-bit and 32-bit ELF samples in `samples.a`. The universal Mach-O fixture combines the Arm64 object with a new x86-64 object, both aligned to 4 KiB. more samples come with other files: `two-utils` with two sources called `util.c`, `greeter` with `libgreet.so`, `split.dwo`, `point.exe` with a PDB, and `point.macho` with the file of its dSYM. RzWeb's native test runner checks each selected payload against its standalone file and compares section records with native Rizin.


### Profile verification

Build the matching native session adapter first. a package with plugins is asked beside the adapter in `reference/full/bin`, which has them too.

```sh
./test-profile.sh "$native_bin/rizin" dist "$PWD/reports"
python3 verify_runtime.py dist --native-data "$native_bin/../share/rizin" --check-sources
```

the report directory has the fixtures, a log of each part, the rows of `compare.py` and `commands.py`, a CSV table for each suite and an inventory bound to the SHA-256 of the runtime manifest. it ends with an error when an item is less than in the last release: gone, no longer verified or no longer partial. `changes.txt` and `changes` in the inventory list every difference. a loss that is meant, like a command that a new Rizin renamed, needs its key under `items` of a reason in `expected.json`, and a name there that is no longer needed is an error too.

`released.json` has the state of the last release of each variant. after a release, write it with `python3 released.py reports/inventory.json stock-reports/inventory.json`. it begins with the last packages of Rizin 0.9.1. set `RZWEB_PREVIOUS_INVENTORY` to another inventory to compare with that one.

`python3 verify_runtime.py dist package.zip --inventory reports/inventory.json` puts the inventory into the package as `inventory.bin`, packed with gzip, about 200 KB. it is refused when it is about another manifest or has a regression. RzWeb and its servers read it from there. a package without it works, and they say that it has none.

the package is compared with the official program, which has no plugins. an answer that names a plugin or its settings has to be the one of the adapter with the plugins. four lists also name the user and folders of the browser, so they are in `expected.json` under `commands with plugins`.

the inventory lists every command, setting, plug-in, ABI function, data file and program. a command is verified if it is equal wherever it has data. it is partial if it differs on purpose or never has rows, and a regression if it differs otherwise. a matching name alone stays unverified. keep the complete evidence with the build.
