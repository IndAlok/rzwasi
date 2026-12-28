# Build patches

`build.sh` copies the Rizin sources of the pinned commit, applies the files in `series` from top to bottom and then makes the edits of `edit_sources.py` and `patch_threads.py`. It stops when a patch does not apply or an edit does not find its text. The patches in `reference` come first, because `build.sh --native` applies them alone.

`test-patches.cjs` has one check per patch, and each check fails on a build without its patch. When the check passes on a newer Rizin without the patch, delete the patch.

```sh
node test-patches.cjs dist tiny
```

The `speed-` patches change no answer and have no check there. Two more tests need a finished stock build: `test-format.c` compares the short way for common text formats with the printf of the C library, and `test-project-text.c` compares project files with a plain writer.

```sh
r=$(ls -d .rizin-build-*-stock-*) b=$r/build-wasm
for name in format project-text; do
  emcc -O1 -w -D_GNU_SOURCE -I$b -I$b/librz/include -I$r/librz/include -I$r/librz/util/sdb/src test-$name.c \
    $b/librz/util/librz_util.a $b/subprojects/pcre2-*/libpcre2_8.a -sALLOW_MEMORY_GROWTH=1 -sERROR_ON_UNDEFINED_SYMBOLS=0 -o test-$name.js
  node test-$name.js
done
```

## Rizin

`open` means that the pinned commit still needs the patch and that nobody reported it from here.

| patch | what it repairs | upstream |
|---|---|---|
| `callable-index.patch` | A saved project keeps one argument per function type. | open |
| `flag-size.patch` | Flag tables print garbage, because 64-bit sizes are read as 32-bit values. | open |
| `report-text.patch` | Block, map, mark, search and entropy tables print garbage. `/a1` reads freed text and `tec` cuts long enums. | open |
| `purity-depth.patch` | Call chains thousands of functions deep overflow the stack, and `aflj` follows the calls of every function again. | open |
| `security.patch` | Mapped files of some core dumps are hidden, names in PDB files from before 2005 are wrong, `cp` loses its target. | fixed by the commits listed in the file |
| `trace-state.patch` | A second session in one module marks blocks as traced for the first one. | open |
| `header-status.patch` | `to` reports success for headers it could not parse. | open |
| `type-constants.patch` | Enum values and array sizes written as expressions import as zero or as their first number. | open |
| `wasm32.patch` | 64-bit addresses, sizes and constants are cut to 32 bits, and searches above 4 GiB never end. | open |
| `pipe-status.patch` | A pipe or shell command that needs a host process reports success. | open |
| `tasks.patch` | Background commands never run, and later ones fail. | open |
| `grep-scope.patch` | A `~` filter drops the output of the other commands on its line. | open |
| `short-code.patch` | An instruction cut off by the end of its block takes the rest from the memory behind it. | open |
| `command-crashes.patch` | `p=`, `abll`, `afb-`, `aaS`, `aau`, `oc`, `?**` and others can end the session. | open |
| `wasm-analysis-speedup.patch` | Large WebAssembly functions take minutes, because every branch scans its whole function. | open |
| `wasm-simd.patch` | Newer vector instructions of WebAssembly decode as invalid or under another name. | open |
| `wasm-extents.patch` | WebAssembly functions end at a nested `end` or at a branch table with more than 30 entries. | open |
| `wasm-opcodes.patch` | Sign extension, bulk memory, table, exception, tail call and atomic instructions of WebAssembly decode as invalid. | open |
| `string-limit.patch` | A string scan limit above 64 MiB lists no strings for Rust, Go and WebAssembly files. | open |
| `table-order.patch` | Types, flags and settings are listed in another order than on x86-64. | open |
| `tool-parity.patch` | The helper programs guess WebAssembly for unknown formats, and `rz-ax -s` adds a newline. | open |
| `string-scan.patch` | Listing the strings of a 100 MiB file takes about a minute, because every blank byte allocates memory. | open |
| `inflate-limit.patch` | Compressed debug sections are unpacked even when nobody asks, and small damaged files can claim billions of entries. | open |
| `manual-names.patch` | Another `aaa` replaces names, signatures and variables that were set by hand. | open |
| `unavailable.patch` | Commands that need a keyboard, debugger, process or remote host wait forever or report success and do nothing. | open |
| `signatures.patch` | `afs char *f(int a)` names the function `*f`, and a signature with a typo renames it. | open |
| `signature-memory.patch` | Every analysis builds the whole tree of each signature file: 165 MB for the largest one of x86-64. | open |
| `plugin-file.patch` | `L` reports success for a file that cannot be opened, and other plugin errors have no reason. | open |
| `chosen-assembler.patch` | `asm.assembler` is ignored where the decoder assembles too, and Keystone replaces the x86 assembler unasked. | open |
| `hexagon-assembler.patch` | Hexagon lines with `=` or `;` never reach the assembler as one instruction. | open |
| `whole-texts.patch` | Texts in UTF-8, UTF-16 and UTF-32 are cut or missed at signs of another script. | open |
| `format-texts.patch` | Texts beyond ASCII in dex, class and Go files are cut, escaped or not found. | open |
| `shared-address.patch` | Removing a global variable takes another one at the same address out of the list. | open |
| `covered-segments.patch` | Where segments overlap, texts, names and symbols of the covered one point to other bytes. | open |
| `mips-processors.patch` | `mips64r2` decodes release 1 and `mips32` decodes MIPS III. Two-word processor names lose the byte order. | open |
| `sparc-64.patch` | 64-bit SPARC is read as v8 when no processor is named. | open |
| `thumb-arguments.patch` | Thumb functions have three arguments at most. | open |
| `arm-arguments.patch` | ARM functions have two arguments at most, also in calls: `memcpy(a, b, n)` loses `n`. | open |
| `source-paths.patch` | `ixj` never prints full source paths. | open |
| `debug-base.patch` | Debug information keeps its old addresses when a file is opened at another base. | open |
| `project-types.patch` | Reopening a project changes types with callbacks, nameless structs, `...` or C++ and Rust names. | open |
| `target-types.patch` | A switch of architecture or bits reloads the type library and drops changed signatures. | open |
| `type-classes.patch` | Types from debug information do not say what kind of number they are. | open |
| `emulated-writes.patch` | Writes of emulated code stay in the write cache and reach the file with the next saved edit. | open |
| `nested-sizes.patch` | Structures that hold each other twice, 40 levels deep, keep `tj`, `ts` and imports busy without an end. | open |
| `nesting-limit.patch` | Types, commands, C++ names or resources nested thousands of levels deep overflow the 1 MiB stack of browsers. | open |
| `search-cancel.patch` | Every memory search ends with a pause of 100 ms, and Ctrl-C does not stop it. | open |
| `cached-edits.patch` | A cached edit is saved at another place when `io.va` changed, and `e-` turns the cache off. | open |
| `operand-tables.patch` | SNES `mvn` decodes with two bytes, and name tables of CR16, Propeller and Lua are too short. | open |
| `stop-check.patch` | Ctrl-C stops nothing, because only a signal sets the flag that the engine asks. | open |
| `output-limit.patch` | The console keeps the whole answer when the caller takes 16 MB: `p8 300000000` needs 2.3 GB. | open |
| `speed-variables.patch` | Every argument of every instruction looks up the calling convention and types again. | open |
| `speed-text.patch` | Every number and name of a listing goes through the slow printf of the C library. | open |
| `speed-listing.patch` | Listings compile the same patterns for each row and build operands and masks that they never print. | open |
| `speed-emulation.patch` | Emulation keeps an undo trace nobody uses and reads registers bit by bit. | open |
| `speed-reads.patch` | Each read of a file takes four calls into JavaScript. | open |
| `limit-file-size.patch` | Files above 2 GiB get a wrong size, and inserting or removing bytes can end the session. | open |
| `limit-strings.patch` | String searches hold whole sections in memory and can fill it. | open |
| `heap-dumps.patch` | `dmhgt` prints nothing without a debugger, and 64-bit heap dumps are read with a 32-bit layout. | open |
| `speed-strings.patch` | The string search decodes every byte, also where no string can start. | open |
| `speed-flags.patch` | The names at an address are searched in a sorted list for each operand. | open |
| `speed-targets.patch` | Code that mixes ARM and Thumb sets up the whole target again for every instruction. | open |
| `speed-decoders.patch` | The MIPS decoder is opened and closed for every instruction, and PowerPC builds a form nobody asked for. | open |
| `inquiry-threads.patch` | `aIa` and `aIf` wait forever for a thread that a page does not have. | open |
| `speed-type-names.patch` | Type libraries go through the C grammar one name at a time when a file opens. | open |
| `operand-names.patch` | Constants of -1 get the name of a class, and names of stored addresses land on the offset. | open |
| `label-list.patch` | `f.l*` crashes natively and prints nothing here. | open |
| `pattern-search.patch` | `/p` crashes natively and cannot be stopped here. | open |
| `linked-plugins.patch` | Plugins load only from shared libraries, so the ones linked into the program are not found. | open |
| `speed-projects.patch` | Saving a project copies all entries to sort them, and opening reads letter by letter. | open |
| `object-modules.patch` | x86 object modules with one-letter names, full records, line numbers or 32-bit names are refused or read wrongly. | open |
| `flag-names.patch` | A new flag with the real name of an old one moves the old one. | open |
| `flag-order.patch` | Reopening a project shuffles flags that share an address, so operands show other names. | open |
| `fat-files.patch` | Strings, debug information and Go data of a fat Mach-O slice come from another slice. | open |
| `speed-regex.patch` | A search for all matches checks the rest of the text for valid UTF-8 after each match. | open |
| `speed-graphs.patch` | Large text graphs spend their time on a table of all edge crossings. | open |
| `speed-patterns.patch` | `/p` compares the whole pattern at every byte. | open |
| `empty-sections.patch` | A section without a size at address 0 makes section searches endless. | open |
| `dos-last-page.patch` | Opening a DOS program whose last page is full never ends. | open |
| `temporary-target.patch` | `@a:` leaves `asm.bits` at the word size of the other processor. | open |
| `analysis-stops.patch` | A stopped analysis leaves half functions that no later analysis completes. | open |
| `open-and-write.patch` | `oon`, `oonn`, `opr`, `woE` and `woD` work but report an error. `wes` and moves of bytes go wrong. | open |
| `search-windows.patch` | A damaged header that claims a terabyte makes a search take all memory. | open |
| `print-answers.patch` | `pi`, `pds`, `pf.`, `pp1`, `ppd/` and others refuse documented calls or print wrong values. | open |
| `absurd-arguments.patch` | Ctrl-C does not end `@i:0x7fffffff` or `so 0x7fffffff`. | open |
| `damaged-input.patch` | Small damaged files, patterns and names end Rizin or keep it busy forever. | open |
| `string-offsets.patch` | Strings of an ELF whose first segment starts late in the file have wrong offsets. | open |
| `refused-files.patch` | Only the first loader that claims a file is tried, so some firmware opens as raw bytes. | open |
| `reopened-slice.patch` | A fat file with a chosen slice reopens with the first one. | open |
| `zero-register.patch` | `adcs` and `sbcs` of ARM64 with the zero register as target give garbage flags. | open |
| `pe-machines.patch` | PE files and firmware for SH, TriCore, LoongArch and others are read as x86. | open |
| `signature-choice.patch` | `aaa` looks for Thumb and some MIPS signatures under bits that have none. | open |
| `search-answers.patch` | `/mb` never ends, several JSON searches print nothing or invalid JSON, `/g` refuses names. | open |
| `pdb-load-status.patch` | `idp` loads a PDB file and reports a failure. | open |
| `analysis-commands.patch` | `aessu`, `afbe`, `aef`, `aesb`, `arF` and others refuse valid arguments or report wrong results. | open |
| `typed-commands.patch` | `%if`, `$?`, task commands and filters give wrong answers or fail without a reason. | open |
| `basefind-speed.patch` | `B` compares every base with every pointer and string, so 8 MB images never end. | open |
| `damaged-commands.patch` | Unchecked arguments make `pc`, `p8j`, `pxa`, `agF` and others print foreign memory or end Rizin. | open |
| `python-constants.patch` | Python files whose functions share a constant end Rizin or lose operands. | open |
| `signed-remainder.patch` | The remainder of a positive number divided by a negative one has the wrong sign. | open |
| `results-mips.patch` | Wrong results of emulated MIPS instructions, among them `slt`, shifts, linking branches and traps. | open |
| `results-x86.patch` | Wrong flags of emulated x86 rotates and shifts, and wrong results on the x87 stack. | open |
| `results-ppc.patch` | Wrong results of emulated PowerPC shifts, carries, traps and conditional branches. | open |
| `results-msp430.patch` | Wrong or missing MSP430 emulation: `dec`, `@r5+`, `adc`, `addc`, `dadd` and others. | open |
| `stop-reasons.patch` | Emulation that stops at an exception or an undefined result does not say why. | open |
| `delay-slots.patch` | `aezs` leaves out the instruction behind a taken MIPS branch. | open |
| `results-arm.patch` | Wrong results of emulated ARM instructions, among them rotated constants, shifts by 32 and carries. | open |
| `results-6502.patch` | 6502 emulation ignores decimal mode, and `jmp ($30ff)` reads from the wrong page. | open |
| `results-riscv.patch` | RISC-V atomics accept any address, `sc` always stores, and `ecall` does not stop. | open |
| `object-relocations.patch` | Relocations of object files for several processors are missing, so calls have no target. | open |
| `function-descriptors.patch` | Symbols of PPC64 programs with the first ABI point at descriptors instead of code. | open |
| `macho-relocations.patch` | Relocations of Mach-O object files are missing, so calls and texts have no target. | open |
| `java-imports.patch` | A called method of another Java class appears as a function in the constant pool. | open |
| `forwarded-exports.patch` | A forwarded PE export appears as a function at the address of its name. | open |
| `arm64-byte-order.patch` | Big endian ARM64 and be8 ARM files list garbage, because their code is little endian. | open |
| `table-counts.patch` | `tbb` loses the last case of a switch, and `tbh` gets one too many. | open |
| `built-addresses.patch` | Addresses built by several instructions have no reference on RISC-V, MIPS64, SPARC, LoongArch and PowerPC. | open |
| `riscv-calls.patch` | Calls and jumps made of `auipc` and `jalr` have no target. | open |
| `label-names.patch` | Marks such as `$x` and labels replace the name of the function at their address. | open |
| `local-entry.patch` | Each PPC64LE function is cut in two behind its first two instructions. | open |
| `values-in-code.patch` | `aaa` marks bytes inside of instructions as data. | open |
| `python-functions.patch` | `RESUME` counts as padding, so a Python function is separated from its name. | open |
| `s390x-flow.patch` | Calls, branches and addresses of s390x have no target. | open |
| `z80-targets.patch` | `djnz` and `jr` of the Z80 show the distance instead of the address. | open |
| `decoder-only.patch` | Processors with only a disassembler are analyzed as the processor selected before. | open |
| `register-width.patch` | Register arguments of Thumb functions count as 16 bits wide. | open |
| `written-registers.patch` | Some PowerPC instructions do not name the register they write, so it counts as an argument. | open |
| `stack-moves.patch` | On m68k only `link` moves the stack pointer, so arguments are counted from the wrong place. | open |

## Plugins

`plugins/<name>/` has the patches for the pinned commit of each plugin, in the order of `plugins/<name>.json`.

| patch | what it repairs | upstream |
|---|---|---|
| `jsdec/x86.patch` | Jumps, `set` and `cmov` with Zydis names stay assembly, and string and x87 instructions print nonsense. | open |
| `jsdec/ppc.patch` | PowerPC branches written `bt eq` or `bf 4*cr7+lt` stay assembly. | open |
| `jsdec/reads.patch` | Decompiling writes a guessed type for each imported function into the project. | open |
| `jsdec/names.patch` | Renamed functions keep the name from the file. | open |
| `jsdec/stop.patch` | A decompilation cannot be stopped. | open |
| `jsdec/data-names.patch` | Data named without a dot is shown as a number. | open |
| `jsdec/results.patch` | The text differs from the function: conditional moves, carries, loop tests, unsigned comparisons and tables. | open |
| `kvx/bundles.patch` | Instructions of the last bundle stay after its bytes or the file change. | open |
| `kvx/names.patch` | Several instructions name the wrong register or have the wrong type. | open |
| `mc7/header.patch` | The time of a block and the order of its sections are wrong. | open |
| `mc7/jumps.patch` | Jumps count bytes instead of words, and block ends are no returns. | open |
| `svd/reader.patch` | Most registers are left out, and copies, clusters and derived peripherals are not read. | open |
| `yara/search.patch` | The file is searched in 1 MB pieces, so matches across a border are lost. | open |
| `yara/rules.patch` | Many rules made with `yarac` are refused by YARA itself. | open |
| `yara/later.patch` | YARA starts with each session instead of at its first use. | open |
| `yara/compile.patch` | Small rule files can fill the memory or compile forever. | open |
| `zpu/names.patch` | Instructions with a number lose their name, and `DUP` and `LOADSP` show as `IM`. | open |
| `jaguar-gpu/words.patch` | `movei` is 2 bytes long instead of 6, and negative numbers of `cmpq` are positive. | open |
| `ghidra/descriptions.patch` | 32-bit and 64-bit RISC-V share one file under a name that nothing asks for. | open |
| `ghidra/share-folder.patch` | Descriptions are looked for in the package manager's folder instead of `share/rizin/ghidra`. | open |
| `ghidra/stop.patch` | Ctrl-C does not stop a decompilation. | open |
| `ghidra/errors.patch` | Unknown processors and damaged descriptions end the program, and a failed `pdg` reports success. | open |
| `ghidra/raw-pcode.patch` | `pdgsd` prints a large constant as the name of an address space. | open |
| `ghidra/float-registers.patch` | Emulated floating point depends on the `long double` of the host. | open |
| `ghidra/parts.patch` | The plugin registers in C++, so its code cannot load at first use. | open |
| `ghidra/switch.patch` | Another processor in `asm.cpu` keeps the old instructions and ends the program. | open |
| `ghidra/pointer-size.patch` | `pdgx` prints the pointer size of the host. | open |
| `ghidra/processors.patch` | `pdg` does not find RISC-V, Xtensa, LoongArch, BPF, Z80 and others without `ghidra.lang`. | open |
| `ghidra/vectors.patch` | A function at a named address, such as the reset vector, cannot be decompiled. | open |
| `ghidra/stable-order.patch` | Variable names differ between two builds of the same source. | open |
| `ghidra/largest-number.patch` | The largest double prints as a number that compilers read as infinity. | open |
| `ghidra/temporaries.patch` | `aoj`, `pd` and `aa` with `asm.arch=ghidra` end the program at some instructions. | open |
| `ghidra/indirect-target.patch` | Indirect jumps read their target with the wrong operands. | open |
| `ghidra/conditional.patch` | `aes` runs an instruction although its condition is false. | open |
| `ghidra/long-operands.patch` | Instructions with more than 20 operands or 75 parts damage memory. | open |
| `ghidra/flow-targets.patch` | An instruction that skips the next one ends the program, and unknown jump targets get a random address. | open |
| `ghidra/external-jumps.patch` | A function that jumps to an import is decompiled on through all imports. | open |
| `ghidra/ptrsub-loop.patch` | `pdg` never ends on some writes to arrays on the stack. | open |
| `ghidra/unread-description.patch` | A description that failed to load once stays refused until the program ends. | open |
| `ghidra/last-call.patch` | A function that ends with a call that never returns shows the text of the next ones. | open |
| `ghidra/function-bits.patch` | ARM functions are decompiled with the Thumb bits that the session was left with. | open |
| `ghidra/passed-argument.patch` | A first argument that is only passed on gets a floating point register. | open |
| `ghidra/own-descriptions.patch` | `pdg` decodes with the wrong processor after `ghidra.sleighhome` changed. | open |
| `ghidra/pcode-stop.patch` | Ctrl-C does not stop `pdgsd` with a large number. | open |
| `ghidra/alias-offsets.patch` | `pdg` never ends where two stack pointers are added to each other in turn. | open |
| `ghidra/deep-functions.patch` | Functions with thousands of blocks in a row overflow the stack of a browser. | open |
| `ghidra/return-halves.patch` | 64-bit results in two registers are swapped on 32-bit big endian processors. | open |
| `ghidra/return-carry.patch` | 64-bit sums of 32-bit RISC-V and MIPS are `void`. | open |
| `ghidra/compiler-model.patch` | Calling conventions of RISC-V, PowerPC, m68k, MIPS n32, Hexagon and MSP430 are unknown, so arguments are out of order. | open |
| `ghidra/power8.patch` | `isel` and VSX instructions of PPC64LE end the function. | open |
| `ghidra/read-arguments.patch` | Arguments that Rizin has not seen are variables that nothing sets. | open |
| `ghidra/local-entry.patch` | An ELF v2 function that calls itself becomes a loop. | open |
| `ghidra/return-second.patch` | A 32-bit number returned as 64 bits is `void`. | open |
| `ghidra/mips-release.patch` | MIPS release 6 and microMIPS are read with an older description. | open |
| `ghidra/rotate-loongarch.patch` | LoongArch rotates shift with the sign. | open |
| `ghidra/register-windows.patch` | The result of a call is lost on SPARC. | open |
| `ghidra/arguments-of-calls.patch` | Arguments of a call disappear when its calling convention is unknown, as on the Z80. | open |
| `ghidra/address-zero.patch` | Arguments of a function at address 0 are mixed up. | open |
| `ghidra/equal-fields.patch` | 14 processor files differ between build systems. | open |
| `keystone/keystone.patch` | The assemblers do not compile with this Rizin, and invalid text can end without a reason. | open |
| `keystone/hexagon.patch` | Jump, call and loop targets are taken as distances. | open |
| `keystone/endless-line.patch` | A line that begins with a sign such as `%` is read forever. | open |
| `goresym/goresym.patch` | The plugin is a Python script that downloads and starts a program. | open |
| `retdec/plugin.patch` | RetDec does not compile with Emscripten, and calls without a known return type become `void`. | open |
| `retdec/unwritten-value.patch` | The first read through a pointer argument is lost. | open |
| `retdec/compound-operators.patch` | `v1 = *(v1 + 8)` is shown as `v1 += 8`. | open |

## Other files

| file | use |
|---|---|
| `rzweb_session_api.c` | the session functions of `session-abi.json` |
| `rzweb_emscripten_stubs.c` | host calls that Emscripten lacks |
| `rzweb_mmap.js` | file mappings that do not leak memory |
| `rzweb_plugins.js`, `rzweb_plugins.c` | load plugin files into the running program, with `dlopen` and its errors |
| `rzweb_programs.js`, `rzweb_programs.h` | start programs beside the engine in memory of their own, such as RetDec and Keystone |
| `rzweb_programs.c` | the same for the native reference, as a process |
| `rz_emscripten_thread_stubs.h`, `patch_threads.py` | replace threads, locks and queues on one thread |
| `edit_sources.py` | the edits below |

## edits

These apply to Emscripten only. The last three change what Meson wrote into the build folder.

| edit | what goes wrong without it |
|---|---|
| `host-features` | the build looks for librt and ptrace, which Emscripten does not have |
| `zip-random` | libzip reads random numbers from `/dev/urandom` and its own state functions |
| `zip-clone` | libzip includes the macOS header for cloned files |
| `zip-ftello` | libzip replaces `ftello` with a macro although Emscripten has it |
| `zip-copies` | libzip calls `memcpy_s`, `strncpy_s` and `strerror_s`, which Emscripten does not have |
| `static-demangler` | the demangler is also linked as a shared library, and the linker refuses |
| `backtrace` | the build looks for `execinfo.h`, while the call stack comes from the browser |
| `file-buffer` | an open file is a separate copy, so Rizin and the page see different bytes after a write |
| `short-reads` | a read past the end of a file gives fewer bytes than the native mapping |
| `shared-memory` | the `shm://` plugin is built although a page has no shared memory |
| `thread-types` | `thread.h` stops the build because it knows only pthread and Windows |
| `no-threads` | the programs ask for shared memory, which a page has only with isolation headers |
| `tool-stubs` | the six small programs miss the host calls of `rzweb_emscripten_stubs.c` |
| `host-calls` | Rizin tries to start processes, threads and terminals |
