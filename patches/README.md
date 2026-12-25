# build patches

`build.sh` copies the released rizin sources, applies the files in `series` from top to bottom and then makes the small edits of `edit_sources.py` and `patch_threads.py`. the build stops when a patch does not apply or an edit does not find its text. a patch named `rizin-<version>-` applies to that release only.

`test-patches.cjs` has one check per patch. each check fails on a build without its patch, so a patch can go once its check passes on a newer rizin without it.

```sh
node test-patches.cjs dist tiny
```

the `speed-` patches change no answer, so they have no check there. `test-format.c` compares the short way for common text formats with the printf of the c library, `test-project-text.c` the text of a project with a plain writer. both need a finished build.

```sh
r=$(ls -td .rizin-build-*-stock-* | head -1) b=$r/build-wasm
for name in format project-text; do
  emcc -O1 -w -D_GNU_SOURCE -I$b -I$b/librz/include -I$r/librz/include -I$r/librz/util/sdb/src test-$name.c \
    $b/librz/util/librz_util.a $b/subprojects/pcre2-*/libpcre2_8.a -sALLOW_MEMORY_GROWTH=1 -sERROR_ON_UNDEFINED_SYMBOLS=0 -o test-$name.js
  node test-$name.js
done
```

## applied

`open` means that rizin dev c59f102f of 2026-12-23 still needs the patch, and that it was not reported from here. a commit in this column is one of rizin.

| patch | without it | upstream |
|---|---|---|
| `rizin-0.9.1-callable-index.patch` | a saved project keeps one argument per function type, and loading it drops every type that needs more | open |
| `rizin-0.9.1-flag-size.patch` | flag tables print garbage, because 64-bit sizes were read as 32-bit values | open |
| `rizin-0.9.1-report-text.patch` | the same fault in block, map, mark, search and entropy tables. `/a1` read freed text. `tec` printed half of an enum whose text is about 30 letters long | open |
| `rizin-0.9.1-purity-depth.patch` | a call chain a few thousand functions deep overflows the stack | open |
| `rizin-0.9.1-security.patch` | eight published advisories stay open. backports of the upstream commits listed in the file. `cp` also keeps its target when the source is missing or a folder | fixed by the commits listed in the file |
| `rizin-0.9.1-trace-state.patch` | a second session in one module marks blocks as traced for the first one | open |
| `rizin-0.9.1-header-status.patch` | `to` reports success for headers it could not parse | open |
| `rizin-0.9.1-type-constants.patch` | enum values and array sizes written as expressions, with `sizeof`, `?:` or a cast import as zero or as their first number. a size that can't be worked out, or that depends on the c library, leaves the array without a length and gives a warning. from debug information, the length of an array that only the running program knows and the member offsets of dwarf 2 are random numbers, an array keeps only its first dimension, and a program database gives lengths in bytes. a print format of an array with several dimensions is refused by the reader of print formats | open |
| `rizin-0.9.1-wasm32.patch` | 64-bit addresses, sizes and constants are cut to 32 bits. searches above 4 gib never end, and every openrisc branch goes to `0x0`. sizes made of a count from a program database, a fat mach-o or an export table wrap around, so the check against the file passes. a lua file written on a 64-bit machine loses the name of its source | open |
| `rizin-0.9.1-pipe-status.patch` | a pipe or shell command that needs a host process reports success | open |
| `rizin-0.9.1-tasks.patch` | background commands never run, and later ones fail | open |
| `rizin-0.9.1-grep-scope.patch` | a `~` filter drops the output of the other commands on its line | open |
| `rizin-0.9.1-command-crashes.patch` | `fl=`, `cu`, `pb`, `pD`, `p=`, `p==`, `abll`, `afb-`, `aaS`, `aoma`, `ihj`, `afM`, `aau`, `ooc` and `?**` can end the session. a flag removed after an alias keeps its old name, and `afbet` loses the block it lists. a project crashes when its functions are listed if one of them has more than four variables from debug information, or if that information is gone, and so does an analyzed program that is opened again. types defined through each other never stop printing. `pdj` with a count past its block and `/ae` show the memory behind it. compiled python with a name table of another type, the property list of an apple kernel cache with references or values of another type, and an archive with thousands of symbol tables end the session. comparisons and tuples inside tuples of python print memory. a conditional `call` of the z80 ends `aoj` and `pdj`. a change of a string search setting frees the strings of a compiled python file twice, so its project can't be opened | open |
| `wasm-analysis-speedup.patch` | large webassembly functions take minutes, because every branch scans its whole function. `aa` on 4,000 branches out of one block uses 15 s of processor time in the native 0.9.1 and 0.2 s with the patch. targets come from one table for each body, not from hints in the user's list, so a second listing and raw code show the same ones (`wasm-analysis-speedup` in `test-patches.cjs`, on an intel i5-7300u) | open |
| `rizin-0.9.1-wasm-simd.patch` | newer vector instructions decode as invalid or under another name | open |
| `rizin-0.9.1-wasm-extents.patch` | webassembly functions end at a nested `end` and at a branch table of more than 30 entries, and raw code loses the blocks it starts with, like in native 0.9.1 | open |
| `rizin-0.9.1-wasm-opcodes.patch` | sign extension, bulk memory, table, reference, exception, tail call and atomic instructions decode as invalid. so do the padded indexes that linkers write. the data count section that bulk memory needs hides every section behind it, and all blocks read `(result ?)` | open |
| `rizin-0.9.1-string-limit.patch` | a string scan limit above 64 mib lists no strings for rust, go and webassembly files | open |
| `rizin-0.9.1-table-order.patch` | types, flags and settings are listed in another order than on x86-64 | open |
| `rizin-0.9.1-tool-parity.patch` | the helper programs guess webassembly for files of unknown format, and `rz-ax -s` adds a newline | open |
| `rizin-0.9.1-string-scan.patch` | listing the strings of a 100 mib file takes about a minute, because every blank byte allocates memory | open |
| `rizin-0.9.1-hint-bits.patch` | a 16, 32 or 64-bit hint changes how json listings decode the code before it | fixed by 00720d0f |
| `rizin-0.9.1-inflate-limit.patch` | a compressed debug section of a few bytes can claim gigabytes, and memory that grew once is never given back. the limit is 512 mib. a lua file of 80 bytes can promise two billion line numbers or instructions, a table larger than its file is refused | open |
| `rizin-0.9.1-manual-names.patch` | another `aaa` replaces names, signatures, parameters and variables that were set by hand, or adds a variable under its old name or at the place debug information gives it, and `afn` drops the signature of a function with debug information. each further analysis also lists variables whose place is worked out by the running program once more. such edits are now marked and stored in the project as `manual_name` and `manual_type`, which 0.9.1 ignores | open |
| `rizin-0.9.1-unavailable.patch` | `VV`, the other full-screen views and `R=` wait forever for a keyboard, `B` for a terminal that tells its cursor line. `q!!` ends the sessions of all files. commands that start a debugger or choose, attach to or signal a process, `cfg.debug`, `#!` interpreters and the pagers `~..` and `~...` report success and do nothing. `Rg` closes the open file before it fails, and after `R!=` every command goes to a host that can't be reached | open |
| `rizin-0.9.1-signatures.patch` | `afs char *f(int a)` names the function `*f`, `(void)` becomes a parameter, dotted names lose theirs, and a signature with a typo renames the function and drops the old one | open |
| `rizin-0.9.1-source-paths.patch` | `ixj` looks for a setting that does not exist, so it never prints full source paths | open |
| `rizin-0.9.1-debug-base.patch` | debug information keeps its old addresses when a file is opened at another base. source lines, function names, argument names and the places of variables are lost | open |
| `rizin-0.9.1-project-types.patch` | opening a project again changes types and signatures with callbacks, nameless structs, `...` or a `const` struct. names like `pair<int, char>` from c++ and rust debug information become `unknown_t`, struct members whose names differ only in letters like `ö` get each other's type, and a variable that a later one covers in part is dropped. a pointer to an array is written `int *[3]` and comes back as an array of pointers, and a function that returns a callback is written as text that is no c. `int a, b[4], *c` in a struct gives all three the same type, a member cannot have the name of a library function, and `typedef struct foo { int a; } foo` is refused. a project of a compiled lua file or of a dos object with debug information is refused, because the functions of the file itself are in the way | open |
| `rizin-0.9.1-target-types.patch` | a switch of the architecture or its bits, also by a hint on one instruction, loads the whole type library again. changed signatures and noreturn marks are lost | open |
| `rizin-0.9.1-emulated-writes.patch` | code that an analysis emulates (`aaft`, `aat`, `aaa`, `/Rg`) leaves its writes in the write cache. the next saved edit writes them into an unlocked file, or fails. `aat` drops the cached edits of the user, and `/Rg` leaves the cache switched on. `avD` writes into an unlocked file at once when the cache is off | open |
| `rizin-0.9.1-nesting-limit.patch` | a type, command, expression, json text, debug type, c++ name, resource table, certificate or bytecode constant nested a few thousand levels deep ends the session, and so does a type, a chain of calls, a rule for file types, a print format or the place of a variable that leads back to itself. browsers give webassembly about 1 mib of stack. more than 1000 levels are refused, 256 for microsoft and borland names and for loops around one command | open |
| `rizin-0.9.1-search-cancel.patch` | each search in memory (`/x`, `/z`, `/v`) ends with a pause of 100 ms, and ctrl-c stops neither a search nor `B`, because the thread that asks for it only starts afterwards. a stopped search shows the hits so far. native 0.9.1 stops `B`, but no search: its thread waits for a queue that stays empty | open |
| `rizin-0.9.1-cached-edits.patch` | an edit made in the write cache is saved at another place of the file, or refused, when `io.va` has changed since. taking back an edit saves the unsaved bytes under it, and `e-` turns the cache off | open |
| `rizin-0.9.1-operand-tables.patch` | the snes instruction `mvn` is decoded as two bytes instead of three, so its second operand is a number from somewhere in memory. two name tables of the cr16 processor are shorter than the fields that choose from them, so some opcodes show words of other instructions, and an opcode that the propeller processor does not have shows what was in memory. instructions of malbolge have no text | open |
| `rizin-0.9.1-limit-file-size.patch` | a file above 2 gib opens with a negative size or one cut to 32 bits in the list of files, and text functions of the engine can't read behind 2 gib. inserting, removing or adding bytes allocates all that moves and ends the session. such a move happens in pieces now, and is refused above 1 gib while the write cache is on, because the cache keeps the old and the new bytes | open |
| `rizin-0.9.1-limit-strings.patch` | a file or section above the limit in `search.str.max_region_size` is held in memory as a whole to look for strings, and its strings can fill the memory. the search reads 16 mib at a time now and ends with a warning when the strings of a region take 64 mib, 1 gib for `izz`. ctrl-c stops it | open |
| `rizin-0.9.1-speed-variables.patch` | every argument of every instruction looks up the calling convention, its registers and the guessed type of the function again | open |
| `rizin-0.9.1-speed-text.patch` | each number and name of a listing goes through the printf of the c library, and each line clears a buffer as large as the longest answer so far. the common formats are written directly, `test-format.c` compares them | open |
| `rizin-0.9.1-speed-listing.patch` | each printed instruction compiles the same patterns again, options are found by searching the whole list, the lists of processors are split again whenever one is chosen, and the json listing makes operands, masks and pseudo code that it never prints | open |
| `rizin-0.9.1-speed-emulation.patch` | emulated code keeps a trace that can go back, although nobody goes back, and registers are read bit by bit | open |
| `rizin-0.9.1-speed-reads.patch` | each read of a file takes four calls into javascript, three of them for its position, and each check for a file resolves every folder of its path | open |
| `rizin-0.9.1-speed-strings.patch` | the search for strings decodes every byte of a file, also where no string can start | open |
| `rizin-0.9.1-speed-flags.patch` | the names at an address are searched in a sorted list for each operand, and every instruction walks through the classes, which are named at no address at all | open |
| `rizin-0.9.1-speed-targets.patch` | code with hints for its bits, like arm mixed with thumb, sets up the whole target again for every instruction | open |
| `rizin-0.9.1-speed-decoders.patch` | the mips decoder is opened, closed and matched against 30 processor names for every instruction, the powerpc one builds an intermediate form that nobody asked for, and each decoded instruction clears a kilobyte twice | open |
| `rizin-0.9.1-speed-type-names.patch` | the type libraries are read through the c grammar one name at a time, which takes most of the time to open a small file | open |
| `rizin-0.9.1-speed-projects.patch` | a project is written with a call into javascript for every piece of a line, all its entries are copied to be sorted, and loading asks for the state of the reader again at every character | open |
| `rizin-0.9.1-emulation-hooks.patch` | a listing with emulation (`pds`, `asm.emu`) leaves its hook in the emulator. the next analysis with `aae` or `aaa` hands it other data, which can end the session | fixed by 4cee6507 |
| `rizin-0.9.1-speed-regex.patch` | without a compiler for patterns, pcre2 checks the rest of a text for valid utf-8 at every match. `izz` on a file with one long run of text takes half a minute. the bundled library keeps the answer in its match data, and the engine uses one for all matches of a text | open |
| `rizin-0.9.1-speed-graphs.patch` | the text form of `agf` counts the crossings of every pair of nodes in a layer again after each change, looks distances up in a list and measures each line of the picture from its start, so a function with a thousand blocks takes minutes | open |
| `rizin-0.9.1-speed-patterns.patch` | `/p` compares the whole pattern at every byte of the file | open |
| `rizin-0.9.1-review-commands.patch` | a function whose walk was stopped stays cut for good. a hint for another processor or width, `afm` and a stopped emulation use freed registers or functions. a byte search on a damaged header ends with "out of memory". listings at the end of the address space are empty. `aflj` walks all callees again for each function. `aat` with the program counter far behind a function never ends. a flag space that is renamed while it is on the stack is read after it was freed. `afvd` of an int prints other bytes. decoders read behind a cut instruction, and i8080 loses its operands in columns | open |

## other inputs

| file | use |
|---|---|
| `rzweb_session_api.c` | the exported session functions declared in `session-abi.json`. a failed allocation below 1 GiB ends the call with "out of memory", checked by `out-of-memory` in `test-patches.cjs` |
| `rzweb_emscripten_stubs.c` | host calls that emscripten lacks |
| `rzweb_mmap.js` | file mappings that do not leak memory |
| `edit_sources.py` | the edits below |
| `rz_emscripten_thread_stubs.h`, `patch_threads.py` | single-threaded replacements for threads, locks and queues |

## edits

each one is only for emscripten, so there is nothing to report upstream. the last three change what meson wrote into the build folder.

| edit | without it |
|---|---|
| `host-features` | the build looks for librt and ptrace, which emscripten does not have |
| `zip-random` | libzip reads its random numbers from `/dev/urandom` and its own state functions |
| `zip-clone` | libzip includes the header for cloned files of macos |
| `zip-ftello` | libzip replaces `ftello` with a macro although emscripten has it |
| `zip-copies` | libzip calls `memcpy_s`, `strncpy_s` and `strerror_s`, which emscripten does not have |
| `static-demangler` | the demangler is also linked as a shared library, and the linker refuses |
| `backtrace` | the build looks for `execinfo.h`. the call stack comes from the browser instead |
| `file-buffer` | an open file is a detached copy, so rizin and the page see different bytes after a write |
| `short-reads` | a read past the end of a file gives fewer bytes than the mapping of the native release |
| `shared-memory` | the `shm://` plug-in is built although a page has no shared memory. in the branches for other systems a name was read from a variable that they do not have |
| `thread-types` | `thread.h` stops the build because it knows only pthread and windows |
| `no-threads` | the programs ask for shared memory, which a page has only with isolation headers |
| `tool-stubs` | the six small programs miss the host calls that `rzweb_emscripten_stubs.c` replaces |
| `host-calls` | rizin tries to start processes, threads and terminals |
