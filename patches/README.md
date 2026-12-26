# build patches

`build.sh` copies the rizin sources of the pinned commit, applies the files in `series` from top to bottom and then makes the small edits of `edit_sources.py` and `patch_threads.py`. the build stops when a patch does not apply or an edit does not find its text. the patches fit that commit. a newer one can refuse them. the ones in `reference` come first, because `build.sh --native` applies them alone.

`test-patches.cjs` has one check per patch. each check fails on a build without its patch, so a patch can go once its check passes on a newer rizin without it.

```sh
node test-patches.cjs dist tiny
```

the `speed-` patches change no answer, so they have no check there. `test-format.c` compares the short way for common text formats with the printf of the c library, `test-project-text.c` the text of a project with a plain writer. both need a finished build.

```sh
r=$(ls -d .rizin-build-*-stock-*) b=$r/build-wasm
for name in format project-text; do
  emcc -O1 -w -D_GNU_SOURCE -I$b -I$b/librz/include -I$r/librz/include -I$r/librz/util/sdb/src test-$name.c \
    $b/librz/util/librz_util.a $b/subprojects/pcre2-*/libpcre2_8.a -sALLOW_MEMORY_GROWTH=1 -sERROR_ON_UNDEFINED_SYMBOLS=0 -o test-$name.js
  node test-$name.js
done
```

## applied

`open` means that the pinned commit still needs the patch, and that it was not reported from here. a commit in this column is one of rizin.

| patch | without it | upstream |
|---|---|---|
| `callable-index.patch` | a saved project keeps one argument per function type, and loading it drops every type that needs more | open |
| `flag-size.patch` | flag tables print garbage, because 64-bit sizes were read as 32-bit values. `fx` shows the address and an error in place of the bytes | open |
| `report-text.patch` | the same fault in block, map, mark, search and entropy tables. `/a1` read freed text. `tec` printed half of an enum whose text is about 30 letters long | open |
| `purity-depth.patch` | a call chain a few thousand functions deep overflows the stack, and `aflj` follows the calls of every function again: 4,000 in a circle took 14 s | open |
| `security.patch` | a note without a last entry hides the files a core dump had mapped, the names in program databases from before 2005 are read wrongly, `cp` loses its target when the source is missing or a folder, and `mv` needs a host program | fixed by the commits listed in the file |
| `trace-state.patch` | a second session in one module marks blocks as traced for the first one | open |
| `header-status.patch` | `to` reports success for headers it could not parse | open |
| `type-constants.patch` | enum values and array sizes written as expressions, with `sizeof`, `?:` or a cast import as zero or as their first number. a size that can't be worked out, or that depends on the c library, leaves the array without a length and gives a warning. an enum with a negative value and one above 0x7fffffff takes 4 bytes instead of 8. from debug information, the length of an array that only the running program knows and the member offsets of dwarf 2 are random numbers, an array keeps only its first dimension, and a program database gives lengths in bytes. a print format of an array with several dimensions is refused by the reader of print formats | open |
| `wasm32.patch` | 64-bit addresses, sizes and constants are cut to 32 bits. searches above 4 gib never end, and every openrisc branch goes to `0x0`. sizes made of a count from a program database or a fat mach-o wrap around, so the check against the file passes. a lua file written on a 64-bit machine loses the name of its source | open |
| `pipe-status.patch` | a pipe or shell command that needs a host process reports success | open |
| `tasks.patch` | background commands never run, and later ones fail | open |
| `grep-scope.patch` | a `~` filter drops the output of the other commands on its line | open |
| `command-crashes.patch` | `p=`, `p==`, `abll`, `afb-`, `aaS`, `aoma`, `ihj`, `afm`, `afM`, `aau`, `oc`, `ooc` and `?**` can end the session. a flag removed after an alias keeps its old name, and `afbet` loses the block it lists. a project crashes when its functions are listed if one of them has more than four variables from debug information, or if that information is gone, and so does an analyzed program that is opened again. types defined through each other never stop printing. `aae`, `aaft`, `aes`, `pde` and listings with `asm.emu` use the registers of the old word size after a hint changed it, or copy more of them than were saved, and `aaa` ends on such a file. `aezs` uses the machine of one processor after a hint for another one freed it. `/as` ends on a processor that names no register for system calls. a listing that is stopped reads its lines through a null pointer. `afvd` shows ffffffffffffffff for an int in a register. `aoj` and `ao` list nothing at the last addresses, and `/P` starts again at 0 there and never ends. `aat` never ends when the emulated program counter is far away. a flag space on the stack keeps the freed name after `fsr`, and the project saves it. x86 with a width that x86 does not have is decoded with a decoder that was never set up. decoders read behind an instruction that the end of a block cuts, they get zeros there now. `/ae` and `pxdq` show the memory behind a block, and a cut lh5801 instruction the byte behind it. compiled python with a name table of another type, the property list of an apple kernel cache with references or values of another type, and an archive with thousands of symbol tables end the session. comparisons and tuples inside tuples of python print memory. a change of a string search setting frees the strings of a compiled python file twice, so its project can't be opened. `af` reads a freed register behind `lea` when a hint for other bits follows | open |
| `wasm-analysis-speedup.patch` | large webassembly functions take minutes, because every branch scans its whole function. `aa` on 4,000 branches out of one block uses 15 s of processor time in the native 0.9.1 and 0.2 s with the patch. targets come from one table for each body, not from hints in the user's list, so a second listing and raw code show the same ones (`wasm-analysis-speedup` in `test-patches.cjs`, on an intel i5-7300u) | open |
| `wasm-simd.patch` | newer vector instructions decode as invalid or under another name | open |
| `wasm-extents.patch` | webassembly functions end at a nested `end` and at a branch table of more than 30 entries, and raw code loses the blocks it starts with, like in native 0.9.1 | open |
| `wasm-opcodes.patch` | sign extension, bulk memory, table, reference, exception, tail call and atomic instructions decode as invalid. so do the padded indexes that linkers write. the data count section that bulk memory needs hides every section behind it, and all blocks read `(result ?)` | open |
| `string-limit.patch` | a string scan limit above 64 mib lists no strings for rust, go and webassembly files | open |
| `table-order.patch` | types, flags and settings are listed in another order than on x86-64 | open |
| `tool-parity.patch` | the helper programs guess webassembly for files of unknown format, and `rz-ax -s` adds a newline | open |
| `string-scan.patch` | listing the strings of a 100 mib file takes about a minute, because every blank byte allocates memory | open |
| `inflate-limit.patch` | a compressed debug section is unpacked as a whole even if nobody asks for it, and memory that grew once is never given back. a lua file of 80 bytes can promise two billion line numbers or instructions, a table larger than its file is refused | open |
| `manual-names.patch` | another `aaa` replaces names, signatures, parameters and variables that were set by hand, or adds a variable under its old name or at the place debug information gives it, and `afn` drops the signature of a function with debug information. each further analysis also lists variables whose place is worked out by the running program once more. such edits are now marked and stored in the project as `manual_name` and `manual_type`, which 0.9.1 ignores | open |
| `unavailable.patch` | `VV`, the other full-screen views, `rz-diff -H` and `R=` wait forever for a keyboard, `B` for a terminal that tells its cursor line. `q!!` ends the sessions of all files. commands that start a debugger or choose, attach to or signal a process, `cfg.debug`, `#!` interpreters and the pagers `~..` and `~...` report success and do nothing. `Rg` closes the open file before it fails, and after `R!=` every command goes to a host that can't be reached. the commands of rz-frida and rz-silhouette, which need a running program and a server, do not say so | open |
| `signatures.patch` | `afs char *f(int a)` names the function `*f`, `(void)` becomes a parameter, dotted names lose theirs, and a signature with a typo renames the function and drops the old one | open |
| `signature-memory.patch` | every name in a signature file takes 1 kb, so the largest one for x86-64 needs 165 mb instead of 95 | open |
| `plugin-file.patch` | `L` with a file that cannot be opened reports success, because -1 is returned as a bool. a file without a plugin, or for another version, fails without a reason | open |
| `chosen-assembler.patch` | `asm.assembler` is ignored where the decoder assembles too (arm, mips, sh and others). without a choice an installed keystone replaces the assembler that x86 has, here it takes what rizin itself cannot assemble | open |
| `hexagon-assembler.patch` | `r0 = add(r1, r2)` defines a symbol, `memw(r0) = r1` asks for a literal, `;` cuts a packet in two | open |
| `source-paths.patch` | `ixj` looks for a setting that does not exist, so it never prints full source paths | open |
| `debug-base.patch` | debug information keeps its old addresses when a file is opened at another base. source lines, function names, argument names and the places of variables are lost | open |
| `project-types.patch` | opening a project again changes types and signatures with callbacks, nameless structs, `...` or a `const` struct. names like `pair<int, char>` from c++ and rust debug information become `unknown_t`, struct members whose names differ only in letters like `ö` get each other's type, and a variable that a later one covers in part is dropped. a pointer to an array is written `int *[3]` and comes back as an array of pointers, and a function that returns a callback is written as text that is no c. `int a, b[4], *c` in a struct gives all three the same type, a member cannot have the name of a library function, and `typedef struct foo { int a; } foo` is refused. a project of a compiled lua file or of a dos object with debug information is refused, because the functions of the file itself are in the way. a c166 module with a pointer to a struct ends the session when it is closed or its project is opened, every member of a struct is a field of 8 bits, and the types behind a function without parameters are missing | open |
| `target-types.patch` | a switch of the architecture or its bits, also by a hint on one instruction, loads the whole type library again. changed signatures and noreturn marks are lost | open |
| `emulated-writes.patch` | code that an analysis emulates (`aaft`, `aat`, `aaa`, `/Rg`) leaves its writes in the write cache. the next saved edit writes them into an unlocked file, or fails. `aat` drops the cached edits of the user, and `/Rg` leaves the cache switched on. a gadget still reads what its own instructions wrote. `avD` writes into an unlocked file at once when the cache is off | open |
| `nesting-limit.patch` | a type, command, expression, debug type, c++ name, resource table, certificate or bytecode constant nested a few thousand levels deep ends the session, and so does a type, a chain of calls, a rule for file types, a print format or the place of a variable that leads back to itself. browsers give webassembly about 1 mib of stack. more than 1000 levels are refused, 512 parts inside each other in a microsoft name, and 256 for borland names and for loops around one command. a name of the d compiler ends at 64 kib of text, because its back references can double it with every six letters | open |
| `search-cancel.patch` | each search in memory (`/x`, `/z`, `/v`) ends with a pause of 100 ms, and ctrl-c stops neither a search nor `B`, because the thread that asks for it only starts afterwards. a stopped search shows the hits so far. native 0.9.1 stops `B`, but no search: its thread waits for a queue that stays empty | open |
| `cached-edits.patch` | an edit made in the write cache is saved at another place of the file, or refused, when `io.va` has changed since. taking back an edit saves the unsaved bytes under it, and `e-` turns the cache off | open |
| `operand-tables.patch` | the snes instruction `mvn` is decoded as two bytes instead of three, so its second operand is a number from somewhere in memory. two name tables of the cr16 processor are shorter than the fields that choose from them, so some opcodes show words of other instructions, and an opcode that the propeller processor does not have shows what was in memory. instructions of malbolge have no text. the name of `setlisto` in lua 5.0 was never set, which can end the session, and `close` in lua 5.1 is shown as invalid | open |
| `stop-check.patch` | ctrl-c stops nothing. the engine asks a flag that only a signal sets, and a browser has no signals. a long hexdump asks the wrong console | open |
| `speed-variables.patch` | every argument of every instruction looks up the calling convention, its registers and the guessed type of the function again | open |
| `speed-text.patch` | each number and name of a listing goes through the printf of the c library, and each line clears a buffer as large as the longest answer so far. the common formats are written directly, `test-format.c` compares them | open |
| `speed-listing.patch` | each printed instruction compiles the same patterns again, options are found by searching the whole list, the lists of processors are split again whenever one is chosen, and the json listing makes operands, masks and pseudo code that it never prints. every printed row looks through all blocks and all jump lines of its function. the parser for expressions reads each number behind `rip` and, for each row, the name of the encoding. the first `pdj` where a hint changes both processor and bits reads them together, native only the second time | open |
| `speed-emulation.patch` | emulated code keeps a trace that can go back, although nobody goes back, and registers are read bit by bit | open |
| `speed-reads.patch` | each read of a file takes four calls into javascript, three of them for its position, and each check for a file resolves every folder of its path | open |
| `limit-file-size.patch` | a file above 2 gib opens with a negative size or one cut to 32 bits in the list of files, and text functions of the engine can't read behind 2 gib. inserting, removing or adding bytes allocates all that moves and ends the session. such a move happens in pieces now, and is refused while the write cache is on when it would hold more than 1 gib of moved bytes, because it keeps the old and the new ones. a refused `r`, `r+` or `r-` reports success, and so does `wes` in a file open for reading only. `wen` and `wex` move some bytes twice and others never, or don't end near the start of a file. opening a pe file reads it five times and keeps a copy of it in memory, and a dos program is copied as well, so from about 2.1 gb on it is not recognized | open |
| `limit-strings.patch` | a file or section above the limit in `search.str.max_region_size` is held in memory as a whole to look for strings, and its strings can fill the memory. a source without an end (`fd://`) fills it with the list of its parts when one thread searches. the search reads 16 mib at a time now and ends with a warning when the strings of a region take 64 mib, 512 mib for `izz`. ctrl-c stops it, with a warning that the list is not complete | open |
| `heap-dumps.patch` | the heap of glibc in a file: `dmhgt` prints nothing where no debugger is built in, and the first chunk of a 64-bit arena is looked for where a 32-bit engine has it | open |
| `speed-strings.patch` | the search for strings decodes every byte of a file, also where no string can start | open |
| `speed-flags.patch` | the names at an address are searched in a sorted list for each operand | open |
| `speed-targets.patch` | code with hints for its bits, like arm mixed with thumb, sets up the whole target again for every instruction | open |
| `speed-decoders.patch` | the mips decoder is opened, closed and matched against 30 processor names for every instruction, the powerpc one builds an intermediate form that nobody asked for, and each decoded instruction clears a kilobyte twice | open |
| `inquiry-threads.patch` | `aIa` and `aIf` wait for ever, because their interpreter runs in a thread of its own and asks the main one for bytes | open |
| `speed-type-names.patch` | the type libraries are read through the c grammar one name at a time, which takes most of the time to open a small file | open |
| `operand-names.patch` | things without an address, such as classes, are at the last one. every constant of -1 gets the name of a class, and so does an offset beside it. the name of a stored address is put on the offset in front of it | open |
| `label-list.patch` | `f.l*` crashes natively and prints nothing here, because it names no console | open |
| `pattern-search.patch` | `/p` crashes natively and can't be stopped here, because it asks for ctrl-c without a session | open |
| `linked-plugins.patch` | plugins are only read from shared libraries, which a static program and a page do not have. `rz_lib` opens the ones that are linked into the program at the place where it looks for files | open |
| `speed-projects.patch` | a saved project copies all its entries to sort them, and an opened one is read letter by letter | open |
| `object-modules.patch` | the new reader for x86 object modules refuses files with a name of one letter, a full data record or line numbers, reads 32-bit names with 16-bit offsets, loses segments whose name has a number above 127, puts the entry at a wrong address and 16-bit code where near calls have no target | open |
| `flag-names.patch` | a flag is also found by its real name. a new flag, function or variable with that name then moves the old flag to its own address instead of getting one | open |
| `fat-files.patch` | sections of a slice of a fat mach-o file count from the start of the whole file, but strings, debug information and go data are read from the slice. without this they come from other places | open |
| `speed-regex.patch` | a search for all matches checks the rest of the text for valid utf-8 again after each match, so its time grows with the square of the length. the bundled pcre2 keeps the checked part now | open |
| `speed-graphs.patch` | the layout of a text graph counts the crossings of two neighbours in a layer instead of filling a table for all of them, a layer that can't change is skipped, and the canvas grows with its text | open |
| `speed-patterns.patch` | `/p` looks for the first byte of a pattern before it compares | open |
| `empty-sections.patch` | a section without a size at address 0 stands for all addresses. a search with `search.in=bin.sections` on such a file never ends and takes all memory | open |
| `dos-last-page.patch` | opening a dos program that ends with a full page (0 bytes in the last page) never ends, because the search for a bound program does not move on | open |
| `temporary-target.patch` | `@a:` leaves `asm.bits` at the word size of the other processor. a raw x86-64 file is read with 32 bits after `pad b5 @a:lh5801` | open |
| `analysis-stops.patch` | an analysis stopped with ctrl-c leaves half functions that no later analysis completes, and functions whose calls are never followed. the next one goes on with them now. a stopped emulation leaves emulated values in the registers, and the next analysis finds variables that are none | open |
| `open-and-write.patch` | `oon`, `oonn`, `opr`, `woE` and `woD` work but end with an error. `yf` and `yfa` read through the maps instead of the file, `ywx` keeps the text, `wes` refuses every given length. `r+` and `r-` take the address for the place in the file and move nothing in a program that is not mapped at 0. With `io.pcache` every `wo` command fails, because a block ends at the first byte that has no change | open |
| `search-windows.patch` | a search lists all its windows of 4 kib before it reads the first one. a damaged header that claims a section of a terabyte takes all memory and ends the session | open |
| `print-answers.patch` | `pi`, `pI`, `pds` and `pf.` refuse to run without the argument that their help calls optional, `pp1` without a number does too and prints three digits above 255, `ppd/` counts the whole pattern for each letter, so a value that is not there takes half a minute. `pFa`, `pFx`, `pFp`, `pF8`, `pFA`, `pxF`, `p6d`, `plF` and `Cs` fail without naming the size, the values or the setting that they need. `pxtj` prints text instead of json, `pxt` says nothing where no table is, and `gr` resets nothing | open |
| `absurd-arguments.patch` | `@i:0x7fffffff` and `so 0x7fffffff` walk over that many instructions and ctrl-c does not end it. it does now, and the command that waited for the address does not run at another one | open |
| `damaged-input.patch` | small damaged files and texts that end rizin or never let it go: patterns for `/m` without a text or a name, android xml with a part of no size or wrong counts, the byte behind the last omf record, a pdb name without a letter, `iD pascal __$_$_`, old c++ names with a wrong length or a parameter repeated billions of times, and an expression that can match nothing (`/z "\|aaaa" e`). a dos program for windows 3 whose first segment is not in the file, an amiga file with a wrong count of hunks, a joined arm kernel whose parts are missing, debug types whose members are another type, a microsoft name that doubles with every reference, a strength in a file of patterns that belongs to nothing and a function without a name in a project end it too. they are refused or read to their end now. a crash dump of windows with more drivers, blocks or pages than its file holds filled the memory, and a complete one showed nothing: its first run of pages was read at the wrong place and each page had no size. android xml ends at 256 mib of text | open |
| `string-offsets.patch` | strings of an elf whose first segment starts behind the beginning of the file have the wrong offset and address, because the start of that segment is added to an offset that counts from the file already. references to them are missing | open |
| `refused-files.patch` | the first loader that claims a file is the only one that is tried. firmware for qualcomm chips in one complete elf is claimed by `mdt` for its flags, refused for its name and opened as raw bytes. the other loaders that claim the file get their turn now, and a warning names both | open |
| `reopened-slice.patch` | the name of the processor is read after its slice of a fat file was closed. a file with a chosen slice that is opened again comes back with the first one | open |
| `zero-register.patch` | `adcs` and `sbcs` of arm64 with the zero register as target read their operands after they were freed, so the lifted code and the flags are garbage. the flags come from the result now, which nothing else keeps | open |
| `search-answers.patch` | `/mb` goes on behind the end of the file and never ends, `/p` writes to the error output only, `/+j`, `/+q`, `/+t`, `/afj`, `/amj`, `/atj` print nothing, `/al` runs a command that is gone, `/g` and `/gg` refuse names, `f.l*j` and `fsslj` are no valid json, `fzl` prints a wrong start address, `fs *` reports a failure, `fs- <name>` removes the selected flag space instead of the named one | open |
| `pdb-load-status.patch` | `idp` loads the types and names of a pdb file and reports a failure | open |
| `analysis-commands.patch` | `aessu` and `aessue` refuse every argument, `afbe` refuses every block that exists, `aef` and `aafe` run only calls and returns and free the emulator that the next command uses, `aesb` reports a step back without a trace, `arF <register>` prints the value and reports a failure, the color of `afbc` is shown nowhere, and `aad` makes functions where a reference stands, in the middle of others, and none where it points to. `afj` takes the number of entries for their size, adds none of the blocks they point to and warns about a failed assertion. `avD` ends rizin when a constructor called after `new` is no function | open |
| `typed-commands.patch` | `%if` fails without a terminal, answers the opposite for a term without a comparison and takes no `!=`. `$?+1` counts as 0 and `% $?` is no expression. A task that does not exist fails without a reason, and `&= 0` succeeds without a word. A filter drops a last line without a line break, so `ls ~name` misses the last row, `~?.` counts the colors as characters and `~<4` cuts them in half. `@r:rax` does not see what `ar` shows, and an unknown register, `@k:` key or `@o:` number runs the command at another place. `@@b` and `@@.` fail without a reason. `?*`, `?*j` and the completion leave out `iS`, `ii`, `iz` and every other command whose output has a default mode. `cmd |H` is plain text for a caller that collects the output. `*addr=1` is refused as half a byte. `dbil` shows other numbers than `dbi-`, `dbix` and `dbic` take, and an unknown one counts as success. `dt++` traces 0 for a name. `dtt` sets a tag that no trace gets. `dmi.j` is no json. `.` and `...` are silent when they repeat nothing. `(-`, `?*`, `mv`, `rm`, `ls`, `sort`, `uniq`, `dexs` and `dexe` fail without a reason, and `help` names searches that need a terminal. `@@om` leaves the seek at the last map. `cat`, `sort` and `uniq` take a name with a space for another one, `sort` drops the first line of a file without a last line break and `uniq` the last one of a file with an empty line. `ecH.` prints comments, `dbits` follows whether the breakpoint is enabled. `javac` and the other `java` commands fail without a reason when the file is no class. | open |
| `basefind-speed.patch` | `B` compares every base address with every pointer and every string: an image of 4 KB takes minutes for the preset range, one of 8 MB never ends. A pointer and a string give the only base that fits both, so the same scores come from one pass over the pointers | open |
| `damaged-commands.patch` | arguments that rizin does not check. `pc`, `p8j`, `p2`, `pu`, `pxa`, `pxb`, `pxe`, `pv` and others print what lies in memory behind the block when the length is above it, `pDq` prints the bytes behind marked data as its value, `agCi *` prints titles of nodes that are not there and `agF *` ends rizin. so do `pcn 1`, `pB 3000000000`, `aecc` without a machine, a read after a refused `r -2147483649` of a mapped file, half a byte for `wm`, `Cs8 -1` and `rz-find -X` near the end of a file. `pxe`, `Cd`, `pDt`, `%s`, `pds`, `/o`, `sleep`, `/p`, `ccd`, `p=m`, a search with millions of hits, `/z` with a pattern that reads to the end of the file from each place, a repeated command (`1000000echo a`), `pf 4096…` and others go on for minutes after ctrl-c, and a long format is copied again for each of its lines. a loop whose command deletes what it walks over (`af- @@F`, `af-* @@b`, `CC- @@C`) and `oc` in a filter, a macro or with temporary settings read freed memory, what a line printed before `oc` is lost in the browser, and more than 255 letters for sh, `rz-find -n -b 0` and `rz-hash -i -1` never end | open |
| `python-constants.patch` | a python file in which two functions use the same number, set or `...` ends rizin, or its functions, constants and operands are lost. `LOAD_DEREF` prints a number in place of its variable, and a chain of references in a damaged file fills the memory | open |

### the plugins

`plugins/<name>/` has the patches for the pinned commit of each plugin, in the order of `plugins/<name>.json`. `open` means the same for its repository.

| patch | without it | upstream |
|---|---|---|
| `jsdec/x86.patch` | jumps, `set` and `cmov` with the names of zydis (`jz`, `jnbe`, `cmovnl`) stay assembly and their conditions are lost. `lea` drops the constant of `[rdi + rdi*2 + 1]`. string instructions print empty assignments or end the decompiler, registers of the x87 stack print as `?`. `neg`, `not`, `xchg`, `bt` and `set` treat memory as a register. a copied register shows a value that another path or its own load has changed | open |
| `jsdec/ppc.patch` | conditional branches written `bt eq` or `bf 4*cr7+lt` stay assembly and their conditions are lost | open |
| `jsdec/reads.patch` | decompiling writes a guessed type for each imported function into the project | open |
| `jsdec/names.patch` | the decompiler goes on calling a renamed function by the name out of the file | open |
| `jsdec/stop.patch` | a decompilation cannot be stopped: the script never asks, so a large function runs to its end and everything else waits | open |
| `jsdec/data-names.patch` | the decompiler shows data that somebody gave a name without a dot as a number | open |
| `kvx/bundles.patch` | the instructions of the last bundle stay after its bytes change or another file is opened, damaged code prints a warning about the program for each bundle and is analyzed as code, a bundle at the end of the block that `pd` reads is cut | open |
| `kvx/names.patch` | the source of `copyo` is a system register, `alignv`, `aligno`, `copyv` and `movefo` name the neighbour of their register, `sbf` is a store, `lor` a load, and loads and stores with a condition have no type | open |
| `mc7/header.patch` | the time of a block is made from its days, so it is wrong. the sections start with the interface and local data, but the code comes first and local data is not in the file | open |
| `mc7/jumps.patch` | jumps count bytes and not words, so they lead into the middle of instructions. `JU` goes on behind itself, `BLD` ends a function, `BE`, `BEU` and `BEC` are no returns | open |
| `svd/reader.patch` | registers without `displayName` or a size of their own are left out, which are most, registers of one name replace each other, addresses from 0x80000000 on are wrong, copies, clusters and derived peripherals are not read, a missing or damaged file is a success | open |
| `zpu/names.patch` | instructions with a number lose their name, `DUP`, `DUPSTACKB` and `LOADSP` are shown as `IM` | open |
| `jaguar-gpu/words.patch` | `movei` shows its low half twice and is 2 bytes long instead of 6, a negative number of `cmpq` is shown as a positive one, words behind the end are read | open |
| `ghidra/descriptions.patch` | the build makes one `riscv.sla` out of the 32 and the 64-bit description of risc-v, and neither has the name that `riscv.ldefs` asks for. `ghidra.lang=RISCV:…` finds no file | open |
| `ghidra/share-folder.patch` | the descriptions are looked for in the folder of the package manager, not in `share/rizin/ghidra` | open |
| `ghidra/stop.patch` | ctrl-c does not stop a decompilation | open |
| `ghidra/errors.patch` | `pdga` and `pdgsd` for a processor that ghidra does not have end the program, and so do a damaged description and missing memory. a failed `pdg` reports success | open |
| `ghidra/raw-pcode.patch` | `pdgsd` prints a large constant as the name of an address space | open |
| `ghidra/float-registers.patch` | emulated numbers have the precision of a `long double`, which is another one on each processor. writes to registers of 32 and 64 bits store the bytes of the next size too | open |
| `ghidra/parts.patch` | records, commands and settings are c++ like the decompiler, so nothing of it can wait for its first use | open |
| `ghidra/switch.patch` | `asm.cpu` with another processor of ghidra keeps the instructions of the first one and ends the program, and a value of an instruction comes from a pointer | open |
| `ghidra/pointer-size.patch` | `pdgx` gives the size of a pointer of the computer, so its answer differs between 32 and 64 bits | open |
| `ghidra/processors.patch` | `pdg` does not find the descriptions of risc-v, xtensa, loongarch, bpf, z80, 8080, mcs-96, cr16 and the motorola 6805 to 6809 and hc12 families without `ghidra.lang` | open |
| `ghidra/vectors.patch` | a function at an address that the description names, as the reset vector, cannot be decompiled: `No function in Scope` | open |
| `ghidra/stable-order.patch` | what compares as equal is sorted as the c++ library likes it, so names of variables differ between two builds of the same source | open |
| `ghidra/largest-number.patch` | the largest double is printed as `1.79769313486232e+308`, which is infinity for a compiler | open |
| `ghidra/temporaries.patch` | `aoj`, `pd` and `aa` with `asm.arch=ghidra` end the program at instructions that use a part of a temporary or one that nothing wrote: `xch` of 8051 and 8048, `elpm` of avr, `sxtah` of arm. where they do not end it, the instruction is invalid | open |
| `ghidra/indirect-target.patch` | the target of an indirect jump is read with the operands of the outermost part of the instruction. on 80251 that ends the program | open |
| `ghidra/conditional.patch` | `aes` runs an instruction although its condition is false: `addne` of arm adds in both cases | open |
| `ghidra/long-operands.patch` | an instruction with more than 75 parts or 32 nested ones ends the program, as `vldmia` of arm with 21 registers, and `lookupswitch` of the java machine | open |
| `ghidra/flow-targets.patch` | `aoj` of an instruction that skips the next one ends the program (`sk` of toy). a jump whose target is not known and an instruction without a next one, as `int3`, get a random address, and hexagon answers with another target the second time | open |
| `keystone/keystone.patch` | the seven assemblers do not compile with a rizin that has `RzAsmAssembleStatus`, `mr. r1, rtoc` reads a register number that is not there, text that is no instruction can end without bytes and without a reason, and the engine would contain keystone, whose license does not allow it | open |
| `keystone/hexagon.patch` | targets of jumps, calls and loops are taken as distances although rizin shows addresses, so labels lead somewhere else, one that is too far is cut, the lower bits of a scaled number in two words are wrong | open |
| `goresym/goresym.patch` | the plugin is a python script that downloads a program and starts it. it writes structs without their gaps and leaves addresses as comments. here `goresym`, `goresymj` and `goresym*` are commands, and the reader lies beside the engine | open |

## other inputs

| file | use |
|---|---|
| `rzweb_session_api.c` | the exported session functions declared in `session-abi.json`. a failed allocation below 1 GiB ends the call with "out of memory", checked by `out-of-memory` in `test-patches.cjs` |
| `rzweb_emscripten_stubs.c` | host calls that emscripten lacks |
| `rzweb_mmap.js` | file mappings that do not leak memory |
| `rzweb_plugins.js` | links files of plugins into the running program: those of `L`, and the large ones of the package at their first use |
| `rzweb_plugins.c` | `dlopen` and its family for them, and the reason when one cannot be used |
| `rzweb_programs.js` | starts programs that lie beside the engine, with memory of their own and the files of the engine read only |
| `rzweb_programs.h` | how a plugin calls one |
| `rzweb_programs.c` | the same for the native reference: the program runs as a process, with the same words and the same answers |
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
