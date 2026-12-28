# Session API

`rizin.js` exports the `rzweb_*` functions beside the usual `callMain()`. They keep one Rizin core open between calls. [session-abi.json](../session-abi.json) defines every export, and the build takes its export list from there. `python3 package_runtime.py --abi-table` writes the table below.

The [README](../README.md#use-it-in-a-page) has an example of a session. Pass texts as `string` and all other values as `number`.

For a single run without a session, `callMain()` starts the program from the beginning:

```javascript
Module.callMain(['-q', '-c', 'afl', '/work/sample.bin']);
```

## Functions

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
| `get_output_size` | 2 | the bytes, or -1 | The size of the last output before it was cut. No more than the limit is kept in memory, and a loop that only prints ends there, so the size of a cut output can be too small. It is always above the limit. |
| `cmd_checked` | 2 | bytes of the session, or a null pointer | Runs a command and returns at most `max_bytes` of its output. Copy `min(limit, size)` bytes with `get_output_size`, because the output can contain zeroes. It is cut when the size is larger. |
| `query` | 2 | bytes of the session, or a null pointer | `cmd_checked` for a read. It restores `asm.arch`, `asm.bits` and `io.va`, which decoding an address with a hint changes. |
| `Module.breakRequested` | 2 | 1 to stop | Called where rizin would notice ctrl-c, with the bytes that the answer has so far. They are 0 while a filter or a file takes the output. Above the limit of the call nothing more is kept, so a command that only reads can stop. Some commands, such as `izzj` and `aflj`, never ask. |

## Rules

- Open, close, map, permission, commit and project calls return 1 for success and 0 for failure. `get_last_error` has the reason.
- A command status is 0 for success, then 1 incorrect arguments, 2 error, 3 invalid command, 4 unknown command, 5 exit.
- A checked command returns a null pointer when the call itself fails. Otherwise copy `min(limit, size)` bytes and keep embedded zeroes. The answer was cut when `size > limit`, so decode only complete UTF-8 sequences.
- Memory can grow to 4 GiB. Read a pointer as `pointer >>> 0`, or it is negative above 2 GiB.
- After any exception from a call, load a new module. An allocation below 1 GiB that fails throws "out of memory".
- `rzweb_load_project` resets the core and loads a project. `rzweb_apply_project` puts a project onto the file that is already open.
- Opening a file searches strings in regions of up to 512 MiB. `izz` has no such limit.

## Files in data/

In Node the module reads `data/` beside its script. In a page, set `Module.readLater(digest, name, bytes)`. It gets the SHA-256, the name and the size from the manifest and returns the file as a `Uint8Array` before it returns, so a worker needs a synchronous request or a copy it fetched earlier. When it throws, Rizin reports the file and goes on without it.
