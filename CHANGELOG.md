# Changelog

## 0.10.0

### New

- Rizin 0.10.0 from its development branch, after 0.9.1. `COMMIT` names the exact state.
- The [plugins](README.md#plugins) of Rizin's catalog that can run in a browser, among them the decompilers Ghidra, jsdec and RetDec. [Your own plugins](README.md#add-a-plugin) load too.
- The signature database of the official release.
- Seven programs for Node: `rizin`, `rz-asm`, `rz-ax`, `rz-bin`, `rz-diff`, `rz-find` and `rz-hash`.
- [Session API](docs/session-api.md) version 2: command status, limited answers, 64-bit addresses and a way to stop a command.
- Every answer is compared with a native build of the same commit. You can [compare your own files](docs/building.md#compare-files-of-your-own).
- `manifest.json` has the digest of each file, and two builds of one commit have the same bytes.
- `engine/<id>/` on the site never changes, so a page can pin its engine.

### Changed

- Signatures and large plugins lie in `data/` beside `rizin.js` and load at first use. Host that folder too.
- Functions of the earlier API work as before. A page that loads the engine from the root of the site gets 0.10.0. To stay with 0.9.1, host its two files yourself.
- The build takes Emscripten 3.1.50 and no other version.

### Known limits

- RetDec needs 450 MiB of memory for a file of 50 MiB, and gave no answer within 15 minutes for a library with 64,230 exports.
- `p=p`, `ppa` and `Cd` with counts of tens of millions take a minute or longer.
- Opening a file skips strings in regions above 512 MiB. `izz` finds them, but is slow in files with thousands of overlapping segments.
- A project saved by 0.10.0 does not open in 0.9.1.
