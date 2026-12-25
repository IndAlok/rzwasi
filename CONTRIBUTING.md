# Contributing to rzwasi

`rzwasi` builds [Rizin](https://github.com/rizinorg/rizin) for WebAssembly and
exposes the persistent `rzweb_*` session API consumed by
[RzWeb](https://github.com/IndAlok/rzweb). This guide covers the build and how
to contribute changes.

## Quick links

- Community chat: [Telegram](https://telegram.dog/rizinweb)
- Frontend consumer: [RzWeb](https://github.com/IndAlok/rzweb)
- Upstream: [Rizin](https://github.com/rizinorg/rizin)

## How the build works

`build.sh` fetches the pinned Rizin commit (see [`COMMIT`](COMMIT)), applies the
patches in [`patches/`](patches/), configures a static `wasm32`
Meson cross-build, and links the `rzweb_session_api.c` exports into the `rizin`
binary. Output lands in `dist/`: seven programs as `.js` and `.wasm`,
`manifest.json`, `LICENSES.txt` and `VERSION`.

Key pieces:

| File | Purpose |
| --- | --- |
| `build.sh` | End-to-end build + patching + packaging |
| `setup.sh` | Install/activate the Emscripten SDK |
| `patches/rzweb_session_api.c` | The `rzweb_*` exported session API |
| `session-abi.json` | Every exported function with its parameters and contract |
| `patches/series`, `patches/*.patch` | Source patches in the order they apply |
| `patches/*.py`, `patches/*.h` | Small edits and thread replacements for Emscripten |
| `test-profile.sh` | Every check of a package against the native build |
| `follow.py` | Moves `COMMIT` to a newer Rizin that passes everything |

> Exported functions **must** be listed in [`session-abi.json`](session-abi.json).
> The build takes its export list from there, and Emscripten strips the rest.

## Prerequisites

- Linux (CI builds on `ubuntu-latest`)
- Emscripten SDK **3.1.50**, from `./setup.sh install`
- `meson`, `ninja`, `python3` 3.8 or newer, `git`

## Building locally

```bash
./setup.sh install           # one-time: fetch + activate emsdk 3.1.50
source ~/.emsdk/emsdk_env.sh  # put emcc on PATH
./build.sh                   # build the pinned Rizin commit
# Optional experimental decompiler:
ENABLE_JSDEC=1 ./build.sh
```

Then point RzWeb at your local `dist/rizin.js` to test end-to-end.

## Before you open a PR

- Shell scripts pass `shellcheck --severity=error build.sh setup.sh build-native-session.sh test-profile.sh`.
- Python patch scripts compile: `python -m py_compile *.py patches/*.py`, and `python -m unittest` passes.
- A full `./build.sh` completes and the artifact loads in RzWeb.
- New C exports are in `session-abi.json`, and `python3 package_runtime.py --abi-table` gives the table in the README.

CI builds the stock and the jsdec package on every PR, checks both and compares every answer with a native
build of the same commit. The reports of a run are in its artifacts for 14 days. Only a push to `main` or a tag publishes.

## Reporting security issues

See [SECURITY.md](SECURITY.md), please just don't open issues publicly for
vulnerabilities.

## License

rzwasi is `LGPL-3.0-only` (see [LICENSE](LICENSE)); Rizin itself is licensed by
its upstream authors. Contributions are accepted under the repository license.
