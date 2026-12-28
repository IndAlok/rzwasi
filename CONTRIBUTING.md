# Contributing

rzwasi builds [Rizin](https://github.com/rizinorg/rizin) for WebAssembly and adds the session API that [RzWeb](https://github.com/IndAlok/rzweb) uses. Questions fit in the [Telegram group](https://telegram.dog/rizinweb).

## Build

You need Linux and Emscripten SDK **3.1.50**. [docs/building.md](docs/building.md#requirements) lists the other tools.

```sh
./setup.sh install
(source ~/.emsdk/emsdk_env.sh && ./build.sh)
```

Then point RzWeb at `dist/rizin.js` to try the engine.

## Where things are

| File | Purpose |
|---|---|
| `build.sh` | fetches the commit in [`COMMIT`](COMMIT), patches, builds and packs |
| `patches/series`, `patches/*.patch` | source patches in their order, explained in [patches/README.md](patches/README.md) |
| `patches/rzweb_session_api.c` | the `rzweb_*` functions |
| [`session-abi.json`](session-abi.json) | every exported function. Emscripten strips what is missing here |
| `plugins/*.json` | source, license and files of each plugin |
| `test-profile.sh`, `test-plugins.sh` | compare a package with the native build |
| `follow.py` | moves `COMMIT` to a newer Rizin that passes everything |

## Before you open a pull request

- `shellcheck --severity=error build.sh setup.sh build-native-session.sh test-profile.sh test-plugins.sh` passes.
- `python -m py_compile *.py patches/*.py` and `python -m unittest` pass.
- `./build.sh` completes and the engine loads in RzWeb.
- New exports are in `session-abi.json`, and [docs/session-api.md](docs/session-api.md) has the output of `python3 package_runtime.py --abi-table`.
- A new patch has a check in `test-patches.cjs` and a row in `patches/README.md`.

CI builds the package with and without plugins on each pull request and compares both with a native build. The reports stay in the artifacts for 14 days. Only a push to `main` or a tag publishes.

Report vulnerabilities as [SECURITY.md](SECURITY.md) describes, never in a public issue. Contributions are accepted under the repository's license, `LGPL-3.0-only` (see [LICENSE](LICENSE)).
