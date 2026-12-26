# a plugin of your own

this folder has the headers of the rizin beside it, the options for the compiler, and an example: `hello.c` and `hello.so`, which is made from it.

1. install [emscripten](https://emscripten.org/docs/getting_started/downloads.html) 3.1.50, the version that rizin is built with: `emsdk install 3.1.50 && emsdk activate 3.1.50`
2. in this folder: `emcc @options hello.c -o hello.so`
3. add `hello.so` in the settings of the page, or start the local server with `--plugin hello.so`. then every file opens with it. `hello you` answers.

for one session only: attach the file to the project and type `L hello.so`. `L- hello.so` unloads it: `fini` in the source has to remove what `init` added.

a plugin with several files names all of them, `emcc @options one.c two.c -o name.so`. c++ needs its libraries in the form for plugins, once: `embuilder build --pic libcompiler_rt libc++-except libc++abi-except libunwind-except`. then the options of `options-cxx` come along: `em++ @options @options-cxx letters.cpp -o letters.so`, the second example.

- **what it can be**: everything that rizin loads: commands, processors, pseudo code, file formats, name decoders, input, hashes and ciphers. the source is the same as for a rizin on your computer, `rizin_plugin` is the record that rizin looks for.
- **what it can use**: each function that the headers in `include/librz` name, and the c library. a library of your own is compiled into the plugin.
- **what it reaches**: the files and the memory of the session. there is no network, no other program and no file of your computer.
- **version**: rizin refuses a plugin for another version than its own. compile it again with the kit of the new one.
