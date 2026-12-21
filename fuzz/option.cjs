// option.cjs <package> <program> <word>… : a program of the package on the files of this folder, what it writes comes back to it.
const fs = require('node:fs');
const { resolve } = require('node:path');

const [folder, program, ...words] = process.argv.slice(2);
const mod = require(resolve(folder, `${program}.js`));

function collect(descriptor) {
  const bytes = [];
  return {
    take: (byte) => bytes.push(byte & 255),
    write: () => {
      const all = Buffer.from(bytes);
      for (let at = 0; at < all.length;) at += fs.writeSync(descriptor, all, at);
    },
  };
}

async function main() {
  const [output, errors] = [collect(1), collect(2)];
  mod.stdout = output.take;
  mod.stderr = errors.take;
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  mod.FS.mkdir('/work');
  mod.FS.chdir('/work');
  const before = new Map(fs.readdirSync('.').map((name) => [name, fs.readFileSync(name)]));
  // a file in memory shares the bytes of a Buffer, and what is written into it would change `before` too.
  for (const [name, data] of before) mod.FS.writeFile(name, Uint8Array.from(data));
  try {
    const code = mod.callMain(words);
    mod._rzweb_flush_output?.();
    process.exitCode = code;
  } finally {
    output.write();
    errors.write();
  }
  for (const name of mod.FS.readdir('.')) {
    // files in memory may have longer names than those of a disk.
    if (Buffer.byteLength(name) > 255 || !mod.FS.isFile(mod.FS.stat(name).mode)) continue;
    const data = mod.FS.readFile(name);
    if (!before.get(name)?.equals(data)) fs.writeFileSync(name, data);
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 134;
});
