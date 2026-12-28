#!/usr/bin/env node
// run one packaged tool in its own process. it sees only the given inputs, as /input/0, /input/1 and so on, and those after --keep
// at their own path.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const tools = ['rizin', 'rz-bin', 'rz-asm', 'rz-ax', 'rz-hash', 'rz-find', 'rz-diff'];

// passes bytes through unchanged, so binary output and text without a final newline survive.
function output() {
  const chunk = Buffer.alloc(65536);
  let used = 0;
  let target;
  const flush = () => {
    if (used) target.write(Buffer.from(chunk.subarray(0, used)));
    used = 0;
  };
  const to = (stream) => (byte) => {
    if (target !== stream || used === chunk.length) flush();
    target = stream;
    chunk[used++] = byte;
  };
  return { stdout: to(process.stdout), stderr: to(process.stderr), flush };
}

async function run([directory, tool, ...args]) {
  const boundary = args.indexOf('--');
  if (!tools.includes(tool) || boundary < 0) {
    throw new Error('Usage: node run-tool.cjs dist TOOL [INPUT ...] [--keep FILE ...] -- [ARG ...]');
  }
  const root = path.resolve(directory);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json')));
  for (const ext of ['js', 'wasm']) {
    const name = tool + '.' + ext;
    const asset = manifest.assets[name];
    const bytes = fs.readFileSync(path.join(root, name));
    if (!asset || bytes.length !== asset.bytes || createHash('sha256').update(bytes).digest('hex') !== asset.sha256) {
      throw new Error('Asset mismatch: ' + name);
    }
  }
  const mod = require(path.join(root, tool + '.js'));
  const { flush, ...streams } = output();
  Object.assign(mod, streams, {
    readLater(digest) {
      const bytes = fs.readFileSync(path.join(root, 'data', digest));
      if (createHash('sha256').update(bytes).digest('hex') !== digest) throw new Error('Asset mismatch: data/' + digest);
      return bytes;
    },
  });
  if (!mod.calledRun) await new Promise(done => { mod.onRuntimeInitialized = done; });
  mod.FS.mkdir('/input');
  const staged = [];
  try {
    const inputs = args.slice(0, boundary);
    const kept = inputs.includes('--keep') ? inputs.splice(inputs.indexOf('--keep')).slice(1) : [];
    for (const file of [...inputs, ...kept]) {
      const name = staged.length < inputs.length ? '/input/' + staged.length : path.resolve(file);
      mod.FS.mkdirTree(path.dirname(name));
      mod.FS.writeFile(name, fs.readFileSync(file));
      staged.push(name);
    }
    const code = mod.callMain(args.slice(boundary + 1));
    mod._rzweb_flush_output?.();
    if (!Number.isInteger(code)) throw new Error('No CLI exit status');
    process.exitCode = code;
  } finally {
    flush();
    for (const file of staged) mod.FS.unlink(file);
  }
}

run(process.argv.slice(2)).catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
