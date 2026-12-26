// node test-start.cjs <runtime> <native rizin> <file…>: rzweb_open_with against the same options of the official program.
const { strict: assert } = require('node:assert');
const { execFile } = require('node:child_process');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { basename, dirname, join, resolve } = require('node:path');
const { promisify } = require('node:util');
const run = promisify(execFile);
const [runtime, native, ...files] = process.argv.slice(2);

const facts = ['ol', 'oml', 's', 'b', 'e asm.arch', 'e asm.bits', 'e asm.os', 'e asm.syntax', 'e cfg.bigendian', 'e io.va', 'e bin.laddr',
  'e bin.baddr', 'e file.offset', 'fl', 'iz', 'it', 'is', 'pxw 8', 'p8 4 @ 0'];
const lines = [
  '', '-m 0x8000', '-m 0x8000 -s 0x8004', '-s 0x8004 -m 0x8000', '-m 0x4000 -s 0x10 -b 16', '-n', '-n -n', '-n -m 0x8000', '-n -s 0x8000 -m 0x4000',
  '-n -a arm', '-n -a 8051', '-n -a arm -b 16', '-n -a mips -b 32 -E big', '-n -B 0x5000', '-n -n -m 0x8000', '-n -f', '-n -w', '-n -n -w',
  '-B 0x700000', '-B 0x5000 -m 0x4000', '-B 0x5000 -w', '-a arm', '-b 32', '-a arm -b 64', '-k windows', '-E big', '-x', '-x -w', '-w', '-w -m 0x8000',
  '-F any', '-F mz', '-f', '-u', '-M', '-X', '-z', '-z -z', '-s 0x10', '-I before.rz', '-I before.rz -e asm.syntax=intel',
  '-e bin.strings=false', '-e asm.syntax=att -e io.va=false', '-e file.info=false -m 0x8000',
];

// one module opens one file.
async function answer(file, line) {
  const mod = require(resolve(runtime, 'rizin.js'));
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  for (const path of [file, 'before.rz']) mod.FS.writeFile('/' + basename(path), readFileSync(path));
  const id = mod._rzweb_create_session();
  const options = line.split(/(?:^| )-/).slice(1).map((option) => option.replace(' ', '')).filter((option) => option !== 'w');
  const opened = mod.ccall('rzweb_open_with', 'number', ['number', 'string', 'string', 'number', 'number'],
    [id, '/' + basename(file), options.join('\n').replace(/^Ib/m, 'I/b'), / ?-w/.test(line) ? 1 : 0, 0]);
  assert.equal(opened, 1, mod.ccall('rzweb_get_last_error', 'string', ['number'], [id]));
  process.stdout.write(facts.map((fact) => mod.ccall('rzweb_cmd', 'string', ['number', 'string'], [id, fact])).join('').replaceAll(` /${basename(file)}`, ` ${basename(file)}`));
}

async function main() {
  const scratch = mkdtempSync(join(tmpdir(), 'rzwasi-'));
  const queue = files.flatMap((file) => lines.map((line) => [file, line]));
  const different = [];
  const worker = async () => {
    for (let next; (next = queue.shift());) {
      const [file, line] = next;
      const options = { encoding: 'utf8', timeout: 60000, maxBuffer: 2 ** 26 };
      const [ours, theirs] = await Promise.all([
        run(process.execPath, [__filename, resolve(runtime), '--answer', resolve(file), line], { ...options, cwd: scratch }),
        run(resolve(native), ['-NN', '-e', 'scr.color=0', '-e', 'scr.utf8=false', ...line.split(' ').filter(Boolean).map((word) => word === 'before.rz' ? join(scratch, word) : word),
          '-qc', facts.join(';'), basename(file)], { ...options, cwd: dirname(resolve(file)) }),
      ].map((side) => side.then(({ stdout }) => stdout.trimEnd().split('\n'), (error) => [`failed: ${error.message}`])));
      const at = ours.findIndex((text, i) => text !== theirs[i]);
      if (at < 0 && ours.length === theirs.length) continue;
      different.push(`${basename(file)} ${line}`);
      console.log(`different: ${basename(file)} ${line}\n  native ${theirs[at < 0 ? ours.length : at]}\n  ours   ${ours[at]}`);
    }
  };
  try {
    writeFileSync(join(scratch, 'before.rz'), 'e asm.syntax=att\nf mark @ 0x40\ns 0x20\n');
    await Promise.all([worker(), worker()]);
  } finally {
    rmSync(scratch, { recursive: true });
  }
  assert.deepEqual(different, []);
  console.log(`${files.length} files opened alike with each of ${lines.length} lines of options`);
}

(native === '--answer' ? answer(...files) : main()).catch((error) => { console.error(error); process.exitCode = 1; });
