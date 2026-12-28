const { strict: assert } = require('node:assert');
const { createHash } = require('node:crypto');
const { spawnSync, execFile } = require('node:child_process');
const { mkdtempSync, writeFileSync, rmSync, readFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const [dist, sample, reference] = process.argv.slice(2);
const evidence = process.env.RZWEB_TOOL_EVIDENCE;
if (evidence) {
  rmSync(evidence, { force: true });
  assert.ok(reference, 'Recording tool evidence requires native binaries');
}
const scratch = mkdtempSync(join(tmpdir(), 'rzwasi-'));
const runner = join(__dirname, 'run-tool.cjs');
const file = (name, content) => {
  const path = join(scratch, name);
  writeFileSync(path, content);
  return path;
};
const sha256 = (data) => createHash('sha256').update(data).digest('hex');

// the tool, its input files, its arguments, what the case covers and, where the native release cannot be compared, the answer.
// % is the first input and %1 the second. a refusal ends with a status other than zero, an error or the usage.
function cases(text, other, program, changed) {
  return [
    ['rizin', [sample], ['-N', '-qq', '-c', 'ij', '%'], 'elf metadata as json'],
    ['rizin', [sample], ['-N', '-qq', '-c', 'pr 256', '%'], 'binary output'],
    ['rizin', [text], ['-N', '-qq', '-c', 'i~arch; pd 2', '%'], 'a file of unknown format'],
    ['rz-bin', [sample], ['-Ij', '%'], 'elf binary info as json'],
    ['rz-bin', [text], ['-I', '%'], 'binary info for a file of unknown format'],
    ['rz-ax', [], ['42'], 'decimal to hexadecimal'],
    ['rz-ax', [], ['-s', '410042'], 'hexadecimal to bytes, with a zero byte'],
    ['rz-ax', [], ['-E', 'hello'], 'base64'],
    ['rz-ax', [], ['-b', '01000001'], 'binary to text'],
    ['rz-asm', [], ['-a', 'x86', 'nop'], 'assemble'],
    ['rz-asm', [], ['-a', 'x86', '-B', 'nop; ret'], 'assemble to bytes'],
    ['rz-asm', [], ['-a', 'x86', '-w', 'mov'], 'describe an instruction'],
    ['rz-asm', [], ['-d', '90c3'], 'disassemble with the default architecture'],
    ['rz-find', [text], ['-s', 'hello', '%'], 'text match'],
    ['rz-find', [sample], ['-x', '7f454c46', '%'], 'byte match'],
    // the native release looks for its magic files in the folder it was built in.
    ['rz-find', [sample], ['-m', '%'], 'signature match, against a known answer',
      /^0x00000000 0 hit\.magic\.0 ELF 64-bit LSB executable, x86-64, version 1\n$/],
    ['rz-hash', [text], ['-a', 'sha256', '%'], 'sha-256'],
    ['rz-hash', [sample], ['-a', 'md5,crc32', '%'], 'two digests at once'],
    ['rz-diff', [text, text], ['-t', 'bytes', '%', '%1'], 'equal files'],
    ['rz-diff', [text, other], ['-t', 'bytes', '%', '%1'], 'different files'],
    ['rz-diff', [program, changed], ['-t', 'functions', '-j', '%', '%1'], 'functions of two programs'],
    ['rz-diff', [program, changed], ['-t', 'graphs', '-0', 'main', '-j', '%', '%1'], 'a function that calls one without a return'],
    ...[
      ['rizin', [], ['-N', '-qq', '/input/none'], 'a missing file'],
      ['rizin', [sample], ['-N', '-qq', '-c', 'nosuchcommand', '%'], 'an unknown command'],
      ['rz-bin', [], ['-I', '/input/none'], 'a missing file'],
      ['rz-ax', [], ['-z'], 'an unknown option'],
      ['rz-asm', [], ['-a', 'nosuch', 'nop'], 'an unknown processor'],
      ['rz-asm', [], ['-a', 'x86', 'nosuchword'], 'an unknown instruction'],
      ['rz-hash', [text], ['-a', 'nosuch', '%'], 'an unknown algorithm'],
      ['rz-hash', [], ['-a', 'md5', '/input/none'], 'a missing file'],
      ['rz-find', [], ['-s', 'hello', '/input/none'], 'a missing file'],
      ['rz-diff', [text], ['-t', 'bytes', '%', '/input/none'], 'a missing file'],
      ['rz-diff', [text, other], ['-t', 'nosuch', '%', '%1'], 'an unknown kind'],
    ].map(([tool, files, args, covers]) => [tool, files, args, covers + ' is refused', undefined, true]),
  ];
}

const run = (command, args) => new Promise((done, fail) => {
  const child = execFile(command, args,
    { encoding: 'buffer', timeout: 60000, maxBuffer: 16 << 20 }, (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') return fail(error);
      done({ status: child.exitCode, stdout, stderr });
    });
});

const places = (args, names) => args.map((arg) => (arg === '%' ? names[0] : arg === '%1' ? names[1] : arg));

async function check([tool, files, args, covers, answer, refused]) {
  const label = [tool, ...args].join(' ');
  const inputs = files.map((_, i) => '/input/' + i);
  const start = () => run(process.execPath, [runner, dist, tool, ...files, '--', ...places(args, inputs)]);
  const result = await start();
  // a second process starts as clean as the first one.
  assert.deepEqual(await start(), result, label + ' (second run)');
  if (refused) {
    assert.ok(result.status || result.stderr.length || /usage/i.test(result.stdout.toString()), `${label}: ended with ${result.status} and no reason`);
  } else {
    assert.equal(result.status, 0, `${label}: ${result.stderr.toString().slice(-500)}`);
    assert.ok(result.stdout.length, label + ' returned no output');
    assert.doesNotMatch(result.stderr.toString(), /^ERROR/m, label);
  }
  if (answer) assert.match(result.stdout.toString(), answer, label);
  else if (reference) {
    // copies keep two equal inputs apart in the diff header.
    const staged = files.map((path) => file('copy-' + ++check.copies, readFileSync(path)));
    const expected = await run(resolve(reference, tool), places(args, staged));
    // latin1 maps every byte to one character, so nothing is lost in the comparison.
    const text = (bytes) => staged.reduce((all, path, i) => all.replaceAll(path, '/input/' + i), bytes.toString('latin1'));
    assert.equal(result.status, expected.status, label);
    assert.equal(text(result.stdout), text(expected.stdout), label);
    assert.equal(text(result.stderr), text(expected.stderr), label + ' (stderr)');
  }
  return { tool, args, covers, status: result.status, sha256: sha256(result.stdout) };
}
check.copies = 0;

async function main() {
  const reject = (args, reason) => {
    const result = spawnSync(process.execPath, [runner, ...args], { encoding: 'utf8', timeout: 30000 });
    assert.equal(result.status, 1);
    assert.match(result.stderr, reason);
  };
  reject([dist, 'unknown', '--'], /Usage/);
  reject([dist, 'rz-ax'], /Usage/);
  reject([dist, 'rz-ax', join(scratch, 'missing'), '--'], /ENOENT/);
  reject([dist, 'rz-diff', sample, sample, '--', '-H', '/input/0', '/input/1'], /needs a terminal/);
  const manifest = JSON.parse(readFileSync(join(dist, 'manifest.json')));
  for (const command of [[process.execPath, runner, dist, 'rizin', '--', '-v'], ...(reference ? [[resolve(reference, 'rizin'), '-v']] : [])]) {
    const version = spawnSync(command[0], command.slice(1), { encoding: 'utf8', timeout: 60000 }).stdout;
    assert.ok(version.includes('rizin ' + manifest.version + ' ') && version.includes('commit: ' + manifest.source),
      'Not the release that the manifest names: ' + version);
  }
  file('manifest.json', JSON.stringify(manifest));
  file('rz-ax.js', 'throw Error("unexpected execution")');
  reject([scratch, 'rz-ax', '--', '42'], /Asset mismatch: rz-ax.js/);
  file('rz-ax.js', readFileSync(join(dist, 'rz-ax.js')));
  file('rz-ax.wasm', new Uint8Array(8));
  reject([scratch, 'rz-ax', '--', '42'], /Asset mismatch: rz-ax.wasm/);
  console.log('Rejected bad arguments, missing input and mismatched assets');

  const kept = file('kept', 'hello\n');
  const seen = spawnSync(process.execPath, [runner, dist, 'rz-hash', sample, '--keep', kept, '--', '-a', 'sha256', '/input/0', kept], { encoding: 'utf8', timeout: 60000 });
  assert.equal(seen.status, 0, seen.stderr);
  for (const path of [sample, kept]) assert.ok(seen.stdout.includes(sha256(readFileSync(path))), 'Not read: ' + path);
  console.log('Read an input as /input/0 and another at its own path');

  const before = readFileSync(sample);
  const patch = (data, old, bytes) => {
    assert.ok(data.includes(old), 'Use the sample of the readme');
    const copy = Buffer.from(data);
    copy.set(bytes, data.indexOf(old));
    return copy;
  };
  // inc gets the name of err, which never returns. then the call inc(2) becomes inc(3).
  const program = patch(before, '\0inc\0', Buffer.from('\0err'));
  const changed = patch(program, Buffer.from('bf02000000', 'hex'), [0xbf, 3]);
  const queue = cases(file('text', 'hello\n'), file('other', 'help me\n'), file('program', program), file('changed', changed));
  const total = queue.length;
  const compared = queue.filter(([, , , , answer]) => !answer).length;
  const checks = [];
  const failed = [];
  const worker = async () => {
    for (let next; (next = queue.shift());) {
      const at = total - queue.length - 1;
      try {
        checks[at] = await check(next);
      } catch (error) {
        failed.push(error);
      }
    }
  };
  await Promise.all([worker(), worker()]);
  for (const error of failed) console.error(error.message);
  assert.equal(failed.length, 0, `${failed.length} of ${total} tool runs failed`);
  assert.deepEqual(readFileSync(sample), before);
  console.log(`Passed ${total} cases of seven tools, each run twice` + (reference ? `, ${compared} byte for byte like native Rizin` : ''));
  if (evidence) {
    const tools = {};
    for (const { tool, ...row } of checks) (tools[tool] ??= []).push(row);
    writeFileSync(evidence, JSON.stringify({
      suite: 'tools', build: sha256(readFileSync(join(dist, 'manifest.json'))), tiny: sha256(before), checks: tools,
    }) + '\n');
  }
}

main().finally(() => rmSync(scratch, { recursive: true, force: true })).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
