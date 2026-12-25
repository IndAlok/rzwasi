// what same.cjs compares: the files, and the commands that run on them.
const { existsSync, readdirSync, writeFileSync } = require('node:fs');
const { basename, join } = require('node:path');

const C = (process.env.SAMPLES + '/');
const fixtures = join(C, 'fixtures-9'), real = join(C, 'tmp/real'), windows = join(C, 'work/s/fmt');

// what the file itself says, before any analysis.
const file = ['ij', 'i', 'iIj', 'iI', 'iAj', 'iA', 'iSj', 'iS', 'iSSj', 'iSS', 'isj', 'is', 'iej', 'ie', 'ieej', 'iMj', 'iij', 'ii', 'iEj', 'iE', 'irj', 'ir',
  'ilj', 'il', 'icj', 'ic', 'icfj', 'icmj', 'izj', 'iz', 'izzj', 'izz', 'imj', 'iRj', 'iwj', 'ixfj', 'ixj', 'ix', 'ihj', 'ih', 'iHj', 'iTj', 'iVj', 'iZj', 'iDlj',
  'omlj', 'oml', 'olj', 'ol', 'oblj', 'flj', 'fl', 'fslj', 'fsl', 'elJ', 'el', 'afclj', 'afcll', 'tccj', 'tl', 'tj', 's'];
// raw views of the start of the program.
const bytes = ['pdj 64', 'pd 64', 'pDj 200', 'pD 100', 'pdJ 32', 'pi 64', 'pI 64', 'pxj 256', 'px 256', 'pxa 256', 'pxr 256', 'pxrj 128', 'pxw 64', 'pxwj 64', 'pxq 64',
  'pxqj 64', 'pxh 32', 'pxd 32', 'pxl 16', 'p8 64', 'p8j 16', 'pc 32', 'pcj 32', 'pcp 32', 'psj', 'ps', 'pb 32', 'pv8j', 'pv4', 'p==', 'p=', 'p-', 'p-j', 'pfj xxs', 'pf xxw',
  'aoj 24', 'ao 8', 'aoma', 'aoe 8', 'aoi 8', 'pds 64', 'pad 90c3554889e5', '%v 0x123+7*3', '% 12345', '%b 1000', '%f 3.25', 'x 32'];
// what an analysis found.
const lists = ['aflj', 'afl', 'afll', 'aflt', 'aflmj', 'aflm', 'aflc', 'afl+', 'afij @@F', 'afi @@F', 'afvlj @@F', 'afvl @@F', 'afvll @@F', 'afvxj @@F', 'afvcj @@F', 'afs @@F', 'afxj @@F',
  'afbj @@F', 'afb @@F', 'afbt @@F', 'afbr @@F', 'afc @@F', 'afcrj @@F', 'afis @@F', 'afnsj @@F', 'afM', 'axlj', 'axl', 'axtj @@F', 'axt @@F', 'axfj @@F', 'axtg @@F', 'agC json', 'agC dot', 'agc json @@F', 'agA json',
  'izj', 'iij', 'iEj', 'isj', 'iSj', 'tl', 'tj', 'tsj', 'tuj', 'ttj', 'tfj', 'tej', 'tsc', 'tuc', 'ttc', 'tec', 'tf', 'ts', 'tklj', 'tn', 'flj', 'fl', 'fslj', 'ahlj', 'ahl', 'ixj', 'avglj', 'avgl',
  'aclj', 'acll', 'CClj', 'CCl', 'CCll', 'Cslj', 'Csl', 'Ctlj', 'Cdlj', 'Chlj', 'Cmlj', 'Cl', 'omlj', 'avj', 'avraj', 'arj', 'arA', 'aflq', 's'];
// the code of every function.
const code = ['pdfj @@F', 'pdf @@F', 'pdsf @@F', 'pifcj @@F'];
const graphs = ['agf json', 'agf', 'agf dot', 'agf gml', 'pdrj', 'pdr', 'pdfj', 'pdf', 'pifj', 'afbj', 'afvR', 'afvW', 'afvxaj', 'afsbj', 'aoj 32', 'pdlj 16'];
// other ways to print the same code.
const styles = ['e asm.syntax=att', 'pdf', 'e asm.syntax=intel', 'e asm.pseudo=true', 'pdf', 'e asm.pseudo=false', 'e asm.esil=true', 'pdf', 'e asm.esil=false', 'e asm.sub.names=false', 'pdfj',
  'e asm.sub.names=true', 'e asm.describe=true', 'pd 20', 'e asm.describe=false', 'e asm.bytes=false', 'pd 20', 'e asm.bytes=true', 'e asm.stackptr=true', 'pdf', 'e asm.stackptr=false', 'e asm.emu=true', 'pd 60', 'pdj 30',
  'e asm.emu=false', 'e asm.meta=false', 'pd 20', 'e asm.meta=true', 'e asm.sub.var=false', 'pdf', 'e asm.sub.var=true', 'e asm.sub.varonly=true', 'pdf', 'e asm.sub.varonly=false', 'e scr.utf8=true', 'pdf', 'e scr.utf8=false',
  'e scr.color=3', 'pd 30', 'pdJ 30', 'px 64', 'e scr.color=0', 'e asm.cycles=true', 'pd 20', 'e asm.cycles=false', 'e asm.family=true', 'pd 20', 'e asm.family=false', 'e asm.offset.relto=fcn', 'pd 20', 'e asm.offset.relto=',
  'e asm.xrefs.fold=0', 'pd 20', 'e asm.section=true', 'pd 10', 'e asm.section=false', 'e asm.decoff=true', 'pd 10', 'e asm.decoff=false', 'e asm.segoff=true', 'pd 10', 'px 32', 'e asm.segoff=false'];
// searches over the mapped file.
const searches = ['e search.in=bin.sections', '/x 90', '/xj 0000..ff', '/xq c3', '/z lib', '/zj e', '/z "[a-z]{6}" e', '/v4 1', '/v4j 16', '/v2 0x100', '/v8 0', '/at call', '/atj jmp', '/am mov', '/amj lea', '/ad/ "mov;call"',
  '/adj ret', '/aa ret', '/aaj mov', '/ai 0x10', '/aij 8', '/ac nop', '/af cpu', '/ae rax', '/al', '/as', '/o 4', '/ra', 'e search.align=4', '/x 00', 'e search.align=0', 'e search.in=file'];
const emulation = ['aei', 'aeim', 'aeip', 'aes 8', 'arj', 'ar', 'ar=', 'aeaj 32', 'aea 16', 'aef', 'arj', 'aefa', 'aezi', 'aezs 4', 'aezv', 'aezvj', 'aei-', 'wc'];
// reads of the page, which go through rzweb_query.
const reads = ['aflj', 'pdj 100', 'pDj 512', 'agf json', 'afbj', 'axtj', 'axfj', 'pxj 512', 'izj', 'flj', 'Cs.j', 'fd.j', 'ixj', 'afij', 'pdfj'];
const complete = ['pd', 'af', 'e asm.', 's sym.', 's main', 'e asm.arch=', 'a', 'iS', 'afvn ', 'tsc ', 'agf ', '/x', 'pdf @ ', 'help'];

const analysed = (path, stage) => [['open', [path]], ['stage', stage], ['run', stage.split(' ')]];

// the header of plan9.out claims 704 mb, a quarter of an hour for each search of instructions, and menuet.app has a section of size 0, where every search in
// `bin.sections` runs over all addresses until the memory ends. native rizin does the same. in both files the first 256 kb are searched instead.
const claimed = ['e search.in=range', 'e search.from=0x20', 'e search.to=0x40020', ...searches.filter((command) => !command.startsWith('e search.in='))];

// one small file: everything in one engine.
const small = (path) => [
  ['stage', 'open'], ['open', [path]], ['run', file], ['run', bytes],
  ...analysed(path, 'aa'), ['run', [...lists, ...code]], ['largest', [10, ...graphs]],
  ...analysed(path, 'aaa'), ['run', [...lists, ...code]], ['largest', [10, ...graphs]], ['query', reads], ['save'],
  ['stage', 'reopened'], ['reopen', [path]], ['run', [...lists, ...code]], ['save'], ['run', ['aaa', ...lists]],
  ...analysed(path, 'aaa aaa'), ['run', [...lists, 'pdfj @@F']], ['save'],
  ...analysed(path, 'aaaa'), ['run', [...lists, 'pdfj @@F']], ['save'],
  ['stage', 'styles'], ['open', [path]], ['run', ['aaa', ...styles]], ['run', /^(plan9\.out|menuet\.app)$/.test(basename(path)) ? claimed : searches], ['run', emulation], ['complete', complete],
];

// a large file: parts of about a minute.
const large = (path, { parts = 1, graphs: count = 10 } = {}) => ({
  open: [['stage', 'open'], ['open', [path]], ['run', file], ['run', bytes]],
  aa: [...analysed(path, 'aa'), ['run', lists], ['largest', [count, ...graphs]]],
  lists: [...analysed(path, 'aaa'), ['run', lists], ['query', reads], ['save']],
  graphs: [...analysed(path, 'aaa'), ['largest', [count, ...graphs]], ['largest', [3, ...styles]]],
  ...Object.fromEntries(Array.from({ length: parts }, (_, i) => [`code${i}`, [...analysed(path, 'aaa'), ['each', [i / parts, (i + 1) / parts, 'pdfj', 'pdf', 'pdsf']]]])),
  reopened: [...analysed(path, 'aaa'), ['save'], ['stage', 'reopened'], ['reopen', [path]], ['run', lists], ['largest', [count, 'pdfj', 'pdf', 'agf json']], ['save']],
  again: [...analysed(path, 'aaa aaa'), ['run', lists], ['save']],
  aaaa: [...analysed(path, 'aaaa'), ['run', lists], ['save']],
  search: [['open', [path]], ['stage', 'search'], ['run', searches], ['run', ['aa', ...emulation]], ['complete', complete], ['catalog']],
});

// bytes without a format, for processors that have no fixture of their own.
const raw = [['x86', 16], ['x86', 32], ['x86', 64], ['arm', 16], ['arm', 32], ['arm', 64], ['mips', 32, 1], ['mips', 64], ['ppc', 32, 1], ['ppc', 64, 1], ['sparc', 32, 1], ['riscv', 64], ['sysz', 64, 1], ['avr', 8], ['8051', 8],
  ['6502', 8], ['sh', 32], ['m68k', 32, 1], ['tricore', 32], ['xtensa', 32], ['v850', 32], ['pic', 8], ['z80', 8], ['gb', 16], ['h8300', 16], ['msp430', 16], ['hexagon', 32], ['dalvik', 32], ['java', 32], ['luac', 32], ['bf', 8], ['chip8', 32],
  ['arc', 32], ['alpha', 64], ['cris', 32], ['hppa', 32, 1], ['lanai', 32], ['mcore', 32], ['nios2', 32], ['or1k', 32, 1], ['propeller', 32], ['rl78', 32], ['rsp', 32], ['rx', 32], ['snes', 16], ['spc700', 16], ['tms320', 32], ['vax', 32], ['wasm', 32],
  ['xap', 16], ['xcore', 32], ['pyc', 32], ['ebc', 64], ['loongarch', 64], ['bpf', 64], ['c166', 16], ['i8080', 8], ['i4004', 8], ['lh5801', 8], ['malbolge', 32], ['ws', 32], ['amd29k', 32, 1], ['mil1750', 16], ['cil', 32], ['null', 32]];
const rawSteps = (arch, bits, big) => [['stage', `${arch} ${bits}`], ['open', [join(real, 'libz.so'), { arch, bits, big: !!big, base: '0x10000' }]],
  ['run', ['s 0x13000', 'pd 80', 'pdj 80', 'aoj 60', 'pi 60', 's 0x16001', 'pd 40', 'pdj 40', 'af', 'aflj', 'pdf', 'pdfj', 'afvlj', 'axlj', 'agf json', 'aei', 'aes 4', 'arj', 'aezi', 'aezs 4', 'aezvj', 'e search.to=0x14000', '/at call', '/am mov']]];

// random bytes for every processor, width, byte order and cpu that the engine names (arches.json, from Laj and Lac).
const noise = () => {
  const path = join(C, 'perf/same/random.bin');
  if (existsSync(path)) return path;
  let seed = 20261224;
  const next = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return seed >>> 0; };
  const zeros = (at) => (at < 0x8000 ? 0 : at < 0xc000 ? 4 : 2);
  writeFileSync(path, Buffer.from(Array.from({ length: 0x10000 }, (_, at) => (zeros(at) && next() % zeros(at) === 0 ? 0 : next() >>> 5))));
  return path;
};
const random = () => require('./arches.json').flatMap(([arch, widths, cpus]) => widths.flatMap((bits) => [false, true].flatMap((big) => (cpus.length ? cpus : ['']).map((cpu, i) => {
  const at = `0x${(0x10000 + (i * 0x1a34) % 0xb000).toString(16)}`;
  return [['stage', `${arch} ${bits} ${big ? 'big' : 'little'} ${cpu}`], ['open', [noise(), { arch, bits, big, base: '0x10000' }]],
    ['run', [...(cpu ? [`e asm.cpu=${cpu}`] : []), 'b 0x2000', `pdj 500 @ ${at}`, `pd 200 @ ${at}`, `aoj 100 @ ${at}`, 'e asm.pseudo=true', `pdj 200 @ ${at}`]]];
}))));

// the command list of the official release with one or two calls each.
const catalog = (sample) => require('./catalog.json').map(({ name, setup, calls }) => [name,
  [['stage', name], ['open', [sample]], ['run', setup], ['run', calls], ['save'], ['read', '/' + basename(sample)]]]);

const chunk = (list, size) => Array.from({ length: Math.ceil(list.length / size) }, (_, i) => list.slice(i * size, (i + 1) * size));
const names = (folder, wanted) => readdirSync(folder).filter(wanted).sort();

// group -> [[job name, steps]]
module.exports = {
  fixtures: () => names(fixtures, () => true).map((name) => [`fixtures-${name}`, small(join(fixtures, name))]),
  raw: () => chunk(raw, 13).map((list, i) => [`raw-${i}`, list.flatMap((target) => rawSteps(...target))]),
  random: () => chunk(random(), 60).map((list, i) => [`random-${i}`, list.flat(), 'random.cjs']),
  real: () => names(real, (name) => /^(many|9p|boxes0|boxes1|ls|libz)[^.]*(\.(ko|o|bin|so))?$/.test(name)).flatMap((name) => (
    /many|ls|libz|9p/.test(name) ? [[name, small(join(real, name))]] : Object.entries(large(join(real, name))).map(([part, steps]) => [`${name}-${part}`, steps]))),
  windows: () => ['cli-32.exe', 'cli-64.exe', 'cli-arm64.exe', 'nagisa32.dll', 'uv-trampoline-x86_64-console.exe', 'SoundTouch.dll'].map((name) => [name, small(join(windows, name))]),
  big: () => [['boxes2', join(real, 'boxes2')], ['libm.so', join(real, 'libm.so')], ['shapes2', join(real, 'shapes2'), 2], ['parallel-10.elf', join(C, 'perf/base/tmp/parallel-10.elf')]]
    .flatMap(([name, path, parts]) => Object.entries(large(path, { parts })).map(([part, steps]) => [`${name}-${part}`, steps])),
  // the same source for other processors, and one file that mixes arm with thumb.
  targets: () => names(join(C, 'perf/same/programs'), () => true).map((name) => join(C, 'perf/same/programs', name)).map((path) => [basename(path),
    [...analysed(path, 'aaa'), ['run', lists], ['each', [0, 1, 'pdfj', 'pdf']], ['largest', [6, ...graphs]], ['save']]]),
  bash: () => Object.entries(large(join(C, 'perf/limits/files/bash.elf'), { parts: 2 })).map(([part, steps]) => [`bash.elf-${part}`, steps]),
  catalog: () => ['tiny', 'arm.o', 'pe64.exe'].flatMap((name) => chunk(catalog(join(fixtures, name)), 12)
    .map((groups, i) => [`catalog-${name}-${i}`, groups.flatMap(([, steps]) => steps)])),
};
