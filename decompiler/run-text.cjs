// runs what a decompiler writes: compile(text) reads it, run(program, machine, values) gives { result, bits, notices }
const mask = bits => (1n << BigInt(bits)) - 1n;
const typed = (v, bits, signed) => ({ v: signed ? BigInt.asIntN(bits, v) : BigInt.asUintN(bits, v), bits, signed });
const TYPE = /^(u?)int(\d+)_t$/;
const typeOf = name => { const t = TYPE.exec(name); return t ? { bits: +t[2], signed: !t[1] } : { char: { bits: 8, signed: true }, bool: { bits: 8, signed: false }, int: { bits: 32, signed: true } }[name]; };
class Unknown extends Error {}
// a value that is not known: only what depends on it is not known either.
class Unwritten extends Unknown {}
class Unread extends Error {}
const TOKEN = /\s*(0x[\da-fA-F]+|\d+|"(?:\\.|[^"])*"|[A-Za-z_.][\w.]*|<<=|>>=|<=|>=|==|!=|&&|\|\||\+\+|--|<<|>>|[-+*\/%&|^]=|[-+*\/%&|^~!<>=?:(),\[\]])/y;
function tokens(text) {
  const out = []; TOKEN.lastIndex = 0;
  while (TOKEN.lastIndex < text.trimEnd().length) { const at = TOKEN.lastIndex, m = TOKEN.exec(text); if (!m) throw new Unread(text.slice(at)); out.push(m[1]); }
  return out;
}
const LEVEL = { '||': 1, '&&': 2, '|': 3, '^': 4, '&': 5, '==': 6, '!=': 6, '<': 7, '>': 7, '<=': 7, '>=': 7, '<<': 8, '>>': 8, '+': 9, '-': 9, '*': 10, '/': 10, '%': 10 };
const ASSIGN = new Set(['=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=']);
function parse(text) {
  const t = tokens(text); let i = 0;
  const take = want => { if (t[i] !== want) throw new Unread(`${want} expected in ${text}`); i++; };
  const type = () => { const at = typeOf(t[i]); if (!at) return null; let stars = 0; while (t[i + 1 + stars] === '*') stars++; return { ...at, stars, length: 1 + stars }; };
  function unary() {
    const token = t[i];
    if (token === '(') {
      i++; const cast = type();
      if (cast && t[i + cast.length] === ')') { i += cast.length + 1; return { op: 'cast', type: cast, a: unary() }; }
      const inner = assignment(); take(')'); return postfix(inner);
    }
    if (['-', '~', '!', '*', '&', '++', '--'].includes(token)) { i++; const a = unary(); return token === '++' || token === '--' ? { op: 'step', by: token, a, after: true } : { op: 'one', by: token, a }; }
    i++;
    if (/^\d/.test(token)) return { op: 'number', v: BigInt(token), hex: token.startsWith('0x') };
    if (!/^[A-Za-z_.]/.test(token)) throw new Unread(`${token} in ${text}`);
    return postfix({ op: 'name', name: token });
  }
  function postfix(a) {
    if (a.op === 'name' && t[i] === '(') { const args = []; i++; while (t[i] !== ')') { if (t[i]?.startsWith('"')) { args.push({ op: 'text' }); i++; } else args.push(assignment()); if (t[i] === ',') i++; else break; } take(')'); return { op: 'call', name: a.name, args }; }
    if (a.op === 'name' && /^r\d+$/.test(a.name) && t[i] === ':' && /^r\d+$/.test(t[i + 1] ?? '') && !choosing) { while (t[i] === ':' && /^r\d+$/.test(t[i + 1] ?? '')) { a = { op: 'pair', high: a, low: { op: 'name', name: t[i + 1] } }; i += 2; } return postfix(a); }
    if (a.op === 'name' && t[i] === ':' && /^[a-z]\w*$/.test(t[i + 1] ?? '') && (t[i + 2] === undefined || t[i + 2] !== ':') && !choosing) { i++; return postfix({ op: 'pair', high: a, low: { op: 'name', name: t[i++] } }); }
    if (t[i] === '++' || t[i] === '--') return { op: 'step', by: t[i++], a };
    return a;
  }
  let choosing = 0;
  function binary(least) { let a = unary(); while (LEVEL[t[i]] >= least) { const by = t[i++]; a = { op: 'two', by, a, b: binary(LEVEL[by] + 1) }; } return a; }
  function assignment() {
    const a = binary(1);
    if (t[i] === '?') { i++; choosing++; const yes = assignment(); choosing--; take(':'); return { op: 'choose', if: a, yes, no: assignment() }; }
    if (ASSIGN.has(t[i])) { const by = t[i++]; return { op: 'assign', by, to: a, a: assignment() }; }
    return a;
  }
  const start = type(); let declares = null;
  if (start && /^[A-Za-z_]/.test(t[start.length] ?? '')) { declares = start; i = start.length; }
  const tree = assignment();
  if (i < t.length) throw new Unread(`${t.slice(i).join(' ')} in ${text}`);
  return declares ? { op: 'declare', type: declares, a: tree } : tree;
}
function compile(text) {
  const steps = [], labels = {}, open = [], declared = {}; let header = null;
  const later = () => { const step = { to: null }; steps.push(step); return step; };
  // helpers stand in front of the function, once for each run of jsdec.
  const all = text.replace(/\/\*[^]*?\*\//g, '').split('\n');
  const macros = [...text.matchAll(/^#define (\w+) (\((?!.*__asm).*\))$/gm)].map(m => [new RegExp(`\\b${m[1]}\\b`, 'g'), m[2]]);
  for (const raw of all.slice(Math.max(0, all.findLastIndex(line => /^\w.*\) \{$/.test(line))))) {
    const line = macros.reduce((l, [name, by]) => l.startsWith('#') ? l : l.replace(name, by), raw.trim().replace(/\b\w+ \(\*\w+\)\([^()]*\) \(/, 'indirect (')); let m;
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    if (!header) { if ((m = /^(\w+\*?) ([\w.:~]+) \((.*)\) \{$/.exec(line))) header = { returns: m[1], args: !m[3] || m[3] === 'void' ? [] : m[3].split(', ').map(a => { const [, type, name] = /^(.*?)\s*(\w+)$/.exec(a); return { type: typeOf(type.trim()) ?? { bits: 0, signed: false }, name }; }) }; continue; }
    if ((m = /^if \((.*)\) \{$/.exec(line))) { const step = later(); step.unless = parse(m[1]); open.push({ if: step }); }
    else if (line === '} else {') { const top = open.at(-1); const end = later(); top.if.to = steps.length; top.if = end; }
    else if ((m = /^switch \((.*)\) \{$/.exec(line))) { const step = later(); step.on = parse(m[1]); step.labels = {}; open.push({ on: step }); }
    else if (open.at(-1)?.on && (m = /^((?:(?:case \d+|default): ?)+)goto (\w+);$/.exec(line))) for (const [, n] of m[1].matchAll(/(?:case )?(\d+|default):/g)) open.at(-1).on.labels[n] = m[2];
    else if (line === 'do {') open.push({ start: steps.length, ends: [] });
    else if ((m = /^\} while \((.*)\);$/.exec(line))) { const top = open.pop(); if (!top?.ends) throw new Unread(line); steps.push({ when: parse(m[1]), to: top.start }); top.ends.forEach(e => { e.to = steps.length; }); }
    else if ((m = /^while \((.*)\) \{$/.exec(line))) { const start = steps.length, step = later(); step.unless = parse(m[1]); open.push({ start, loop: true, ends: [step] }); }
    else if ((m = /^while \((.*)\);$/.exec(line))) steps.push({ when: parse(m[1]), to: steps.length });
    else if (line === '}') { const top = open.pop(); if (!top) continue; if (top.on) continue; if (top.if) top.if.to = steps.length; else if (top.loop) { steps.push({ to: top.start }); top.ends.forEach(e => { e.to = steps.length; }); } else throw new Unread('} without its start'); }
    else if ((m = /^(\w+):$/.exec(line))) labels[m[1]] = steps.length;
    else if ((m = /^goto (\w+);$/.exec(line))) steps.push({ label: m[1] });
    else if ((m = /^return\s*(.*);$/.exec(line))) steps.push({ returns: m[1] ? parse(m[1]) : null });
    else if (line === 'break;') { const top = open.findLast(o => o.ends); if (!top) throw new Unread(line); const step = later(); top.ends.push(step); }
    else { const tree = parse(line.replace(/;$/, '')); if (tree.op === 'declare' && tree.a.op === 'name') declared[tree.a.name] = tree.type; else steps.push({ run: tree }); }
  }
  if (!header) throw new Unread('no function');
  for (const step of steps) for (const [n, label] of Object.entries(step.labels ?? {})) { if (!(label in labels) && !label.startsWith('0x')) throw new Unread(`no ${label}`); step.labels[n] = labels[label] ?? label; }
  for (const step of steps) if (step.label) { if (step.label.startsWith('0x')) { step.outside = true; continue; } if (!(step.label in labels)) throw new Unread(`no ${step.label}`); step.to = labels[step.label]; }
  return { header, steps, declared };
}
// machine: { bits, big, register(name) -> { base, shift, bits, clears } | null, stack: { base, first } }. values: registers and memory at the start, names of arguments.
function run(program, machine, { registers, memory, names, returns }, limit = 200000) {
  const regs = new Map(registers), mem = new Map(memory), vars = new Map(), notices = [];
  const whole = base => { if (!regs.has(base)) regs.set(base, BigInt.asUintN(machine.bits, 0x5bd1e995a7c3f10dn * BigInt(base.length + base.charCodeAt(base.length - 1)))); return known(regs.get(base)); };
  const known = x => { if (x instanceof Unwritten) throw x; return x; };
  // a place on the stack that the text does not write holds what was there before: a result that depends on it is wrong.
  const load = (at, bits, rest) => { let v = 0n; for (let i = 0; i < bits / 8; i++) { const byte = mem.get(at + BigInt(machine.big ? i : bits / 8 - 1 - i)) ?? (rest ? 0xa5n : undefined); if (byte === undefined) throw new Unwritten('memory that nobody wrote'); v = v << 8n | byte; } return v; };
  const store = (at, bits, v) => { for (let i = 0; i < bits / 8; i++) mem.set(at + BigInt(machine.big ? bits / 8 - 1 - i : i), v >> BigInt(8 * i) & 255n); };
  const slot = name => { const m = /^(var|arg)_([\da-f]+)h(?:_\d+)?$/.exec(name); return m ? machine.stack.base + (m[1] === 'arg' ? 1n : -1n) * BigInt(`0x${m[2]}`) : null; };
  const place = tree => {
    if (tree.op === 'name') {
      const { name } = tree, r = machine.register(name);
      if (r) return { bits: r.bits, get: () => typed(whole(r.base) >> BigInt(r.shift), r.bits, !machine.unsigned), set: v => r.fixed || regs.set(r.base, r.clears ? BigInt.asUintN(r.bits, v) : whole(r.base) & ~(mask(r.bits) << BigInt(r.shift)) & mask(machine.bits) | BigInt.asUintN(r.bits, v) << BigInt(r.shift)) };
      if (names.has(name)) return { bits: names.get(name).bits, get: () => names.get(name), set: v => names.set(name, typed(v, names.get(name).bits, names.get(name).signed)) };
      const at = slot(name), type = program.declared[name] ?? program.header.args.find(a => a.name === name)?.type;
      if (at !== null) { const bits = type?.bits || machine.bits; return { bits, at, get: () => typed(load(at, bits, true), bits, type?.signed ?? true), set: v => store(at, bits, BigInt.asUintN(bits, v)) }; }
      return { bits: 0, get: () => { if (/^arg\d+$/.test(name) && type) return typed(0x5bd1e995a7c3f10dn, type.bits || machine.bits, true); if (!vars.has(name)) throw new Unwritten(name); return known(vars.get(name)); }, set: (v, from) => vars.set(name, type ? typed(v, type.bits, type.signed) : from) };
    }
    if (tree.op === 'one' && tree.by === '*') { const p = value(tree.a); const bits = p.points?.bits ?? 0, at = BigInt.asUintN(machine.bits, p.v); const need = hint => bits || hint || machine.bits; return { bits, get: hint => typed(load(at, need(hint)), need(hint), p.points?.signed ?? true), set: (v, from) => store(at, need(from.bits), BigInt.asUintN(need(from.bits), v)) }; }
    if (tree.op === 'pair') { const h = place(tree.high), l = place(tree.low), low = BigInt(l.bits); return { bits: h.bits + l.bits, get: () => typed(BigInt.asUintN(h.bits, h.get().v) << low | BigInt.asUintN(l.bits, l.get().v), h.bits + l.bits, !machine.unsigned), set: v => { h.set(v >> low); l.set(v); } }; }
    if (tree.op === 'cast') return place(tree.a);
    throw new Unread(`assignment to ${tree.op}`);
  };
  const promote = x => x.bits < 32 ? typed(x.v, 32, true) : x;
  function two(by, a, b) {
    a = promote(a); b = promote(b);
    if (by === '<<' || by === '>>') { if (b.v < 0n || b.v >= BigInt(a.bits)) throw new Unknown(`a shift by ${b.v} of ${a.bits} bits`); return typed(by === '<<' ? a.v << b.v : a.v >> b.v, a.bits, a.signed); }
    const bits = Math.max(a.bits, b.bits), signed = [a, b].every(x => x.signed || x.bits < bits), points = a.points ?? b.points;
    a = typed(a.v, bits, signed).v; b = typed(b.v, bits, signed).v;
    if (by in { '<': 1, '>': 1, '<=': 1, '>=': 1, '==': 1, '!=': 1 }) return typed(BigInt({ '<': a < b, '>': a > b, '<=': a <= b, '>=': a >= b, '==': a === b, '!=': a !== b }[by]), 32, true);
    if (by in { '/': 1, '%': 1 } && !b) throw new Unknown('a division by zero');
    return { ...typed({ '+': () => a + b, '-': () => a - b, '*': () => a * b, '/': () => a / b, '%': () => a % b, '&': () => a & b, '|': () => a | b, '^': () => a ^ b }[by](), bits, signed), ...(points && { points }) };
  }
  function value(tree, hint) {
    switch (tree.op) {
      case 'number': { const { v } = tree; return v < 1n << 31n ? typed(v, 32, true) : tree.hex && v < 1n << 32n ? typed(v, 32, false) : typed(v, 64, v < 1n << 63n); }
      case 'name': case 'pair': return place(tree).get();
      case 'cast': { const a = value(tree.a, tree.type.bits); return tree.type.stars ? { ...typed(a.v, machine.bits, false), points: tree.type.stars > 1 ? { bits: machine.bits, signed: false } : tree.type } : typed(a.v, tree.type.bits, tree.type.signed); }
      case 'one': {
        if (tree.by === '*') return place(tree).get(hint);
        if (tree.by === '&') { const { at } = place(tree.a); if (at === undefined) throw new Unknown('the address of a register'); return typed(at, machine.bits, false); }
        const a = promote(value(tree.a)); return tree.by === '!' ? typed(a.v ? 0n : 1n, 32, true) : typed(tree.by === '-' ? -a.v : ~a.v, a.bits, a.signed);
      }
      case 'two': {
        if (tree.by === '&&' || tree.by === '||') { const a = !!value(tree.a).v; return typed((tree.by === '&&' ? a && value(tree.b).v : a || value(tree.b).v) ? 1n : 0n, 32, true); }
        return two(tree.by, value(tree.a), value(tree.b));
      }
      case 'choose': return value(value(tree.if).v ? tree.yes : tree.no, hint);
      case 'step': { const p = place(tree.a), old = p.get(), next = two(tree.by[0], old, typed(1n, 32, true)); p.set(next.v, next); return tree.after ? p.get() : old; }
      case 'assign': { const p = place(tree.to); let v = value(tree.a, p.bits); if (tree.by !== '=') v = two(tree.by.slice(0, -1), p.get(v.bits), v); p.set(v.v, v); return v; }
      case 'declare': { program.declared[tree.a.to.name] = tree.type; return value(tree.a); }
      case 'call': {
        const count = /^__builtin_(ctz|popcount)(ll)?$/.exec(tree.name);
        if (count) { const v = BigInt.asUintN(count[2] ? 64 : 32, value(tree.args[0]).v).toString(2); if (count[1] === 'ctz' && v === '0') throw new Unknown('__builtin_ctz of 0'); return typed(BigInt(count[1] === 'ctz' ? v.length - 1 - v.lastIndexOf('1') : v.replaceAll('0', '').length), 32, true); }
        if (/^__builtin_clz(ll)?$/.test(tree.name)) { const n = tree.name.endsWith('ll') ? 64 : 32, v = BigInt.asUintN(n, value(tree.args[0]).v); if (!v) throw new Unknown('__builtin_clz of 0'); return typed(BigInt(n - v.toString(2).length), 32, true); } const m = /^rotate_(left|right)(\d+)$/.exec(tree.name); if (m) { const n = +m[2], v = BigInt.asUintN(n, value(tree.args[0]).v), by = BigInt.asUintN(32, value(tree.args[1]).v) % BigInt(n), left = m[1] === 'left' ? by : (BigInt(n) - by) % BigInt(n); return typed(v << left | v >> BigInt(n) - left, n, false); } throw new Unknown(tree.name); }
      default: throw new Unread(tree.op);
    }
  }
  function lose({ op, by, to }, error) {
    if (op !== 'assign' || to.op !== 'name' || slot(to.name) !== null || names.has(to.name)) return false;
    const r = machine.register(to.name); if (r) regs.set(r.base, error); else vars.set(to.name, error);
    return true;
  }
  // where the text does not say what it returns.
  const ends = () => machine.result ? { result: machine.result(whole, returns), notices } : { notices };
  try {
    for (let at = 0, done = 0; at < program.steps.length; done++) {
      if (done > limit) return { endless: true, notices };
      const step = program.steps[at++];
      if ('returns' in step) { if (!step.returns) return ends(); const r = value(step.returns); if (machine.result) { const all = machine.result(whole, r.bits); if (BigInt.asUintN(r.bits, all) !== BigInt.asUintN(r.bits, r.v)) throw new Error('returns other registers'); return ends(); } return { result: r.v, bits: r.bits, notices }; }
      if (step.outside) throw new Unknown(`goto ${step.label}`);
      if (step.on) { at = step.labels[value(step.on).v] ?? step.labels.default ?? at; if (typeof at === 'string') throw new Unknown(at); }
      else if (step.run) { if (step.run.op === 'name') continue; try { value(step.run); } catch (error) { if (!(error instanceof Unwritten) || !lose(step.run, error)) throw error; } }
      else if (step.unless ? !value(step.unless).v : step.when ? value(step.when).v : true) at = step.to;
    }
    return ends();
  } catch (error) { if (error instanceof Unknown) { notices.push(error.message); return { notices }; } throw error; }
}
module.exports = { compile, run };
