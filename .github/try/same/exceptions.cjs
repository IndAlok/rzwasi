// answers that differ between two runs of the same package, and what is compared instead.
// `file`, `stage` and `command` say where, `normal` returns the part that has to stay equal. it gets the output, the error text and the log.
// `ends`: the engine can end there, and an answer that only one side has is not compared but counted.

// the last instruction of a block can end behind it. where the block was cut in the middle of an instruction, its last bytes come from the heap.
const crossing = (text) => {
  if (!text.startsWith('{"name"')) return text.replace(/^.*(msp430|il_opcodes|UNREACHABLE CONTROL FLOW|RzIL: unknown opcode).*\n/gm, '');
  const all = JSON.parse(text);
  all.ops = all.ops.map((op, i) => (i + 1 === all.ops.length || all.ops[i + 1].offset < op.offset + op.size ? { offset: op.offset }
    // the decoder of msp430 leaves the target of an indirect call unset.
    : /^call @?r/.test(op.opcode) ? { ...op, jump: 0 } : op));
  return JSON.stringify(all);
};

// the lifter frees an operand and uses it once more: `adcs` and `sbcs` into xzr on arm64, `swpb` on msp430. whether that gets noticed and the
// number in the message depend on the heap, the old package gives other ones with SHIFT=5000.
const freed = (text) => text.replace(/^(WARNING: \(\S*il_(opcodes|export_json)\.c:\d+\):(rz_il_op_pure_(free|dup)|il_op_pure_json_resolve): code should not be reached|(ERROR: )?RzIL: unknown opcode \d+)(\n|$)/gm, '');

module.exports = [
  {
    // a failed assertion names its line in the source, and that moves with every change of the file.
    file: /^/, command: /^/,
    normal: (text) => text.replace(/(: assertion '[^\n]*' failed \(line) \d+\)/g, '$1)'),
  },
  {
    // raw files are searched for strings up to 512 instead of 100 mib, and the setting says so.
    file: /^/, command: /^/,
    normal: (text) => text.replace(/(search\.str\.max_region_size(?:\s*=\s*|":"|[^{}\n]*"value":"))0x0*(?:6400000|20000000)\b/g, '$1'),
  },
  {
    // so the 192 mb that plan9.out claims are searched as well, without the warning. the command that clears the line then waits for the next message.
    file: /^plan9\.out$/, command: /^(open|apply|tfj)$/,
    normal: (text) => text.replace(/\x1b\[2K\r/g, '').replace(/^WARNING: bin_file_strings: search interval size \(0xc000000\) exceeds max region size \(0x6400000\), skipping it\.\n/gm, ''),
  },
  {
    // names that differ only in case are equal to the sort of the command list, and the sort picks its pivots with rand(). so their order
    // hangs on how many sorts ran before: the old package itself swaps `b` and `Bj` when a file is opened.
    file: /^/, command: /^catalog$/,
    normal: (text) => JSON.stringify(Object.entries(JSON.parse(text)).sort(([a], [b]) => (a < b ? -1 : 1))),
  },
  {
    // the avr plugin allocates the mask of one instruction and the command reads as many bytes as the function has, so what follows the first
    // instruction comes from the heap. the bytes that a masked instruction hides in `search` follow from the same mask.
    file: /avr/, command: /^afsbj /,
    normal: (text) => text.replace(/"(mask|search)":"(.{4})[^"]*"/g, '"$1":"$2"'),
  },
  {
    // the buffer of the command is not filled where nothing is mapped, so the bytes in this message can be leftovers of the heap.
    file: /^/, command: /^aea/,
    normal: (text) => text.replace(/(Invalid 0x[0-9a-f]+ instruction) [0-9a-f]{2} [0-9a-f]{2}/g, '$1'),
  },
  {
    // two bytes are given and an arm instruction takes four, so the other two come from the heap.
    file: /^arm\.o$/, command: /^a8j? 9090$/,
    normal: (text) => text.replace(/^(mask: .{4}|bytes: 9090).{4}$/gm, '$1').replace(/("mask":".{4}|"bytes":"9090).{4}"/g, '$1"'),
  },
  {
    // the first entry of the list of known patterns is never written, so the heap decides which matches are printed. the ranges stay.
    file: /^/, command: /^\/p \S+$/,
    normal: (text) => text.replace(/^(bytes|found|count): \d+:.*\n|^0x[0-9a-f]+ \n|^\n/gm, ''),
  },
  {
    // the pseudo code of a conditional call prints a register that the parser never set.
    file: /^(libz.so|random.bin)$/, stage: /^z80 8/, command: /^(aoj|pdj) \d+/,
    normal: (text) => text.replace(/("opcode":"call \w+, [^"]*","disasm":"[^"]*","pseudo":"call) [^"]*"/g, '$1"').replace(/"opcode":"call [^"]*"(,"disasm":"call \w+, )/g, '$1'),
  },
  {
    // lua 5.0 has 35 instructions and their number has six bits. the name of the others is read behind the table, and that can end the engine:
    // the old package does so for `aoj 100` and `pd 200`, for others with SHIFT=77.
    file: /^random.bin$/, stage: /^luac 32 .* 5\.0$/, command: /^(pd|aoj)/, ends: true,
    normal: (text) => text.replace(/^.*LuaConstant format not found\..*$/gm, '').split(/\n|\},\{/).filter((line) => /invalid|\b(move|loadk|loadbool|loadnil|getupval|getglobal|gettable|setglobal|setupval|settable|newtable|self|add|sub|mul|div|pow|unm|not|concat|jmp|eq|lt|le|test|call|tailcall|return|forloop|tforloop|tforprep|setlist|setlisto|close|closure) /.test(line)).join('\n'),
  },
  {
    file: /^aarch64\.o$/, command: /^(pdfj|pdrj|pifj|aoj) /,
    normal: (text) => freed(text).replace(/^WARNING: pj_ks: assertion .*\n/gm, '').replace(/("opcode":"(?:sbcs|adcs) xzr,[^{}]*"rzil":)\{.*?(?=,"sign":)/g, '$1null'),
  },
  { file: /^random\.bin$/, stage: /^msp430 16/, command: /^(pdj|aoj) /, normal: freed },
  {
    // an invalid instruction at the end of a block shows four bytes where two or three are left, the others come from the heap. SHIFT changes them
    // in the old package as well, and it shows two values for the byte at 0x140007a7f of cli-arm64.exe, which is a8 in the file.
    // the same at the end of a listing: the last bytes of watch.pebble's `pdj 100` are 0000, 0052 or 0060 there.
    file: /^(thumb\.o|mixed\.elf|cli-arm64\.exe|watch\.pebble)$/, command: /^(pdfj |(query )?p[dD]j \d+$)/,
    normal: (text) => text.replace(/("offset":(\d+),"size":1,"bytes":")([0-9a-f]{8})(?=","opcode":"invalid"\}(?:,\{"offset":(\d+))?)/g, (all, head, at, bytes, next) => head + bytes.slice(0, { 3: 6, 4: 8 }[next - at] ?? 4)),
  },
  {
    // an 8051 instruction that the end of a block cuts takes its address from the byte behind the block. the old package shows another one when
    // the freed blocks of the heap hold other bytes.
    file: /^libz.so$/, stage: /^8051 8$/, command: /^agf json$/,
    normal: (text) => text.replace(/; \[0x[0-9a-f]+:1\]=[^\\]*(?=\\ninvalid\\n")/g, ';'),
  },
  {
    // the same for the address of a cut lh5801 instruction: b313h, b31bh and b323h in the old package.
    file: /^libz.so$/, stage: /^lh5801 8$/, command: /^pdf$/,
    normal: (text) => text.replace(/\((..)..h\), ..h\n$/, '($1'),
  },
  { file: /^libz.so$/, stage: /^(msp430|xap) 16$/, command: /^pdfj$/, normal: crossing },
  {
    file: /^libz.so$/, stage: /^(msp430|xap) 16$/, command: /^agf json$/,
    normal: (text) => text.replace(/"body":"((?:[^"\\]|\\.)*?)(?:[^"\\]|\\[^n])*\\n"/g, '"body":"$1"'),
  },
];
