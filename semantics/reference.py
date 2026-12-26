# runs single instructions on the emulator of qemu through unicorn, those of the msp430 on mspdebug, those of the 6502 on sim65.
import os
import re
import subprocess
import sys
import tempfile
import unicorn as uc
from unicorn import arm_const as arm, arm64_const as a64, mips_const as mips, ppc_const as ppc

# where the memory is that an instruction can reach, and its size.
# without a base register the first 32 kilobytes are in reach.
ZERO, LOW, HIGH = (0, 0x8000), (0x20000, 0x20000), (0x120000000, 0x20000)
CODE = 0x10000


def byte_at(address):
    mixed = (address * 0x9e3779b1) & 0xffffffff
    return (mixed >> 13 ^ mixed >> 24) & 255


def bits(value, at, width=1):
    return value >> at & ((1 << width) - 1)


class Arm:
    kind = uc.UC_ARCH_ARM
    before = b''
    windows = [ZERO, LOW]
    names = [f'r{n}' for n in range(13)] + ['sp', 'lr', 'pc'] + [f'd{n}' for n in range(32)] + ['nf', 'zf', 'cf', 'vf', 'qf', 'gef', 'fpscr']
    flags = {'nf': 31, 'zf': 30, 'cf': 29, 'vf': 28, 'qf': 27}

    def __init__(self, thumb=False, before=b''):
        self.thumb, self.before = thumb, before
        self.mode = uc.UC_MODE_THUMB if thumb else uc.UC_MODE_ARM
        self.rows = {name: getattr(arm, 'UC_ARM_REG_' + name.upper()) for name in self.names[:48] + ['fpscr']}

    def prepare(self, cpu):
        cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_MAX)
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | (0x20 if self.thumb else 0))
        cpu.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xf << 20)
        cpu.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)

    def put(self, cpu, values):
        flags = 0x10 | (0x20 if self.thumb else 0) | values['gef'] << 16
        for name, at in self.flags.items():
            flags |= values[name] << at
        cpu.reg_write(arm.UC_ARM_REG_CPSR, flags)
        for name, row in self.rows.items():
            if name != 'pc':
                cpu.reg_write(row, values[name])

    def get(self, cpu):
        flags = cpu.reg_read(arm.UC_ARM_REG_CPSR)
        values = {name: cpu.reg_read(row) for name, row in self.rows.items()}
        values.update({name: bits(flags, at) for name, at in self.flags.items()}, gef=bits(flags, 16, 4))
        return values

    def word(self, code):
        return self.before + code

    def start(self):
        return CODE | self.thumb


class Arm64(Arm):
    kind = uc.UC_ARCH_ARM64
    mode = uc.UC_MODE_ARM
    windows = [ZERO, LOW, HIGH]
    names = [f'x{n}' for n in range(31)] + ['sp', 'pc', 'nf', 'zf', 'cf', 'vf']
    flags = {'nf': 31, 'zf': 30, 'cf': 29, 'vf': 28}
    thumb = False

    def __init__(self):
        self.rows = {name: getattr(a64, 'UC_ARM64_REG_' + name.upper()) for name in self.names[:33]}

    def prepare(self, cpu):
        cpu.ctl_set_cpu_model(a64.UC_CPU_ARM64_MAX)
        cpu.reg_write(a64.UC_ARM64_REG_CPACR_EL1, 3 << 20)

    def put(self, cpu, values):
        cpu.reg_write(a64.UC_ARM64_REG_NZCV, sum(values[name] << at for name, at in self.flags.items()))
        for name, row in self.rows.items():
            if name != 'pc':
                cpu.reg_write(row, values[name])

    def get(self, cpu):
        flags = cpu.reg_read(a64.UC_ARM64_REG_NZCV)
        return {**{name: cpu.reg_read(row) for name, row in self.rows.items()}, **{name: bits(flags, at) for name, at in self.flags.items()}}


    def settle(self, cpu, code, values):
        # the emulator compares short signed numbers without their sign in ldsmax and ldsmin.
        word = int.from_bytes(code, 'little')
        size, other, base = 1 << (word >> 30), word >> 16 & 31, word >> 5 & 31
        if size == 8 or word & 0x3f20ec00 != 0x38204000:
            return
        at = values['sp' if base == 31 else f'x{base}']
        old, new = (int.from_bytes(part, 'little', signed=True) for part in (
            bytes(byte_at(at + place) for place in range(size)), (0 if other == 31 else values[f'x{other}']).to_bytes(8, 'little')[:size]))
        cpu.mem_write(at, (min if word & 0x1000 else max)(old, new).to_bytes(size, 'little', signed=True))


class Mips:
    kind = uc.UC_ARCH_MIPS
    gpr = 'zero at v0 v1 a0 a1 a2 a3 t0 t1 t2 t3 t4 t5 t6 t7 s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 k0 k1 gp sp fp ra'.split()
    names = gpr + ['hi', 'lo', 'pc'] + [f'f{n}' for n in range(32)] + ['fcsr']

    def __init__(self, wide, big, model):
        self.windows = [ZERO, LOW, HIGH] if wide else [ZERO, LOW]
        self.wide, self.model = wide, model
        self.release6 = model in (mips.UC_CPU_MIPS32_MIPS32R6_GENERIC, mips.UC_CPU_MIPS64_I6500)
        self.mode = (uc.UC_MODE_MIPS64 if wide else uc.UC_MODE_MIPS32) | (uc.UC_MODE_BIG_ENDIAN if big else 0)
        self.rows = {name: getattr(mips, f'UC_MIPS_REG_{n}') for n, name in enumerate(self.gpr)}
        self.rows.update({name: getattr(mips, 'UC_MIPS_REG_' + name.upper()) for name in ['hi', 'lo', 'pc']})
        self.rows.update({f'f{n}': getattr(mips, f'UC_MIPS_REG_F{n}') for n in range(32)})
        self.order = 'big' if big else 'little'

    def prepare(self, cpu):
        cpu.ctl_set_cpu_model(self.model)

    def lacks(self, code):
        # before release 6 the emulator takes lsa and dlsa for calls of a monitor, later it has nothing that is relative to the instruction.
        word = int.from_bytes(code, self.order)
        return word >> 26 == 0x3b if self.release6 else word >> 26 == 0 and word & 63 in (5, 21)

    def place(self, cpu):
        # ctc1 at, fcsr and cfc1 at, fcsr: unicorn has no name for this register.
        cpu.mem_write(CODE + 0x800, b''.join(word.to_bytes(4, self.order) for word in [0x44c1f800, 0, 0x4441f800, 0] + [0xd] * 508))

    # the emulator ends with a fault when it counts to a branch that is taken, or is stopped behind it. it runs into a break instead.
    def block(self, code, steps):
        return code + bytes(4 * (steps - 1)) + (0xd).to_bytes(4, self.order) * (0x200 - steps)

    def turns(self, code):
        # a branch to itself or to its slot does not reach a break.
        word = int.from_bytes(code, self.order)
        kind, other = word >> 26, bits(word, 21, 5)
        if kind in (2, 3):
            return (word & 0x3ffffff) << 2 in (CODE, CODE + 4)
        width = 26 if self.release6 and kind in (0x32, 0x3a) else 21 if self.release6 and kind in (0x36, 0x3e) else 16
        short = kind in (1, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or kind in (0x11, 0x12) and other in (8, 9, 13) or self.release6 and kind in (8, 0x18)
        return (width > 16 or short) and bits(word, 0, width) in (0, (1 << width) - 1)

    def put(self, cpu, values):
        # the floating point unit, and 64-bit code outside the kernel.
        cpu.reg_write(mips.UC_MIPS_REG_CP0_STATUS, 0x20000000 | (0x04000000 | 0xe0 if self.wide else 0))
        cpu.reg_write(self.rows['at'], values['fcsr'])
        cpu.emu_start(CODE + 0x800, 0xfffffff0, count=1)
        for name, row in self.rows.items():
            if name not in ('pc', 'zero'):
                cpu.reg_write(row, values[name])

    def get(self, cpu):
        values = {name: cpu.reg_read(row) for name, row in self.rows.items()}
        cpu.emu_start(CODE + 0x808, 0xfffffff0, count=1)
        values['fcsr'] = cpu.reg_read(self.rows['at']) & 0xffffffff
        return values

    def start(self):
        return CODE


class Ppc:
    kind = uc.UC_ARCH_PPC
    # the emulator has no hypervisor. in the manual its loads and stores without the cache give the same as the plain ones.
    plain = {789: 23, 821: 279, 853: 87, 885: 21, 917: 151, 949: 407, 981: 215, 1013: 149}
    names = [f'r{n}' for n in range(32)] + ['ctr', 'lr', 'pc', 'so', 'ov', 'ca', 'msr'] + [f'cr{n}' for n in range(8)] + [f'f{n}' for n in range(32)]

    def __init__(self, wide, little=False):
        self.wide, self.little = wide, little
        self.windows = [ZERO, LOW, HIGH] if wide else [ZERO, LOW]
        self.mode = (uc.UC_MODE_PPC64 if wide else uc.UC_MODE_PPC32) | uc.UC_MODE_BIG_ENDIAN
        self.rows = {f'r{n}': getattr(ppc, f'UC_PPC_REG_{n}') for n in range(32)}
        self.rows.update({f'f{n}': getattr(ppc, f'UC_PPC_REG_FPR{n}') for n in range(32)})
        self.rows.update(ctr=ppc.UC_PPC_REG_CTR, lr=ppc.UC_PPC_REG_LR, pc=ppc.UC_PPC_REG_PC, msr=ppc.UC_PPC_REG_MSR)

    def prepare(self, cpu):
        cpu.reg_write(ppc.UC_PPC_REG_MSR, (1 << 63 if self.wide else 0) | self.little)

    def word(self, code):
        order = 'little' if self.little else 'big'
        word = int.from_bytes(code, order)
        if word >> 26 == 31:
            other = bits(word, 1, 10)
            word = word & ~0x7fe | self.plain.get(other, other) << 1
            # reserved bits of mtmsr, the processor ignores them.
            if other == 146:
                word &= ~0x1ef801
        return word.to_bytes(4, order)

    # the emulator keeps the parts of xer elsewhere, only instructions reach them: mtxer r0, mfxer r0.
    def place(self, cpu):
        for at, word in ((0x800, 0x7c0103a6), (0x804, 0x7c0102a6)):
            cpu.mem_write(CODE + at, word.to_bytes(4, 'little' if self.little else 'big'))

    def put(self, cpu, values):
        # an exception leaves the processor in the other order of bytes.
        self.prepare(cpu)
        cpu.reg_write(self.rows['r0'], values['so'] << 31 | values['ov'] << 30 | values['ca'] << 29)
        cpu.emu_start(CODE + 0x800, 0xfffffff0, count=1)
        for name, row in self.rows.items():
            if name != 'pc':
                cpu.reg_write(row, values[name])
        cpu.reg_write(ppc.UC_PPC_REG_CR, sum(values[f'cr{n}'] << 28 - 4 * n for n in range(8)))

    def get(self, cpu):
        values = {name: cpu.reg_read(row) for name, row in self.rows.items()}
        fields = cpu.reg_read(ppc.UC_PPC_REG_CR)
        cpu.emu_start(CODE + 0x804, 0xfffffff0, count=1)
        xer = cpu.reg_read(self.rows['r0'])
        values.update({f'cr{n}': bits(fields, 28 - 4 * n, 4) for n in range(8)}, so=bits(xer, 31), ov=bits(xer, 30), ca=bits(xer, 29))
        return values

    def start(self):
        return CODE


TARGETS = {
    'arm': lambda: Arm(), 'thumb': lambda: Arm(True), 'thumb-it': lambda: Arm(True, b'\x08\xbf'), 'aarch64': lambda: Arm64(),
    'mips-32-be': lambda: Mips(False, True, mips.UC_CPU_MIPS32_74KF), 'mips-32-le': lambda: Mips(False, False, mips.UC_CPU_MIPS32_74KF),
    'mips-32r6-be': lambda: Mips(False, True, mips.UC_CPU_MIPS32_MIPS32R6_GENERIC),
    'mips-64-be': lambda: Mips(True, True, mips.UC_CPU_MIPS64_MIPS64R2_GENERIC), 'mips-64-le': lambda: Mips(True, False, mips.UC_CPU_MIPS64_MIPS64R2_GENERIC),
    'mips-64r6-be': lambda: Mips(True, True, mips.UC_CPU_MIPS64_I6500),
    'ppc-32-be': lambda: Ppc(False), 'ppc-64-be': lambda: Ppc(True), 'ppc-64-le': lambda: Ppc(True, True),
}


class Msp430:
    """the simulator of mspdebug. it reads the commands for all cases of an instruction from a file."""
    names = ['pc', 'sp', 'sr'] + [f'r{n}' for n in range(4, 16)]
    windows = [range(0x200, 0x1000), range(0x1100, 0x10000)]

    def __init__(self):
        self.folder = tempfile.mkdtemp()
        self.memory = bytes(0 if 0x1000 <= at < 0x1100 else byte_at(at) for at in range(0x10000))
        with open(self.folder + '/fresh', 'wb') as file:
            file.write(self.memory)

    def run(self, code, steps, rows):
        lines = []
        for at, values in enumerate(rows):
            lines += [f'load_raw {self.folder}/fresh 0', 'mw 0x1000 ' + ' '.join(code[n:n + 2] for n in range(0, len(code), 2))]
            lines += [f'set {name if name[0] == "r" else self.names.index(name)} 0x{value:x}' for name, value in values.items()]
            lines += [f'step {steps}', 'regs', f'save_raw 0 0x10000 {self.folder}/after{at}']
        with open(self.folder + '/commands', 'w') as file:
            file.write('\n'.join(lines) + '\n')
        done = subprocess.run(['mspdebug', '-q', 'sim', f'read {self.folder}/commands'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True)
        parts = done.stdout.split('=> regs\n')[1:]
        if len(parts) != len(rows):
            raise SystemExit(f'mspdebug answered {len(parts)} of {len(rows)} cases: ' + done.stdout[-2000:])
        for at, (said, values) in enumerate(zip(parts, rows)):
            found = {name.lower(): int(value, 16) for name, value in re.findall(r'\(\s*(\w+):\s*([0-9a-fA-F]+)\)', said[:said.index('0x')])}
            with open(f'{self.folder}/after{at}', 'rb') as file:
                after = file.read()
            changes = {place: after[place] for window in self.windows if after[window.start:window.stop] != self.memory[window.start:window.stop] for place in window if after[place] != self.memory[place]}
            # it says nothing about an instruction that it does not know, and goes nowhere.
            yield 'ok' if found != values else 'invalid', found, changes


class Mos6502:
    """the simulator of cc65. it runs a program and has no commands, so the instruction gets one around it: the first part sets the registers, and
    a jump at each place where the instruction can go on leads to a part that writes registers and memory out. each case runs twice with these
    parts at different places, because an instruction that sees or damages them has another result there."""
    names = ['pc', 'sp', 'a', 'x', 'y'] + list('CZIDVN')
    places = dict(zip('CZIDVN', (0, 1, 2, 3, 6, 7)))
    windows = [range(0x1000), range(0x2000, 0xe000)]
    slots = ['a', 'x', 'y', 'nz', 'landing', 'sp', 'under', 'flags', 'pages']
    nothing = bytes.fromhex('1a3a5a7adafa808289c2e204446414345474d4f40c1c3c5c7cdcfc')

    def __init__(self):
        self.program = tempfile.mkdtemp() + '/case'
        self.memory = bytes(byte_at(at) if any(at in window for window in self.windows) else 0 for at in range(0xe000))

    @staticmethod
    def assemble(words, at, known):
        """numbers are bytes, a word in a tuple is an address, one in a list the distance to it, and one alone stands for its place."""
        marks, end = dict(known), at
        for word in words:
            if isinstance(word, str):
                marks[word] = end
            else:
                end += 2 if isinstance(word, tuple) else 1
        code = bytearray()
        for word in words:
            if isinstance(word, tuple):
                code += marks.get(word[0], word[0]).to_bytes(2, 'little')
            elif isinstance(word, list):
                code.append(marks[word[0]] - at - len(code) - 1 & 255)
            elif not isinstance(word, str):
                code.append(word)
        return code, marks

    def documented(self, code, values):
        """the simulator only knows the instructions that the maker describes. most of the others do the work of two of them at the same place."""
        kind, mode, operand = code[0] >> 5, code[0] >> 2 & 7, int.from_bytes(code[1:3], 'little')
        same = lambda after, changes: (after, changes)
        if code[0] in self.nothing:
            return b'\xea', values, same
        if code[0] == 0xeb:
            return b'\xe9' + code[1:], values, same
        if code[0] in (0x0b, 0x2b):
            return b'\x29' + code[1:], values, lambda after, changes: ({**after, 'C': after['N']}, changes)
        if code[0] == 0x4b:
            return b'\x29' + code[1:] + b'\x4a', values, same
        if code[0] == 0xcb:
            both = values['a'] & values['x']
            return b'\xc9' + code[1:], {**values, 'a': both}, lambda after, changes: ({**after, 'a': values['a'], 'x': both - operand & 255}, changes)
        # both depend on a constant of the chip, the one that plugins.6502.magic has.
        if code[0] in (0x8b, 0xab):
            return bytes([0xa9, values['a'] | 0xee, 0x29, code[1]]) + (bytes([0x29, values['x']]) if code[0] == 0x8b else b''), values, (
                same if code[0] == 0x8b else lambda after, changes: ({**after, 'x': after['a']}, changes))
        # the last address of the first page: the simulator takes the second byte of a pointer there from the next page.
        if code[0] & 0x1f == 0x11 and operand == 255:
            return bytes([code[0] + 8, self.memory[255], self.memory[0]]), values, same
        # the simulator has no rol with x.
        if code[0] == 0x3e:
            return b'\x2e' + (operand + values['x'] & 0xffff).to_bytes(2, 'little'), values, same
        if code[0] & 3 != 3 or mode == 2 or mode == 6 and kind in (4, 5) or mode == 7 and kind == 4:
            return code, values, same
        index = 'y' if kind in (4, 5) and mode > 4 else 'x'
        pointer = operand + values['x'] if mode == 0 else operand
        word = self.memory[pointer & 255] | self.memory[pointer + 1 & 255] << 8
        place = {0: word, 1: operand, 3: operand, 4: word + values['y'], 5: operand + values[index] & 255, 6: operand + values['y'], 7: operand + values[index]}[mode] & 0xffff
        if kind == 4:
            both = values['a'] & values['x']
            return b'\x8d' + place.to_bytes(2, 'little'), {**values, 'a': both}, lambda after, changes: ({**after, 'a': values['a']}, changes)
        return b''.join(bytes([first | kind << 5]) + place.to_bytes(2, 'little') for first in ((0x0d, 0x0e) if kind == 5 else (0x0e, 0x0d))), values, same

    def landings(self, code, values):
        """where the instruction can go on."""
        word = lambda low, high: sum((self.memory[at] if at < len(self.memory) else 0) << shift for at, shift in ((low, 0), (high & 0xffff, 8)))
        stack = lambda n: 0x100 | values['sp'] + n & 255
        operand = int.from_bytes(code[1:3], 'little')
        found = {0x1000 + len(code)}
        if code[0] & 0x1f == 0x10:
            found.add(0x1002 + (code[1] ^ 128) - 128)
        elif code[0] in (0x4c, 0x20):
            found.add(operand)
        elif code[0] == 0x6c:
            # the first processors read the second byte from the same page.
            found |= {word(operand, operand & 0xff00 | operand + 1 & 255), word(operand, operand + 1)}
        elif code[0] == 0x60:
            found.add(word(stack(1), stack(2)) + 1 & 0xffff)
        elif code[0] == 0x40:
            found.add(word(stack(2), stack(3)))
        elif code[0] == 0:
            found.add(0)
        return sorted(found)

    def once(self, code, values, landings, at, unused):
        flags = unused | sum(values[name] << place for name, place in self.places.items())
        # what is behind the windows is another number in each run. the vector of brk leads to 0.
        words = [0xa9, unused, 0xa2, 0, 'rest', 0x9d, (0xff00,), 0xe8, 0xd0, ['rest'], 0x8e, (0xfffe,), 0x8e, (0xffff,),
                 0xa2, values['sp'] - 1 & 255, 0x9a, 0xa2, values['x'], 0xa0, values['y'], 0xa9, values['a'], 0x28, 0x4c, (0x1000,)]
        for n in range(len(landings)):
            leave = lambda nz: [0xa2, nz, 0xa0, n, 0x4c, ('out',)]
            words += [f'at{n}', 0x8d, ('a',), 0x8e, ('x',), 0x8c, ('y',), 0x30, [f'n{n}'], 0xf0, [f'z{n}'], *leave(0), f'z{n}', *leave(2), f'n{n}', 0xf0, [f'nz{n}'], *leave(128), f'nz{n}', *leave(130)]
        # the other flags are those that a push shows. the byte under it is put back.
        words += ['out', 0x8e, ('nz',), 0x8c, ('landing',), 0xba, 0x8e, ('sp',), 0xbd, (0x100,), 0x8d, ('under',), 0x08, 0x68, 0x8d, ('flags',), 0xad, ('under',), 0x9d, (0x100,),
                  0xa2, 0, 'copy', 0xb5, 0, 0x9d, ('page0',), 0xbd, (0x100,), 0x9d, ('page1',), 0xe8, 0xd0, ['copy']]
        for place, count in (('a', 0x208), (0x200, 0xde00)):
            # write(1, place, count): the simulator does it for a call of 0xfff7 and finds the first two through the pointer at 0xfe.
            words += [0xa9, [f'low{count}'], 0x85, 0xfe, 0xa9, [f'high{count}'], 0x85, 0xff, 0xa9, count & 255, 0xa2, count >> 8, 0x20, (0xfff7,)]
        words += [0xa9, 0, 0x4c, (0xfff9,)]
        slots = {name: at + 0x4f8 + n for n, name in enumerate(self.slots)} | {'page0': at + 0x500, 'page1': at + 0x600}
        for n, count in enumerate((0x208, 0xde00)):
            words[words.index([f'low{count}'])] = n * 4
            words[words.index([f'high{count}'])] = at + 0x700 >> 8
        block, marks = self.assemble(words, at, slots)
        image = bytearray(self.memory).ljust(0xff00, bytes([unused]))
        image[at:at + len(block)] = block
        image[at + 0x700:at + 0x708] = b''.join(word.to_bytes(2, 'little') for word in (slots['a'], 1, 0x200, 1))
        image[0x1000:0x1000 + len(code)] = code
        image[0x100 | values['sp']] = flags
        for n, place in enumerate(landings):
            image[place:place + 3] = b'\x4c' + marks[f'at{n}'].to_bytes(2, 'little')
        with open(self.program, 'wb') as file:
            file.write(b'sim65' + bytes([2, 0, 0xfe, 0, 0]) + at.to_bytes(2, 'little') + image)
        said = subprocess.run(['sim65', '-x', '100000', self.program], stdin=subprocess.DEVNULL, capture_output=True).stdout
        if len(said) != 0xe008:
            return None
        a, x, y, nz, landing, sp, _, status = said[:8]
        status = status & 0x7d | nz
        after = said[8:]
        changes = {place: after[place] for window in self.windows for place in window if after[place] != image[place]} if after[:0x1000] != image[:0x1000] or after[0x2000:] != image[0x2000:0xe000] else {}
        return dict(pc=landings[landing], sp=sp, a=a, x=x, y=y, **{name: status >> place & 1 for name, place in self.places.items()}), changes, image

    def run(self, code, steps, rows):
        original = bytes.fromhex(code)
        for row in rows:
            code, values, settle = self.documented(original, {**row, 'sp': row['sp'] & 255})
            # a program ends behind its last instruction.
            landings = self.landings(code, values) if steps == '1' else [0x1000 + len(code)]
            near = [b - a for a, b in zip([*landings, 0xf000], landings[1:])]
            if min(near, default=3) < 3 or landings[-1] > 0xdffd or any(0x0ffd < at < 0x1000 + len(code) for at in landings):
                yield 'memory', {}, {}
                continue
            first, second = (self.once(code, values, landings, *where) for where in ((0x1100, 0x30), (0xe000, 0)))
            if not first or not second or first[0] != second[0]:
                yield 'memory', {}, {}
                continue
            # the simulator has wrong flags after a decimal difference, they are those of the plain one, and wrong numbers below zero. without digits it has no result.
            if values['D'] and original[0] & 0xe1 == 0xe1:
                plain = self.once(code, {**values, 'D': 0}, landings, 0xe000, 0)[0]
                other = values['a'] - plain['a'] - 1 + values['C'] & 255
                if re.search('[a-f]', f"{values['a']:x} {other:x}"):
                    yield 'open', {}, {}
                    continue
                first[0].update({name: plain[name] for name in 'CZVN'})
                digits = lambda number: (number >> 4) * 10 + (number & 15)
                first[0]['a'] = int(str((digits(values['a']) - digits(other) - 1 + values['C']) % 100), 16)
            # a byte that both runs have as they put it there was not written.
            changes = {place: (first[1] if place in first[1] else second[1])[place] for place in first[1].keys() | second[1].keys()}
            after, changes = settle(first[0], {place: byte for place, byte in changes.items() if byte != self.memory[place]})
            yield 'ok', after if code == original else {**after, 'pc': 0x1000 + len(original)}, changes


def simulator(target):
    print(' '.join(target.names), flush=True)
    while line := sys.stdin.readline():
        count, code, steps = line.split()
        rows = [dict(zip(target.names, (int(word, 16) for word in sys.stdin.readline().split()))) for _ in range(int(count))]
        for status, after, changes in target.run(code, steps, rows):
            print(status, *(f'{after.get(name, 0):x}' for name in target.names), '|', *(f'{at:x}:{byte:02x}' for at, byte in changes.items()))
        sys.stdout.flush()


def main():
    if sys.argv[1] in ('msp430', '6502'):
        return simulator(Msp430() if sys.argv[1] == 'msp430' else Mos6502())
    target = TARGETS[sys.argv[1]]()
    cpu = uc.Uc(target.kind, target.mode)
    target.prepare(cpu)
    # every address is its own place, whatever the processor would look up. the model of the processor has to be chosen before.
    cpu.ctl_tlb_mode(uc.UC_TLB_VIRTUAL)
    cpu.mem_map(CODE, 0x1000)
    getattr(target, 'place', lambda _: None)(cpu)
    lacks = getattr(target, 'lacks', lambda _: False)
    settle = getattr(target, 'settle', lambda *_: None)
    fresh = {}
    for start, size in target.windows:
        cpu.mem_map(start, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        fresh[start] = bytes(byte_at(start + at) for at in range(size))
        cpu.mem_write(start, fresh[start])
    trapped = []
    cpu.hook_add(uc.UC_HOOK_INTR, lambda _cpu, number, _data: (trapped.append(number), _cpu.emu_stop()))
    # the instruction itself is no memory of the comparison, and a write would change it for the next cases.
    near = []
    cpu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, lambda *_: near.append(1), begin=CODE, end=CODE + 0x7ff)
    # an instruction that raises an exception leaves the processor in it.
    clean = cpu.context_save()
    print(' '.join(target.names), flush=True)
    while line := sys.stdin.readline():
        count, code, steps = line.split()
        code = bytes.fromhex(code)
        stopped = hasattr(target, 'block')
        block = target.block(code, int(steps)) if stopped else getattr(target, 'word', lambda same: same)(code).ljust(0x800, b'\0')
        cpu.mem_write(CODE, block)
        # the translation of the last instruction.
        cpu.ctl_remove_cache(CODE, CODE + 64)
        answers = []
        for _ in range(int(count)):
            values = dict(zip(target.names, (int(word, 16) for word in sys.stdin.readline().split())))
            trapped.clear()
            near.clear()
            status = 'invalid' if lacks(code) else 'ok'
            target.put(cpu, values)
            try:
                if stopped and target.turns(code):
                    status = 'memory'
                else:
                    cpu.emu_start(target.start(), 0xfffffff0, count=0 if stopped else int(steps))
            except uc.UcError as error:
                # the instruction is done, nothing is at the place it goes to.
                left = error.errno in (uc.UC_ERR_FETCH_UNMAPPED, uc.UC_ERR_FETCH_PROT) and cpu.reg_read(target.rows['pc']) != CODE
                status = 'ok' if left else 'invalid' if error.errno == uc.UC_ERR_INSN_INVALID else 'trap' if error.errno == uc.UC_ERR_EXCEPTION else 'memory'
            if trapped and status == 'ok' and not (stopped and cpu.reg_read(target.rows['pc']) not in (CODE, CODE + 4 * int(steps) - 4)):
                status = f'trap{trapped[0]}'
            if near:
                status = 'memory'
                cpu.mem_write(CODE, block)
            if status == 'ok':
                settle(cpu, code, values)
            after = target.get(cpu) if status == 'ok' else {}
            if status != 'ok' or stopped:
                cpu.context_restore(clean)
            changes = []
            for start, before in fresh.items():
                now = bytes(cpu.mem_read(start, len(before)))
                if now == before:
                    continue
                changes += [f'{start + at:x}:{now[at]:02x}' for row in range(0, len(before), 256) if now[row:row + 256] != before[row:row + 256] for at in range(row, row + 256) if now[at] != before[at]]
                cpu.mem_write(start, before)
            answers.append(f"{status} {' '.join(f'{after.get(name, 0):x}' for name in target.names)} | {' '.join(changes)}\n")
        sys.stdout.write(''.join(answers))
        sys.stdout.flush()


main()
