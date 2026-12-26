# runs single instructions on the emulator of qemu through unicorn, those of the msp430 on mspdebug, those of the 6502 on ucsim.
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
    windows = [ZERO, LOW]
    names = [f'r{n}' for n in range(13)] + ['sp', 'lr', 'pc'] + [f'd{n}' for n in range(32)] + ['nf', 'zf', 'cf', 'vf', 'qf', 'gef', 'fpscr']
    flags = {'nf': 31, 'zf': 30, 'cf': 29, 'vf': 28, 'qf': 27}

    def __init__(self, thumb=False):
        self.thumb = thumb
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
        cpu.mem_write(CODE + 0x800, b''.join(word.to_bytes(4, self.order) for word in [0x44c1f800, 0, 0x4441f800, 0]))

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
    'arm': lambda: Arm(), 'thumb': lambda: Arm(True), 'aarch64': lambda: Arm64(),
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

    def run(self, code, _steps, rows):
        lines = []
        for at, values in enumerate(rows):
            lines += [f'load_raw {self.folder}/fresh 0', 'mw 0x1000 ' + ' '.join(code[n:n + 2] for n in range(0, len(code), 2))]
            lines += [f'set {name if name[0] == "r" else self.names.index(name)} 0x{value:x}' for name, value in values.items()]
            lines += ['step', 'regs', f'save_raw 0 0x10000 {self.folder}/after{at}']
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
    """the simulator of ucsim. a few instructions set the registers, as its command line has no word for that."""
    names = ['pc', 'sp', 'a', 'x', 'y'] + list('CZIDVN')
    places = dict(zip('CZIDVN', (0, 1, 2, 3, 6, 7)))
    windows = [range(0x1000), range(0x2000, 0xe000)]

    def __init__(self):
        self.memory = bytearray(byte_at(at) if any(at in window for window in self.windows) else 0 for at in range(0x10000))
        # the 6510 has the instructions that the manual does not name.
        self.child = subprocess.Popen(['stdbuf', '-oL', 'ucsim_mos6502', '-t', '6510'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.send(['fill rom 0 0xffff 0'] + [self.poke(at, self.memory[at:at + 32]) for window in self.windows for at in window[::32]])

    def send(self, lines):
        self.child.stdin.write('\n'.join(lines) + '\n')
        self.child.stdin.flush()

    @staticmethod
    def poke(at, data):
        return f'set memory rom 0x{at:x} ' + ' '.join(f'0x{byte:02x}' for byte in data)

    def until(self, word):
        said = ''
        while not re.search(r'^\W*' + word + r'\s*$', said, re.M):
            line = self.child.stdout.readline()
            if not line:
                raise SystemExit('ucsim ended: ' + said)
            said += line
        return said

    def run(self, code, _steps, rows):
        data = bytes.fromhex(code).ljust(8, b'\0')
        for at, values in enumerate(rows):
            top = 0x100 | values['sp'] & 255
            flags = 0x30 | sum(values[name] << place for name, place in self.places.items())
            ready = bytes([0xa2, values['sp'] - 1 & 255, 0x9a, 0xa2, values['x'], 0xa0, values['y'], 0xa9, values['a'], 0x28])
            word = lambda place: self.memory[place & 255] | self.memory[place + 1 & 255] << 8
            # everything that an instruction with these bytes can reach.
            pages = {0, 1, *(page + more & 255 for page in (data[2], word(data[1]) >> 8, word(data[1] + values['x']) >> 8) for more in (0, 1))}
            self.send([self.poke(0xf000, ready), self.poke(top, [flags]), 'pc 0xf000', 'step 6', self.poke(top, [self.memory[top]]), self.poke(0xf000, bytes(len(ready))),
                       self.poke(0x1000, data), 'pc 0x1000', f'echo ready{at}', 'step', 'info registers', 'state'] + [f'dump rom 0x{page:x}00 0x{page:x}ff' for page in sorted(pages)] + [f'echo last{at}'])
            before = self.until(f'ready{at}')
            said = self.until(f'last{at}')
            if os.environ.get('SHOW'):
                sys.stderr.write(before + said)
            flags = int(re.findall(r'P= ([01]{8})', said)[-1], 2)
            found = {name: flags >> place & 1 for name, place in self.places.items()}
            found.update({name: int(re.findall(name.upper() + r'= \$([0-9a-f]+)', said)[-1], 16) for name in 'axy'})
            found.update(sp=int(re.findall(r'S= 0x01([0-9a-f]+)', said)[-1], 16), pc=int(re.findall(r'PC= 0x([0-9a-f]+)', said)[-1], 16))
            changes = {}
            for row in re.finditer(r'^\W*0x([0-9a-f]+)\s+((?:[0-9a-f]{2} )+)', said[said.index('Simulation:'):], re.M):
                for more, byte in enumerate(bytes.fromhex(row[2])):
                    place = int(row[1], 16) + more
                    if byte != self.memory[place] and any(place in window for window in self.windows):
                        changes[place] = byte
            self.send([self.poke(place, [self.memory[place]]) for place in changes])
            yield 'invalid' if re.search(r'invalid|unknown', said, re.I) else 'ok', found, changes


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
        block = getattr(target, 'word', lambda same: same)(code).ljust(0x800, b'\0')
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
                cpu.emu_start(target.start(), 0xfffffff0, count=int(steps))
            except uc.UcError as error:
                # the instruction is done, nothing is at the place it goes to.
                left = error.errno in (uc.UC_ERR_FETCH_UNMAPPED, uc.UC_ERR_FETCH_PROT) and cpu.reg_read(target.rows['pc']) != CODE
                status = 'ok' if left else 'invalid' if error.errno == uc.UC_ERR_INSN_INVALID else 'trap' if error.errno == uc.UC_ERR_EXCEPTION else 'memory'
            if trapped and status == 'ok':
                status = f'trap{trapped[0]}'
            if near:
                status = 'memory'
                cpu.mem_write(CODE, block)
            if status == 'ok':
                settle(cpu, code, values)
            after = target.get(cpu) if status == 'ok' else {}
            if status != 'ok':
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
