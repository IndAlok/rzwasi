cd "$(mktemp -d)" || exit 1
raw() { echo "== $1"; shift; timeout 12 "$@" 2>&1 | cut -c1-140 | head -${LINES_MAX:-70} | cat -A; echo "ends with ${PIPESTATUS[0]}"; }
printf 'fill rom 0 0xffff 0\nset memory rom 0xf000 0xa2 0x7f 0x9a 0xa2 0x03\nset memory rom 0x1000 0x9d 0x45 0x23\npc 0xf000\nstep\nstep\npc 0x1000\nstep\ninfo registers\nstate\ndump rom 0x2340 0x235f\n' > six
grep -v '^step' six | sed '$a step' > sixone
export -f raw
raw pipe-open bash -c '(cat six; sleep 4; echo quit) | ucsim_mos6502 -b -t 6510'
raw pipe-slow bash -c '(while read -r l; do echo "$l"; sleep 0.2; done < six; sleep 1; echo quit) | ucsim_mos6502 -b -t 6510'
raw null-prompt bash -c '(while read -r l; do echo "$l"; sleep 0.2; done < six; sleep 1; echo quit) | ucsim_mos6502 -q -P -c - -t 6510'
raw script-tty script -qec 'ucsim_mos6502 -b -t 6510 -C six' /dev/null
raw go-file bash -c 'printf "fill rom 0 0xffff 0\nset memory rom 0x1000 0xa2 0x7f 0x9d 0x45 0x23\nbreak 0x1005\npc 0x1000\nrun\ninfo registers\ndump rom 0x23c0 0x23cf\nquit\n" > go; ucsim_mos6502 -b -t 6510 -C go'
raw next-file bash -c 'printf "fill rom 0 0xffff 0\nset memory rom 0x1000 0xa2 0x7f 0x9d 0x45 0x23\npc 0x1000\nnext\ninfo registers\nquit\n" > nx; ucsim_mos6502 -b -t 6510 -C nx'
raw step-instr bash -c 'printf "help step\nhelp run\nhelp next\nhelp emulation\nhelp\nquit\n" > hp; LINES_MAX=200; ucsim_mos6502 -b -t 6510 -C hp'
dpkg -l | grep -c . ; apt-cache policy sim65 cc65 python3-py65 simavr gpsim qemu-user | grep -B1 -A2 -i 'candidate\|^[a-z]' | head -40
python3 - <<'PY'
import unicorn as uc
from unicorn import mips_const as m
words = {'aluipc': 0xeeff481c, 'auipc': 0xeefe379c, 'lapc': 0xec05cc3f, 'lwpc': 0xee6f18b4 & ~0x7ffff | 8, 'lbe': 0x7c79012c, 'lhe': 0x7cd665ad, 'swe': 0x7de0781f, 'prefe': 0x7dd4fd23, 'pref': 0x7c3983b5, 'lsa': 0x0040d805, 'lwle': 0x7c790119, 'sce': 0x7c79011e, 'lle': 0x7c79012e, 'mul.w': 0x7000001e}
models = {n: getattr(m, n) for n in dir(m) if n.startswith('UC_CPU_MIPS') and not n.endswith('ENDING')}
for name, model in models.items():
    for wide in (False, True):
        if ('MIPS64' in name) != wide: continue
        row = []
        for word, code in words.items():
            try:
                cpu = uc.Uc(uc.UC_ARCH_MIPS, (uc.UC_MODE_MIPS64 if wide else uc.UC_MODE_MIPS32) | uc.UC_MODE_BIG_ENDIAN)
                cpu.ctl_set_cpu_model(model)
                cpu.ctl_tlb_mode(uc.UC_TLB_VIRTUAL)
                cpu.mem_map(0, 0x40000)
                cpu.mem_write(0x10000, code.to_bytes(4, 'big'))
                for n in range(1, 32): cpu.reg_write(getattr(m, f'UC_MIPS_REG_{n}'), 0x20000 + 16 * n)
                traps = []
                cpu.hook_add(uc.UC_HOOK_INTR, lambda c, n, d: (traps.append(n), c.emu_stop()))
                cpu.emu_start(0x10000, 0xfffffff0, count=1)
                row.append(f'{word}:{"trap%d" % traps[0] if traps else "ok"}')
            except uc.UcError as error:
                row.append(f'{word}:{error.errno}')
        print(name, *row)
PY
exit 0
