cd "$(mktemp -d)" || exit 1
raw() { echo "== $1"; shift; timeout 20 "$@" 2>&1 < /dev/null | cut -c1-160 | head -120 | cat -A; echo "ends with ${PIPESTATUS[0]}"; }
# 6502: commands of a file
printf 'fill rom 0 0xffff 0\nset memory rom 0xf000 0xa2 0x7f 0x9a 0xa2 0x03 0xa0 0x04 0xa9 0xaa 0x28\nset memory rom 0x180 0xb1\nset memory rom 0x1000 0x9d 0x45 0x23\npc 0xf000\nstep 6\necho ready0\npc 0x1000\nstep\ninfo registers\nstate\ndump rom 0x2340 0x235f\necho last0\nset memory rom 0x1000 0x02\npc 0x1000\nstep\nstate\necho last1\nset memory rom 0x1000 0x07 0x10\nset memory rom 0x10 0x81\npc 0x1000\nstep\ndump rom 0x10 0x17\nquit\n' > six
raw six-file ucsim_mos6502 -t 6510 -C six
raw six-black ucsim_mos6502 -b -t 6510 -C six
ucsim_mos6502 -h 2>&1 | head -60
# msp430: commands of a file. add #1, r5 and dec r15 and push r5
head -c 65536 /dev/zero | tr '\0' '\021' > fresh
printf 'load_raw fresh 0\nmw 0x1000 15 53 1f 83 05 12\nmd 0x1000 16\nset 0 0x1000\nset 1 0x3000\nset 2 0\nset 5 0xffff\nset 15 0xa\nregs\nstep\nregs\nstep\nstep\nregs\nmd 0x2ff0 32\nsave_raw 0 0x10000 after\nmd 0xfff0 16\n' > four
raw four-read mspdebug -q sim "read four"
raw four-pipe bash -c 'cat four | mspdebug -q sim'
cmp -l fresh after | head -20
raw help mspdebug -q sim "help step" "help set" "help load_raw" "help mw" "help save_raw" "help simio"
raw invalid mspdebug -q sim "mw 0x1000 00 00" "set 0 0x1000" "step" "regs"
exit 0
