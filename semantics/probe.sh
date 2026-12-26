raw() { echo "== $1"; printf "$2" | timeout 20 stdbuf -oL ucsim_mos6502 -t 6510 2>&1 | cut -c1-160 | head -${3:-60} | cat -A | tail -${4:-60}; }
raw markers 'echo one\npc 0x1000\necho two\nstep\nquit\n'
raw memory 'fill rom 0 0xffff 0\nset memory rom 0xf000 0xa2 0x7f 0x9a 0xa2 0x03 0xa0 0x04 0xa9 0xaa 0x28\nset memory rom 0x180 0xb1\nset memory rom 0x1000 0x9d 0x45 0x23\npc 0xf000\nstep 6\ninfo registers\npc 0x1000\nstep\ninfo registers\nstate\necho last\ndump rom 0x2300 0x23ff\necho more\nquit\n' 140 140
raw types 'help dump\nhelp step\nhelp set memory\nhelp echo\nquit\n'
raw slo 'fill rom 0 0xffff 0\nset memory rom 0x1000 0x07 0x10\nset memory rom 0x10 0x81\npc 0x1000\nstep\ninfo registers\nset memory rom 0x1000 0x02\npc 0x1000\nstep\nstate\nquit\n' 60 60
exit 0
