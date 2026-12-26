apt-cache policy python3-unicorn python3-py65 py65 cc65 sdcc-ucsim mspdebug simavr gpsim qemu-user vice xa65 2>/dev/null | grep -v 'http\|100 /var\|\*\*\*' 
python3 -c "
import unicorn; from unicorn import mips_const as m, ppc_const as p, arm_const as a, arm64_const as b; print(unicorn.__version__); print([n for n in dir(m) if 'FC' in n or 'CP0' in n]); print([n for n in dir(p) if 'CR' in n or 'XER' in n or 'VR' in n or 'MSR' in n or 'CPU' in n]); print([n for n in dir(a)+dir(b) if 'FP' in n or 'PSR' in n or 'NZCV' in n or 'MAX' in n])"
printf 'mw 0x1000 1f 83\nset 0 0x1000\nset 15 0xa\nset 2 0\nstep\nregs\nsave_raw 0 0x20 /tmp/x\nlast1\nhelp\nhelp set\nhelp step\n' | stdbuf -oL mspdebug -q sim 2>&1 | head -90
dpkg -L sdcc-ucsim | grep bin/ | tr '\n' ' '; echo
u=$(ls /usr/bin/*6502* /usr/bin/*mos* 2>/dev/null | head -1); echo "ucsim: $u"
[ -n "$u" ] && printf 'help\nset memory rom 0x1000 0xe8\npc 0x1000\nset register X 5\ninfo registers\nstep\ninfo registers\nstate\nq\n' | timeout 10 $u -t 6502 2>&1 | head -150
dpkg -L cc65 | grep 'bin/\|sim6502' | tr '\n' ' '; sim65 --help 2>&1 | head -20
exit 0
