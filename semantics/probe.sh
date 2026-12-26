apt-cache policy python3-unicorn python3-py65 py65 cc65 sdcc-ucsim mspdebug simavr gpsim qemu-user vice xa65 2>/dev/null | grep -v 'http\|100 /var\|\*\*\*'
python3 -c "
import unicorn; from unicorn import mips_const as m, ppc_const as p, arm_const as a, arm64_const as b; print(unicorn.__version__); print([n for n in dir(unicorn.Uc) if n.startswith('ctl')]); print([n for n in dir(m) if 'FC' in n or 'CP0' in n]); print([n for n in dir(p) if 'CR' in n or 'XER' in n or 'VR' in n or 'MSR' in n or 'CPU' in n]); print([n for n in dir(a)+dir(b) if 'FP' in n or 'PSR' in n or 'NZCV' in n or 'MAX' in n])"
(echo "1 1f830000000000000000000000000000 1"; echo "1000 2100 0 $(for i in 4 5 6 7 8 9 10 11 12 13 14 15; do printf 'a '; done)") | SHOW=1 timeout 20 python3 semantics/reference.py msp430 2>&1 | tail -60
printf 'help set\nhelp step\n' | mspdebug -q sim 2>&1 | head -30
dpkg -L sdcc-ucsim | grep bin/ | tr '\n' ' '; echo
for u in $(ls /usr/bin/*6502* /usr/bin/*mos* 2>/dev/null | head -3); do echo "ucsim: $u"
printf 'help\nset memory rom 0x1000 0xe8\npc 0x1000\nset register X 5\ninfo registers\nstep\ninfo registers\nstate\nq\n' | timeout 10 $u -t 6502 2>&1 | head -120; done
dpkg -L cc65 | grep 'bin/\|sim6502' | tr '\n' ' '; sim65 --help 2>&1 | head -20
# two instructions for each: the answers have to differ.
for t in 'mips-64-be 0085102d 00851025' 'ppc-32-be 7c642a14 7c642850' 'ppc-64-be 7c642a14 7c642850' 'ppc-64-le 142a647c 5028647c' 'aarch64 2000028b 200002cb' 'arm 020081e0 020041e0' 'thumb 8818 881a'; do set -- $t; echo "== $1"
for c in $2 $3; do n=$(echo | timeout 20 python3 semantics/reference.py $1 2>/dev/null | head -1 | wc -w); printf '1 %s 1\n%s\n' $c "$(seq $n | tr '\n' ' ')" | timeout 20 python3 semantics/reference.py $1 2>&1 | tail -1 | cut -c1-400; done; done
exit 0
