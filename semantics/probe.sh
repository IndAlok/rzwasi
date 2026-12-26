row() { n=$1; shift; echo "== $*"; printf "1 $2 1\n$3\n" | SHOW=$n timeout 30 python3 semantics/reference.py $1 2>&1 | cut -c1-300 | tail -${n:-1}; }
# sta 2345,x with registers, slo zp, adc decimal
row 60 6502 9d4523 '1000 80 aa 3 4 1 0 0 0 1 0'
row '' 6502 0710 '1000 80 aa 3 4 1 0 0 0 1 0'
row '' 6502 6945 '1000 80 58 3 4 1 0 0 1 1 0'
row '' 6502 00 '1000 80 58 3 4 1 0 0 1 1 0'
for t in 'mips-32-be 00851021 00851023' 'mips-32r6-be 00851021 00851023' 'mips-64-be 0085102d 00851025' 'mips-64r6-be 0085102d 00851025' 'aarch64 2000028b 200002cb' 'arm 020081e0 020041e0' 'thumb 8818 881a'; do set -- $t
for c in $2 $3; do n=$(echo | timeout 20 python3 semantics/reference.py $1 2>/dev/null | head -1 | wc -w); row '' $1 $c "$(seq $n | tr '\n' ' ')"; done; done
exit 0
