"""many.py <count> : an assembler file with that many small functions, each calls the next"""
import sys
n = int(sys.argv[1]); print('.text')
for i in range(n): print(f'.globl f{i}\n.type f{i},@function\nf{i}: push %rbp\nmov %rsp,%rbp\nsub $16,%rsp\nmov %edi,-4(%rbp)\ncmp ${i},%edi\njg 1f\ncall f{i + 1 if (i + 1) % 100 and i + 1 < n else i}\n1: leave\nret\n.size f{i},.-f{i}')
print('.globl _start\n_start: call f0\nret')
