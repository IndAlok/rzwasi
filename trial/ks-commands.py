arch={'x86':'x86','arm':'arm','mips':'mips','ppc':'ppc','sparc':'sparc','sysz':'sysz','hexagon':'hexagon'}
for line in open('ks-lines.txt'):
    p,b,a,t=line.rstrip('\n').split(' ',3)
    n=p.split('.')[0]
    print(f'e asm.arch={arch[n]}'); print(f'e asm.bits={b}'); print(f'e asm.assembler={p}'); print(f"pa '{t}' @ {a}")
for n in ('x86','arm','mips','ppc','sparc','sysz','hexagon'): print(f'La~{n}.ks')
