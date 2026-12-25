R=$PWD; cd $(mktemp -d); python3 -c "
import sys; sys.path.insert(0, '$R'); import debug_files; open('point.c','w').write(debug_files.SOURCE)"
F="-O0 -fno-ident -fno-asynchronous-unwind-tables -fcf-protection=none -mabi=ms -ffreestanding -fno-pie"
cc $F -c point.c -o point.o
echo direct; ld -mi386pep --no-insert-timestamp --build-id -e main point.o -o direct.exe; nm direct.exe | grep -w "area\|main\|origin"; objdump -h direct.exe; objdump -d direct.exe | tail -14
for O in "-mpe-x86-64" ; do as --help | grep -i "pe-\|target" ; done
for order in "-fno-toplevel-reorder" "-fno-toplevel-reorder -fpie -mcmodel=small"; do cc $F $order -c point.c -o o.o; for s in "" "-N point.c"; do echo "[$order] [$s] $(objcopy $s -O pe-x86-64 o.o o.obj 2>&1|head -1)"; done; objdump -t o.obj; done
sed 's/^int area/static int area/' point.c > s.c; cc $F -c s.c -o s.o; echo "static area: $(objcopy -O pe-x86-64 s.o s.obj 2>&1|head -1)"; objdump -t s.obj
printf 'int inc(int x){return x+1;} int main(void){return inc(2);}' > t.c;  cc $F -c t.c -o t.o; echo "inc: $(objcopy -O pe-x86-64 t.o t.obj 2>&1|head -1)"; objdump -t t.obj
ls /usr/bin/*mingw* /usr/bin/clang* /usr/bin/lld* /usr/bin/llvm-objcopy* 2>/dev/null | head
