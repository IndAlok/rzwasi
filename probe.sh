cd $(mktemp -d); python3 -c "
import sys; sys.path.insert(0, '$OLDPWD'); import debug_files; open('point.c','w').write(debug_files.SOURCE)"
F="-O0 -fno-ident -fno-asynchronous-unwind-tables -fcf-protection=none -mabi=ms -ffreestanding -fno-pie"
echo FLAGS= $(sed -n 's/^FLAGS = //p' $OLDPWD/debug_files.py); gcc --version | head -1; objcopy --version | head -1
for more in "" "-fno-stack-protector -fno-stack-clash-protection" "-fpie" "-mcmodel=large" "-static"; do cc $F $more -c point.c -o point.o; for strip in "" "-N point.c" "-w -N .*" "-R .note.GNU-stack -N point.c" "--strip-unneeded"; do echo "[$more] [$strip] $(objcopy $strip -O pe-x86-64 point.o point.obj 2>&1 | head -1)"; done; done
cc $F -c point.c -o point.o; objdump -t -r point.o; ls -l point.o
