"""make twenty files like the ones that somebody brings to compare.py. none has a name or an answer that this folder knows."""
from pathlib import Path
from random import Random
from subprocess import run
import sys
import zipfile

SOURCE = '''#include <stdio.h>
#include <stdlib.h>
struct pair { int left; long right; char name[8]; };
static long add(const struct pair *p) { return p->left + p->right; }
int main(int count, char **words) {
    struct pair *p = calloc(1, sizeof *p);
    p->left = count;
    for (int i = 0; i < count; i++) p->right += words[i][0] == '-' ? 1 : 2;
    printf("%s has %ld\\n", words[0], add(p));
    free(p);
    return 0;
}
'''
WORDS = r'''#include <stdio.h>
/* a text of a mainframe: Größe\Länge über "alles" */
const unsigned char record[] = {199, 153, 204, 89, 133, 224, 211, 67, 149, 135, 133, 64, 220, 130, 133, 153, 64, 127, 129, 147, 147, 133, 162, 127, 4, 4};
int main(int count, char **words) {
    puts("Привет, мир");
    puts("a: этот текст настолько длинный, что его пояснение в листинге кончается внутри одного знака, а не между двумя");
    puts("die Größe über alles, größer geht es für zwölf müde Bären nicht, sagte der König zu den Bürgern, öffnete die Tür und gähnte überaus höflich.");
    return printf("%s ünd %d\n", words[0], count);
}
'''


def generate(fixtures, output):
    output.mkdir(parents=True)
    source = output / 'own.c'
    source.write_text(SOURCE)
    build = lambda *args: run([*map(str, args)], check=True, cwd=output)
    build('gcc', '-g', '-O1', '-o', 'own program', 'own.c')
    build('gcc', '-O2', '-s', '-o', 'own-stripped', 'own.c')
    build('gcc', '-O1', '-no-pie', '-o', 'own-fixed', 'own.c')
    build('gcc', '-g', '-O1', '-fPIC', '-shared', '-o', 'libown.so.1', 'own.c')
    build('gcc', '-g', '-c', '-o', 'own.o', 'own.c')
    build('ar', 'rcs', 'libown.a', 'own.o')
    for name, sample in {'setup.exe': 'imports.exe', 'setup-arm64.exe': 'arm64.exe', 'setup32.exe': 'pe32.exe', 'app.dylib': 'linked.macho'}.items():
        (output / name).write_bytes((fixtures / sample).read_bytes())
    (output / 'words.c').write_text(WORDS)
    build('gcc', '-O1', '-no-pie', '-o', 'own-words', 'words.c')
    (output / 'words.c').unlink()
    whole = lambda name: (output / name).read_bytes()
    (output / 'cut-elf').write_bytes(whole('own program')[:5000])
    (output / 'cut-header').write_bytes(whole('own program')[:40])
    (output / 'cut.exe').write_bytes(whole('setup.exe')[:700])
    (output / 'empty').write_bytes(b'')
    (output / 'firmware.bin').write_bytes(Random(7).randbytes(20000))
    (output / 'notes.txt').write_text('a line of text that is no program.\n' * 90)
    (output / 'script.py').write_text('print(sum(range(4)))\n')
    with zipfile.ZipFile(output / 'own.zip', 'w') as packed:
        packed.writestr('own.c', SOURCE)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('use: own_files.py FIXTURES OUTPUT')
    generate(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
