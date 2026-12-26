"""grow.py <blocks> : a c function with about that many blocks: loops, branches, switches, calls, structures, some floats."""
import random, sys
blocks = int(sys.argv[1]); random.seed(blocks)
print('#include <stdio.h>\nstruct item { int kind, size; struct item *next; double weight; char name[16]; };\nextern int look(const char *, int); extern void keep(struct item *, long);\n'
      f'int grown_{blocks}(struct item *it, int *data, int n, double w) {{\n int a = n, b = 1, c = 0; long sum = 0;')
made, open_ = 0, 0
while made < blocks:
    kind = random.randrange(8); x, y, z = random.sample('abc', 3); k = random.randrange(1, 4000)
    if kind == 0 and open_ < 6: print(f' for (int i{made} = 0; i{made} < {x} && sum < {k}; i{made}++) {{ sum += data[i{made}] * {k % 17};'); open_ += 1; made += 3
    elif kind == 1 and open_ < 6: print(f' if ({x} > {k} || it->size == {y}) {{ {z} = look("text {k}", {x});'); open_ += 1; made += 3
    elif kind == 2: print(f' if (it && it->kind == {k}) {{ keep(it, sum); it = it->next; }} else {x} ^= {y} + {k};'); made += 4
    elif kind == 3: print(f' switch ({x} & 7) {{ case 0: {y} += {k}; break; case 1: {y} -= it->size; break; case 3: {z} = data[{y} & 15]; break; case 5: return {x}; case 6: sum <<= 1; default: {z}++; }}'); made += 8
    elif kind == 4: print(f' w = w * {k}.5 + it->weight; if (w > {k}) {x} = (int) w;'); made += 2
    elif kind == 5: print(f' while ({x} > {k}) {x} = {x} / 3 - data[{k % 64}];'); made += 2
    elif kind == 6: print(f' {x} = {y} * {k} + ({z} >> {k % 13}); it->name[{k % 16}] = (char) {x};')
    elif open_: print(' }'); open_ -= 1
print(' }' * open_, f'\n printf("%d %d %ld\\n", a, b, sum); return a + b + c + (int) sum;\n}}')
