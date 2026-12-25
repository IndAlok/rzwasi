#!/bin/bash
# review-files.sh <new package> <old package> <pe file> <folder> : answers next to each other, time, heap and mib read of large files
python3 -I review-files.py "$4"; python3 - "$@" <<'P'
import json, subprocess, sys
new, old, pe, d = sys.argv[1:]; L = ['iIj', 'iSj', 'iej', 'isj', 'iij', 'iHj', 'pd 5', 'aa', 'aflj']; G = 2**30; bad = 0
def ask(p, f, z):
    try: r = subprocess.run(['node', 'review-files.cjs', p, f, str(z), *L], capture_output=True, text=True, errors='replace', timeout=60 if z else 15)
    except subprocess.TimeoutExpired: return {'out': ['never ends']}
    t = [x for x in r.stdout.splitlines() if x.startswith('RESULT')]
    return {**json.loads(t[-1][6:]), 'log': r.stderr + r.stdout.split('\nRESULT')[0]} if t else {'out': ['died %d' % r.returncode]}
rows = [(f'{d}/{n}', 0) for n in ('plain.le', 'bound-part.exe', 'bound-full.exe', 'full-page.exe', 'full-pages.exe', 'no-pages.exe', 'small.te')]
rows += [(f, z) for f in (pe, f'{d}/bound-part.exe', f'{d}/small.te') for z in (100 << 20, G, 2100000000, 3 * G, 4190000000, 5000000000)]
for f, z in rows:
    a, b = ask(new, f, z), ask(old, f, z)
    same = 'same' if a['out'] == b['out'] else 'DIFF'
    print(same, f.split('/')[-1], z, *[f"{n}: {r.get('ms')} ms heap {r.get('heap')} read {r.get('read')}" for n, r in (('new', a), ('old', b))], flush=True)
    if same == 'DIFF':
        for x, y in zip(a['out'] + [''] * 20, b['out'] + [''] * 20):
            if x != y: print('    new', x[:300]); print('    old', y[:300]); break
        print('    multiple' if 'multiple binary plugins (mz,le)' in a.get('log', '') else '    one')
P
