"""the answers of the plugin in the package and in the native reference, side by side.
python3 testghidra.py <out> <file>..."""
import json, os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
full = Path(os.environ['NATIVE']) / 'full/bin'
SHOW = ['pdg', 'pdgo', 'pdgj', 'pdg*', 'pdgx', 'pdgd', 'pdgsd 8']
LIMIT = int(os.environ.get('LIMIT', 300))

def run(command, file, steps):
    start = time.time()
    try:
        done = subprocess.run(command, input=json.dumps({'file': file, 'steps': steps}) + '\n' if command[0] == 'node' else None, capture_output=True, timeout=LIMIT, **({'text': False} if command[0] != 'node' else {'text': False}))
    except subprocess.TimeoutExpired as late:
        return [], (late.stderr or b'').decode(errors='replace') + '\ntime is up', time.time() - start
    return parse(done.stdout), done.stderr.decode(errors='replace') + (f'\nexit {done.returncode}' if done.returncode else ''), time.time() - start

def parse(raw):
    rows, at = [], 0
    while at < len(raw):
        end = raw.index(b'\n', at); status, size = raw[at:end].split(); size = int(size)
        rows.append((status.decode(), raw[end + 1:end + 1 + size].decode(errors='replace'))); at = end + 1 + size
    return rows

def wasm(file, steps):
    start = time.time()
    line = (json.dumps({'file': file, 'steps': [*steps, '@close']}) + '\n').encode()
    try:
        done = subprocess.run(['node', 'session.cjs', os.environ['RZWEB_WASM_DIR']], input=line, capture_output=True, timeout=LIMIT)
    except subprocess.TimeoutExpired as late:
        return parse_safe(late.stdout or b''), (late.stderr or b'').decode(errors='replace') + '\ntime is up', time.time() - start
    return parse_safe(done.stdout), done.stderr.decode(errors='replace') + (f'\nexit {done.returncode}' if done.returncode else ''), time.time() - start

def parse_safe(raw):
    try: return parse(raw)
    except ValueError: return []

def native(file, steps):
    start = time.time()
    try:
        done = subprocess.run([str(full / 'rzweb-native-session'), file, *steps], capture_output=True, timeout=LIMIT)
    except subprocess.TimeoutExpired as late:
        return parse_safe(late.stdout or b''), (late.stderr or b'').decode(errors='replace') + '\ntime is up', time.time() - start
    return parse_safe(done.stdout), done.stderr.decode(errors='replace') + (f'\nexit {done.returncode}' if done.returncode else ''), time.time() - start

def one(file):
    listed, _, _ = native(file, ['aaa', 'aflj'])
    try: functions = json.loads(listed[1][1])
    except (IndexError, ValueError): functions = []
    functions = sorted(functions, key=lambda f: -f['nbbs'])[:int(os.environ.get('FUNCTIONS', 12))]
    steps = ['aaa', 'pdgss', *(f'{show} @ {f["offset"]}' for f in functions for show in SHOW)]
    a, ea, ta = native(file, steps); b, eb, tb = wasm(file, steps)
    name = Path(file).name
    same = differ = 0; notes = []
    for i, step in enumerate(steps):
        x = a[i] if i < len(a) else None; y = b[i] if i < len(b) else None
        if x == y: same += 1; continue
        differ += 1; notes.append(step)
        stem = f'{name}-{i}'
        (out / f'{stem}.native').write_text(f'{step}\n{x and x[0]}\n{x and x[1]}'); (out / f'{stem}.wasm').write_text(f'{step}\n{y and y[0]}\n{y and y[1]}')
    (out / f'{name}.err').write_text(f'native:\n{ea[-3000:]}\nwasm:\n{eb[-3000:]}')
    lang = a[1][1].strip() if len(a) > 1 else ''
    return f'{name:22} {lang:32} functions {len(functions):3} same {same:4} differ {differ:4} native {ta:6.1f} s wasm {tb:6.1f} s  {" | ".join(notes[:3])}'

with ThreadPoolExecutor(3) as pool:
    for row in pool.map(one, sys.argv[2:]): print(row, flush=True)
