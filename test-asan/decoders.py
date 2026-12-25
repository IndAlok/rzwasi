"""decoders.py <program> <out.json> <count> <seed>: every processor decodes cut instructions, the reports of address sanitizer grouped by their first frames"""
import json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
program, out, count, seed = sys.argv[1:]
env = dict(os.environ, ASAN_OPTIONS='halt_on_error=0:detect_leaks=0:allocator_may_return_null=1:hard_rss_limit_mb=3000')
names = sorted(subprocess.run([program], env=env, capture_output=True, text=True, check=True).stdout.split())
def one(name):
    try: r = subprocess.run([program, name, seed, count], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=900); return name, r.returncode, r.stderr.decode('utf8', 'replace')
    except subprocess.TimeoutExpired as e: return name, 'timeout', (e.stderr or b'').decode('utf8', 'replace')
groups, ends = {}, []
with ThreadPoolExecutor(os.cpu_count()) as pool:
    for name, code, text in pool.map(one, names):
        if '@@ end' not in text: ends.append((name, code, text[-1500:]))
        at = ''
        for block in re.split(r'(?m)^(?=@@ |=+\n==\d+==ERROR)', text):
            if block.startswith('@@ '): at = block.split('\n')[0]
            if 'ERROR: AddressSanitizer' not in block: continue
            kind = re.search(r'AddressSanitizer:? ([\w-]+)', block)[1] + (' write' if '\nWRITE' in block else '')
            frames = re.findall(r'#\d+ 0x[0-9a-f]+ in (\S+) (\S+)', block)
            own = [f'{f} {re.sub(r".*/(librz|subprojects|binrz)/", r"\1/", p)}' for f, p in frames if 'libsanitizer' not in p and 'interceptor' not in f][:4]
            g = groups.setdefault(kind + ' | ' + ' < '.join(own), dict(count=0, first=at, block=block)); g['count'] += 1
json.dump(dict(groups=groups, ends=ends), open(out, 'w'), indent=1)
print(len(names), 'processors,', len(groups), 'places,', len(ends), 'ended early')
for k, g in sorted(groups.items(), key=lambda x: x[1]['first']): print(g['first'], '|', k)
for e in ends: print('ended', e[0], e[1], e[2][-300:])
