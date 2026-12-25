"""run.py <program> <out.json> <sequences.json>… : each sequence in a process of its own, the reports of address sanitizer grouped by their first frames"""
import json, os, re, resource, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
here = Path(__file__).resolve().parent
program = os.path.realpath(sys.argv[1])
def one(job):
    name, index, seq = job
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(here / seq['file'], d); base = os.path.basename(seq['file'])
        Path(d, 'commands').write_text('\n'.join(c.replace('/seq.rzdb', 'seq.rzdb') for c in seq['commands']) + '\n')
        env = dict(os.environ, ASAN_OPTIONS='halt_on_error=0:detect_leaks=0:allocator_may_return_null=1:detect_stack_use_after_return=1:max_malloc_fill_size=1048576:hard_rss_limit_mb=3000:max_free_fill_size=4096:free_fill_byte=221:' + os.environ.get('MORE', ''))
        with open(d + '/err', 'wb') as err:
            try: code = subprocess.run([program, base, 'commands'], cwd=d, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err, preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (2 ** 30, 2 ** 30)), timeout=int(os.environ.get('WHOLE', 1500))).returncode
            except subprocess.TimeoutExpired: code = 'timeout'
        text = Path(d, 'err').read_text('utf8', 'replace')
    at, found = '', []
    for block in re.split(r'(?m)^(?=@@ |=+\n==\d+==ERROR)', text):
        if block.startswith('@@ '): at = block.split('\n')[0]
        if 'ERROR: AddressSanitizer' in block: found.append((at, block))
    return name, index, seq['file'], code, at, found, '' if at == '@@ end' else text[-1500:]
jobs = [(Path(p).stem, i, s) for p in sys.argv[3:] for i, s in enumerate(json.loads(Path(p).read_text()))]
groups, ends = {}, []
with ThreadPoolExecutor(int(os.environ.get('JOBS', os.cpu_count()))) as pool:
    for name, index, file, code, at, found, tail in pool.map(one, jobs):
        if at != '@@ end': ends.append(dict(plan=name, index=index, file=file, code=code, at=at, tail=tail))
        for where, block in found:
            kind = re.search(r'AddressSanitizer:? ([\w-]+)', block)[1]
            frames = re.findall(r'#\d+ 0x[0-9a-f]+ in (\S+) (\S+)', block)
            own = [f'{f} {re.sub(r".*/(librz|subprojects|binrz)/", r"\1/", p)}' for f, p in frames if 'libsanitizer' not in p and 'interceptor' not in f][:3]
            g = groups.setdefault(kind + ' | ' + ' < '.join(own), dict(count=0, first=f'{name} {index} {file} {where}', block=block, plans=[]))
            g['count'] += 1; g['plans'].append(f'{name}:{index}')
Path(sys.argv[2]).write_text(json.dumps(dict(groups=groups, ends=ends), indent=1))
print(len(jobs), 'sequences,', len(groups), 'places,', len(ends), 'ended early')
for k, g in sorted(groups.items(), key=lambda x: -x[1]['count']): print(g['count'], k, '\n     first:', g['first'])
for e in ends: print('ended', e['plan'], e['index'], e['file'], e['code'], e['at'])
