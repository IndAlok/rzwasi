"""native.py <sequences.json> <result.json>: the same sequences in the official program, on a copy of the file. output only"""
import json, os, resource, subprocess, sys, tempfile
from pathlib import Path
mark = 'zzznextzzz'
rows = []
for seq in json.loads(Path(sys.argv[1]).read_text()):
    with tempfile.TemporaryDirectory() as d:
        copy = os.path.join(d, os.path.basename(seq['file'])); subprocess.run(['cp', '--sparse=always', seq['file'], copy], check=True)
        call = [os.environ['RZWEB_NATIVE'], '-2', '-N', '-q', '-e', 'scr.color=0', '-e', 'scr.utf8=false', '-e', 'scr.interactive=false', '-e', 'io.cache=true']
        if seq.get('raw'):
            a, b, e, m = seq['raw']; call += ['-n', '-a', a, '-b', str(b), '-m', m] + (['-e', 'cfg.bigendian=true'] if e else [])
        for command in seq['commands']:
            call += ['-c', command, '-c', 'echo ' + mark]
        space = int(os.environ.get('AS', 0)) << 30 or resource.RLIM_INFINITY
        try: out = subprocess.run([*call, copy], preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (space, space)), stdin=subprocess.DEVNULL, capture_output=True, timeout=int(os.environ.get('WHOLE', 120)), cwd=d).stdout.decode('latin1')
        except subprocess.TimeoutExpired as e: out = (e.stdout or b'').decode('latin1') + 'TIMEOUT'
        rows.append([[0, '', o.replace(copy, '/' + os.path.basename(copy)), 0] for o in out.split(mark + '\n')[:len(seq['commands'])]])
Path(sys.argv[2]).write_text(json.dumps(rows))
