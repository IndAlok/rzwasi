import json, os, statistics, subprocess, sys, time
rizin = os.environ['RZWEB_NATIVE']
def once(file, command, cores, more=()):
    start = time.perf_counter()
    pin = ['taskset', '-c', '0'] if cores == 1 else []
    set_ = ['-e', 'search.max_threads=1'] if cores == 1 else []
    r = subprocess.run([*pin, rizin, '-N', *set_, *more, '-qc', command, file], capture_output=True, timeout=900)
    return time.perf_counter() - start, r
base = ['-n', '-e', 'basefind.search.start=0', '-e', 'basefind.search.end=0x2000000']
for file, command, more in ((sys.argv[1], 'aaa', ()), (sys.argv[1], 'aaaa', ()), (sys.argv[1], 'izz~?', ()), (sys.argv[1], '/z error~?', ()), (sys.argv[1], '/x 4889e5~?', ()), (sys.argv[2], 'B 32', base)):
    row = {'command': command}
    for cores in (1, 0):
        took = []
        for _ in range(7):
            empty, _r = once(file, '?e', cores, more); t, r = once(file, command, cores, more); took.append(t - empty)
        row[f'{cores or os.cpu_count()} cores'] = round(statistics.median(took), 3); row[f'out{cores}'] = r.stdout.decode(errors='replace')[-60:]
    print(json.dumps(row), flush=True)
