"""report.py <build> <seeds> <output> <reader>… : runs every fault once more and groups them by the place in our sources."""
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

# the folders of rizin, and the plugins by their names.
OURS = '|'.join(['librz', 'subprojects', 'binrz', *(path.stem for path in (Path(__file__).resolve().parents[1] / 'plugins').glob('*.json'))])
LIMIT = 400  # of each reader. more of them are more of the same.


def place(text):
    """the kind of a fault and the first frames in our sources, nothing for a text without a report."""
    kind = re.search(r'(?:AddressSanitizer|libFuzzer): ([\w-]+)', text)
    frames = [f'{name} {re.sub(rf"(.*/)?({OURS})/", r"\2/", at)}' for name, at in re.findall(r'#\d+ 0x[0-9a-f]+ in (.+) (\S+)$', text, re.M)
              if re.search(rf'(^|/)({OURS})/', at)]
    return kind and f'{kind[1]} | {" < ".join(frames[:4])}'


def again(build, seeds, reader, fault):
    with TemporaryDirectory() as work:
        for name in ('sample', 'modules.yar'):
            shutil.copy(seeds / name, work)
        options = 'detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=2048:handle_abort=1'
        run = subprocess.run([build / 'bin/fuzz', '-timeout=25', '-rss_limit_mb=3000', '-malloc_limit_mb=2048', fault], cwd=work, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=dict(os.environ, TARGET=reader, ASAN_OPTIONS=options))
    text = run.stderr.decode('utf8', 'replace')
    return place(text) or 'not seen again', text


def main(build, seeds, output, *readers):
    build, seeds, output = Path(build), Path(seeds), Path(output)
    for reader in readers:
        log = (output / reader / 'log').read_text('utf8', 'replace')
        state = re.findall(r'^#(\d+): cov: (\d+) ft: (\d+) corp: (\d+)', log, re.M)
        print(f'{reader}: {"%s inputs, %s edges, %s features, %s kept" % state[-1] if state else "no input ran: " + log[-600:]}')
        faults = sorted((path for path in (output / reader / 'faults').iterdir() if not path.name.startswith(('history-', 'report.'))), key=lambda path: path.stat().st_size)
        groups = {}
        with ThreadPoolExecutor(os.cpu_count()) as pool:
            for fault, (where, text) in zip(faults, pool.map(lambda fault: again(build, seeds, reader, fault), faults[:LIMIT])):
                groups.setdefault(where, []).append((fault, text))
        for number, (where, found) in enumerate(sorted(groups.items(), key=lambda group: -len(group[1]))):
            print(f'  {len(found)} {where}\n      {found[0][0].name}, {found[0][0].stat().st_size} bytes')
            (output / reader / f'place-{number}.txt').write_text(found[0][1])
            shutil.copy(found[0][0], output / reader / f'place-{number}.input')
        # some faults need the inputs before them, these show in the report of their own process only.
        behind = {}
        for text in [path.read_text('utf8', 'replace') for path in (output / reader / 'faults').glob('report.*')]:
            if (where := place(text)) and where not in groups:
                behind.setdefault(where, []).append(text)
        for number, (where, texts) in enumerate(sorted(behind.items(), key=lambda group: -len(group[1]))):
            print(f'  {len(texts)} {where}, only behind other inputs')
            (output / reader / f'behind-{number}.txt').write_text(texts[0])
        shutil.rmtree(output / reader / 'faults')


if __name__ == '__main__':
    main(*sys.argv[1:])
