"""answers.py [--reference <ask>] [--sanitized <ask>] [--package <dist>] <output> <sessions.jsonl>… : asks each session of the package twice, of the reference once and of a sanitized build with two fills of fresh memory.

a finding is a session that ended, a command that ran on after it was told to stop, another answer the second time or another answer than the reference.
<output>/report.txt has them by command or place, findings.json the steps to see each again.
"""
import argparse
import json
import os
import re
import selectors
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory, TemporaryFile
from threading import local

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
from compare import ENVIRONMENT, Answer, judge
from report import place
from sessions import CHANGING

SECONDS = 5  # until a command is told to stop
LATE = 5  # more until that counts as a fault
DEAD = 60  # until the process is ended
SMALL = 3 << 30  # memory of a native build
PACKAGE = 4 << 30  # what a package can grow to
OPTIONS = 'detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=2048:hard_rss_limit_mb=3072:handle_abort=1:max_malloc_fill_size=1048576'
FILLS = 'malloc_fill_byte=65', 'malloc_fill_byte=190'  # what memory holds that nobody wrote


class Engine:
    def __init__(self, name, argv, limited=False, fill=FILLS[0]):
        self.name, self.argv, self.limited, self.fill, self.process, self.served = name, argv, limited, fill, None, 0
        self.folder, self.log = TemporaryDirectory(), TemporaryFile()

    def start(self):
        limit = ['prlimit', f'--data={SMALL}'] if self.limited else []
        self.log.truncate(0)
        self.log.seek(0)
        self.process = subprocess.Popen([*limit, *map(str, self.argv), str(SECONDS)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
                                        cwd=self.folder.name, env=dict(ENVIRONMENT, ASAN_OPTIONS=f'{OPTIONS}:{self.fill}'), bufsize=0)
        self.served, self.rest = 0, b''

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait()
            self.process.stdin.close()
            self.process.stdout.close()
            self.process = None

    def read(self, count):
        with selectors.DefaultSelector() as ready:
            ready.register(self.process.stdout, selectors.EVENT_READ)
            while len(self.rest) < count if isinstance(count, int) else count not in self.rest:
                if not ready.select(DEAD):
                    raise TimeoutError
                if not (more := self.process.stdout.read(1 << 20)):
                    raise EOFError
                self.rest += more
        size = count if isinstance(count, int) else self.rest.index(count) + 1
        text, self.rest = self.rest[:size], self.rest[size:]
        return text

    def ask(self, step):
        """an answer and its milliseconds, or none and what the process said when it ended."""
        try:
            self.process.stdin.write(step.encode('utf8', 'surrogateescape').replace(b'\n', b' ') + b'\n')
            status, size, took = map(int, self.read(b'\n').split())
            text = self.read(size) if size else b''
            return Answer(status, text.replace(self.folder.name.encode(), b'')), took
        except (TimeoutError, EOFError, BrokenPipeError, ConnectionResetError) as ended:
            code = 'never ended' if isinstance(ended, TimeoutError) else f'exit {self.process.wait()}'
            self.log.seek(0)
            said = self.log.read()[-60000:].decode('utf8', 'replace')
            self.stop()
            return None, (code, said)

    def run(self, session, left_out):
        folder = Path(self.folder.name)
        for old in folder.iterdir():
            if old.is_file():
                old.unlink()
        copyfile(SAMPLES / session['file'], folder / session['file'])
        if 'input' in session:
            copyfile(session['input'], folder / 'input')
        if not self.process or self.served >= 20:
            self.stop()
            self.start()
        self.served += 1
        answers = {}
        for at, step in enumerate([*session['steps'], 'c']):
            if at not in left_out:
                answer, more = self.ask(step)
                if not answer:
                    return answers, (at, *more)
                answers[at] = answer, more
        return answers, None

    def whole(self, session, left_out=()):
        """goes on without each step that ends the process."""
        ended = {}
        while True:
            answers, end = self.run(session, {*left_out, *ended})
            if not end:
                return answers, ended
            ended[end[0]] = end[1:]
            if len(ended) > 30:
                return answers, ended


def ends(text):
    """what a process said when it ended, short enough to group by."""
    if found := place(text):
        return found
    lines = [line.strip() for line in text.split('\n') if line.strip()]
    trap = next((at for at, line in enumerate(lines) if re.match(r'(\w*Error|Aborted)\b', line)), None)
    if trap is None:
        return lines[-1][:200] if lines else ''
    frames = re.findall(r'at (?:\S*\.)?(\w+) \(wasm', '\n'.join(lines[trap:]))
    return f'{lines[trap][:120]} | {" < ".join(frames[:4])}'


here = local()


def examine(session, options):
    if not hasattr(here, 'engines'):
        here.engines = {}
        if options.package:
            here.engines['package'] = Engine('package', ['node', '--stack-trace-limit=30', Path(__file__).with_name('ask.cjs').resolve(), options.package.resolve()])
        if options.reference:
            here.engines['reference'] = Engine('reference', [options.reference.resolve()], True)
        if options.sanitized:
            here.engines['sanitized'] = Engine('sanitized', [options.sanitized.resolve()])
            here.filled = Engine('sanitized', [options.sanitized.resolve()], fill=FILLS[1])
    steps, found = [*session['steps'], 'c'], []
    word = lambda at: re.split(r'[ ~@]', steps[at], maxsplit=1)[0][:12]
    changing = lambda at: CHANGING.match(re.split(r'[ ~@]', steps[at][1:], maxsplit=1)[0])
    note = lambda kind, at, group, detail: found.append(dict(kind=kind, group=group, session=session['name'], at=at, step=steps[at][:300], detail=detail))
    engines = {name: engine for name, engine in here.engines.items() if name == 'package' or session['native']}
    results = {name: engine.whole(session) for name, engine in engines.items()}
    for name, (answers, ended) in results.items():
        for at, (code, said) in ended.items():
            alone = engines[name].run(dict(session, steps=[steps[0], steps[at]]), ())[1] if at else None
            note(f'{name} ended', at, f'{code} {ends(said)}', dict(alone=bool(alone), said=said[-6000:]))
        for at, (_, took) in answers.items():
            if took > (SECONDS + LATE) * 1000:
                note(f'{name} ran on', at, word(at), dict(milliseconds=took))
    slow = lambda *all: any(took >= SECONDS * 1000 for _, took in all)
    if 'sanitized' in results:
        answers, ended = results['sanitized']
        filled = here.filled.run(session, ended)[0]
        for at in sorted(answers.keys() & filled.keys()):
            if at and slow(answers[at], filled[at]):
                break
            if not changing(at) and judge(answers[at][0], filled[at][0])[0] == 'different':
                # what follows it in the session differs because of it.
                note('unset memory shown', at, word(at), judge(answers[at][0], filled[at][0])[1])
                break
    if 'package' not in results:
        return len(steps), found
    out = {at for name in ('package', 'reference') if name in results for at in results[name][1]}
    answers = {name: engines[name].run(session, out)[0] for name in ('package', 'reference') if name in results}
    again = engines['package'].run(session, out)[0]
    for at in sorted(answers['package'].keys() & again.keys()):
        first, second = answers['package'][at], again[at]
        if at and slow(first, second):
            # how far it got when it was stopped decides what follows, the place of an emulation for example.
            break
        if not changing(at):
            outcome, where = judge(first[0], second[0])
            if outcome == 'different':
                if not any(finding['kind'] == 'second answer differs' for finding in found):
                    note('second answer differs', at, word(at), where)
            elif 'reference' in answers and at in answers['reference'] and not slow(answers['reference'][at]):
                outcome, where = judge(answers['reference'][at][0], first[0])
                if outcome == 'different' and not any(finding['kind'] == 'native answers differently' and finding['group'] == word(at) for finding in found):
                    note('native answers differently', at, word(at), where)
    return len(steps), found


def main():
    global SAMPLES
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('--reference', '--sanitized', '--package'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--samples', type=Path, default=os.environ.get('RZWEB_FIXTURES'))
    parser.add_argument('output', type=Path)
    parser.add_argument('sessions', type=Path, nargs='+')
    options = parser.parse_args()
    SAMPLES = options.samples
    sessions = [json.loads(line) for path in options.sessions for line in path.read_text().splitlines()]
    groups, asked = defaultdict(list), 0
    options.output.mkdir(parents=True, exist_ok=True)
    # a machine that runs out of memory is shut down, and everything found so far with it.
    memory = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
    workers = max(1, min(os.cpu_count(), memory // (SMALL + (PACKAGE if options.package else 0))))
    with ThreadPoolExecutor(workers) as pool, open(options.output / 'findings.jsonl', 'w') as findings:
        for session, (count, found) in zip(sessions, pool.map(lambda session: examine(session, options), sessions)):
            asked += count
            for finding in found:
                findings.write(json.dumps(finding) + '\n')
                groups[finding['kind'], finding['group']].append(finding)
    lines = [f'{len(sessions)} sessions, {asked} steps, {sum(map(len, groups.values()))} findings in {len(groups)} groups']
    for (kind, group), found in sorted(groups.items(), key=lambda item: (item[0][0], -len(item[1]))):
        first = min(found, key=lambda finding: len(finding['step']))
        detail = first['detail'] if not isinstance(first['detail'], dict) else {key: value for key, value in first['detail'].items() if key != 'said'}
        lines.append(f'{kind}: {len(found)} {group}\n    {first["session"]} [{first["at"]}] {first["step"][:160]!r} {json.dumps(detail)[:400]}')
    (options.output / 'report.txt').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines), flush=True)
    os._exit(0)


if __name__ == '__main__':
    main()
