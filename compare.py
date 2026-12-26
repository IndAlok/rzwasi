"""compare a packaged engine with the pinned native release. prints one json line for each report.

the official command line program is the reference. it cannot tell a command status or complete a line, so those two come
from the session adapter linked with the official libraries. expected.json has the exact answers that differ on purpose.
"""
import argparse
from collections import Counter, namedtuple
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from hashlib import sha256
from itertools import cycle, groupby, product
import json
import os
from pathlib import Path
import re
from shutil import copyfile
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Timer, local
from time import monotonic

from fixtures import FACTS
from formats import NEWER
from kinds import ELSEWHERE, READERS, REFUSED, WRITTEN
from package_runtime import data_section
import plugins
from verify_runtime import split_section

HERE = Path(__file__).resolve().parent
# the sha256 of bin/rizin in the official static release. a commit between two releases has none, there every build that names it will do.
RELEASE = None
# nothing of the person who runs this gets into an answer.
ENVIRONMENT = {'HOME': '/nonexistent', 'TERM': 'dumb', 'PATH': os.environ['PATH']}
MARK = 'rzweb_report_boundary'
CORES = cycle(sorted(os.sched_getaffinity(0)))
# seconds for one file in one engine. a search that never ends must not stop the run.
LIMIT = 300

STAGES = ('aa', 'aaa', 'aaaa')
# what a file says about itself, in every output mode.
OPENING = '''
i ij iq it iA iAj iAq iAt iC iCj iDl iDlj iDlq iDlt iE iEj iEq iEt iE. iE.j iE.q iE.t iH iHj iI iIj iIq iIt iL iLj iLq
iLt iM iMj iMq iMt iR iRj iRt iS iSj iSq iSt iS. iS.j iS.t iSS iSSj iSSt iSS. iSS.j iSS.t iT iTj iV iVj iZ iZj ic icj
icq ict icf icfj icfq icft icm icmj icmq icmt ie iej ieq iet iee ieej ieeq ieet ih ihj ihq iht ii iij iiq iit il ilj ilq
ilt im imj imq imt ir irj irq irt is isj isq ist is. is.j is.q is.t iw iwj iwt ix ixj ixf ixfj iz izj izq izt izz izzj
izzq izzt oml omlj omlq fd fdj fdt fd. fd.j fd.t fi fij fiq fit fl flj flq flt fl. fl.j fl.q fl.t fsl fslj fslq fssl
fsslj ftl t tj tc tcc tccj tcd te tej tf tfj tn tnj ts tsj tt ttc ttj tu tuj C Cj C. C.j CCl CClj CSl CSlj CSlq Cdl Cdlj
Csl Cslj Cslq s shj
'''.split() + ['px 64', 'pxw 32', 'pxj 16', 'p8 32', 'pd 8', 'pD 16', 'pf x4x2d2z', 'pfj x4x2d2z', 'ps']
# a search waits for its worker a tenth of a second, so only some files are searched. three of them have addresses above 4 gib.
SEARCHES = ['/x 55', '/xj 55', '/xt c3', '/xr 5.', '/z main', '/zj main', '/v1j 1', '/v4 1', '/v4j 1', '/v8j 1', '/V2j 1 3', '/m', '/mj']
# these also show what an analysis says while it runs.
SEARCHED = {'tiny', 'pe64.exe', 'high.elf', 'a64be.o', 'raw.bin', 'linked.macho'}
CHARTS = ['p==', 'p==F', 'p=', 'p=e', 'p=rt']
CHARTED = {'answer.class', 'constant.wasm', 'debug-pie', 'fixture.nes'}
JAVA = ['javac', 'javacj', 'javaf', 'javafj', 'javai', 'javaij', 'javam', 'javamj', 'javap', 'javapj', 'javar 1', 'javas']
DEX = ['dex', 'dexe', 'dexs']
# this one has no code to analyze.
TEXTS = {'strings.wasm'}
# read after each analysis at the seek, and then at every function the native release found.
STAGED = ['afl', 'aflj', 'aflt', 'iSj', 'tj', 'tccj', 'fslj', 'flj', 'axl', 'axlj', 'afij', 'afbj', 'afvlj', 'agf json', 'agc json',
          'agC json', 'aoj 8', 'axtj', 'axfj', 'afxj', 'izx', 'izxj', 'izxq', 'izxt', 'pd 8', 'pdj 8', 'pDj 8', 'pdfj', 'px 64',
          'pxj 8', 'pf x4x2d2z']
FUNCTION = ['afi', 'afij', 'afb', 'afbj', 'afvl', 'afvlj', 'afx', 'afxj', 'agf', 'agf json', 'agf json_disasm',
            'agc json', 'axt', 'axtj', 'axf', 'axfj', 'pdf', 'pdfj', 'pdfs', 'aoj 8', 'ix.', 'ix.j']

# every accepted difference: its reason, the patch (or the browser) behind it, the rizin version to look at it again and the answers.
REGISTER = json.loads((HERE / 'expected.json').read_text())
# settings that differ on purpose: the value in the browser and the reason.
SETTINGS = {name: (value, reason) for reason, entry in REGISTER.items() for name, value in entry.get('settings', {}).items()}
# these are only read. a change would reach the host, run commands between the questions or keep the answers of the session.
READ_ONLY = re.compile(r'(cmd|dir|http)[.]|(cfg[.](debug|editor|plugins|user)|dbg[.]backend|file[.](last)?path|log[.]file|prj[.]file)$')

Answer = namedtuple('Answer', 'status text')
# steps with one label answer one row together.
Step = namedtuple('Step', 'stage label command')


def digest(data):
    return sha256(data).hexdigest()


def is_macho(sample):
    """one program, or a file with several. a java class begins like those."""
    return sample.read_bytes()[:4] in (b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe')


def frames(stream, count):
    """read "<status> <bytes>" and that many bytes for each command, until the engine stops."""
    answers = []
    while len(answers) < count and re.fullmatch(rb'\d \d+\n', header := stream.readline()):
        status, size = map(int, header.split())
        text = stream.read(size)
        if len(text) != size:
            break
        answers.append(Answer(status, text))
    return answers


def apart(commands, macho, run):
    """the pinned libraries print ihj for a mach-o file and then crash, so it runs alone there."""
    alone = [at for at, cmd in enumerate(commands) if macho and cmd == 'ihj']
    answers = run([cmd for at, cmd in enumerate(commands) if at not in alone])
    for at in alone:
        if at <= len(answers):
            answers[at:at] = run(['ihj'], complete=True)
    return answers


def without_data(dist, manifest, folder):
    """a copy of the packaged engine that has none of the databases of Rizin."""
    folder.mkdir()
    module = split_section((dist / 'rizin.wasm').read_bytes())[1] + data_section({})
    Path(folder, 'rizin.wasm').write_bytes(module)
    # a copy, because node follows a link and takes the module beside the original.
    Path(folder, 'rizin.js').write_bytes((dist / 'rizin.js').read_bytes())
    assets = {'rizin.js': manifest['assets']['rizin.js'], 'rizin.wasm': dict(bytes=len(module), sha256=digest(module))}
    Path(folder, 'manifest.json').write_text(json.dumps(dict(manifest, assets=assets)))
    return folder


class Engines:
    def __init__(self, rizin, dist, patched=False, bare=False):
        if RELEASE and (digest(Path(rizin).read_bytes()) == RELEASE) == patched:
            raise ValueError(f'{rizin} is {"" if patched else "not "}the program of the official static release')
        # the program has the patches of the package, so nothing differs on purpose.
        self.patched, self.bare = patched, bare
        self.rizin, self.dist, self.worker, self.log = Path(rizin).resolve(), Path(dist).resolve(), None, TemporaryFile()
        metadata = (self.dist / 'manifest.json').read_bytes()
        self.build, self.manifest = digest(metadata), json.loads(metadata)
        self.plugins = self.manifest.get('plugins', [])
        # some commands leave files behind.
        self.folder = TemporaryDirectory()
        # with more than one core the native string scan cuts strings at multiples of 64 kib.
        self.native = ['taskset', '-c', str(next(CORES))]
        self.driver = self.rizin.parent.parent / ('full/bin' if self.plugins else 'bin') / 'rzweb-native-session'
        version = subprocess.check_output([self.rizin, '-v'], text=True)
        if f"rizin {self.manifest['version']} " not in version or 'commit: ' + self.manifest['source'] not in version:
            raise ValueError('The native release and the package have different sources')
        for name in ('rizin.js', 'rizin.wasm'):
            if digest((self.dist / name).read_bytes()) != self.manifest['assets'][name]['sha256']:
                raise ValueError('Asset mismatch: ' + name)
        if bare:
            self.dist = without_data(self.dist, self.manifest, Path(self.folder.name, 'bare'))

    def command_line(self, program, sample, commands, options, messages):
        """run the official program or the packaged one. returns the answers, or the messages with them, and the exit code."""
        argv = ['-N', '-qq', '-e', 'scr.color=0', '-e', 'scr.interactive=false', *options]
        for command in commands:
            # the mark is not a command, so as one it shows up between the messages.
            argv += ['-c', MARK if messages else 'echo ' + MARK, '-c', command]
        try:
            run = subprocess.run([*map(str, program), *argv, str(sample)], stdin=subprocess.DEVNULL, capture_output=True,
                                 cwd=self.folder.name, env=ENVIRONMENT, timeout=LIMIT)
        except subprocess.TimeoutExpired as hung:
            run = subprocess.CompletedProcess(hung.args, -1, hung.stdout or b'', hung.stderr or b'')
        texts = (run.stderr.split(b"ERROR: Command '%s' does not exist.\n" % MARK.encode()) if messages else
                 run.stdout.split(MARK.encode() + b'\n'))
        return [Answer(None, text) for text in texts[1:]], run.returncode

    def split(self, program, path, commands, options=(), messages=False, macho=False):
        def run(commands, complete=False):
            answers, code = self.command_line(program, path, commands, options, messages)
            # the last answer of a program that crashed or never ended is cut short.
            return answers if complete or not code else answers[:-1]
        return apart(commands, macho, run)

    def official(self, sample, commands, options=(), messages=False):
        answers = self.split([*self.native, self.rizin], sample, commands, options, messages, is_macho(sample))
        if len(answers) != len(commands):
            raise ValueError(f'The native release stopped at {commands[len(answers)]!r} on {sample}')
        return answers

    def fatal(self, sample, prepared, commands, *options):
        """the commands that end the official program after the prepared ones, or the native adapter with its options. a use of
        freed memory often ends only one of them."""
        lost = []
        while True:
            asked = [cmd for cmd in commands if cmd not in lost]
            answers = self.split([*self.native, self.rizin], sample, [*prepared, *asked])
            if len(answers) < len(prepared):
                raise ValueError(f'The native release stopped at {prepared[len(answers)]!r} on {sample}')
            reached = len(answers) - len(prepared)
            if reached == len(asked):
                reached = len(self.adapted(sample, asked, *options))
            if reached == len(asked):
                return lost
            lost.append(asked[reached])

    def program(self, sample, commands, options=(), messages=False):
        """the packaged program, which sees the file as /input/0."""
        return self.split(['node', HERE / 'run-tool.cjs', self.dist, 'rizin', sample, '--'], '/input/0', commands, options, messages)

    def adapted(self, sample, commands, *options):
        """answers of the native adapter with their status, fewer than commands when one of them ends it."""
        def run(commands, complete=False):
            argv = [*self.native, self.driver, self.manifest['version'], sample, '--status', *options,
                    *commands]
            with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=self.folder.name, env=ENVIRONMENT) as process:
                timer = Timer(LIMIT, process.kill)
                timer.start()
                answers = frames(process.stdout, len(commands))
            timer.cancel()
            if process.returncode and not complete and len(answers) == len(commands):
                raise ValueError(f'The native adapter did not close {sample}')
            return answers
        return apart(commands, is_macho(sample), run)

    def adapter(self, sample, commands, *options):
        answers = self.adapted(sample, commands, *options)
        if len(answers) != len(commands):
            raise ValueError(f'The native adapter stopped at {commands[len(answers)]!r} on {sample}')
        return answers

    def refusal(self, sample, project):
        """what the official program says when it cannot open a project, none when it can."""
        said, code = self.command_line([*self.native, self.rizin], sample, [f'Poo {project}'], (), True)
        if code:
            return b'exit status %d' % code
        failed = said[0].text.find(b'ERROR: core: Failed to load project')
        return said[0].text[failed:] if failed >= 0 else None

    def with_status(self, answers, sample, commands, *options):
        """official answers with the command status of the native adapter."""
        return [Answer(status, text) for (status, _), (_, text) in zip(self.adapter(sample, commands, *options), answers)]

    def browser(self, sample, commands, **options):
        """steps of session.cjs in a fresh session. a trap or a hang ends the process, the next call starts another."""
        if not self.worker:
            self.worker = subprocess.Popen(['node', HERE / 'session.cjs', self.dist], stdin=subprocess.PIPE,
                                           stdout=subprocess.PIPE, stderr=self.log)
        steps = [*commands, '@close']
        timer = Timer(LIMIT, self.worker.kill)
        timer.start()
        self.worker.stdin.write(json.dumps(dict(file=str(sample), steps=steps, **options)).encode() + b'\n')
        self.worker.stdin.flush()
        answers = frames(self.worker.stdout, len(steps))
        timer.cancel()
        if len(answers) != len(steps):
            self.log.seek(max(0, self.log.seek(0, os.SEEK_END) - 400))
            said = self.log.read().decode(errors='replace').strip('\0')
            print(f'{sample.name}: the browser engine stopped at {steps[len(answers)]!r}\n{said}', file=sys.stderr)
            self.close()
            if len(answers) == len(commands):
                raise ValueError('The browser session did not close')
        return answers[:len(commands)]

    def project(self, answer):
        """a saved project as text, without the settings of the plugins, which the official program does not have. empty ones are not saved."""
        text = answer.text.decode(errors='replace')
        for plugin in self.plugins:
            text = text.replace(''.join(f'{name}={value}\n' for name, value in plugin['settings'].items() if value), '')
        return text

    def close(self):
        if self.worker:
            self.worker.stdin.close()
            self.worker.kill()
            self.worker.wait()
            self.worker.stdout.close()
            self.worker = None
        self.log.truncate(0)


def hollow(value):
    """true for collections that hold nothing but empty collections."""
    if isinstance(value, dict):
        value = list(value.values())
    return value is None or isinstance(value, list) and all(map(hollow, value))


def parting(left, right, path=''):
    """the first place where two parsed reports differ, with both values."""
    if type(left) is type(right) and isinstance(left, (dict, list)) and left and right:
        keys = [*left, *(right.keys() - left.keys())] if isinstance(left, dict) else range(max(len(left), len(right)))
        get = lambda value, key: value.get(key) if isinstance(value, dict) else value[key] if key < len(value) else None
        for key in keys:
            if json.dumps(get(left, key)) != json.dumps(get(right, key)):
                return parting(get(left, key), get(right, key), f'{path}/{key}')
    return [path, json.dumps(left)[:160], json.dumps(right)[:160]]


def first_line(left, right):
    left, right = (text.decode(errors='replace').split('\n') for text in (left, right))
    at = next((at for at, (a, b) in enumerate(zip(left, right)) if a != b), min(len(left), len(right)))
    lines = [text[at] if at < len(text) else None for text in (left, right)]
    start = max(0, len(os.path.commonprefix([line or '' for line in lines])) - 40)
    return [f'line {at + 1}', *(line and line[start:start + 160] for line in lines)]


def content(text):
    """equal when an answer holds data, empty for a collection or a table without rows, unavailable for no report."""
    if text.strip() in (b'', b'No source info available.'):
        return 'unavailable'
    try:
        return 'empty' if hollow(json.loads(text)) else 'equal'
    except ValueError:
        # nothing follows the line below the header.
        return 'empty' if re.search(rb'(^|\n)-+\n*$', text) else 'equal'


def same_status(reference, answer):
    """whether both commands ended alike, as far as both engines tell."""
    return None in (reference.status, answer.status) or reference.status == answer.status


def ended(reference, answer):
    """another status is part of the recorded answer, as in commands.py."""
    if answer is None or same_status(reference, answer):
        return reference, answer
    return tuple(Answer(None, b'%d\n' % status + text) for status, text in (reference, answer))


def fifteen_digits(text):
    """c libraries round the last digit of a logarithm differently, and rizin prints all 17 digits of a number."""
    return re.sub(rb'(?<![\w.])\d+\.\d{15,}(?:e[-+]?\d+)?', lambda number: b'%.15g' % float(number[0]), text)


def judge(reference, answer):
    """compare two answers byte for byte. returns the outcome and, when they differ, where."""
    if answer is None:
        return 'different', ['engine', 'answers', 'stopped']
    if not same_status(reference, answer):
        return 'different', ['command status', reference.status, answer.status]
    if reference.text != answer.text and fifteen_digits(reference.text) != fifteen_digits(answer.text):
        try:
            return 'different', parting(json.loads(reference.text), json.loads(answer.text))
        except ValueError:
            return 'different', first_line(reference.text, answer.text)
    return content(answer.text), None


def written(answers):
    """how expected.json records answers: short ones as they are, others by their digest."""
    data = b'\0'.join(answers)
    short = len(data) <= 240 and data.decode(errors='replace')
    return short if short and short.encode() == data else digest(data)


def settle(row, known, reason):
    """a recorded answer has to match exactly, even where the pinned release has caught up."""
    if known is None or row.get('answer') == known and row['status'] == 'different':
        return dict(row, status='expected', reason=reason) if known is not None else row
    return dict(row, status='different', first=['recorded answer', known, *(row.get('first') or [row['status']])])


def rows(suite, steps, reference, answers, recorded={}):
    """one row for each label. recorded maps (stage, label) to an answer that differs on purpose and its reason."""
    rank = ('different', 'equal', 'empty', 'unavailable')
    answers = [*answers, *[None] * (len(steps) - len(answers))]
    for key, group in groupby(zip(steps, reference, answers, strict=True), key=lambda item: item[0][:2]):
        _, theirs, mine = group = list(zip(*group))
        results = [(*judge(left, right), step.command) for step, left, right in zip(*group)]
        status, first, command = min(results, key=lambda result: rank.index(result[0]))
        row = dict(suite=suite, stage=key[0], cmd=key[1], status=status)
        if key[1].endswith('@ functions'):
            row.update(functions=len(results), populated=sum(result[0] == 'equal' for result in results))
        if status == 'different':
            # another text can be on purpose, another command status cannot.
            sound = None not in mine and all(map(same_status, theirs, mine))
            row.update(first=[command, *first], answer=written(answer.text for answer in mine) if sound else None)
        yield settle(row, *recorded.get(key, (None, None)))


def too_slow(name, cmd):
    """these take from seconds to a minute on two files, also in the official program."""
    return name in ('pe64.exe', 'linked.macho') and cmd.startswith(('/m', '/p', 'pm', 'p-e'))


def schedule(name, functions):
    steps = [Step('open', cmd, cmd) for cmd in OPENING]
    steps += [Step('open', cmd, cmd) for cmd in SEARCHES if name in SEARCHED and not too_slow(name, cmd)]
    steps += [Step('open', cmd, cmd) for cmd in CHARTS if name in CHARTED]
    steps += [Step('open', cmd, cmd) for cmd in JAVA if name == 'answer.class']
    steps += [Step('open', cmd, cmd) for cmd in DEX if name == 'answer.dex']
    if name in TEXTS:
        return steps
    for stage in STAGES:
        steps += [Step(stage, cmd, cmd) for cmd in (stage, *STAGED)]
        # an import without code has nothing to list or to draw.
        order = sorted(functions[stage], key=lambda f: not f['nbbs'])
        steps += [Step(stage, cmd + (' @ functions' if f['nbbs'] else ' @ imports'), f"{cmd} @ {f['offset']:#x}") for cmd in FUNCTION for f in order]
    # the pinned release stores the signature it guesses for this report. the next analysis must still replace it.
    steps += [Step('again', 'afsj @ functions', f"afsj @ {f['offset']:#x}") for f in functions['aaaa']]
    # the header fields are read twice, because the first answer can look right and leave the next one broken.
    return steps + [Step('again', cmd, cmd) for cmd in ('aaa', 'aflj', 'ihj')]


PLUGINS = 'The package has plugins that the official program does not have'


def named(engines, steps, official, driver):
    """recorded answers for the lists that name a linked plugin: they are those of the native reference with the same plugins."""
    names = [plugin['name'].encode() for plugin in engines.plugins]
    return {step[:2]: (written([mine.text]), PLUGINS) for step, theirs, mine in zip(steps, official, driver)
            if theirs.text != mine.text and any(name in mine.text for name in names)}


def reports(engines, sample, recorded):
    """the packaged program, a browser session and the native adapter, each against the official program."""
    listing = engines.official(sample, [cmd for stage in STAGES for cmd in (stage, 'aflj')])[1::2]
    functions = {stage: json.loads(answer.text or '[]') for stage, answer in zip(STAGES, listing)}
    # a source beside the program can begin with its name.
    path = re.compile(re.escape(str(sample).encode()) + rb'(?![\w.-])')
    moved = lambda answers: [Answer(None, path.sub(b'/input/0', answer.text)) for answer in answers]
    if sample.name in SEARCHED:
        # with a prompt an analysis says what it is doing.
        said = dict(options=['-e', 'scr.prompt=true'], messages=True)
        yield from rows('progress', [Step(stage, stage, stage) for stage in STAGES],
                        moved(engines.official(sample, STAGES, **said)), engines.program(sample, STAGES, **said))
    steps = schedule(sample.name, functions)
    commands = [step.command for step in steps]
    if sample.name in ('zero.elf', 'stopped.core'):
        recorded = recorded | accepted(engines, in_place(engines, sample))
    official = engines.official(sample, commands)
    recorded = whole_texts(engines, sample, steps, official) | recorded
    adapter = engines.adapter(sample, commands)
    listed = named(engines, steps, official, adapter)
    recorded = recorded | listed
    yield from rows('matrix', steps, moved(official), engines.program(sample, commands), recorded)
    yield from rows('adapter', steps, official, adapter, listed)
    browser = engines.browser(sample, commands)
    yield from rows('session', steps, [Answer(status, text) for (status, _), (_, text) in zip(adapter, official)], browser, recorded)
    yield from facts(engines, sample, recorded)
    if sample.name == 'random.bin':
        yield from targets(engines, sample, recorded)
    yield from extensions(engines, sample, recorded)
    if sample.name == 'flow.wasm' and len(browser) == len(steps):
        yield from described(sample, json.loads(browser[commands.index('aflj', commands.index('aaa'))].text),
                             lambda at: json.loads(browser[steps.index(Step('aaa', 'pdfj @ functions', f'pdfj @ {at:#x}'))].text))


IN_PLACE = 'Strings of an ELF file are where they are in the file'


def in_place(engines, sample):
    """the strings of a program or a memory dump whose first segment starts behind the beginning of the file. the release adds that start to their
    offsets. it does not in a copy with an empty segment at the beginning."""
    data = bytearray(sample.read_bytes())
    # the header of the stack, or of the notes in a memory dump
    spare, = (at for at in range(64, 64 + 56 * data[56], 56) if data[at:at + 4] in (b'\x51\xe5\x74\x64', b'\4\0\0\0'))
    data[spare:spare + 56] = pack('<II6Q', 1, 0, 0, 0, 0, 0, 0, 1)
    copy = Path(engines.folder.name, 'in-place.elf')
    copy.write_bytes(data)
    commands = [cmd for cmd in OPENING if cmd.startswith('izz')]
    return {('open', cmd): (written([answer.text]), IN_PLACE) for cmd, answer in zip(commands, engines.official(copy, commands), strict=True)}


WHOLE_TEXT = 'A text with signs of several scripts is found whole'
# how native rizin gets to such a text in the programs of a compiler: a setting, and what it is asked instead. its analysis finds the
# text a second time and cuts the note, in one program also the name.
WHOLE_TEXTS = {
    'libexample.so': ('search.str.check_ascii_freq', {stage: f'{stage}; Cs8 14 @ str.caf' for stage in STAGES[1:]}),
    'templates': (None, {stage: f'{stage}; fr str.gr____e text; f- str.gr; fr text str.gr____e; Cs8 8 @ str.gr____e' for stage in STAGES[1:]}),
    **dict.fromkeys(('m68k.o', 'ppc.o', 'ppc64.o'), (None, {'ps': 'ps @e:str.encoding=ascii'})),
}


def otherwise(steps, answers, others):
    """the commands whose answers are not the same, with the second ones."""
    known = {}
    for key, group in groupby(zip(steps, answers, others, strict=True), key=lambda item: item[0][:2]):
        _, theirs, found = zip(*group)
        if [answer.text for answer in theirs] != [answer.text for answer in found]:
            known[key] = written(answer.text for answer in found), WHOLE_TEXT
    return known


def whole_texts(engines, sample, steps, official, project=None):
    """the answers of the native program that are others when it is asked this way, after it opened a project or without one."""
    if engines.patched or sample.name not in WHOLE_TEXTS:
        return {}
    setting, instead = WHOLE_TEXTS[sample.name]
    # a project brings its own settings.
    prepared = [f'Poo {project}', *[f'e {setting}=false'] * bool(setting)] if project else []
    commands = [*prepared, *(instead.get(step.command, step.command) for step in steps)]
    answers = engines.official(sample, commands, ['-e', f'{setting}=false'] if setting else [])[len(prepared):]
    return otherwise(steps, official, answers)


def described(sample, functions, listing):
    """the pinned release is wrong about most webassembly functions. they begin and end where the code section says, and their
    instructions are the ones that formats.py wrote."""
    data, at, ends = sample.read_bytes(), 8, {}

    def number():
        nonlocal at
        value = shift = 0
        while True:
            byte = data[at]
            at += 1
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value

    while at < len(data):
        kind, at = data[at], at + 1
        end = number() + at
        if kind == 10:
            for _ in range(number()):
                body = number() + at
                for _ in range(number()):
                    number()
                    at += 1
                ends[at] = at = body
        at = end
    names = [name for name, _ in NEWER]
    for cmd, right, found in [('aflj (every function)', ends, {f['offset']: f['offset'] + f['size'] for f in functions}),
                              ('pdfj (newer instructions)', names, [op.get('disasm') for op in listing(list(ends)[3])['ops']])]:
        row = dict(suite='known', stage='aaa', cmd=cmd, status='equal' if found == right else 'different')
        yield row if found == right else dict(row, first=[str(right)[:160], str(found)[:160]])


# an edit by its stage name, and the reports that show it. {f} is a function, {g} another one and {v} a variable of {f}.
EDITS = [
    ('renamed', ['afn renamed @ {f}'], ['afl', 'aflj', 'fl', 'flj', 'agC json', 'pdf @ {f}']),
    ('commented', ['CC first note @ {f}', 'CCu second note @ {f}+1'], ['CCl', 'CClj', 'CC. @ {f}', 'CCfj @ {f}', 'pd 2 @ {f}', 'pdj 2 @ {f}']),
    ('flagged', ['f spot 4 @ {f}+1', 'fr spot place', 'fN place Place', 'fC place note'], ['fl', 'flj', 'flt', 'fdj @ {f}+2', 'pd 2 @ {f}']),
    ('marked', ['Cd 4 @ {f}', 'm+ mark_one {f}+4 "a note" @ {f}'], ['Cdl', 'Cdlj', 'ml', 'mlj', 'mdt @ {f}', 'pd 2 @ {f}', 'pdj 2 @ {f}']),
    ('typed', ['td "struct pair_s { int a; char b[4]; };"', 'td "enum hue_e { red, green = 5, blue = 0x100000000 };"',
               'td "typedef struct pair_s Pair;"'],
     ['ts pair_s', 'tsj pair_s', 'te hue_e', 'tej hue_e', 'tec hue_e', 'tj', 'tsj', 'tej', 'ttj', 'pf ? (pair_s) pair', 'pfj ? (pair_s) pair']),
    ('hinted', ['Cd- 4 @ {f}', 'ahi 10 @ {f}+1', 'ahh @ {f}', 'ahd nothing @ {f}'], ['ahl', 'ahlj', 'pd 3 @ {f}', 'pdj 3 @ {f}', 'aoj 1 @ {f}']),
    ('variable', ['afvn count {v} @ {f}', 'afvt count "unsigned int" @ {f}'],
     ['afvl @ {f}', 'afvlj @ {f}', 'afij @ {f}', 'pdf @ {f}', 'afvxj @ {f}']),
    ('linked', ['axd {f} @ {g}', 'axC {f} @ {g}+1'], ['axl', 'axlj', 'axt @ {f}', 'axtj @ {f}', 'axfj @ {g}']),
]


def complete(project, types):
    """add what the pinned release leaves out of a project: every argument of a function type but the last, which tfj lists,
    and which functions have debug information."""
    arguments = {f['name']: ''.join(f"func.{f['name']}.arg.{at}={arg['type']},{arg['name']}\n"
                                    for at, arg in sorted(enumerate(f['args']), key=lambda item: str(item[0]))) for f in json.loads(types)}
    project = re.sub(r'(?m)^func\.(.*)\.arg\.0=.*\n', lambda line: arguments[line[1]], project)
    return re.sub(r'(?m)^(?=0x\w+=\{"name":"dbg\.|.*"origin":"DWARF")(.*?)(?=,"bbs":)', r'\1,"debuginfo":true', project)


def accepted(engines, known):
    return {} if engines.patched else known


def whole(engines, project, types):
    """a project of the native program with everything in it."""
    return project if engines.patched else complete(project, types)


def as_released(project, native):
    """a project of the browser without its marks on what a person named or typed, and with the native value of the settings that
    differ on purpose."""
    if VARIADIC not in native:
        project = project.replace(VARIADIC, '')
    mark = r'"manual_\w+":true'
    # a native program with the patches has the marks too.
    text = project if '"manual_' in native else re.sub(f'{mark},|,{mark}', '', project)
    for name, (value, _) in SETTINGS.items():
        if own := re.search(rf'(?m)^{re.escape(name)}=.*$', native):
            text = text.replace(f'\n{name}={value}\n', f'\n{own[0]}\n')
    return text


def marked(project):
    """the functions that a person edited, as the browser marks them, so that a later analysis keeps names and types."""
    return [(re.search(r'"name":"([^"]*)"', line)[1], *re.findall(r'"(manual_\w+)":true', line))
            for line in project.split('\n') if '"manual_' in line]


def unlike(native, browser):
    """the lines that only one of two texts has."""
    theirs, mine = (Counter(text.split('\n')) for text in (native, browser))
    return ['-' + line for line in (theirs - mine).elements()] + ['+' + line for line in (mine - theirs).elements()]


# the official program forgets this about a function when it saves, and the next analysis counts the arguments of its calls again.
VARIADIC = ',"variadic":true'
KEPT_VARIADIC = 'A saved function keeps that it takes variable arguments'


def variadic(project):
    return [re.search(r'"name":"([^"]*)"', line)[1] for line in project.split('\n') if VARIADIC in line]


def compare_projects(native, browser, marks, called=None):
    """a project saved by the browser against the completed one of the official program after the same commands. called has the
    functions with variable arguments that the browser saved before."""
    if marked(browser) != marks:
        return dict(status='different', first=['marks', marks, marked(browser)])
    if called is not None and variadic(browser) != called:
        return dict(status='different', first=['variadic', called, variadic(browser)])
    text = as_released(browser, native)
    if text == native:
        return dict(status='expected', reason=KEPT_VARIADIC) if variadic(browser) != variadic(native) else dict(status='equal')
    return dict(status='different', answer=written(['\n'.join(unlike(native, text)).encode()]), first=first_line(native.encode(), text.encode()))


def untyped(project):
    """a pattern for the functions whose return type is unknown. the pinned release opens them as ones that return void."""
    names = set(re.findall(r'(?m)^(.*)=func$', project)) - set(re.findall(r'(?m)^func\.(.*)\.ret=', project))
    return '|'.join(map(re.escape, names)) or '(?!)'


def opened(names, steps, reopened, shown, browser):
    """answers that the pinned release changes when it opens a project. it also forgets which functions have debug
    information. the browser keeps what the official program showed before."""
    void = re.compile(rb'((?<![\w.])|(?<=\\n))void (?=(%s)\()' % names.encode())
    # the comment behind a call has a space for the type, also when there is none.
    comment = re.compile(rb'(?<=; )void(?= (%s)\()' % names.encode())
    return {step[:2]: (written([mine.text]), 'Opening a project keeps unknown return types and debug information')
            for step, theirs, before, mine in zip(steps, reopened, shown, browser)
            if theirs.text != mine.text and mine.text in (void.sub(b'', theirs.text), void.sub(b'', comment.sub(b'', theirs.text)), before.text)}


def renamed(name, signature, steps, official, project):
    """a function with debug information keeps its signature when it gets the name renamed. the pinned release drops it.
    returns what the official answers are with the signature, and the same as recorded answers."""
    returned, declared = (part.encode() for part in signature.split(name + '(', 1))

    def kept(listed):
        # a listing says where each argument is. one with another name or type than in the signature has a line of its own.
        if re.sub(rb' @ [^,)]*', b'', listed[1]) == declared:
            return returned + b'renamed(' + listed[1] + b';'
        placed = [part for part in listed[1][:-1].split(b', ') if b' @ ' in part and part.split(b' @ ')[0] not in declared[:-1].split(b', ')]
        return returned + b'renamed(' + declared + b';' + b''.join(b'\n|           ; arg ' + part for part in placed)

    shown = [Answer(status, re.sub(rb'\brenamed\(([^)]*\));', kept, text)) for status, text in official]
    lines = re.findall(rf'(?m)^(?:{re.escape(name)}=func|func\.{re.escape(name)}\..*)$', project)
    known = {step[:2]: written([want.text]) for step, theirs, want in zip(steps, official, shown) if theirs != want}
    known[steps[-1].stage, 'Ps'] = written(['\n'.join(sorted('+' + line.replace(name, 'renamed', 1) for line in lines)).encode()])
    return shown, {key: (answer, 'A renamed function keeps the signature from its debug information') for key, answer in known.items()}


def wide(text):
    size = b'"type":"hue_e","kind":"enum","size":%d'
    return text.replace(size % 32, size % 64)


def widened(steps, official):
    """hue_e has a value that needs 64 bits. the pinned release counts 32 for every enum."""
    return {step[:2]: (written([wide(theirs.text)]), 'An enum with a value above 32 bits has 64')
            for step, theirs in zip(steps, official) if wide(theirs.text) != theirs.text}


# opening a project loses these in the pinned release: const of an argument, types whose names hold commas, sizes of classes.
CPLUSPLUS = ('classes', 'templates')


def with_members(project):
    """a project of the native program with what it changes in the types of c++: a dot in the name of a member, and that a
    function in a member takes any arguments."""
    project = re.sub(r'(?m)^(struct\.(.+)\._vptr)_(?=\2=)', r'\1.', project)
    for name in set(re.findall(r'(?m)^struct\..*\(\*+(\w+)\)\(\.\.\.\)', project)):
        project = re.sub(rf'(?m)^func\.{name}\.ret=.*\n', lambda line: f'{line[0]}func.{name}.variadic=true\n', project)
    return project


def as_saved(steps, reopened, shown, browser):
    """lists of a c++ program in which each record is the one that the official program shows after opening the project, or the
    one it showed before saving."""
    found = {}
    for step, theirs, before, mine in zip(steps, reopened, shown, browser):
        if theirs.text == mine.text or not mine.text.startswith(b'['):
            continue
        after, first, own = (json.loads(wide(answer.text)) for answer in (theirs, before, mine))
        if len(own) == max(len(after), len(first)) and all(record in after or record in first for record in own):
            found[step[:2]] = (written([mine.text]), 'Opening a project keeps the types of c++')
    return found


def through_project(engines, suite, sample, before, after, recorded, marks=[], debugged=None):
    """run steps and save. then both programs open the project of the browser, save it again and run more steps. debugged is
    the name and signature of a function with debug information that is renamed."""
    first, second = ([step.command for step in steps] for steps in (before, after))
    with TemporaryDirectory() as folder:
        path, again = Path(folder, 'saved.rzdb'), Path(folder, 'again.rzdb')

        def saved(stage, native, answer, called=None):
            row = dict(suite=suite, stage=stage, cmd='Ps', **compare_projects(native, engines.project(answer), marks, called))
            return settle(row, *recorded.get((stage, 'Ps'), (None, None)))

        shown = official = engines.official(sample, [*first, f'Ps {path}', 'tfj', *second])
        types = official.pop(len(first) + 1).text
        cplusplus, lost = sample.name in CPLUSPLUS, []
        saved_by = lambda path: (with_members if cplusplus and not engines.patched else str)(whole(engines, path.read_text(errors='replace'), types))
        native = saved_by(path)
        texts = Path(folder, 'texts.rzdb')
        known = whole_texts(engines, sample, [*before, Step('texts', 'Ps', f'Ps {texts}')], official[:len(first) + 1])
        if texts.exists():
            found = saved_by(texts)
            # the name of the user has the number of the process.
            for name in ('cfg.user', *filter(None, WHOLE_TEXTS[sample.name][:1])):
                line = re.compile(rf'(?m)^{re.escape(name)}=.*$')
                found = line.sub(line.search(native)[0], found)
            if found != native:
                difference = written(['\n'.join(unlike(native, found)).encode()]), WHOLE_TEXT
                known |= {(stage, 'Ps'): difference for stage in [before[-1].stage, *['restored'] * cplusplus]}
            recorded = known | recorded
        if debugged:
            shown, known = renamed(*debugged, before, official, native)
            recorded = {**accepted(engines, known), **recorded}
        browser = engines.browser(sample, [*first, f'@project {path}'])
        yield from rows(suite, before, engines.with_status(official, sample, first), browser[:len(first)],
                        {**accepted(engines, widened(before, official)), **recorded})
        if len(browser) <= len(first):
            raise ValueError('The browser engine did not save the project')
        yield saved(before[-1].stage, native, browser[-1])
        path.write_bytes(browser[-1].text)
        names = untyped(path.read_text(errors='replace'))
        if refused := engines.refusal(sample, path):
            row = dict(suite=suite, stage='restored', cmd='Poo', status='different', first=['refused', refused.decode(), None], answer=written([refused]))
            yield settle(row, *recorded.get(('restored', 'Poo'), (None, None)))
            # what it had before it saved is the reference then.
            theirs = official = engines.with_status(shown[:len(first)] + shown[len(first) + 1:], sample, [*first, *second])[len(first):]
        else:
            # the project brings the setting of the browser along.
            prepared = [f'Poo {path}', f'Ps {again}', 'tfj']
            if cplusplus and not engines.patched:
                lost = engines.fatal(sample, prepared, second, '--resume', path)
            asked = [cmd for cmd in second if cmd not in lost]
            _, _, types, *official = engines.official(sample, [*prepared, *asked])
            recorded = whole_texts(engines, sample, [step for step in after if step.command in asked], official, path) | recorded
            theirs = engines.with_status(official, sample, asked, '--resume', path)
            if lost:
                row = dict(suite=suite, stage='restored', cmd='Poo', status='different', first=['engine', 'stopped at ' + ', '.join(lost)], answer=written([b'']))
                yield settle(row, row['answer'], 'The pinned release crashes')
            for cmd in lost:
                at = second.index(cmd)
                before_it = shown[:len(first)] + [shown[len(first) + 1 + at]]
                theirs[at:at] = engines.with_status(before_it, sample, [*first, cmd])[-1:]
            official = theirs
        if refused or cplusplus:
            native = re.sub(r'(?m)^(?=rap\.loop=)', f'prj.file={path}\n', native)
        else:
            native = re.sub(rf'(?m)^func\.({names})\.ret=void\n', '', whole(engines, again.read_text(errors='replace'), types.text))
        browser = engines.browser(sample, [f'@restore {path}', f'@project {again}', *second])[1:]
        if browser:
            yield saved('restored', native, browser.pop(0), variadic(path.read_text(errors='replace')))
        kept = opened(names, after, official, shown[len(first) + 1:], browser)
        yield from rows(suite, after, theirs, browser, {**accepted(engines, {**kept, **widened(after, official), **(as_saved(after, official, shown[len(first) + 1:], browser) if cplusplus else {})}), **recorded})




def edits(engines, sample, recorded):
    """names, comments, flags, marks, types, hints, variables and references set by hand, saved and opened again."""
    functions = json.loads(engines.official(sample, ['aaa', 'aflj'])[1].text or '[]')
    if not functions or sample.name in TEXTS:
        return
    # the first function with variables, if there is one.
    variables = lambda f: [v['name'] for v in f.get('stackvars', []) + f.get('regvars', [])]
    f = max(functions, key=lambda f: bool(variables(f)))
    names = dict(f=hex(f['offset']), g=hex(functions[-1]['offset']), v=(variables(f) or [None])[0])
    before, after = [Step('edited', 'aaa', 'aaa')], {}
    for stage, commands, shown in EDITS:
        if stage == 'variable' and not names['v']:
            continue
        for text in commands + shown:
            fill = lambda values: re.sub(r'\{([fgv])\}', lambda name: values[name[1]], text)
            step = Step(stage, fill(dict(f='function', g='other', v='variable')), fill(names))
            before.append(step)
            if text in shown:
                after[step.label] = step._replace(stage='restored')
    marks = [('renamed', 'manual_name', *['manual_name', 'manual_type'] * bool(names['v']))]
    debugged = (f['name'][4:], f['signature']) if f['name'].startswith('dbg.') else None
    yield from through_project(engines, 'edits', sample, before, list(after.values()), recorded, marks, debugged)


def resume(engines, sample, recorded):
    """a project saved after a quick analysis, opened again and analysed further."""
    if sample.name in TEXTS:
        return
    after = [Step('restored', cmd, cmd) for cmd in STAGED]
    after += [Step(stage, cmd, cmd) for stage in STAGES[1:] for cmd in (stage, *STAGED)]
    yield from through_project(engines, 'resume', sample, [Step('aa', 'aa', 'aa')], after, recorded)


# reports that show what debug information says about a function.
DEBUGGED = ['afi', 'afij', 'afs', 'afvl', 'afvlj', 'agf json', 'pdf', 'pdfj', 'ix.', 'ix.j']

REOPENED = ['Ps saved.rzdb', 'Poo saved.rzdb']
# what the browser engine does on purpose in its own way: the command it is about and a session of its own.
OWN = [
    ('afs', ['aa', 'afs char *pick(int a) @ sym.choose', 'afs @ sym.choose', 'afl']),
    ('afs', ['aa', 'afs int choose(void) @ sym.choose', 'afs @ sym.choose']),
    ('afs', ['aa', 'afs int sym.choose(int a, int b) @ sym.choose', 'afs @ sym.choose']),
    ('afs', ['aa', 'afs int other @ sym.choose', 'afs @ sym.choose']),
    ('afs', ['aa', 'afs int choose(const char *text, ...) @ sym.choose', *REOPENED, 'afs @ sym.choose']),
    ('afs', ['aa', 'afs int choose(int (*pick)(int a, char *b)) @ sym.choose', *REOPENED, 'afs @ sym.choose']),
    ('afs', ['aa', 'afs int choose(int (*rows)[3]) @ sym.choose', 'afvl @ sym.choose', *REOPENED, 'afs @ sym.choose']),
    ('afs', ['aa', 'afs int (*pick(int which))(char name) @ sym.choose', 'afs @ sym.choose', 'afl']),
    ('afvn', ['aaa', 'afn renamed @ sym.choose', 'afvn count arg1 @ sym.choose', 'aaa', 'afl', 'afvl @ renamed']),
    ('afvn', ['aaa', 'afn renamed @ sym.choose', 'afvn count arg1 @ sym.choose', *REOPENED, 'aaa', 'afl', 'afvl @ renamed']),
    ('afvt', ['aa', 'afvt var_1ch "int (*)[3]" @ entry0', 'afvl @ entry0']),
    ('afvt', ['aa', 'td "struct grow_s { int a; };"', 'afvt var_10h "struct grow_s" @ entry0', 't- grow_s',
              'td "struct grow_s { int a; int b; };"', *REOPENED, 'afvl @ entry0']),
    ('te', ['td "enum sum_e { a = 1 << 4, b = (2 + 3) * 2 };"', 'te sum_e']),
    ('te', ['td "enum low_e { low = -1 };"', *REOPENED, 'te low_e']),
    ('te', ['td "enum top_e { top = 1u << 31, rest = ~top };"', 'te top_e']),
    ('tec', ['td "enum long_names_e { one = 1 };"', 'tec long_names_e']),
    ('tf', ['td "int (*choose(int which))(char name);"', 'tf choose', *REOPENED, 'tf choose']),
    ('ts', ['td "struct room_s { char text[4 * 2]; };"', 'ts room_s']),
    ('ts', ['td "struct size_s { char text[sizeof(int) * 2]; };"', 'ts size_s']),
    ('ts', ['td "struct mix_s { int a, b[4], *c; };"', 'ts mix_s']),
    ('ts', ['td "struct open_s { int read; int (*open)(int); };"', 'ts open_s']),
    ('ts', ['td "typedef struct late_s late_s; struct late_s { int a; };"', 'ts late_s']),
    ('ts', ['td "typedef struct node_s node_s;"', 'td "struct node_s { int a; };"', 'ts node_s']),
    ('ts', ['td "struct wide_s { int größe; };"', *REOPENED, 'ts wide_s']),
    ('ts', ['td "struct hook_s { int (*call)(int a, char *b); };"', *REOPENED, 'ts hook_s']),
    ('tsc', ['td "struct look_s { const struct tm *when; };"', 'tsc look_s']),
    ('tsc', ['td "struct grid_s { int (*rows)[3]; int *cells[3]; };"', 'tsc grid_s', *REOPENED, 'ts grid_s']),
    ('tt', ['td "typedef struct both_s { int a; } both_s, *both_p;"', 'tt both_p']),
    ('tt', ['td "typedef struct { int a; } plain_t;"', *REOPENED, 'tt plain_t']),
    ('ttc', ['td "typedef int (*pick_t)(int a, char *b);"', *REOPENED, 'ttc pick_t']),
    ('ahb', ['aa', 'ahb 16 @ 0x400212', 'pdj 4 @ 0x400204']),
    ('ahb', ['aa', 'afs int puts(int number) @ sym.choose', 'tn- exit', 'ahb 32 @ sym.half', 'pd 1 @ sym.half', 'afs @ sym.choose', 'tn']),
    ('tn', ['tn- exit', 'e asm.arch=arm', 'tn']),
    ('afbet', ['aa', 'afbet main none', 'af-*', 'af @ main', 'afb @ main']),
    ('aessu', ['aa', 'aei', 'aeim', 'aeip @ main', 'aessu 0x40020b', 'ar rip']),
    ('aessue', ['aa', 'aei', 'aeim', 'aeip @ main', 'aessue rip,0x400212,-,!', 'ar rip']),
    ('f-', ['fa entry0 other', 'f- @ entry0', 'f new 1 @ 0x100', 'fl']),
    ('pdj', ['aa', 'pdj 40 @! 16']),
    ('pdj', ['om 3 0x9000 256 $s-16', 'pdj 1 @! 16 @ 0x9000']),
    ('abll', ['aa', 'abll']),
    ('afM', ['aa', 'afb+ $F $S+0x90000000 16', 'afM']),
    ('aau', ['aa', 'afb+ $F $S+0x90000000 16', 'aau']),
    ('/ae', ['/ae 0x48,rbp']),
    ('aoma', ['e asm.arch=ppc', 'aoma']),
    ('wc', ['e io.cache=true', 'aaa', 'wc']),
    ('fl=', ['fl=']),
    ('flt', ['f high 0x98470000 @ 0x100', 'flt~high']),
    ('cu', ['cu 0x10']),
    ('pb', ['pb 8 65536 @ 0x400000']),
    ('Ps', ['e io.cache=true', 'wx 84c0c3 @ entry0', 'af @ entry0', *REOPENED, 'Ps again.rzdb', 'cat again.rzdb~name":"entry0","bits']),
]


def session(engines, suite, sample, command, commands, name):
    """one row for a whole session, because the pinned release does not survive all of them."""
    reference = engines.split([*engines.native, engines.rizin], sample, commands)
    answers = engines.browser(sample, commands)
    row = dict(suite=suite, stage='open', cmd=name, command=command, status='equal')
    mine, theirs = (b''.join(answer.text for answer in answers) for answers in (answers, reference))
    if len(reference) < len(commands) or mine != theirs:
        row.update(status='different', answer=written(b'%d %s' % answer for answer in answers), first=first_line(theirs, mine))
        if len(reference) < len(commands):
            row['first'][:2] = ['engine', f'stopped at {commands[len(reference)]}']
    return row


def own(engines, sample, recorded):
    if sample.name != 'functions.elf':
        return
    with TemporaryDirectory() as folder:
        copy = Path(folder, sample.name)
        copyfile(sample, copy)
        for command, case in OWN:
            commands, name = [re.sub(r'\w+\.rzdb', lambda name: f'{folder}/{name[0]}', cmd) for cmd in case], '; '.join(case)
            yield settle(session(engines, 'own', copy, command, commands, name), *recorded.get(('open', name), (None, None)))


def debug(engines, sample, recorded):
    """debug information with full source paths, and of a file that is opened at another base. the pinned release has neither,
    so there the reference is its answer at the base of the file with every address moved."""
    if sample.name not in ('dwarf4', 'edited'):
        return
    listing = engines.official(sample, ['aaa', 'aflj'])[1].text
    if sample.name == 'edited':
        # after aaa there is nothing left for aaS, but the pinned release seldom survives it.
        commands = ['aaa', 'aaS', 'aaS', 'aflj']
        row = session(engines, 'debug', sample, 'aaS', commands, '; '.join(commands))
        yield row if engines.patched or row['status'] == 'equal' else settle(row, written([b'0 ', b'0 ', b'0 ', b'0 ' + listing]), 'The pinned release crashes')
        return
    commands = ['e asm.debuginfo.abspath=true', 'ix', 'ixj']
    official = engines.official(sample, commands)
    # the list in text has full paths in both programs.
    path = official[1].text.split(b'\t')[1]
    full = official[2].text.replace(b'"%s"' % path.split(b'/')[-1], b'"%s"' % path)
    known = {('paths', 'ixj'): (written([full]), 'A setting asks for full source paths')}
    yield from rows('debug', [Step('paths', cmd, cmd) for cmd in commands], official, engines.browser(sample, commands), accepted(engines, known))

    def moved(text):
        text = re.sub(rb'\b0x(0*)4([0-9a-f]{5})\b', rb'0x\g<1>9\2', text)
        return re.sub(rb'(?<=":)4[12]\d{5}\b', lambda at: b'%d' % (int(at[0]) + 0x500000), text)

    at = next(f['offset'] for f in json.loads(listing) if f['name'] == 'dbg.area')
    usual, base = ([*(Step('moved', cmd, cmd) for cmd in ('iSj', 'ix', 'ixj', 'aaa')),
                    *(Step('moved', f'{cmd} @ area', f'{cmd} @ {start:#x}') for cmd in DEBUGGED)] for start in (at, at + 0x500000))
    wanted = [moved(answer.text) for answer in engines.official(sample, [step.command for step in usual])]
    commands = [step.command for step in base]
    official = engines.official(sample, commands, ['-B', '0x900000'])
    known = {step[:2]: (written([want]), 'Debug information follows a file that is opened at another base')
             for step, want, theirs in zip(base, wanted, official) if want != theirs.text}
    yield from rows('debug', base, official, engines.browser(sample, commands, base='0x900000'), accepted(engines, known))


# bytes changed through the cache at the seek, and in one file each at another place.
WRITES = {
    'functions.elf': ['wx 9090', 'wa inc eax @ $$+2', 'wz text @ 0x401350', 'wv4 0x11223344 @ 0x401360', 'wox 0x20 @ $$+8!4', 'w1+ 3 @ $$+16'],
    'tiny': ['wx 9090', 'wa nop @ $$+2', 'wz text @ obj.data_start', 'wv8 0x1122334455667788 @ $$+16'],
    'pe64.exe': ['wx cc', 'wv4 0x11223344 @ $$+4'],
    'a64.o': ['wx 1f2003d5', 'wv4 0x11223344 @ sym.main+4'],
    'raw.bin': ['wx ff00ff @ 0x10', 'wz text @ 0xf0', 'wv2 0x1234 @ 0x80'],
}
CACHED = ['wcj', 'p8 64', 'pxj 32', 'pd 6', 'pdj 6']


def writes(engines, sample, recorded):
    """edits stay in the cache until they are committed, and then reach the file like with the official program."""
    if sample.name not in WRITES:
        return
    edits = WRITES[sample.name]
    with TemporaryDirectory() as folder:
        # both sides see the same path.
        copy = Path(folder, sample.name)
        copyfile(sample, copy)
        cached = [*edits, *CACHED]
        steps = [Step('cached', cmd, cmd) for cmd in cached]
        official = engines.official(copy, cached, ['-e', 'io.cache=true'])
        after = ['wci', *CACHED]
        browser = engines.browser(copy, [*cached, '@file', '@commit', '@file', *after[1:]], write=1, cache=1)
        yield from rows('writes', steps, official, browser[:len(cached)], recorded)
        original = sample.read_bytes()
        saved = engines.official(copy, [*edits, *after], ['-w', '-e', 'io.cache=true'])[len(edits):]
        saved[0] = Answer(None, copy.read_bytes())
        found = browser[len(cached):]
        yield from rows('writes', [Step('cached', 'the file', 'p8')], [Answer(None, original)], found[:1], recorded)
        emptied = {('committed', 'wcj'): ('[]\n', 'A commit empties the cache, so a later change of the file is not covered by an old one')}
        yield from rows('writes', [Step('committed', 'wci (the file)', 'wci'), *(Step('committed', cmd, cmd) for cmd in CACHED)],
                        saved, found[2:], accepted(engines, emptied))


# these hide or stop the output, and with it the marks between answers.
UNCHANGED = ('scr.null', 'scr.pager', 'scr.tee', 'scr.breakword')


def settings(engines, sample, recorded):
    """every setting: its first value, and what it says after a change that stays in the session."""
    if sample.name not in ('tiny', 'a64be.o'):
        return
    listed = sorted(json.loads(engines.official(sample, ['elJ'])[0].text), key=lambda case: case['name'])
    steps = []
    for case, answer in zip(listed, engines.official(sample, ['e ' + case['name'] for case in listed])):
        read, old, kind = 'e ' + case['name'], answer.text.decode().strip(), case['flags'].split(',')[0]
        steps.append(Step('open', read, read))
        new = next((option for option in case['options'] if option != old), None if case['options'] else 'sample')
        if kind == 'bool':
            new = 'false' if old == 'true' else 'true'
        elif kind == 'integer':
            new = int(old, 0) + 1
        if new is not None and case['name'] not in UNCHANGED and not READ_ONLY.match(case['name']):
            steps += [Step('changed', read, cmd) for cmd in (f'{read}={new}', read, f'{read}={old}')]
    commands = [step.command for step in steps]
    official = engines.official(sample, commands)
    known = {('open', 'e ' + name): (value + '\n', reason) for name, (value, reason) in SETTINGS.items()}
    known['changed', 'e scr.interactive'] = '\0false\n\0', 'A view that waits for a key would never return'
    known['changed', 'e scr.highlight'] = '\0sample\n\0', 'Words are highlighted on the way to a terminal, and a session has none'
    for row in rows('settings', steps, engines.with_status(official, sample, commands), engines.browser(sample, commands),
                    accepted(engines, known)):
        # an empty value is a value.
        yield dict(row, status='equal') if row['status'] == 'unavailable' else row


INPUTS = ['', 'a', 'af', 'afl', 'afl~', 'aflj', 'pd', 'pdf @ ', 'pdf @ s', 's sym', 's nosuch', 'e asm', 'e asm.a', 'e asm.arch=a', 'iz', '?', 'zzz',
          't', 'ts ', 'afn new @ en', 'CC note @ m', 'axt sec', 'pd 5; af', 'L']


def completion(engines, sample, recorded):
    """the pinned release completes a line on a terminal only, so its libraries answer through the adapter."""
    if sample.name not in ('tiny', 'functions.elf'):
        return
    commands = ['aa', *('@complete ' + text for text in INPUTS)]
    steps = [Step('aa', 'aa', 'aa'), *(Step('aa', f'completion of "{text}"', '@complete j') for text in INPUTS)]
    yield from rows('completion', steps, engines.adapter(sample, commands), engines.browser(sample, commands), recorded)


def architecture_records(reports):
    # rizin 0.9.1 writes the members of an object inside array brackets.
    # accept this one envelope only when the independent quiet list agrees.
    raw = reports['Laj'].strip()
    if raw.startswith('["') and raw.endswith(']'):
        raw = '{' + raw[1:-1] + '}'
    rows = json.loads(raw)
    names = reports['Laq'].split()
    if not isinstance(rows, dict) or sorted(rows) != sorted(names) or not rows:
        raise ValueError('Architecture catalog differs from Laq')
    for name, rec in rows.items():
        cpus = json.loads(reports['Lacj ' + name])
        if not isinstance(cpus, list) or not all(isinstance(cpu, str) for cpu in cpus):
            raise ValueError('Invalid CPU catalog for ' + name)
        yield name, dict(bits=[int(n) for n in rec['bits'].split()], features=rec['features'],
                         cpus=sorted(cpus), license=rec.get('license'))


def facts(engines, sample, recorded):
    """what the sources state about the sample against each engine, because both can agree on something wrong."""
    # nobody states anything about a file of one's own.
    if sample.name not in FACTS:
        return
    arch, bits, endian, entry, functions = FACTS[sample.name]
    commands = ['iIj', 'iej', 'isj']
    for engine, answers in (('native', engines.official(sample, commands)), ('package', engines.browser(sample, commands))):
        info, entries, symbols = (json.loads(answer.text) for answer in answers)
        listed = {symbol['name'] for symbol in symbols if symbol.get('type') in ('FUNC', 'METH') and not symbol.get('is_imported')}
        # an object of windows or macos has an underscore in front, java and dex the type and the arguments around it.
        named = lambda name: listed & {name, '_' + name, f'int {name}()'} or name in {symbol['name'].lstrip('_') for symbol in symbols}
        found = dict(arch=info.get('arch'), bits=info.get('bits'), endian=info.get('endian'), entry=[each['vaddr'] for each in entries],
                     functions=sorted(listed) if functions == () else [name for name in functions or () if named(name)])
        stated = dict(arch=arch, bits=bits, endian=endian, entry=entry, functions=list(functions or ()))
        for fact, value in stated.items():
            if value is None or fact == 'functions' and functions is None:
                continue
            answer = found[fact]
            row = dict(suite='facts', stage=engine, cmd=fact, status='equal')
            if value not in answer if fact == 'entry' else value != answer:
                row.update(status='different', first=['stated and read', json.dumps(value), json.dumps(answer)], answer=json.dumps(answer))
            yield settle(row, *recorded.get((engine, fact), (None, None)))


def targets(engines, sample, recorded):
    """random bytes read as code of every architecture, with each width, byte order and processor."""
    lists = lambda commands: dict(zip(commands, (answer.text.decode() for answer in engines.official(sample, commands)), strict=True))
    catalog = lists(['Laj', 'Laq'])
    catalog.update(lists(['Lacj ' + name for name in catalog['Laq'].split()]))
    for name, about in architecture_records(catalog):
        if 'd' not in about['features']:
            continue
        # the pinned release crashes when it describes a conditional call of the z80. the mask of
        # an instruction that ends behind the block is written behind its buffer: the c166 has one there.
        reports = ['pd 48', 'pi 48'] if name == 'z80' else ['pdj 48 @! 512' if name == 'c166' else 'pdj 48 @! 1024', 'aoj 24']
        steps = []
        for bits, order, cpu in product(about['bits'], ('little', 'big'), about['cpus'] or ['']):
            chosen = f"e asm.arch={name}; e asm.cpu={cpu}; e asm.bits={bits}; e cfg.bigendian={'true' if order == 'big' else 'false'}"
            steps += [Step('open', f'{name} {bits} {order} {cpu}'.strip(), f'{chosen}; {report}') for report in reports]
        commands = [step.command for step in steps]
        reference = [Answer(status, text) for (status, _), (_, text) in zip(engines.adapter(sample, commands), engines.official(sample, commands))]
        yield from rows('targets', steps, reference, engines.browser(sample, commands), recorded)


def extensions(engines, sample, recorded):
    """the plug-ins that no other report asks: each hash, cipher and demangler once, and each parser on random bytes and on programs."""
    lists = lambda commands: [answer.text.decode() for answer in engines.official(sample, commands)]
    yield from decompiled(engines, sample, recorded)
    if sample.name != 'random.bin':
        parser, info = lists(['e asm.parser', 'iIj'])
        if (json.loads(info or '{}').get('arch') or '-') != parser.strip().split('.')[0]:
            return
        groups = [[plugins.Case('parser', parser.strip(), 'on the first functions', command) for command in plugins.PSEUDO]]
        groups += [plugins.MADE_UP] if sample.name == 'arm.o' else []
    else:
        algorithms, readers, *catalog = lists(['Lhq', 'Lpq', 'Laj', 'Laq'])
        catalog = dict(Laj=catalog[0], Laq=catalog[1])
        catalog.update(zip(names := ['Lacj ' + name for name in catalog['Laq'].split()], lists(names), strict=True))
        catalog = dict(architecture_records(catalog))
        groups = [plugins.hashes(algorithms.split()), plugins.ciphers(), plugins.names(), plugins.parsers(readers.split(), catalog)]
        chosen = list(plugins.assemblers(catalog))
        listings = [lists([f'{how}; pi 200 @! 1024 @ 0'])[0] for _, _, how in chosen]
        groups += filter(None, (plugins.assembled(*each, listing) for each, listing in zip(chosen, listings)))
        yield from standards(engines, sample, recorded)
        yield from sources(engines, sample, recorded)
        yield from linked(engines, sample, recorded)
    for cases in map(list, groups):
        steps = [Step('open', f'{case.family} {case.name} {case.about}', case.command) for case in cases]
        commands = [step.command for step in steps]
        # both engines print one byte of this checksum and three that nobody wrote.
        cut = lambda answers: [answer._replace(text=answer.text[:2]) if ' mod255 ' in step.command else answer
                               for step, answer in zip(steps, answers)]
        official = engines.official(sample, commands)
        recorded = whole_texts(engines, sample, steps, official) | recorded
        reference = engines.with_status(official, sample, commands)
        answers = cut(engines.browser(sample, commands))
        answers += [None] * (len(steps) - len(answers))
        yield from rows('plugins', steps, *zip(*map(ended, cut(reference), answers)), recorded)


def sources(engines, sample, recorded):
    """what each file plug-in reads and writes. the ones that need more than a browser has say no and leave the session as it was."""
    def fresh():
        # each engine changes them.
        for name, data in plugins.files().items():
            Path(engines.folder.name, name).write_bytes(data)
        return {name: str(Path(engines.folder.name, name)) for name in plugins.files()}
    for cases in plugins.sources():
        steps = [Step('open', f'{case.family} {case.name} {case.about}', case.command) for case in cases]
        commands = [step.command for step in steps]
        fresh()
        official = engines.official(sample, commands)
        fresh()
        reference = engines.with_status(official, sample, commands)
        yield from rows('plugins', steps, reference, engines.browser(sample, commands, files=fresh()), recorded)
    for url, reason in plugins.REFUSED.items():
        name = url.split(':')[0]
        listed, asked, said, after = (engines.browser(sample, ['olj', 'o ' + url, '@error', 'olj']) + [Answer(None, b'')] * 4)[:4]
        row = dict(suite='plugins', stage='open', cmd=f'io {name} {url}', status='unavailable', reason=reason)
        if asked.status == 0 or not said.text or after != listed:
            row.update(status='different', first=[url, 'refused with a message', asked.status, said.text.decode(errors='replace')])
        yield row


def linked(engines, sample, recorded):
    """the plug-ins of the package that the official program does not have, against the same ones in the native reference."""
    if not engines.plugins:
        return
    official = engines.official(sample, ['Laq'])[0].text.decode().split()
    listed = [answer.text.decode() for answer in engines.adapter(sample, ['Laj', 'Laq'])]
    catalog = dict(Laj=listed[0], Laq=listed[1])
    catalog.update((f'Lacj {name}', '[]') for name in listed[1].split())
    own = {name: about for name, about in architecture_records(catalog) if name not in official}
    block = Path(engines.folder.name, 'step7.mc7')
    block.write_bytes(plugins.BLOCK)
    read = {**plugins.devices(), **plugins.rules()}
    files = {name: Path(engines.folder.name, name) for name in read}
    for name, data in read.items():
        files[name].write_bytes(data)
    given = {name: str(path) for name, path in files.items()}
    groups = [(sample, cases) for cases in plugins.linked(own)]
    groups += [(block, [plugins.Case('binary', 'mc7', 'an organization block', command) for command in plugins.OPENED])]
    groups += [(sample.parent / name, cases) for name, cases in plugins.searches() if (sample.parent / name).is_file()]
    for program, cases in groups:
        steps = [Step('open', f'{case.family} {case.name} {case.about}', case.command) for case in cases]
        commands = [step.command for step in steps]
        yield from rows('plugins', steps, engines.adapter(program, commands), engines.browser(program, commands, files=given), recorded)


def decompiled(engines, sample, recorded):
    """every function through the decompiler, against the same plug-in in the native reference."""
    if 'jsdec' not in [plugin['name'] for plugin in engines.plugins] or sample.name == 'random.bin':
        return
    cases = [plugins.Case('core', 'jsdec', 'pdd', 'aa'), plugins.Case('core', 'jsdec', 'pdd', 'pdd @@F')]
    cases += plugins.DECOMPILER if sample.name == 'functions.elf' else []
    steps = [Step('changed' if case.about.startswith('jsdec.') else 'open', f'{case.family} {case.name} {case.about}', case.command) for case in cases]
    commands = [step.command for step in steps]
    # a listing names the file with its folder, the data for a report is named after the time.
    plain = lambda text: re.sub(rb'"issue_\d+"', b'"issue"', text.replace(bytes(sample), sample.name.encode()))
    shown = lambda answers: [answer._replace(text=plain(answer.text)) for answer in answers]
    answers = [shown(ask(sample, commands)) for ask in (engines.adapter, engines.browser)]
    setting = WHOLE_TEXTS.get(sample.name, [None])[0]
    if setting and not engines.patched:
        # the setting counts when the program is read again.
        found = shown(engines.adapter(sample, [f'e {setting}=false', 'oob', *commands])[2:])
        recorded = otherwise(steps, answers[0], found) | recorded
    yield from rows('plugins', steps, *answers, recorded)


def standards(engines, sample, recorded):
    """hashes that python knows and the examples of the standards against each engine."""
    cases = [(f'hash {name}', [f'ph {name} @! 1024 @ 0'], digest) for name, digest in plugins.digests(sample.read_bytes()).items()]
    cases += [('crypto ' + about, commands, answer) for about, commands, answer in plugins.stated()]
    commands = ['e io.cache=true', *(command for _, group, _ in cases for command in group)]
    for engine, answers in (('native', engines.official(sample, commands)), ('package', engines.browser(sample, commands))):
        answers = iter(answers[1:])
        for about, group, answer in cases:
            *_, found = [next(answers).text.decode(errors='replace').strip() for _ in group]
            row = dict(suite='facts', stage=engine, cmd=about, status='equal')
            if found != answer:
                row.update(status='different', first=['stated and read', answer, found], answer=found)
            yield settle(row, *recorded.get((engine, about), (None, None)))


# what the opened file says, and the first instructions.
SAID = 'ij iIj iSj iSSj isj iij iej iMj izj irj ilj iHj ihj flj pdj_8 px_64'.replace(' ', '\n').replace('_', ' ').split('\n')
# only the reader's name chooses it.
CHOSEN = {'prg'}
# the reader wants the ending of the name, which the packaged program does not see.
NAMED = {'mdt'}


def kinds(engines, sample, recorded):
    """a file for each reader is opened by it and says the same as in the release."""
    kind = READERS.get(sample.name)
    if not kind:
        return
    chosen = ['-F', kind] if kind in CHOSEN or sample.name in REFUSED else []
    steps = [Step('open', cmd, cmd) for cmd in SAID]
    official = engines.official(sample, SAID, options=chosen)
    core = json.loads(official[0].text)['core']
    yield known_row('open', 'the reader', kind, core.get('packet') if kind.startswith('xtr.') else core['format'])
    inside = [Answer(None, answer.text.replace(str(sample).encode(), b'/input/0')) for answer in official]
    if kind not in NAMED:
        yield from rows('program', steps, inside, engines.program(sample, SAID, options=chosen if kind in CHOSEN else []), recorded)
    if kind not in CHOSEN:
        yield from rows('opened', steps, official, engines.browser(sample, SAID), recorded)
    if sample.name in REFUSED:
        commands = ['iej', 'iSSj']
        yield from rows('opened', [Step('without -F', cmd, cmd) for cmd in commands], engines.official(sample, commands),
                        engines.browser(sample, commands), recorded)
    if kind == 'any':
        listed = {reader['name'] for reader in json.loads(engines.official(sample, ['iLj'])[0].text)}
        yield known_row('open', 'readers without a sample', [], sorted(listed - WRITTEN.keys() - ELSEWHERE.keys()))


def known_row(stage, cmd, right, found):
    row = dict(suite='known', stage=stage, cmd=cmd, status='equal' if found == right else 'different')
    return row if found == right else dict(row, first=[cmd, str(right)[:160], str(found)[:160]])


SUITES = dict(kinds=kinds, reports=reports, resume=resume, edits=edits, own=own, debug=debug, writes=writes, settings=settings, completion=completion)


def tally(counts):
    return ', '.join(f'{count} {status}' for status, count in sorted(counts.items()))


def expected(suite, sample, plugins=()):
    """the recorded answers for a sample, by stage and command. the ones under * hold for every sample without its own. a package
    with plugins has some of its own."""
    return {(stage, cmd): (answer, reason) for name in [suite, *[suite + ' with plugins'] * bool(plugins)] for owner in ('*', sample.name)
            for reason, entry in REGISTER.items()
            for stage, answers in entry['answers'].get(name, {}).get(owner, {}).items() for cmd, answer in answers.items()}


def read_here(engines, sample):
    """the source files of a program that the native engine finds on this computer. a browser has none of them."""
    said = engines.official(sample, ['ixfj'])[0].text
    return sorted(name for name in json.loads(said or '[]') if Path(name).is_absolute() and Path(name).is_file())


def run(rizin, dist, jobs, patched=False, bare=False):
    """work through (suite name, function, sample) two at a time. rows keep the order of the jobs."""
    thread, opened, failed, totals = local(), [], [], Counter()

    def work(job):
        name, suite, sample = job
        if not hasattr(thread, 'engines'):
            thread.engines = Engines(rizin, dist, patched, bare)
            opened.append(thread.engines)
        start, found, recorded = monotonic(), [], {} if patched else expected(name, sample, thread.engines.plugins)
        try:
            for row in suite(thread.engines, sample, recorded):
                found.append(row)
        except Exception as error:
            failed.append(f'{sample.name}, {name}: {type(error).__name__}: {error}')
        return sample, monotonic() - start, found, recorded

    with ThreadPoolExecutor(2) as pool:
        for sample, results in groupby(pool.map(work, jobs), key=lambda result: result[0]):
            _, seconds, found, recorded = zip(*results)
            found = [dict(name=sample.name, **row) for rows in found for row in rows]
            head = dict(name=sample.name, sha256=digest(sample.read_bytes()), build=opened[0].build, seconds=round(sum(seconds), 1))
            print(*map(partial(json.dumps, ensure_ascii=False), [head, *found]), sep='\n', flush=True)
            counts = Counter(row['status'] for row in found)
            totals += counts
            print(f"{sample.name}, {head['seconds']} s:", tally(counts), file=sys.stderr)
            for row in found:
                if row['status'] == 'different':
                    print('  ', json.dumps(row, ensure_ascii=False)[:600], file=sys.stderr)
            failed += [f'{sample.name}: expected.json has no entry for "{reason}"'
                       for reason in sorted({row['reason'] for row in found if row['status'] == 'expected'} - REGISTER.keys())]
            if counts['different'] and sample.name not in FACTS and (sources := read_here(opened[0], sample)):
                print(f'   native also reads the sources of {sample.name}, which the package cannot see. some of these differences can come '
                      f'from that. compare it where they are missing: {", ".join(sources[:3])}', file=sys.stderr)
            unused = set().union(*recorded) - {(row['stage'], row['cmd']) for row in found}
            failed += [f'{sample.name}: no report for the recorded answer to {", ".join(key)}' for key in sorted(unused)]
    for engines in opened:
        engines.close()
    if not totals:
        failed.append('no reports')
    print(*failed, 'all: ' + tally(totals), sep='\n', file=sys.stderr)
    # matrix.py says what these differences mean.
    return bool(failed or totals['different'] and not (patched or bare))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', choices=SUITES, action='append', help='run only this one. it can be given more than once')
    parser.add_argument('--patched', action='store_true', help='rizin is the program of build.sh --patched')
    parser.add_argument('--bare', action='store_true', help='ask the package without its databases')
    parser.add_argument('rizin', type=Path)
    parser.add_argument('dist', type=Path)
    parser.add_argument('samples', type=Path, nargs='+')
    args = parser.parse_args()
    jobs = [(name, SUITES[name], sample.resolve()) for sample in args.samples for name in args.suite or SUITES]
    sys.exit(run(args.rizin, args.dist, jobs, args.patched, args.bare))
