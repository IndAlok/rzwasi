"""compare a packaged engine with the pinned native release, one json line for each report.
the official program is the reference. command status and completion come from the session adapter linked with its libraries. expected.json has the answers that differ on purpose.
"""
import argparse
from base64 import b64encode
from collections import Counter, namedtuple
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from hashlib import sha256
from itertools import cycle, groupby, product, zip_longest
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
# sha256 of bin/rizin in the official release. a commit between releases has none, any build that names it will do.
RELEASE = None
# nothing of the person who runs this gets into an answer.
ENVIRONMENT = {'HOME': '/nonexistent', 'TERM': 'dumb', 'PATH': os.environ['PATH']}
MARK = 'rzweb_report_boundary'
CORES = cycle(sorted(os.sched_getaffinity(0)))
# seconds for one file in one engine, so a search that never ends cannot stop the run.
LIMIT = 900

STAGES = ('aa', 'aaa', 'aaaa')
# functions asked for each report, a second or two each. no sample has that many.
MOST = 30
OPENING = '''
i ij iq it iA iAj iAq iAt iC iCj iDl iDlj iDlq iDlt iE iEj iEq iEt iE. iE.j iE.q iE.t iH iHj iI iIj iIq iIt iL iLj iLq
iLt iM iMj iMq iMt iR iRj iRt iS iSj iSq iSt iS. iS.j iS.t iSS iSSj iSSt iSS. iSS.j iSS.t iT iTj iV iVj iZ iZj ic icj
icq ict icf icfj icfq icft icm icmj icmq icmt ie iej ieq iet iee ieej ieeq ieet ih ihj ihq iht ii iij iiq iit il ilj ilq
ilt im imj imq imt ir irj irq irt is isj isq ist is. is.j is.q is.t iw iwj iwt ix ixj ixf ixfj iz izj izq izt izz izzj
izzq izzt oml omlj omlq fd fdj fdt fd. fd.j fd.t fi fij fiq fit fl flj flq flt fl. fl.j fl.q fl.t fsl fslj fslq fssl
fsslj ftl t tj tc tcc tccj tcd te tej tf tfj tn tnj ts tsj tt ttc ttj tu tuj C Cj C. C.j CCl CClj CSl CSlj CSlq Cdl Cdlj
Csl Cslj Cslq s shj
'''.split() + ['px 64', 'pxw 32', 'pxj 16', 'p8 32', 'pd 8', 'pD 16', 'pf x4x2d2z', 'pfj x4x2d2z', 'ps']
# a search waits a tenth of a second for its worker, so only some files are searched. three have addresses above 4 gib.
SEARCHES = ['/x 55', '/xj 55', '/xt c3', '/xr 5.', '/z main', '/zj main', '/v1j 1', '/v4 1', '/v4j 1', '/v8j 1', '/V2j 1 3', '/m', '/mj']
# these also show what an analysis says while it runs.
SEARCHED = {'tiny', 'pe64.exe', 'high.elf', 'a64be.o', 'raw.bin', 'linked.macho'}
CHARTS = ['p==', 'p==F', 'p=', 'p=e', 'p=rt']
CHARTED = {'answer.class', 'constant.wasm', 'debug-pie', 'fixture.nes'}
JAVA = ['javac', 'javacj', 'javaf', 'javafj', 'javai', 'javaij', 'javam', 'javamj', 'javap', 'javapj', 'javar 1', 'javas']
DEX = ['dex', 'dexe', 'dexs']
TEXTS = {'strings.wasm'}
# read after each analysis at the seek, and then at every function the native release found.
STAGED = ['afl', 'aflj', 'aflt', 'iSj', 'tj', 'tccj', 'fslj', 'flj', 'axl', 'axlj', 'afij', 'afbj', 'afvlj', 'agf json', 'agc json',
          'agC json', 'aoj 8', 'axtj', 'axfj', 'afxj', 'izx', 'izxj', 'izxq', 'izxt', 'pd 8', 'pdj 8', 'pDj 8', 'pdfj', 'px 64',
          'pxj 8', 'pf x4x2d2z']
FUNCTION = ['afi', 'afij', 'afb', 'afbj', 'afvl', 'afvlj', 'afx', 'afxj', 'agf', 'agf json', 'agf json_disasm',
            'agc json', 'axt', 'axtj', 'axf', 'axfj', 'pdf', 'pdfj', 'pdfs', 'aoj 8', 'ix.', 'ix.j']

REGISTER = json.loads((HERE / 'expected.json').read_text())
SETTINGS = {name: (value, reason) for reason, entry in REGISTER.items() for name, value in entry.get('settings', {}).items()}
# these are only read. a change would reach the host, run commands between the questions or keep the answers of the session.
READ_ONLY = re.compile(r'(cmd|dir|http)[.]|(cfg[.](debug|editor|plugins|user)|dbg[.]backend|file[.](last)?path|log[.]file|prj[.]file)$')

Answer = namedtuple('Answer', 'status text')
# steps with one label answer one row together.
Step = namedtuple('Step', 'stage label command')


class NoJson(ValueError):
    """a report that should be json and is not. it is a row of its own."""
    def __init__(self, command, text):
        self.command, self.said = command, text.decode(errors='replace').strip()[:160]
        super().__init__(f'{command}, no json: {self.said}')

    def row(self, suite, stage='open'):
        return dict(suite=suite, stage=stage, cmd=self.command, status='different', first=['no json', self.said], answer=None)


def parsed(command, answer):
    """a report as data. none when it says that there is nothing."""
    if content(answer.text) == 'unavailable':
        return None
    try:
        return json.loads(answer.text.decode(errors='replace'))
    except ValueError:
        raise NoJson(command, answer.text) from None


def needed(command, answer):
    if (found := parsed(command, answer)) is None:
        raise NoJson(command, answer.text)
    return found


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
    folder.mkdir()
    module = split_section((dist / 'rizin.wasm').read_bytes())[1] + data_section({})
    Path(folder, 'rizin.wasm').write_bytes(module)
    # a copy, because node follows a link and takes the module beside the original.
    Path(folder, 'rizin.js').write_bytes((dist / 'rizin.js').read_bytes())
    assets = {'rizin.js': manifest['assets']['rizin.js'], 'rizin.wasm': dict(bytes=len(module), sha256=digest(module))}
    Path(folder, 'manifest.json').write_text(json.dumps(dict(manifest, assets=assets)))
    return folder


class Engines:
    # source files that debug information names and this computer has. the native engines read them.
    sources = ()

    def __init__(self, rizin, dist, patched=False, bare=False):
        self.rizin, self.dist, self.worker, self.log = Path(rizin).resolve(), Path(dist).resolve(), None, TemporaryFile()
        for path, source in [(self.rizin, '`./build.sh --native -o reference` builds it as reference/bin/rizin'),
                             *((self.dist / name, '`./build.sh` builds a package') for name in ('manifest.json', 'rizin.js', 'rizin.wasm'))]:
            if not path.is_file():
                raise FileNotFoundError(f'{path} is missing. {source}')
        if RELEASE and (digest(Path(rizin).read_bytes()) == RELEASE) == patched:
            raise ValueError(f'{rizin} is {"" if patched else "not "}the program of the official static release')
        # the program has the patches of the package, so nothing differs on purpose.
        self.patched, self.bare = patched, bare
        metadata = (self.dist / 'manifest.json').read_bytes()
        self.build, self.manifest = digest(metadata), json.loads(metadata)
        self.plugins = self.manifest.get('plugins', [])
        self.scripts = {}
        self.names = {}
        # some commands leave files behind.
        self.folder = TemporaryDirectory()
        # with more than one core the native string scan cuts strings at multiples of 64 kib.
        self.native = ['taskset', '-c', str(next(CORES))]
        version = subprocess.check_output([self.rizin, '-v'], text=True)
        if f"rizin {self.manifest['version']} " not in version or 'commit: ' + self.manifest['source'] not in version:
            raise ValueError('The native release and the package have different sources')
        root = self.rizin.parent.parent
        self.driver = root / ('full/bin' if self.plugins else 'bin') / 'rzweb-native-session'
        if not self.driver.is_file():
            plain = root.parent / 'bin/rizin'
            raise FileNotFoundError(f'The native adapter {self.driver} is missing. ' + (
                f'Give the program without plugins, {plain}' if root.name == 'full' and plain.is_file() else
                f'`CC=musl-gcc ./build-native-session.sh {root}` builds it from the libraries of `./build.sh --native`'))
        for name in ('rizin.js', 'rizin.wasm'):
            if digest((self.dist / name).read_bytes()) != self.manifest['assets'][name]['sha256']:
                raise ValueError('Asset mismatch: ' + name)
        if bare:
            self.dist = without_data(self.dist, self.manifest, Path(self.folder.name, 'bare'))

    def command_line(self, program, sample, commands, options, messages):
        """returns the answers, or the messages with them, and the exit code."""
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
            raise ValueError(f'The native release stopped at {commands[len(answers)]!r} on {sample}. it ended there or needed more than {LIMIT} seconds')
        return answers

    def fatal(self, sample, prepared, commands, *options):
        """the commands that end the official program after the prepared ones, or the native adapter: a use of freed memory often ends only one."""
        lost = []
        while True:
            asked = [cmd for cmd in commands if cmd not in lost]
            answers = self.split([*self.native, self.rizin], sample, [*prepared, *asked])
            if len(answers) < len(prepared):
                raise ValueError(f'The native release stopped at {prepared[len(answers)]!r} on {sample}. it ended there or needed more than {LIMIT} seconds')
            reached = len(answers) - len(prepared)
            if reached == len(asked):
                reached = len(self.adapted(sample, asked, *options))
            if reached == len(asked):
                return lost
            lost.append(asked[reached])

    def program(self, sample, commands, options=(), messages=False):
        """the packaged program, which sees the file as /input/0."""
        kept = ['--keep', *self.sources] if self.sources else []
        return self.split(['node', HERE / 'run-tool.cjs', self.dist, 'rizin', sample, *kept, '--'], '/input/0', commands, options, messages)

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
            raise ValueError(f'The native adapter stopped at {commands[len(answers)]!r} on {sample}. it ended there or needed more than {LIMIT} seconds')
        return answers

    def refusal(self, sample, project):
        """what the official program says when it cannot open a project, none when it can."""
        said, code = self.command_line([*self.native, self.rizin], sample, [f'Poo {project}'], (), True)
        if code:
            return b'exit status %d' % code
        failed = said[0].text.find(b'ERROR: core: Failed to load project')
        return said[0].text[failed:] if failed >= 0 else None

    def with_status(self, answers, sample, commands, *options):
        return [Answer(status, text) for (status, _), (_, text) in zip(self.adapter(sample, commands, *options), answers)]

    def browser(self, sample, commands, **options):
        """steps of session.cjs in a fresh session. a trap or a hang ends the process, the next call starts another."""
        if self.sources:
            options['files'] = {**{name: name for name in self.sources}, **options.get('files', {})}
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
            print(f'{sample.name}: the browser engine stopped at {steps[len(answers)]!r}. it ended there or needed more than {LIMIT} seconds\n{said}', file=sys.stderr)
            self.close()
            if len(answers) == len(commands):
                raise ValueError('The browser session did not close')
        return answers[:len(commands)]

    def many_scripts(self, sample):
        """whether the release finds whole texts, and nothing else beside them, when it does not count the ascii in a text."""
        if sample not in self.scripts:
            ask = lambda path, *options: texts_of(self.split([*self.native, self.rizin], path, ['izj'], options))
            data, path = sample.read_bytes(), sample
            if data and len(data) <= 1 << 16 and b'\0' not in data:
                path = Path(self.folder.name, 'filling')
                path.write_bytes(data + b'\1' * 4)
            theirs, found = ask(sample), ask(path, '-e', MANY_SCRIPTS)
            self.scripts[sample] = None not in (theirs, found) and changed_texts(data, theirs, found)[2] == WHOLE_TEXT
        return self.scripts[sample]

    def whole_names(self, sample):
        """the commands that name the flags of cut texts after the whole ones. an analysis of the release makes a second flag where the file has one."""
        if sample not in self.names:
            path = Path(self.folder.name, 'names.rzdb')
            path.unlink(missing_ok=True)
            answers = self.split([*self.native, self.rizin], sample, ['flj', 'aaaa', 'flj', f'Ps {path}'])
            before, after = ({(flag['offset'], flag['name']): flag['size'] for flag in texts_of(answers[i:i + 1]) or ()} for i in (0, 2))

            def name(at, text, size):
                # rz_core_bin_set_string_flag: without the blanks around it, one byte more than the text has in the file, and the address for nothing but signs.
                kept = re.sub(rb'\\[abfnrtv]', b'__', text.strip(b' \t\r\n')[:size + 1])
                kept = re.sub(rb'[^\w:.]', b'_', kept).strip(b'_').decode()
                return 'str.' + (kept if kept.strip('_.:') else f'{at:08x}')
            self.names[sample] = []
            for at, cut, whole in cut_notes(self, sample, path.read_text(errors='replace')) if path.exists() else ():
                cut = name(at, cut, len(cut))
                long = name(at, whole, after.get((at, cut), 0))
                if cut != long and (at, cut) in after.keys() - before.keys():
                    # the first one fails where the file has the whole name. a flag takes those along whose names it begins.
                    self.names[sample] += [f'fr {cut} {long}', f'fr {long} whole.text', f'f- {cut}', f'fr whole.text {long}']
        return self.names[sample]

    def project(self, answer):
        """without the settings of plugins, which the official program lacks. empty ones are not saved."""
        own = {f'{name}={value}' for plugin in self.plugins for name, value in plugin['settings'].items() if value}
        # each of them once, a second one is a difference.
        return '\n'.join(line for line in answer.text.decode(errors='replace').split('\n') if line not in own or own.remove(line))

    def close(self):
        if self.worker:
            self.worker.stdin.close()
            self.worker.kill()
            self.worker.wait()
            self.worker.stdout.close()
            self.worker = None
        self.log.truncate(0)


def hollow(value):
    if isinstance(value, dict):
        value = list(value.values())
    return value is None or isinstance(value, list) and all(map(hollow, value))


def parting(left, right, path=''):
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
    if text.strip() in (b'', b'No source info available.', b'No file loaded.'):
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
    if answer is None or same_status(reference, answer):
        return reference, answer
    return tuple(Answer(None, b'%d\n' % status + text) for status, text in (reference, answer))


def all_ended(reference, answers):
    """two lists of answers for a report that records a command which only one engine can do."""
    pairs = [ended(*pair) for pair in zip(reference, [*answers, *[None] * (len(reference) - len(answers))], strict=True)]
    return [left for left, _ in pairs], [right for _, right in pairs]


def fifteen_digits(text):
    """c libraries round the last digit of a logarithm differently, and rizin prints all 17 digits of a number."""
    return re.sub(rb'(?<![\w.])\d+\.\d{15,}(?:e[-+]?\d+)?', lambda number: b'%.15g' % float(number[0]), text)


def judge(reference, answer):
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


# models of instructions of these were compared with processors that are not rizin. the wrong ones are repaired or gone.
COMPARED = {'arm', 'mips', 'msp430', 'ppc', 'x86'}
MODELS = 'The model of an instruction gives the result of the processor, or there is none'


def same_but_models(left, right):
    try:
        left, right = ([{**op, 'rzil': None} for op in json.loads(text)] for text in (left, right))
    except ValueError:
        return False
    return left == right


def idle(reference, answer):
    """whether two texts differ only in the model of an instruction without effect, which the release describes like one it cannot describe."""
    plain = lambda text: re.sub(rb' +', b' ', text)
    return reference.text != answer.text and plain(re.sub(rb'\bempty\b', b'nop', reference.text)) == plain(answer.text)


def modelled(steps, reference, answers, arch=None):
    """descriptions of instructions that differ only in their models. without arch the label begins with it."""
    found = {}
    for key, group in groupby(zip(steps, reference, answers), key=lambda item: item[0][:2]):
        group = list(group)
        unlike = [(theirs, mine) for _, theirs, mine in group if theirs.text != mine.text]
        if not unlike or 'aoj' not in group[-1][0].command or (arch or key[1].split()[0]) not in COMPARED:
            continue
        if all(same_but_models(theirs.text, mine.text) for theirs, mine in unlike):
            found[key] = (written(mine.text for _, _, mine in group), MODELS)
    return found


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


def spread(functions):
    return [functions[at * len(functions) // MOST] for at in range(MOST)] if len(functions) > MOST else functions


def with_left(found, left):
    for row in found:
        more = left.get('aaaa' if row['stage'] == 'again' else row['stage'])
        yield dict(row, left=more) if more and row['cmd'].endswith(('@ functions', '@ imports')) else row


def named(engines, steps, official, driver):
    """recorded answers for lists that name a linked plugin: those of the native reference with the same plugins."""
    names = [plugin['name'].encode() for plugin in engines.plugins]
    return {step[:2]: (written([mine.text]), PLUGINS) for step, theirs, mine in zip(steps, official, driver)
            if theirs.text != mine.text and any(name in mine.text for name in names)}


def reports(engines, sample, recorded):
    listing = engines.official(sample, [cmd for stage in STAGES for cmd in (stage, 'aflj')])[1::2]
    functions = dict.fromkeys(STAGES, ())
    for stage, answer in zip(STAGES, listing):
        try:
            functions[stage] = parsed('aflj', answer) or ()
        except NoJson as odd:
            yield odd.row('reports', stage)
    left = {stage: len(listed) - MOST for stage, listed in functions.items() if len(listed) > MOST}
    functions = {stage: spread(listed) for stage, listed in functions.items()}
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
    official, notes = with_cut_notes(engines, sample, commands)
    others = answers_otherwise(engines, sample, steps, official)
    asked = accepted(engines, by_text(engines, sample, steps, official)) | answered_otherwise(engines, sample, steps, official, others)
    recorded = accepted(engines, filling(engines, sample, steps, official)) | with_notes(steps, official, notes) | recorded
    recorded = with_signatures(engines, sample, steps, official) | accepted(engines, with_four(steps, official) | with_width(sample, steps, official)) | recorded
    adapter = engines.adapter(sample, commands)
    listed = named(engines, steps, official, adapter)
    recorded = recorded | listed | accepted(engines, as_list(steps, official))
    program = engines.program(sample, commands)
    asked = accepted(engines, listed_texts(sample, steps, official, program)) | asked
    recorded = recorded | texts_beside(engines, sample, steps, official, program, asked | recorded)
    arch = engines.official(sample, ['e asm.arch'])[0].text.decode().strip()
    known = lambda answers: asked | accepted(engines, modelled(steps, others, answers, arch)) | recorded
    yield from with_left(rows('matrix', steps, moved(official), program, known(program)), left)
    yield from with_left(rows('adapter', steps, official, adapter, listed), left)
    # a recorded answer names the file like the packaged program does.
    placed = lambda answers: [answer and Answer(answer.status, path.sub(b'/input/0', answer.text)) for answer in answers]
    browser = placed(engines.browser(sample, commands))
    answers = placed([Answer(status, text) for (status, _), (_, text) in zip(adapter, official)])
    kept = known(browser)
    # only the browser can do this, so its answer is recorded. the native one is an error.
    answers = [Answer(None, theirs.text) if mine and theirs.status and mine.status == 0 and step[:2] in kept else theirs
               for step, theirs, mine in zip_longest(steps, answers, browser)]
    yield from with_left(rows('session', steps, answers, browser, kept), left)
    recorded = asked | recorded
    yield from facts(engines, sample, recorded)
    if sample.name == 'random.bin':
        yield from targets(engines, sample, recorded)
    yield from extensions(engines, sample, recorded)
    if sample.name == 'flow.wasm' and len(browser) == len(steps):
        yield from described(sample, parsed('aflj', browser[commands.index('aflj', commands.index('aaa'))]),
                             lambda at: parsed('pdfj', browser[steps.index(Step('aaa', 'pdfj @ functions', f'pdfj @ {at:#x}'))]))


def as_list(steps, official):
    """the flag spaces on the stack. the release writes them without the brackets of a list."""
    return {step[:2]: (written([b'[%s]\n' % theirs.text.strip()]), 'The json of flag spaces and local flags is a valid list')
            for step, theirs in zip(steps, official) if step.label == 'fsslj'}


BY_TEXT = 'ps takes the encoding from the text, not from what stands behind it'


def by_text(engines, sample, steps, official):
    """ps at the start of a file whose block begins with a text and a zero. the release counts what stands behind the zero, so it is asked for the text alone."""
    text, zero, _ = bytes.fromhex(engines.official(sample, ['p8 256'])[0].text.decode()).partition(b'\0')
    if not zero or len(text) < 2 or re.search(rb'[^\x07-\r\x1b -~\x80-\xff]', text):
        return {}
    try:
        text.decode()
    except UnicodeDecodeError:
        return {}
    alone = engines.official(sample, [f'ps @! {len(text)}'])[0].text
    return {step[:2]: (written([alone]), BY_TEXT) for step, theirs in zip(steps, official) if step.command == 'ps' and theirs.text != alone}


IN_PLACE = 'Strings of an ELF file are where they are in the file'


def in_place(engines, sample):
    """strings of a program or memory dump whose first segment starts behind the beginning of the file. the release adds that start to their offsets, but not in a copy with an empty segment at the beginning."""
    data = bytearray(sample.read_bytes())
    # the header of the stack, or of the notes in a memory dump
    spare, = (at for at in range(64, 64 + 56 * data[56], 56) if data[at:at + 4] in (b'\x51\xe5\x74\x64', b'\4\0\0\0'))
    data[spare:spare + 56] = pack('<II6Q', 1, 0, 0, 0, 0, 0, 0, 1)
    copy = Path(engines.folder.name, 'in-place.elf')
    copy.write_bytes(data)
    commands = [cmd for cmd in OPENING if cmd.startswith('izz')]
    return {('open', cmd): (written([answer.text]), IN_PLACE) for cmd, answer in zip(commands, engines.official(copy, commands), strict=True)}


FILLS = 'A text that ends with the file keeps its last sign'


def filling(engines, sample, steps, official, options=(), reason=FILLS):
    """strings of a file that is one text without a zero at its end. the release stops one sign early, so it gets the file with four bytes behind it that are no text."""
    if sample.stat().st_size > 1 << 16 or b'\0' in (data := sample.read_bytes()) or not data:
        return {}
    copy = Path(engines.folder.name, 'filling')
    copy.write_bytes(data + b'\1' * 4)
    asked = [(step, theirs) for step, theirs in zip(steps, official) if re.match('izz?[jqt]?$', step.command)]
    *answers, longer = engines.official(copy, [*(step.command for step, _ in asked), 'izzj'], options)
    before, after = ([(text['paddr'], text['string']) for text in texts_of([answer]) or []] for answer in (*engines.official(sample, ['izzj'], options), longer))
    if len(after) != 1 or after[0][0] or before == after or any(at for at, _ in before):
        return {}
    return {step[:2]: (written([answer.text]), reason) for (step, theirs), answer in zip(asked, answers, strict=True) if theirs.text != answer.text}


NOTES = 'A note keeps the whole text'
ENCODINGS = {'8': 'utf8', 'u': 'utf16le', 'n': 'utf16be', 'U': 'utf32le', 'N': 'utf32be', 'c': 'ibm037', 'd': 'ibm290', 'k': 'ebcdicuk',
             's': 'ebcdicus', 't': 'ebcdices'}


def cut_notes(engines, sample, project):
    """the notes of texts that the release cuts: address, what it keeps, whole text. it counts bytes of the file or signs, and takes as many bytes of utf-8. a project doubles each backslash."""
    notes = [(line[1], note) for line in re.finditer(r'(?m)^(0x[0-9a-f]+)=(\[\{.*"type":"s".*\}\])$', project) for note in json.loads(line[2].replace('\\\\', '\\'))
             if note['type'] == 's' and chr(note.get('subtype', 0)) in ENCODINGS]
    # a project leaves out a size of one.
    sizes = [note.get('size', 1) for _, note in notes]
    answers = engines.official(sample, [f"ps @! {size} @ {at} @e:str.encoding={ENCODINGS[chr(note['subtype'])]}" for (at, note), size in zip(notes, sizes)]) if notes else []
    found = []
    for (at, note), size, answer in zip(notes, sizes, answers, strict=True):
        text = re.sub(rb'\\(?:x([0-9a-f]{2})|\\)', lambda sign: bytes.fromhex(sign[1].decode()) if sign[1] else b'\\', answer.text.removesuffix(b'\n'))
        # a note leaves the mark at the beginning out.
        text = text.removeprefix('\ufeff'.encode())
        for most in (size, len(text.decode(errors='replace'))):
            if text[:most] != text and text[:most].decode(errors='ignore') == note.get('str'):
                found.append((int(at, 16), text[:most], text))
                break
    return found


def in_listing(text, signs, quotes=True):
    """a text as the disassembly shows it, beyond ascii as signs or bytes. lists of notes do not escape quotes and backslashes."""
    short = {7: 'a', 8: 'b', 9: 't', 10: 'n', 11: 'v', 12: 'f', 13: 'r', 27: 'e', 34: '"', 92: '\\'}
    shown = ''.join('\\' + short[ord(c)] if ord(c) in short and (quotes or c not in '"\\') else c if ' ' <= c < '\x7f' or signs and not '\ud800' <= c < '\ue000' and c > '\x7f' else
                    ''.join(f'\\x{byte:02x}' for byte in c.encode(errors='surrogateescape')) for c in text.decode(errors='surrogateescape'))
    return shown.encode()


def noted(step, text, notes):
    for _, cut, whole in notes if step.command.startswith('pdd') else ():
        text = text.replace(b'"%s"' % in_listing(cut, False), b'"%s"' % in_listing(whole, False))
    for (at, cut, whole), signs in product(notes if step.command.startswith('agf') else (), (False, True)):
        short, long = in_listing(cut, signs), in_listing(whole, signs)
        if 'json' in step.command:
            short, long = (json.dumps('.string "%s" ;' % text.decode(errors='replace'), ensure_ascii=False)[1:-1].encode() for text in (short, long))
            text = text.replace(short, long)
        else:
            # a box keeps its width while the longer text fits into it.
            more = len(long.decode(errors='replace')) - len(short.decode(errors='replace'))
            text = re.sub(rb'(\.string ")%s(" ; len=\d+) {%d}(?= )' % (re.escape(short), more), lambda found: found[1] + long + found[2], text)
    for (at, cut, whole), signs in product(notes if re.match('pd|C(sl)?[jq]?$', step.command) else (), (False, True)):
        text = text.replace(b'"offset":%d,"type":"Cs","name":"%s"' % (at, b64encode(cut)), b'"offset":%d,"type":"Cs","name":"%s"' % (at, b64encode(whole)))
        quotes = not step.command.startswith('C')
        place = re.compile(rb'(?m)(^\W*%#010x +(?:\.string |\w+\[\d+\] )?")%s(?=")' % (at, re.escape(in_listing(cut, signs, quotes))))
        text = place.sub(lambda found: found[1] + in_listing(whole, signs, quotes), text)
    return text


def with_cut_notes(engines, sample, commands, options=()):
    """the answers of the native program, and the notes that it cut meanwhile."""
    with TemporaryDirectory() as folder:
        saved = [Path(folder, f'{i}.rzdb') for i in range(1 + sum(cmd in STAGES for cmd in commands))]
        *answers, _ = engines.official(sample, [*commands, f'Ps {saved[0]}'], options)
        if engines.patched:
            return answers, []
        # an analysis takes notes away. saving changes a setting, so the states before it are saved apart from the answers.
        before = [text for cmd, path in zip((cmd for cmd in commands if cmd in STAGES), saved[1:]) for text in (f'Ps {path}', cmd)][:-1]
        if before:
            engines.official(sample, before, options)
        projects = [path.read_text(errors='replace') for path in saved if path.exists()]
        return answers, list(dict.fromkeys(note for project in projects for note in cut_notes(engines, sample, project)))


def with_notes(steps, official, notes):
    known = {}
    for key, group in groupby(zip(steps, official, strict=True), key=lambda item: item[0][:2]):
        group = [(answer.text, noted(step, answer.text, notes)) for step, answer in group]
        if any(text != whole for text, whole in group):
            known[key] = written(whole for _, whole in group), NOTES
    return known


def with_whole(native, notes):
    for at, cut, text in notes:
        shown = [json.dumps(part.decode(errors='ignore'), ensure_ascii=False).replace('\\', '\\\\') for part in (cut, text)]
        native = re.sub(rf'(?m)^{at:#x}=\[.*$', lambda line: line[0].replace(f'"str":{shown[0]}', f'"str":{shown[1]}'), native)
    return native


WHOLE_TEXT = 'A text with signs of several scripts is found whole'
MIPS_RELEASE = 'Each mips processor decodes the instructions of its own release'
# how native rizin gets to the right answer: the reason, a setting, and what to ask instead. its analysis finds a text twice and cuts the note. it reads mips32 as mips iii, so at the start of an object it runs ten doublewords at address 0.
OTHERWISE = {
    'libexample.so': (WHOLE_TEXT, 'search.str.check_ascii_freq=false', {stage: f'{stage}; Cs8 14 @ str.caf' for stage in STAGES[1:]}),
    'templates': (WHOLE_TEXT, None, {stage: f'{stage}; fr str.gr____e text; f- str.gr; fr text str.gr____e; Cs8 8 @ str.gr____e' for stage in STAGES[1:]}),
    **dict.fromkeys(('m68k.o', 'ppc.o', 'ppc64.o'), (WHOLE_TEXT, None, {'ps': 'ps @e:str.encoding=ascii'})),
    **dict.fromkeys(('mips.o', 'mipsel.o'), (MIPS_RELEASE, 'esil.exectrap=true', {'pd 300': 'e asm.cpu=mips32r2; pd 300; e asm.cpu=mips32'})),
}


MANY_SCRIPTS = 'search.str.check_ascii_freq=false'
WIDE_TEXT = 'A text in utf-16 or utf-32 is found from its first sign to its last'
WIDE = {'utf16le': 'utf-16-le', 'utf16be': 'utf-16-be', 'utf32le': 'utf-32-le', 'utf32be': 'utf-32-be'}


def changed_texts(data, theirs, found):
    """the texts that only the second list has, when each is in the file as listed and those of the first list alone are parts of them. the reason is None when unexplained."""
    key = lambda text: (text['paddr'], text['size'], text['type'], text['string'])
    left, right = {key(text) for text in theirs}, {key(text) for text in found}
    new, lost = sorted(right - left), sorted(left - right)
    place = lambda text: range(text[0], text[0] + text[1])
    touched = lambda one, others: any(place(one).start < place(other).stop and place(other).start < place(one).stop for other in others)
    whole = wide = bool(new)
    for text in new:
        at, size, encoding, shown = text
        raw = data[at:at + size]
        try:
            read = raw.decode(WIDE.get(encoding, 'utf-8')).removesuffix('\0')
        except UnicodeDecodeError:
            return new, lost, None
        if '\0' in read or read not in (shown, shown.replace('\\\\', '\\')):
            return new, lost, None
        end = at + len(read.encode())
        whole &= encoding == 'utf8' and not data[end:end + 1].strip(b'\0') and (not at or not 32 <= data[at - 1] < 127)
        wide &= encoding in WIDE and touched(text, lost)
    explained = all(touched(text, new) for text in lost)
    return new, lost, (WHOLE_TEXT if whole else WIDE_TEXT if wide else None) if explained else None


def texts_of(answers):
    """the texts of an answer to izj or izzj, or None when the program stopped or wrote no json."""
    try:
        return json.loads(answers[0].text) if answers else None
    except ValueError:
        return None


def asked_instead(engines, sample):
    """why the release answers otherwise, and the setting and the other commands that lead it to the right answer."""
    if engines.patched:
        return None
    if sample.name in OTHERWISE:
        return OTHERWISE[sample.name]
    many, names = engines.many_scripts(sample), engines.whole_names(sample)
    return (WHOLE_TEXT, MANY_SCRIPTS if many else None, {stage: '; '.join([stage, *names]) for stage in STAGES[1:]} if names else {}) if many or names else None


def listed_texts(sample, steps, official, answers):
    """what only the package has is compared with the bytes of the file."""
    known, data = {}, sample.read_bytes()
    for name in ('iz', 'izz'):
        at = {step.command: i for i, step in enumerate(steps) if re.match(name + '[jqt]?$', step.command)}
        if name + 'j' not in at or len(answers) <= max(at.values()):
            continue
        theirs, found = (texts_of([side[at[name + 'j']]]) for side in (official, answers))
        new, lost, reason = changed_texts(data, theirs or [], found or [])
        if not reason:
            continue
        for command, i in at.items():
            # the width of the columns follows the longest text.
            left, right = ([' '.join(line.split()) for line in side[i].text.decode(errors='replace').splitlines() if line.strip('- ')] for side in (official, answers))
            extra, gone = Counter(right) - Counter(left), Counter(left) - Counter(right)
            of = lambda line, texts: line.startswith('0x') and any(int(line.split()[0], 0) == text[0] for text in texts)
            # the short list has the address in memory instead.
            if command == name + 'j' or all(of(line, new) for line in extra) and all(of(line, lost) for line in gone):
                known[steps[i][:2]] = written([answers[i].text]), reason
    return known


BESIDE = 'A text of any script stands beside the instruction, with whole signs'
COMMENT = re.compile(rb'\n?; (?:u|U|ub|Ub)?"((?:[^"\\\n]|\\.)*[\x80-\xff](?:[^"\\\n]|\\.)*)" *')


def beside(data, theirs, mine):
    if theirs.startswith(b'{') and mine.startswith(b'{'):
        try:
            theirs, mine = ('\n'.join(node['body'] for node in json.loads(text.decode(errors='surrogateescape'))['nodes']).encode(errors='surrogateescape') for text in (theirs, mine))
        except (KeyError, ValueError):
            return False
    plain = lambda text: re.sub(rb' +(?=\n|$)', b'', re.sub(rb' +', b' ', COMMENT.sub(b'', text)))
    if plain(theirs) != plain(mine):
        return False
    left, right = ([re.sub(rb'\\(?:U([0-9a-f]{8})|x([0-9a-f]{2})|(.))', unescaped, text) for text in COMMENT.findall(side)] for side in (theirs, mine))
    found = iter(right)
    try:
        texts = [text.decode() for text in right]
    except UnicodeDecodeError:
        return False
    return all(any(text.encode(form) in data for form in ('utf-8', 'utf-16-le', 'utf-16-be', 'utf-32-le', 'utf-32-be')) for text in texts) and all(
        any(text.decode(errors='ignore').encode() == other for other in found) for text in left)


def unescaped(sign):
    if sign[1]:
        return chr(int(sign[1], 16)).encode()
    return bytes.fromhex(sign[2].decode()) if sign[2] else {b'a': b'\a', b'b': b'\b', b't': b'\t', b'n': b'\n', b'v': b'\v', b'f': b'\f', b'r': b'\r', b'e': b'\x1b'}.get(sign[3], sign[3])


def texts_beside(engines, sample, steps, official, answers, recorded, project=None):
    """listings where the package shows a text that the release leaves out or cuts inside a sign. with str.encoding=ascii both have to agree."""
    if engines.patched or len(answers) < len(steps):
        return {}
    texts = lambda side: {key: [answer.text for _, answer in group] for key, group in groupby(zip(steps, side), key=lambda item: item[0][:2])}
    found = texts(answers)
    odd = {step[:2] for step, theirs, mine in zip(steps, official, answers) if theirs.text != mine.text and (re.match('pd|agf', step.command) or step.label.startswith('parser '))}
    if not (odd := {key for key in odd if recorded.get(key, (None,))[0] != written(found[key])}):
        return {}

    def asked(steps):
        if asked_instead(engines, sample):
            return asked_otherwise(engines, sample, steps, project)
        prepared = [f'Poo {project}'] if project else []
        theirs, notes = with_cut_notes(engines, sample, [*prepared, *(step.command for step in steps)])
        return [answer._replace(text=noted(step, answer.text, notes)) for step, answer in zip(steps, theirs[len(prepared):], strict=True)]

    better, data = texts(asked(steps)), sample.read_bytes()
    plain = [step._replace(command=step.command + ' @e:str.encoding=ascii') if step[:2] in odd else step for step in steps if step[:2] in odd or step.command in STAGES]
    first = [f'@restore {project}', f'@project {project}.ascii'] if project else []
    mine = engines.browser(sample, [*first, *(step.command for step in plain)])[len(first):]
    unlike = {step[:2] for step, left, right in zip(plain, asked(plain), mine) if left.text != right.text}
    known = {}
    for key in odd - unlike if len(mine) == len(plain) else ():
        # the boxes of a graph follow the longest line, their texts stand in its json.
        drawn = key[1] in ('agf', 'agf @ functions', 'agf @ imports')
        if drawn or all(left == right or beside(data, left, right) for left, right in zip(better[key], found[key], strict=True)):
            known[key] = written(found[key]), BESIDE
    return known


def otherwise(steps, answers, others, reason):
    known = {}
    for key, group in groupby(zip(steps, answers, others, strict=True), key=lambda item: item[0][:2]):
        _, theirs, found = zip(*group)
        if [answer.text for answer in theirs] != [answer.text for answer in found]:
            known[key] = written(answer.text for answer in found), reason
    return known


def asked_otherwise(engines, sample, steps, project=None):
    _, setting, instead = asked_instead(engines, sample)
    # a project brings its own settings.
    prepared = [f'Poo {project}', *[f'e {setting}'] * bool(setting)] if project else []
    commands = [*prepared, *(instead.get(step.command, step.command) for step in steps)]
    # what is found whole can be cut in a note.
    answers, notes = with_cut_notes(engines, sample, commands, ['-e', setting] if setting else [])
    return [answer._replace(text=noted(step, answer.text, notes)) for step, answer in zip(steps, answers[len(prepared):], strict=True)]


def answers_otherwise(engines, sample, steps, official):
    return asked_otherwise(engines, sample, steps) if asked_instead(engines, sample) else official


def answered_otherwise(engines, sample, steps, official, others):
    if not (asked := asked_instead(engines, sample)):
        return {}
    known = otherwise(steps, official, others, asked[0])
    if sample.name in OTHERWISE:
        return known
    return known | accepted(engines, filling(engines, sample, steps, official, ['-e', asked[1]], WHOLE_TEXT))


SIGNATURES = 'The signatures for the processor of the program are read, whatever the current instruction is'


def with_signatures(engines, sample, steps, official):
    """the release looks for 16-bit signatures of arm and reads none. the 32-bit ones only add an empty list of flags here."""
    if sample.name != 'thumb.o':
        return {}
    after = b'{"name":"functions"'
    lists = {step[:2]: (written([theirs.text.replace(after, b'{"name":"flirt","count":0,"selected":false},' + after)]), SIGNATURES)
             for step, theirs in zip(steps, official) if step.command == 'fslj' and step.stage in ('aaa', 'aaaa')}
    return accepted(engines, {('linked', 'Ps'): ('+flirt=s', SIGNATURES), **lists})


ARGUMENTS = 'A thumb function has four arguments in registers'
ARGUMENTS_32 = 'An arm function has four arguments in registers'


def with_four(steps, official):
    """the release gives arm16 the argument count of arm32, which then has none. its 32-bit file knows two argument registers of four and takes r8, the error register of swift, for a second self."""
    two, four = '["r0","r1"]', '["r0","r1","r2","r3"]'
    listed = '{"name":"arm16","ret":"r0","args":%s},{"name":"arm32","ret":"r0","args":%s}'
    known = {}
    for step, theirs in zip(steps, official):
        for slip, reason in ((listed % ('["r0","r1","r2"]', '[]'), ARGUMENTS), (listed % (four, two), ARGUMENTS_32)):
            if step.command == 'tccj' and slip.encode() in theirs.text:
                right = theirs.text.replace(slip.encode(), (listed % (four, four)).encode()).replace(b'"self":"r8"}', b'"self":"r10","error":"r8"}')
                known[step[:2]] = written([right]), reason
    return known


def with_fourth(project):
    three = '\ncc.arm16.maxargs=3\n'
    if three not in project:
        return project
    return project.replace(three, '\ncc.arm16.maxargs=4\n').replace('\ncc.arm32.argn=', '\ncc.arm32.arg3=r3\ncc.arm32.argn=').replace(
        '\ncc.arm32.ret=', '\ncc.arm32.maxargs=4\ncc.arm32.ret=')


def with_four_of_arm(project):
    """the 32-bit file in a saved project. it names r8 of swift, where errors are, a second self."""
    return project.replace('\ncc.arm32.maxargs=2\n', '\ncc.arm32.arg2=r2\ncc.arm32.arg3=r3\ncc.arm32.argn=stack\ncc.arm32.maxargs=4\n').replace(
        '\ncc.swift.maxargs=4\ncc.swift.ret=r0\ncc.swift.self=r8\n', '\ncc.swift.error=r8\ncc.swift.maxargs=4\ncc.swift.ret=r0\ncc.swift.self=r10\n')


WIDTH = 'An argument in a register is as wide as the register'


def wide_arguments(answers):
    """answers about thumb code, in which the release gives an argument in a register the 16 bits of the instructions."""
    return [answer._replace(text=re.sub(rb'\bint16_t(?= \*?arg)|(?<="type":")int16_t', b'int32_t', answer.text)) for answer in answers]


def with_width(sample, steps, official):
    found = {}
    if sample.name == 'thumb.o':
        for key, group in groupby(zip(steps, official, wide_arguments(official)), key=lambda item: item[0][:2]):
            _, theirs, wider = zip(*group)
            if theirs != wider and key[1] != 'tj':
                found[key] = (written(answer.text for answer in wider), WIDTH)
    return found


def with_wide(project):
    if '"cc":"arm16"' not in project:
        return project
    return re.sub(r'(?m)^(0x.*"str":")int16_t(?= \*?arg)', r'\1int32_t', re.sub(r'"type":"int16_t"(?=,"storage":\{"type":"reg")', '"type":"int32_t"', project))


def described(sample, functions, listing):
    """the release is wrong about most webassembly functions, so the expected ones come from the code section and formats.py."""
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
    ('variable', ['afvn {c} {v} @ {f}', 'afvt {c} "unsigned int" @ {f}'],
     ['afvl @ {f}', 'afvlj @ {f}', 'afij @ {f}', 'pdf @ {f}', 'afvxj @ {f}']),
    ('linked', ['axd {f} @ {g}', 'axC {f} @ {g}+1'], ['axl', 'axlj', 'axt @ {f}', 'axtj @ {f}', 'axfj @ {g}']),
]


def complete(project, types):
    """what the release leaves out of a project: every argument of a function type but the last, and which functions have debug information."""
    try:
        listed = json.loads(types)
    except ValueError:
        raise NoJson('tfj', types) from None
    arguments = {f['name']: ''.join(f"func.{f['name']}.arg.{at}={arg['type']},{arg['name']}\n"
                                    for at, arg in sorted(enumerate(f['args']), key=lambda item: str(item[0]))) for f in listed}
    project = re.sub(r'(?m)^func\.(.*)\.arg\.0=.*\n', lambda line: arguments[line[1]], project)
    return re.sub(r'(?m)^(?=0x\w+=\{"name":"dbg\.|.*"origin":"DWARF")(.*?)(?=,"bbs":)', r'\1,"debuginfo":true', project)


def accepted(engines, known):
    return {} if engines.patched else known


def whole(engines, project, types):
    return project if engines.patched else complete(project, types)


def as_released(project, native):
    """a project of the browser without its marks for edited names and types and the order of flags, with the native value of settings that differ on purpose."""
    if VARIADIC not in native:
        project = project.replace(VARIADIC, '')
    mark = r'"manual_\w+":true'
    # a native program with the patches has the marks too.
    text = project if '"manual_' in native else re.sub(f'{mark},|,{mark}', '', project)
    if ',"order":' not in native:
        text = re.sub(r',"order":\d+(?=}$)', '', text, flags=re.M)
    for name, (value, _) in SETTINGS.items():
        if own := re.search(rf'(?m)^{re.escape(name)}=.*$', native):
            text = text.replace(f'\n{name}={value}\n', f'\n{own[0]}\n')
    return text


def marked(project):
    return [(re.search(r'"name":"([^"]*)"', line)[1], *re.findall(r'"(manual_\w+)":true', line))
            for line in project.split('\n') if '"manual_' in line]


def unlike(native, browser):
    theirs, mine = (Counter(text.split('\n')) for text in (native, browser))
    return ['-' + line for line in (theirs - mine).elements()] + ['+' + line for line in (mine - theirs).elements()]


# the release forgets this when it saves, so the next analysis counts the arguments of calls again.
VARIADIC = ',"variadic":true'
KEPT_VARIADIC = 'A saved function keeps that it takes variable arguments'


def variadic(project):
    return [re.search(r'"name":"([^"]*)"', line)[1] for line in project.split('\n') if VARIADIC in line]


KEPT_CONST = 'A pointer to a const struct stays const'


def with_const(native, before):
    """a project that the release opened and saved again. it drops the const of a pointer to a struct, so those lines come from the project it opened."""
    kept = {line.replace('=const ', '=', 1): line for line in re.findall(r'(?m)^func\..*=const .*\*.*$', before)}
    return '\n'.join(kept.get(line, line) for line in native.split('\n'))


CLASSES = 'Types from debug information say what kind of number they are'


def class_of(name):
    words = set(name.split())
    if words in ({'float'}, {'double'}, {'long', 'double'}):
        return 'Floating'
    if words == {'_Bool'} or words == {'bool'}:
        return 'Unsigned Integral'
    if words and words <= {'signed', 'unsigned', 'char', 'short', 'int', 'long'}:
        return 'Unsigned Integral' if 'unsigned' in words else 'Signed Integral'


def with_classes(native, browser):
    mine = {*re.findall(r'(?m)^type\..*\.typeclass=.*$', browser)}
    right = lambda line: line[1] + (class_of(line[2]) or 'None')
    return re.sub(r'(?m)^(type\.(.*)\.typeclass=)None$', lambda line: right(line) if right(line) in mine else line[0], native)


KEPT_OPEN = 'A saved signature keeps its variable arguments'


def open_ended(types, listed):
    """the function types with ... that tf shows, by their name in a project. tfj has the same functions in the same order, without the ...."""
    functions, lines = parsed('tfj', types), listed.text.decode(errors='replace').splitlines()
    if len(functions) != len(lines):
        raise ValueError(f'tf lists {len(lines)} functions and tfj {len(functions)}')
    return [re.sub(r'[^0-9A-Za-z_:]', '_', f['name']) for f, line in zip(functions, lines) if line.endswith('...);')]


def with_open(native, names):
    for name in {*names} - {*re.findall(r'(?m)^func\.(.*)\.variadic=', native)}:
        native = re.sub(rf'(?m)(?:^func\.{re.escape(name)}\.(?:arg\.\d+|args|cc|noreturn|ret)=.*\n)+', lambda lines: f'{lines[0]}func.{name}.variadic=true\n', native)
    return native


def compare_projects(native, browser, marks, called=None, before='', opens=(), notes=()):
    """a project of the browser against the completed one of the official program. called: functions with variable arguments the browser saved before. before: the project both opened. opens: function types with ... . notes: the cut texts."""
    if marked(browser) != marks:
        return dict(status='different', first=['marks', marks, marked(browser)])
    if called is not None and variadic(browser) != called:
        return dict(status='different', first=['variadic', called, variadic(browser)])
    text = as_released(browser, native)
    lines = unlike(native, text)
    reasons = {KEPT_VARIADIC: variadic(browser)} if variadic(browser) != variadic(native) else {}
    # each has to be needed: a line that the browser does not save either is no reason.
    for reason, kept in ((KEPT_CONST, with_const(native, before)), (KEPT_OPEN, with_open(native, opens)), (NOTES, with_whole(native, notes)), (ARGUMENTS, with_fourth(native)),
                         (ARGUMENTS_32, with_four_of_arm(native)), (WIDTH, with_wide(native)), (CLASSES, with_classes(native, text))):
        if found := [line for line in unlike(native, kept) if line in lines]:
            reasons[reason] = found
    explained = with_classes(with_wide(with_four_of_arm(with_fourth(with_whole(with_open(with_const(native, before), opens), notes)))), text) if lines else native
    if text == explained:
        first, *others = reasons or [None]
        return dict(status='expected', reason=first, **({'settings': {reason: reasons[reason] for reason in others}} if others else {})) if first else dict(status='equal')
    lines = unlike(explained, text)
    return dict(status='different', answer=written(['\n'.join(lines).encode()]), first=first_line(native.encode(), text.encode()), **only(lines),
                **({'settings': reasons} if reasons else {}))


def only(lines, most=40):
    sides = {name: [line[1:] for line in lines if line[0] == sign] for name, sign in (('onlyNative', '-'), ('onlyPackage', '+'))}
    return {name: found[:most] + [f'and {len(found) - most} more'] * (len(found) > most) for name, found in sides.items() if found}


def on_purpose(native, browser):
    theirs, mine = (set(text.split('\n')) for text in (native, browser))
    found = {}
    for name, (value, reason) in SETTINGS.items():
        if (line := f'{name}={value}') in mine - theirs:
            found.setdefault(reason, []).append(line)
    return found


def of_plugins(engines, native, driver, browser):
    """the settings of plugins in a saved project, and what differs from the native reference with the same plugins."""
    names = {name for plugin in engines.plugins for name in plugin['settings']}
    mine, theirs = ([line for line in text.split('\n') if line.partition('=')[0] in names] for text in (browser, driver))
    # one of them is a folder of the installation.
    prefix, installed = (re.search(r'(?m)^dir\.prefix=(.*)$', text)[1] for text in (driver, browser))
    theirs = [line.replace(f'={prefix}/', f'={installed}/') for line in theirs]
    changed = [line for line in unlike(native, driver) if line[1:].partition('=')[0] not in names | SETTINGS.keys()]
    return mine, unlike('\n'.join(theirs), '\n'.join(mine)) + changed


FREED = 'The pinned release reads debug information that it freed'


def with_offsets(project, before):
    """a project that the release opened and saved again, and the functions it damaged: it reads debug information twice and saves stale variable entries. those lines come from the project it opened."""
    entries = lambda line: [var for var in json.loads(line[2]).get('vars', []) if 'dw_var' in var]
    functions = lambda text: re.finditer(r'(?m)^(0x[0-9a-f]+)=(\{.*"dw_var":.*\})$', text)
    opened = {line[1]: entries(line) for line in functions(before)}
    known, damaged = {var['dw_var'] for found in opened.values() for var in found}, []

    def mended(line):
        found = entries(line)
        numbers = [next((old['dw_var'] for old in opened.get(line[1], []) if var['dw_var'] not in known and (old['name'], old['storage']) == (var['name'], var['storage'])),
                        var['dw_var']) for var in found]
        if numbers != [var['dw_var'] for var in found]:
            damaged.append(json.loads(line[2])['name'])
        numbers = iter(numbers)
        return re.sub(r'(?<="dw_var":)\d+', lambda _: str(next(numbers)), line[0])

    lines = {line[0]: mended(line) for line in functions(project)}
    return '\n'.join(lines.get(line, line) for line in project.split('\n')), damaged


def untyped(project):
    """a pattern for the functions whose return type is unknown. the pinned release opens them as ones that return void."""
    names = set(re.findall(r'(?m)^(.*)=func$', project)) - set(re.findall(r'(?m)^func\.(.*)\.ret=', project))
    return '|'.join(map(re.escape, names)) or '(?!)'


def pieces(answer):
    if isinstance(answer, bytes):
        try:
            answer = json.loads(answer)
        except ValueError:
            answer = answer.decode(errors='replace')
    if isinstance(answer, dict):
        answer = [*answer, *answer.values()]
    if isinstance(answer, list):
        return [piece for part in answer for piece in pieces(part)]
    return [' '.join(line.split()) for line in answer.splitlines() or ['']] if isinstance(answer, str) else [answer]


def flags_as_before(flags, theirs, before, mine):
    """whether two answers differ only in which flag of an address they name, and what mine names otherwise was shown before."""
    at = {flag[key]: flag['offset'] for key in ('realname', 'name') for flag in reversed(flags) if flag.get(key)}
    named = re.compile(rf"(?<![\w.])({'|'.join(map(re.escape, sorted(at, key=len, reverse=True))) or '(?!)'})(?![\w.])")
    placed = lambda piece: named.sub(lambda name: f'@{at[name[0]]}', piece) if isinstance(piece, str) else piece
    called = lambda piece: set(named.findall(piece)) if isinstance(piece, str) else set()
    theirs, mine = pieces(theirs), pieces(mine)
    known = set().union(*map(called, pieces(before)))
    return len(theirs) == len(mine) and all(left == right or placed(left) == placed(right) and called(right) - called(left) <= known for left, right in zip(theirs, mine))


def records(answer):
    text = answer.decode(errors='replace')
    if text.startswith('['):
        return [(flag['offset'], json.dumps(flag)) for flag in json.loads(text)]
    return [(int(line.split()[0], 16), line) for line in text.splitlines() if line.startswith('0x')]


def turned_around(theirs, before, mine):
    """whether two lists have the same flags and differ only in their order at one address."""
    theirs, before, mine = map(records, (theirs, before, mine))
    if [at for at, _ in theirs] != [at for at, _ in mine] or Counter(theirs) != Counter(mine):
        return False
    both = {*before} & {*mine}
    group = lambda flags: {at: [flag for flag in flags if flag in both and flag[0] == at] for at, _ in both}
    return bool(both) and group(mine) == group(before)


def opened(names, steps, reopened, shown, browser):
    """answers that the release changes when it opens a project: it forgets debug information and turns the flags at one address around."""
    void = re.compile(rb'((?<![\w.])|(?<=\\n))void (?=(%s)\()' % names.encode())
    # the comment behind a call has a space for the type, also when there is none.
    comment = re.compile(rb'(?<=; )void(?= (%s)\()' % names.encode())
    flags = {step.stage: json.loads(theirs.text or '[]') for step, theirs in zip(steps, reopened) if step.label == 'flj'}
    found = {}
    for step, theirs, before, mine in zip(steps, reopened, shown, browser):
        if theirs.text == mine.text:
            continue
        if (step.label in ('fl', 'flj', 'flt') and turned_around(theirs.text, before.text, mine.text)
                or flags_as_before(flags.get(step.stage, []), theirs.text, before.text, mine.text)):
            found[step[:2]] = (written([mine.text]), 'Flags at one address keep their order in a saved project')
        elif mine.text in (void.sub(b'', theirs.text), void.sub(b'', comment.sub(b'', theirs.text)), before.text):
            found[step[:2]] = (written([mine.text]), 'Opening a project keeps unknown return types and debug information')
    return found


UNOPENED = 'The pinned release cannot open its own project of this file'


def calls_of(answer):
    """a graph by the titles of its nodes. opening a project turns their order around, and their numbers go with it."""
    nodes = parsed('agC json', answer)['nodes']
    titles = {node['id']: node['title'] for node in nodes}
    return sorted((node['title'], node['offset'], sorted(titles[at] for at in node['out_nodes'])) for node in nodes)


def reordered(steps, shown, browser):
    """call graphs that have another order after opening a project, for a file whose project the official program cannot open to show it."""
    return {step[:2]: (written([mine.text]), UNOPENED) for step, theirs, mine in zip(steps, shown, browser)
            if step.label == 'agC json' and theirs.text != mine.text and calls_of(theirs) == calls_of(mine)}


def renamed(name, signature, steps, official, project):
    """a function with debug information or the name of a library function keeps its signature when renamed, the release drops it. returns the official answers with the signature, and the same as recorded answers."""
    returned, declared = (part.encode() for part in signature.removesuffix(';').removesuffix(')').split(name + '(', 1))

    def kept(listed):
        # a listing says where each argument is. one with another name or type than in the signature has a line of its own.
        separate = lambda text: re.split(rb', (?![^(]*\))', text)
        places = {part.split(b' @ ')[0]: part for part in separate(listed[1]) if b' @ ' in part}
        arguments = b', '.join(places.pop(part, part) for part in separate(declared))
        return returned + b'renamed(' + arguments + b');' + b''.join(b'\n|           ; arg ' + part for part in places.values())

    shown = [Answer(status, re.sub(rb'\brenamed\(([^)]*)\);', kept, text)) for status, text in official]
    # the type of a function has its name without what stands before it, like sym.imp.
    name = next((part for part in (name.split('.', at)[-1] for at in range(name.count('.') + 1)) if f'\n{part}=func\n' in f'\n{project}'), name)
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
    """the release changes c++ types when it opens a project: a dot in a member name, and functions in members take any arguments."""
    project = re.sub(r'(?m)^(struct\.(.+)\._vptr)_(?=\2=)', r'\1.', project)
    for name in set(re.findall(r'(?m)^struct\..*\(\*+(\w+)\)\(\.\.\.\)', project)):
        project = re.sub(rf'(?m)^func\.{name}\.ret=.*\n', lambda line: f'{line[0]}func.{name}.variadic=true\n', project)
    return project


def as_saved(steps, reopened, shown, browser):
    """each record is the one the official program shows after opening the project, or the one before saving."""
    found = {}
    for step, theirs, before, mine in zip(steps, reopened, shown, browser):
        if theirs.text == mine.text or not mine.text.startswith(b'['):
            continue
        after, first, own = (json.loads(wide(answer.text)) for answer in (theirs, before, mine))
        if len(own) == max(len(after), len(first)) and all(record in after or record in first for record in own):
            found[step[:2]] = (written([mine.text]), 'Opening a project keeps the types of c++')
    return found


def through_project(engines, suite, sample, before, after, recorded, marks=[], debugged=None):
    """run steps and save, then both programs open the project of the browser, save it again and run more. debugged: name and signature of a renamed function with debug information."""
    first, second = ([step.command for step in steps] for steps in (before, after))
    with TemporaryDirectory() as folder:
        path, again, driver, end = (Path(folder, name) for name in ('saved.rzdb', 'again.rzdb', 'driver.rzdb', 'end.rzdb'))
        beside = [f'Ps {driver}'] if engines.plugins else []

        def saved(stage, native, answer, official, called=None, before='', opens=(), freed=()):
            row = dict(suite=suite, stage=stage, cmd='Ps', **compare_projects(native, engines.project(answer), marks, called, before, opens, notes))
            row = settle(row, *recorded.get((stage, 'Ps'), (None, None)))
            text = answer.text.decode(errors='replace')
            reasons = {**row.get('settings', {}), **on_purpose(official, text)}
            by_driver, damaged = with_offsets(driver.read_text(errors='replace'), before) if beside else ('', [])
            if damaged := sorted({*freed, *damaged}):
                reasons[FREED] = damaged
            if beside:
                reasons[PLUGINS], wrong = of_plugins(engines, official, by_driver, text)
                if wrong:
                    row.update(status='different', first=['native with the same plugins', *wrong[:2]], answer=None, **only(wrong))
            return dict(row, settings=reasons) if reasons else row

        shown = official = engines.official(sample, [*first, f'Ps {path}', 'tfj', 'tf', *second, f'Ps {end}'])
        official.pop()
        plain, types = path.read_text(errors='replace'), official.pop(len(first) + 1)
        opens, types = open_ended(types, official.pop(len(first) + 1)), types.text
        cplusplus, lost = sample.name in CPLUSPLUS, []
        saved_by = lambda path: (with_members if cplusplus and not engines.patched else str)(whole(engines, path.read_text(errors='replace'), types))
        native = saved_by(path)
        # an analysis after saving finds more of them.
        notes = [] if engines.patched else cut_notes(engines, sample, native + '\n' + end.read_text(errors='replace'))
        recorded = with_notes(before, official[:len(first)], notes) | recorded
        texts = Path(folder, 'texts.rzdb')
        known, before_otherwise, after_otherwise, noted_after = {}, None, None, {}
        if asked := asked_instead(engines, sample):
            reason, setting, _ = asked
            answers = asked_otherwise(engines, sample, [*before, Step('texts', 'Ps', f'Ps {texts}'), *after])
            known, before_otherwise = otherwise(before, official[:len(first)], answers[:len(first)], reason), answers[len(first) + 1:]
            found = saved_by(texts)
            # the name of the user has the number of the process.
            for name in ('cfg.user', *([setting.split('=')[0]] if setting else [])):
                line = re.compile(rf'(?m)^{re.escape(name)}=.*$')
                found = line.sub(line.search(native)[0], found)
            found, kept = with_whole(found, cut_notes(engines, sample, found)), with_whole(native, notes)
            if found != kept:
                difference = written(['\n'.join(unlike(kept, found)).encode()]), reason
                known |= {(stage, 'Ps'): difference for stage in [before[-1].stage, *['restored'] * cplusplus]}
            recorded = known | recorded
        if debugged:
            shown, known = renamed(*debugged, before, official, native)
            recorded = {**accepted(engines, known), **recorded}
        recorded = with_signatures(engines, sample, [], []) | recorded
        browser = engines.browser(sample, [*first, f'@project {path}'])
        arch = engines.official(sample, ['e asm.arch'])[0].text.decode().strip()
        recorded = recorded | texts_beside(engines, sample, before, official, browser[:len(first)], recorded)
        yield from rows(suite, before, *all_ended(engines.with_status(official, sample, [*first, *beside])[:len(first)], browser[:len(first)]),
                        {**accepted(engines, {**widened(before, official), **modelled(before, official, browser, arch)}), **recorded})
        if len(browser) <= len(first):
            raise ValueError('The browser engine did not save the project')
        yield saved(before[-1].stage, native, browser[-1], plain, opens=opens)
        own = Path(folder, 'own.rzdb')
        copyfile(path, own)
        path.write_bytes(browser[-1].text)
        names = untyped(path.read_text(errors='replace'))
        if refused := engines.refusal(sample, path):
            row = dict(suite=suite, stage='restored', cmd='Poo', status='different', first=['refused', refused.decode(), None], answer=written([refused]))
            own_too = (written([refused]), UNOPENED) if engines.refusal(sample, own) == refused else (None, None)
            yield settle(row, *recorded.get(('restored', 'Poo'), own_too))
            # what it had before it saved is the reference then.
            theirs = official = engines.with_status(shown[:len(first)] + shown[len(first) + 1:], sample, [*first, *second])[len(first):]
        else:
            prepared = [f'Poo {path}', f'Ps {again}', 'tfj']
            if cplusplus and not engines.patched:
                lost = engines.fatal(sample, prepared, second, '--resume', path)
            asked = [cmd for cmd in second if cmd not in lost]
            _, _, types, *official = engines.official(sample, [*prepared, *asked])
            if before_otherwise:
                after_otherwise = asked_otherwise(engines, sample, [step for step in after if step.command in asked], path)
            noted_after = with_notes([step for step in after if step.command in asked], official, notes)
            theirs = engines.with_status(official, sample, asked, '--resume', path)
            if lost:
                row = dict(suite=suite, stage='restored', cmd='Poo', status='different', first=['engine', 'stopped at ' + ', '.join(lost)], answer=written([b'']))
                yield settle(row, row['answer'], 'The pinned release crashes')
            for cmd in lost:
                at = second.index(cmd)
                before_it = shown[:len(first)] + [shown[len(first) + 1 + at]]
                theirs[at:at] = engines.with_status(before_it, sample, [*first, cmd])[-1:]
                if after_otherwise:
                    after_otherwise[at:at] = theirs[at:at + 1]
            official = theirs
        freed = []
        if not refused:
            plain, freed = with_offsets(again.read_text(errors='replace'), path.read_text(errors='replace'))
        if refused:
            # opening a project of any file turns this on, also in the official program.
            native = re.sub(r'(?m)^io\.va=0$', 'io.va=true', native)
        if refused or cplusplus:
            native = re.sub(r'(?m)^(?=rap\.loop=)', f'prj.file={path}\n', native)
        else:
            native = re.sub(rf'(?m)^func\.({names})\.ret=void\n', '', whole(engines, plain, types.text))
        if beside and not refused:
            engines.adapter(sample, beside, '--resume', path)
        browser = engines.browser(sample, [f'@restore {path}', f'@project {again}', *second])[1:]
        if browser:
            before = path.read_text(errors='replace')
            yield saved('restored', native, browser.pop(0), plain, variadic(before), before, re.findall(r'(?m)^func\.(.*)\.variadic=true$', before), freed)
        wider = wide_arguments if sample.name == 'thumb.o' else list
        kept = with_width(sample, after, official) | opened(names, after, wider(official), wider(shown[len(first) + 1:]), browser) | (reordered(after, official, browser) if refused else {}) | noted_after
        if after_otherwise:
            kept = {**kept, **otherwise(after, official, after_otherwise, reason), **opened(names, after, after_otherwise, before_otherwise, browser)}
        recorded = with_signatures(engines, sample, after, official) | recorded
        if not refused and not lost:
            recorded = recorded | texts_beside(engines, sample, after, official, browser, recorded, path)
        yield from rows(suite, after, *all_ended(theirs, browser), {**accepted(engines, {**kept, **widened(after, official), **with_four(after, official), **modelled(after, theirs, browser, arch), **(as_saved(after, official, shown[len(first) + 1:], browser) if cplusplus else {})}), **recorded})




def edits(engines, sample, recorded):
    functions, mine = (parsed('aflj', ask(sample, ['aaa', 'aflj'])[1]) for ask in (engines.official, engines.browser))
    if not functions or sample.name in TEXTS:
        return
    # the ones that a repair of the package takes for something else are no functions.
    found = {f['offset'] for f in mine or ()}
    functions = [f for f in functions if f['offset'] in found] or functions
    variables = lambda f: [v['name'] for v in f.get('stackvars', []) + f.get('regvars', [])]
    f = max(functions, key=lambda f: bool(variables(f)))
    names = dict(f=hex(f['offset']), g=hex(functions[-1]['offset']), v=(variables(f) or [None])[0], c='count' if 'count' not in variables(f) else 'tally')
    before, after = [Step('edited', 'aaa', 'aaa')], {}
    for stage, commands, shown in EDITS:
        if stage == 'variable' and not names['v']:
            continue
        for text in commands + shown:
            fill = lambda values: re.sub(r'\{([cfgv])\}', lambda name: values[name[1]], text)
            step = Step(stage, fill(dict(f='function', g='other', v='variable', c='count')), fill(names))
            before.append(step)
            if text in shown:
                after[step.label] = step._replace(stage='restored')
    marks = [('renamed', 'manual_name', *['manual_name', 'manual_type'] * bool(names['v']))]
    # nobody keeps a signature without a return type, it is a guess from the variables.
    name = f['name'].removeprefix('dbg.')
    debugged = (name, f['signature']) if name != f['name'] or f" {name}(" in f['signature'].replace('*', ' ') else None
    yield from through_project(engines, 'edits', sample, before, list(after.values()), recorded, marks, debugged)


def resume(engines, sample, recorded):
    if sample.name in TEXTS:
        return
    after = [Step('restored', cmd, cmd) for cmd in STAGED]
    after += [Step(stage, cmd, cmd) for stage in STAGES[1:] for cmd in (stage, *STAGED)]
    yield from through_project(engines, 'resume', sample, [Step('aa', 'aa', 'aa')], after, recorded)


DEBUGGED = ['afi', 'afij', 'afs', 'afvl', 'afvlj', 'agf json', 'pdf', 'pdfj', 'ix.', 'ix.j']

REOPENED = ['Ps saved.rzdb', 'Poo saved.rzdb']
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
    """the release has neither, so the reference is its answer at the base of the file with every address moved."""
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


WRITES = {
    'functions.elf': ['wx 9090', 'wa inc eax @ $$+2', 'wz text @ 0x401350', 'wv4 0x11223344 @ 0x401360', 'wox 0x20 @ $$+8!4', 'w1+ 3 @ $$+16'],
    'tiny': ['wx 9090', 'wa nop @ $$+2', 'wz text @ obj.data_start', 'wv8 0x1122334455667788 @ $$+16'],
    'pe64.exe': ['wx cc', 'wv4 0x11223344 @ $$+4'],
    'a64.o': ['wx 1f2003d5', 'wv4 0x11223344 @ sym.main+4'],
    'raw.bin': ['wx ff00ff @ 0x10', 'wz text @ 0xf0', 'wv2 0x1234 @ 0x80'],
}
CACHED = ['wcj', 'p8 64', 'pxj 32', 'pd 6', 'pdj 6']


def writes(engines, sample, recorded):
    if sample.name not in WRITES:
        return
    edits = WRITES[sample.name]
    with TemporaryDirectory() as folder:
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
    if sample.name not in ('tiny', 'a64be.o'):
        return
    listed = sorted(parsed('elJ', engines.official(sample, ['elJ'])[0]), key=lambda case: case['name'])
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
    # rizin 0.9.1 writes the members of an object inside array brackets. accepted only when the quiet list agrees.
    raw = reports['Laj'].strip()
    if raw.startswith('["') and raw.endswith(']'):
        raw = '{' + raw[1:-1] + '}'
    rows = needed('Laj', Answer(0, raw.encode()))
    names = reports['Laq'].split()
    if not isinstance(rows, dict) or sorted(rows) != sorted(names) or not rows:
        raise ValueError('Architecture catalog differs from Laq')
    for name, rec in rows.items():
        cpus = needed('Lacj ' + name, Answer(0, reports['Lacj ' + name].encode()))
        if not isinstance(cpus, list) or not all(isinstance(cpu, str) for cpu in cpus):
            raise ValueError('Invalid CPU catalog for ' + name)
        yield name, dict(bits=[int(n) for n in rec['bits'].split()], features=rec['features'],
                         cpus=sorted(cpus), license=rec.get('license'))


def facts(engines, sample, recorded):
    """what the sources state about the sample against each engine, because both can agree on something wrong."""
    if sample.name not in FACTS:
        return
    arch, bits, endian, entry, functions = FACTS[sample.name]
    commands = ['iIj', 'iej', 'isj']
    for engine, answers in (('native', engines.official(sample, commands)), ('package', engines.browser(sample, commands))):
        info, entries, symbols = map(parsed, commands, answers)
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
    lists = lambda commands: dict(zip(commands, (answer.text.decode() for answer in engines.official(sample, commands)), strict=True))
    catalog = lists(['Laj', 'Laq'])
    catalog.update(lists(['Lacj ' + name for name in catalog['Laq'].split()]))
    for name, about in architecture_records(catalog):
        if 'd' not in about['features']:
            continue
        # the release crashes describing a conditional call of the z80, and on c166 writes the mask of a cut instruction behind its buffer.
        reports = ['pd 48', 'pi 48'] if name == 'z80' else ['pdj 48 @! 512' if name == 'c166' else 'pdj 48 @! 1024', 'aoj 24']
        steps = []
        for bits, order, cpu in product(about['bits'], ('little', 'big'), about['cpus'] or ['']):
            chosen = f"e asm.arch={name}; e asm.cpu={cpu}; e asm.bits={bits}; e cfg.bigendian={'true' if order == 'big' else 'false'}"
            steps += [Step('open', f'{name} {bits} {order} {cpu}'.strip(), f'{chosen}; {report}') for report in reports]
        commands = [step.command for step in steps]
        reference = [Answer(status, text) for (status, _), (_, text) in zip(engines.adapter(sample, commands), engines.official(sample, commands))]
        browser = engines.browser(sample, commands)
        yield from rows('targets', steps, reference, browser, accepted(engines, modelled(steps, reference, browser)) | recorded)


def extensions(engines, sample, recorded):
    lists = lambda commands: [answer.text.decode() for answer in engines.official(sample, commands)]
    yield from decompiled(engines, sample, recorded)
    if sample.name != 'random.bin':
        parser, info = engines.official(sample, ['e asm.parser', 'iIj'])
        parser = parser.text.decode()
        if ((parsed('iIj', info) or {}).get('arch') or '-') != parser.strip().split('.')[0]:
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
        official, notes = with_cut_notes(engines, sample, commands)
        others = answers_otherwise(engines, sample, steps, official)
        recorded = with_notes(steps, official, notes) | accepted(engines, with_width(sample, steps, official)) | answered_otherwise(engines, sample, steps, official, others) | recorded
        reference = engines.with_status(official, sample, commands)
        answers = cut(engines.browser(sample, commands))
        recorded = recorded | texts_beside(engines, sample, steps, official, answers, recorded)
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
    _, notes = with_cut_notes(engines, sample, ['aa'])
    known = with_notes(steps, answers[0], notes) | accepted(engines, with_width(sample, steps, answers[0]))
    reason, setting, _ = asked_instead(engines, sample) or [None] * 3
    if reason == WHOLE_TEXT and setting:
        # the setting counts when the program is read, and opening it again can change an answer by itself.
        at, = engines.adapter(sample, ['s'])
        opened_again = ['o-*', f'o "{sample}"', f's {at.text.decode().strip()}']
        again, found = (shown(engines.adapter(sample, [*changed, *opened_again, *commands])[len(changed) + 3:]) for changed in ([], [f'e {setting}']))
        again, found = ([answer._replace(text=noted(step, answer.text, notes)) for step, answer in zip(steps, texts)] for texts in (again, found))
        known |= otherwise(steps, again, found, reason)
    yield from rows('plugins', steps, *answers, known | recorded)


def standards(engines, sample, recorded):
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


SAID = 'ij iIj iSj iSSj isj iij iej iMj izj irj ilj iHj ihj flj pdj_8 px_64'.replace(' ', '\n').replace('_', ' ').split('\n')
CHOSEN = {'prg'}
# the reader wants the ending of the name, which the packaged program does not see.
NAMED = {'mdt'}


def kinds(engines, sample, recorded):
    kind = READERS.get(sample.name)
    if not kind:
        return
    chosen = ['-F', kind] if kind in CHOSEN or sample.name in REFUSED else []
    steps = [Step('open', cmd, cmd) for cmd in SAID]
    official = engines.official(sample, SAID, options=chosen)
    core = parsed('ij', official[0])['core']
    yield known_row('open', 'the reader', kind, core.get('packet') if kind.startswith('xtr.') else core['format'])
    inside = lambda answers: [Answer(None, answer.text.replace(str(sample).encode(), b'/input/0')) for answer in answers]
    if kind not in NAMED:
        yield from rows('program', steps, inside(official), engines.program(sample, SAID, options=chosen if kind in CHOSEN else []), recorded)
    if kind not in CHOSEN:
        yield from rows('opened', steps, inside(official), inside(engines.browser(sample, SAID)), recorded)
    if sample.name in REFUSED:
        commands = ['iej', 'iSSj']
        yield from rows('opened', [Step('without -F', cmd, cmd) for cmd in commands], engines.official(sample, commands),
                        engines.browser(sample, commands), recorded)
    if kind == 'any':
        listed = {reader['name'] for reader in parsed('iLj', engines.official(sample, ['iLj'])[0])}
        yield known_row('open', 'readers without a sample', [], sorted(listed - WRITTEN.keys() - ELSEWHERE.keys()))


def known_row(stage, cmd, right, found):
    row = dict(suite='known', stage=stage, cmd=cmd, status='equal' if found == right else 'different')
    return row if found == right else dict(row, first=[cmd, str(right)[:160], str(found)[:160]])


SUITES = dict(kinds=kinds, reports=reports, resume=resume, edits=edits, own=own, debug=debug, writes=writes, settings=settings, completion=completion)


def tally(counts):
    return ', '.join(f'{count} {status}' for status, count in sorted(counts.items()))


def summed(found, silent):
    """silent has the suites that ask nothing about this file."""
    suites = Counter(row['suite'] for row in found)
    reasons = Counter(reason for row in found for reason in {*([row['reason']] if 'reason' in row else []), *row.get('settings', ())})
    different = dict.fromkeys(f"{row['suite']} {row['stage']} {row['cmd']}" for row in found if row['status'] == 'different')
    parts = [f"compared {', '.join(f'{suite} {count}' for suite, count in suites.items()) or 'nothing'}", tally(Counter(row['status'] for row in found))]
    parts += ['on purpose: ' + ', '.join(f'{reason} ({count})' for reason, count in reasons.items())] if reasons else []
    parts += [f'without a reason: {", ".join([*different][:8])}{f" and {len(different) - 8} more" * (len(different) > 8)}'] if different else []
    left = max((row.get('left', 0) for row in found), default=0)
    parts += [f'{MOST} of {MOST + left} functions, spread over the file, were asked one by one'] if left else []
    parts += ['only for samples: ' + ', '.join(silent)] if silent else []
    return '. '.join(filter(None, parts))


def expected(suite, sample, plugins=()):
    """answers under * hold for every sample without its own. a package with plugins has some of its own."""
    return {(stage, cmd): (answer, reason) for name in [suite, *[suite + ' with plugins'] * bool(plugins)] for owner in ('*', sample.name)
            for reason, entry in REGISTER.items()
            for stage, answers in entry['answers'].get(name, {}).get(owner, {}).items() for cmd, answer in answers.items()}


def read_here(engines, sample):
    return sorted(name for name in parsed('ixfj', engines.official(sample, ['ixfj'])[0]) or () if Path(name).is_absolute() and Path(name).is_file())


def start(*args):
    """the engines, or the end of the program with what is missing."""
    try:
        return Engines(*args)
    except (OSError, ValueError) as error:
        sys.exit(str(error))


def run(rizin, dist, jobs, patched=False, bare=False):
    """rows keep the order of the jobs."""
    if absent := dict.fromkeys(str(sample) for *_, sample in jobs if not sample.is_file()):
        sys.exit('No such file: ' + ', '.join(absent))
    # the first ones tell what is missing before anything runs.
    thread, opened, failed, totals = local(), [start(rizin, dist, patched, bare)], [], Counter()
    ready = opened[:]

    def work(job):
        name, suite, sample = job
        if not hasattr(thread, 'engines'):
            if ready:
                thread.engines = ready.pop()
            else:
                thread.engines = Engines(rizin, dist, patched, bare)
                opened.append(thread.engines)
        began, found, recorded = monotonic(), [], {} if patched else expected(name, sample, thread.engines.plugins)
        try:
            thread.engines.sources = [] if sample.name in FACTS else read_here(thread.engines, sample)
            for row in suite(thread.engines, sample, recorded):
                found.append(row)
        except NoJson as odd:
            found.append(odd.row(name))
        except Exception as error:
            failed.append(f'{sample.name}, {name}: {type(error).__name__}: {error}')
        return sample, monotonic() - began, found, recorded, name

    with ThreadPoolExecutor(2) as pool:
        for sample, results in groupby(pool.map(work, jobs), key=lambda result: result[0]):
            _, seconds, found, recorded, names = zip(*results)
            silent = [] if sample.name in FACTS else [name for name, rows in zip(names, found) if not rows]
            found = [dict(name=sample.name, **row) for rows in found for row in rows]
            head = dict(name=sample.name, sha256=digest(sample.read_bytes()), build=opened[0].build,
                        plugins=[plugin['name'] for plugin in opened[0].plugins], seconds=round(sum(seconds), 1))
            print(*map(partial(json.dumps, ensure_ascii=False), [head, *found]), sep='\n', flush=True)
            counts = Counter(row['status'] for row in found)
            totals += counts
            print(f"{sample.name}, {head['seconds']} s: {summed(found, silent)}", file=sys.stderr)
            for row in found:
                if row['status'] == 'different':
                    print('  ', json.dumps(row, ensure_ascii=False)[:600], file=sys.stderr)
            failed += [f'{sample.name}: expected.json has no entry for "{reason}"'
                       for reason in sorted({row['reason'] for row in found if row['status'] == 'expected'} - REGISTER.keys())]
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
