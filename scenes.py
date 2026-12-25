"""commands whose effect only shows in a prepared session. each scene is a session of its own on one sample.

a line is a call that prints something, `call => question` one whose effect is that the question gets another answer, and
`+ call` only prepares the next ones. files are written into the folder of the session.
"""
from pathlib import Path
import re

from compare import Step, judge, rows, settle

SCENES = [
    ('functions.elf', '''
        $say=pi 1 => $
        $*
        $**
        %= 5 => %?
        %== one two => %?
        %btw 1 2 3 => %?
        %f 0xff 1..4
        %if 1
        %lq hello => %?
        + % 0
        %% f+ on_other => f~on_
        %= 1
        %% f+ on_other 1 @ 1 => f~on_
        %- f+ on_less 1 @ 2 => f~on_
        %= -1
        %- f+ on_less 1 @ 2 => f~on_
        (say; pi 7) => (
        .(say)
        (-say => (
    '''),
]


def named(line, records):
    """the command of a call. an argument can follow without a space."""
    word = line.split(' ')[0]
    return next((word[:end] for end in range(len(word), 0, -1) if word[:end] in records), word)


def parsed(text):
    """(call, question or None, whether it only prepares) for each line."""
    for line in filter(None, map(str.strip, text.split('\n'))):
        prepares = line.startswith('+ ')
        call, _, question = line[2 * prepares:].partition(' => ')
        yield call, question or None, prepares


def files():
    return {}


def compare(at, records, engines, sample, recorded):
    """a row for each call: what it prints, and what the question says before and after it. a call that shows nothing is a mistake here."""
    lines = [*parsed(SCENES[at][1])]
    commands = [step for call, question, _ in lines for step in ([question, call, question] if question else [call])]

    def fresh():
        # each engine changes them.
        folder = Path(engines.folder.name)
        for name, data in files().items():
            (folder / name).write_bytes(data)
        return {name: str(folder / name) for name in files()}

    fresh()
    texts = engines.official(sample, commands)
    fresh()
    theirs, ours = iter(engines.with_status(texts, sample, commands)), iter(engines.browser(sample, commands, files=fresh()))
    for call, question, prepares in lines:
        before = question and (next(theirs), next(ours, None))
        answer = next(theirs), next(ours, None)
        after = question and (next(theirs), next(ours, None))
        name = named(call, records)
        if not prepares and not (before[0].text != after[0].text if question else answer[0].text.strip()):
            raise ValueError(f'{call!r} in scene {at} shows nothing')
        label = f'{call} => {question}' if question else call
        steps = [Step('scene', label, step) for step in ([call, question] if question else [call])]
        pairs = [answer, after] if question else [answer]
        for row in rows('commands', steps, [pair[0] for pair in pairs], [pair[1] for pair in pairs], recorded):
            yield dict(row, command=name)
