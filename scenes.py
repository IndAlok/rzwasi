"""commands whose effect only shows in a prepared session. each scene is a session of its own on one sample.

a line is a call that prints something, `call => question` one whose effect is that the question gets another answer, and
`+ call` only prepares the next ones. files are written into the folder of the session.
"""
from pathlib import Path

from compare import Step, rows

SCENES = [
    ('functions.elf', '''
        $say=pi 1 => $
        $*
        $**
        %= 5; %v $?
        %== one two; %v $?
        %== one one; %v $?
        %btw 1 2 3; %v $?
        %btw 1 4 3; %v $?
        %lq hello; %v $?
        fe main; %v $?
        fe nobody; %v $?
        (say; pi 7) => (
        .(say)
        (-say => (
        *entry0
        /r 0x400250
        /dq 01
        /dt 01
        + e io.cache=true
        + wx ebfe @ 0x4002a6
        /aI
        /aIj
        + wx 0f05 @ 0x4002a8
        + aa
    '''),
    ('functions.elf', '''
        + e io.cache=true
        + w one two three @ 0x400330
        /F words 0 5
        /Fj words 0 5
        /Fq words 0 5
        /Ft words 0 5
        + wx 01020304050607080102030405060708 @ 0x400300
        + w ab @ 0x400300
    '''),
    ('functions.elf', '''
        aF @ main => afl
        aas => afl
    '''),
    ('functions.elf', '''

    '''),
    ('functions.elf', '''
        aIa => afl
    '''),
    ('functions.elf', '''
        aIf @ main => afl
    '''),
    ('functions.elf', '''
        aar => axl
        aaj => afl
    '''),
    ('functions.elf', '''
        + aaa
        + CC one @ entry0
        CC- @ entry0 => CCl
        + CC two @ entry0
        C-* => C
        + Cf 4 dd @ 0x401350
        Cf-* => Cfl
        + Cm 4 @ 0x401350
        + e io.cache=true
        + wx 610000006200000063000000 @ 0x401350
        an @ 0x40021e
        anj @ 0x40021e
        afb-* @ sym.half => afb @ sym.half
        afv- var_ch @ main => afvl @ main
        afvr rdi count int @ sym.choose => afvr @ sym.choose
        afvrj @ sym.choose
        afvr- count @ sym.choose => afvr @ sym.choose
        afvr-* @ main => afvr @ main
        afvsj @ main
        afvsg -0x1c 0x400200 @ main => afvR @ main
        afvss -0x1c 0x400200 @ main => afvW @ main
        afvcs var_1ch ">1" @ main => afvc @ main
        afvc var_1ch @ main
        afvc- var_1ch @ main => afvc @ main
        afvs-* @ main => afvs @ main
    '''),
    ('functions.elf', '''
        + aaa
        + aht pair @ main
        ahts 4
        aoda~nop
        aom mov
        aom 1
        asn exit
        avgcs numbers ">1" => avgc
        avgc numbers
        avgc- numbers => avgc
        avgx greeting
        avgxj greeting
        avgxq greeting
        avgm numbers => avgl
        tfc strlen ms => tfc strlen
        + "td struct pair { int a; int b; }"
        tn-* => tn
        agn one body => agg
        agn two => agg
        agn- two => agg
        ag- => agg
    '''),
    ('functions.elf', '''
        + s main
        aex 4883c001 => ar rax
        aeim => oml
        aeim- => oml
        aezi => aezv
        aefa main
        ara+ => araS
        + ar rax=7
        aras => ar rax
        ara- => araS
    '''),
    ('functions.elf', '''
        b+ 16 => b
        b 256 => b
        e! asm.bytes => e asm.bytes
        ecHi red @ main => ecH
        ecH
        ecH-* => ecH
        eco cga => ec~fname
        ecd => ec~fname
        ecn => ec~fname
        ecp => ec~fname
        e asm.bytes=false; e asm.bytes
        + fs myflags
        fsr other => fsl
        fz one @ main => fzl
        fz-* => fzl
        ft one main => ftl
        ftn one
    '''),
    ('functions.elf', '''
        omn text @ main => oml
        omn- @ main => oml
        omni 1 first => oml
        omni- 1 => oml
        omp 1 => oml
        ompd 1 => oml
        + on malloc://64 0x400200
        ompf 3 => oml
        ompf 4 => oml
        ompb 0 => oml
        omf r-- 1 => oml
        omfg rwx => oml
        omm => oml
        om- 2 => oml
        om-* => oml
        o- 4 => olj
    '''),
]


def named(line, records):
    """the command of a call. an argument can follow without a space."""
    word = line.lstrip('"').split(' ')[0]
    return next((word[:end] for end in range(len(word), 0, -1) if word[:end] in records), word)


def parsed(text):
    """(call, question or None, whether it only prepares) for each line."""
    for line in filter(None, map(str.strip, text.split('\n'))):
        prepares = line.startswith('+ ')
        call, _, question = line[2 * prepares:].partition(' => ')
        yield call, question or None, prepares


def files():
    return {'words': b'one two three four'}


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
        if not prepares and not (before[0].text != after[0].text if question else answer[0].text.strip()):
            raise ValueError(f'{call!r} in scene {at} shows nothing')
        label = f'{call} => {question}' if question else call
        pairs = [answer, after] if question else [answer]
        steps = [Step('scene', label, call)] * len(pairs)
        for row in rows('commands', steps, *zip(*pairs), recorded):
            if row['status'] == 'different' or not prepares:
                # an empty list can be the effect.
                yield dict(row, command=named(call, records), status='equal' if row['status'] in ('unavailable', 'empty') else row['status'])
