import collections, json, sys
from pathlib import Path
import compare, plugins
engines = compare.Engines(sys.argv[1], sys.argv[2])
files = {}
for name, data in plugins.rules().items():
    files[name] = Path(engines.folder.name, name)
    files[name].write_bytes(data)
given = {name: str(path) for name, path in files.items()}
total, values = collections.Counter(), collections.Counter()
for sample in sorted(path for path in Path(sys.argv[3]).rglob('*') if path.is_file() and path.stat().st_size):
    steps = [compare.Step('open', f'{module} {sample.name}', command) for module in [*plugins.VALUES, 'rules'] for command in (f'yaral {module}.yar', 'yaraMj', 'f-*')]
    commands = [step.command for step in steps]
    try:
        native = engines.adapter(sample, commands)
        mine = engines.browser(sample, commands, files=given)
    except ValueError as error:
        print('stopped', sample.name, str(error)[:200], file=sys.stderr); total['stopped'] += 1; continue
    for row in compare.rows('yara', steps, native, mine):
        total[row['status']] += 1
        print(json.dumps(row, default=str))
        if row['status'] not in ('equal', 'empty'): print(str(row)[:400], file=sys.stderr)
    for step, answer in zip(steps, native):
        if step.command.startswith('yaral'): values[step.command[6:-4]] += answer.text.count(b'\n')
print(dict(total), 'lines of values:', dict(values), file=sys.stderr)
