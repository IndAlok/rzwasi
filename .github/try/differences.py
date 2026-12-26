"""prints the rows of compare.py and commands.py that differ. rows with the same first difference are one line with their files."""
from collections import defaultdict
import json
from pathlib import Path
import re
import sys

groups, total = defaultdict(lambda: defaultdict(set)), 0
for path in sys.argv[1:]:
    for line in Path(path).read_text().splitlines():
        row = json.loads(line)
        total += 'status' in row
        if row.get('status') == 'different':
            first = [str(part) for part in row.get('first') or ['?']]
            # one report has the same difference at another place in every file.
            place = re.sub(r'\d+', 'N', re.sub(r'(recorded answer) \w+', r'\1,', ' '.join(first[:-2])))
            groups[row['suite'], row['cmd'], place, *first[-2:]][row['stage']].add(row['name'])
order = sorted(groups.items(), key=lambda item: -sum(map(len, item[1].values())))
for (suite, cmd, place, *values), stages in order[:40]:
    names = sorted(set().union(*stages.values()))
    more = f' and {len(names) - 6} more' if len(names) > 6 else ''
    print(f'{sum(map(len, stages.values())):5} x {suite}, {cmd}: {place} {" -> ".join(value[:110] for value in values)}'
          f' ({", ".join(sorted(stages))}: {" ".join(names[:6])}{more})')
if len(order) > 40:
    print(f'      and {len(order) - 40} more kinds of difference')
print(f'{sum(len(names) for stages in groups.values() for names in stages.values())} of {total} rows differ')
sys.exit(not total or bool(groups))
