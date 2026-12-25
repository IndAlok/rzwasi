"""keep what the inventory of a release says about each item, so that test-profile.sh can name what the next package lost.

python3 released.py <inventory.json>... writes released.json. give one inventory for each variant.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

FILE = Path(__file__).with_name('released.json')


def place(key):
    """family and interface of an item."""
    kind, name = key.split('/', 1)
    return {'command': (f'command.{name[0]}', 'session'), 'data': (f"data.{name.split('/')[0]}", 'distribution'),
            'tool': ('tools', 'cli')}.get(kind, (kind, 'session'))


def stamp(row):
    """a short name for the declaration of an item, none without one."""
    declaration = row.get('declaration')
    if declaration is None or isinstance(declaration, str):
        return declaration or ''
    return sha256(json.dumps(declaration, sort_keys=True).encode()).hexdigest()[:8]


def keep(inventory):
    if lost := [key for key, row in inventory['items'].items() if row['status'] == 'regression']:
        raise ValueError('not a release, these got worse: ' + ', '.join(lost[:8]))
    items = {key: f"{row['status']} {stamp(row)}".strip() for key, row in sorted(inventory['items'].items()) if row.get('present', True)}
    return {name: inventory[name] for name in ('schema', 'version', 'source', 'build')} | dict(items=items)


def load(path, variant):
    """a complete inventory, or what is kept of the one of this variant."""
    before = json.loads(path.read_bytes())
    if 'variant' in before:
        return before
    if variant not in before:
        raise ValueError(f'{path} has no release of the variant {variant}')
    kept = before[variant]
    items = {}
    for key, text in kept['items'].items():
        status, _, declaration = text.partition(' ')
        family, interface = place(key)
        items[key] = dict(family=family, interface=interface, status=status, declaration=declaration)
    return dict(kept, variant=variant, items=items)


if __name__ == '__main__':
    inventories = [json.loads(Path(name).read_bytes()) for name in sys.argv[1:]]
    if not inventories:
        sys.exit(__doc__)
    kept = json.loads(FILE.read_text()) if FILE.exists() else {}
    for inventory in inventories:
        kept[inventory['variant']] = keep(inventory)
        counts = Counter(row['status'] for row in inventory['items'].values())
        print(inventory['version'], inventory['variant'], ', '.join(f'{count} {status}' for status, count in counts.most_common()))
    FILE.write_text(json.dumps(kept, indent=0, sort_keys=True) + '\n')
