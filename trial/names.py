import random, re, shlex, sys
names = []
for path in sys.argv[1:]:
    for line in open(path, encoding='utf-8', errors='surrogateescape'):
        if path.endswith('.sh'):
            words = shlex.split(line) if line.startswith('test ') else []
            names += words[1:2]
        elif path.endswith('.c'):
            names += re.findall(r'mu_demangle_test\("((?:[^"\\]|\\.)*)"', line)
        else:
            names += [line.split(' ---> ')[0].strip()] if ' ---> ' in line else line.split()[:1]
names = list(dict.fromkeys(name for name in names if name and '\t' not in name))
chance, letters = random.Random(1), '_$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
broken = []
for name in names:
    for _ in range(40):
        at, way = chance.randrange(2, len(name) + 1) if len(name) > 2 else 1, chance.randrange(4)
        letter = chance.choice(letters)
        broken.append([name[:at], name[:at] + letter + name[at:], name[:at] + letter + name[at + 1:], name[:at] + name[at + 1:]][way])
for lead, group in (('whole', names), ('broken', dict.fromkeys(broken))):
    for name in group:
        sys.stdout.buffer.write(f'{lead}\t{name}\n'.encode('utf-8', 'surrogateescape'))
