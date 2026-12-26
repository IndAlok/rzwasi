import re
import sys
declare, names, places = [], [], []
for part in sys.argv[2:]:
    text = open(part).read()
    declare += re.findall(r'^extern .*;$', text, re.M)
    names += re.findall(r'^"(.*)\\n"', text, re.M)
    places += re.search(r'addresses\[\] = \{(.*)\};', text).group(1).split(', ')
for more in ('strftime', 'strftime_l', 'abort', 'exit', 'gettimeofday', '__assert_fail'):
    if more not in names:
        declare.append(f'extern void {more}(void);'); names.append(more); places.append(f'(void *){more}')
double = {n for n in names if names.count(n) > 1}
keep = [i for i, n in enumerate(names) if names.index(n) == i]
print('names', len(keep), 'in both', sorted(double))
seen = set()
with open(sys.argv[1], 'w') as out:
    out.write('\n'.join(d for d in declare if not (d in seen or seen.add(d))) + '\n')
    out.write('const void *const rzweb_plugin_addresses[] = {' + ', '.join(places[i] for i in keep) + '};\n')
    out.write('const char rzweb_plugin_names[] =\n' + '\n'.join(f'"{names[i]}\\n"' for i in keep) + ';\n')
