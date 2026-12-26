import json,sys,collections
for f in sys.argv[1:]:
    p=json.load(open(f)); n={x['id']:x for x in p['nodes']}; t=collections.Counter()
    for s,d in zip(p['samples'],p['timeDeltas']): t[n[s]['callFrame']['functionName'] or '?']+=d
    tot=sum(t.values()); print(f,round(tot/1000)); print('\n'.join(f'  {v/1000:8.1f} {k}' for k,v in t.most_common(22)))
