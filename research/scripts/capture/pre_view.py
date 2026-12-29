import sys, struct
from parse_pre import parse
ifs,p=parse()
t0=p[0]['ts']
# split sessions where gap > 60s
gaps=[(i,(p[i]['ts']-p[i-1]['ts'])) for i in range(1,len(p)) if p[i]['ts']-p[i-1]['ts']>60]
print('gaps>60s at idx:',gaps[:20], 'count',len(gaps))
for g in gaps[:40]:
    i,gap=g
    print(f'  gap idx {i} dt={gap:.3f}s  prev ts={p[i-1]["ts"]-t0:.3f} cur ts={p[i]["ts"]-t0:.3f}')
# control transfers
print('--- control reqs ---')
for i,x in enumerate(p):
    d=x['data']
    if x['tr']==2 and d:
        bm,req=struct.unpack_from('<BB',d,0)
        if not (bm&0x80) and len(d)>=8:
            val,idx,l=struct.unpack_from('<HHH',d,2)
            print(i, f'{x["ts"]-t0:12.6f}', f'bm={bm:02x} req={req:02x} val={val:04x} idx={idx:04x} len={l}')
    elif x['tr']==2 and not d and len(d)==0:
        pass
# unique control requests with counts
c={}
for x in p:
    d=x['data']
    if x['tr']==2 and d:
        bm,req=struct.unpack_from('<BB',d,0)
        if len(d)>=8:
            val,idx,l=struct.unpack_from('<HHH',d,2)
            k=(x['dev'],bm,req,val,idx,l,len(d))
        c[k]=c.get(k,0)+1
print('--- control summary ---')
for k,v in sorted(c.items()): print(k,v)
