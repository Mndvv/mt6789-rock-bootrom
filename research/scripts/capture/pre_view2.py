import sys, struct, collections
sys.path.insert(0,'/tmp')
from parse_pre import parse
ifs,p=parse()
t0=p[0]['ts']
# control summary, robust
c=collections.Counter()
for x in p:
    d=x['data']
    if x['tr']==2 and len(d)>=8:
        bm,req=struct.unpack_from('<BB',d,0)
        val,idx,l=struct.unpack_from('<HHH',d,2)
        c[(x['dev'],hex(bm),hex(req),hex(val),hex(idx),l,len(d),len(d)-8)]+=1
    elif x['tr']==2:
        c[(x['dev'],'short',len(d),d.hex())]+=1
print('--- control summary (dev,bm,req,val,idx,wLen,capLen,extraLen) ---')
for k,v in sorted(c.items(), key=lambda kv:str(kv[0])): print(k,v)
# bulk
print('--- bulk burst summary ---')
bulk=[(i,x) for i,x in enumerate(p) if x['tr']==3]
print('bulk packets',len(bulk))
# split into bursts by gap>2s
bursts=[]; cur=[]
for i,x in bulk:
    if cur and x['ts']-cur[-1][1]['ts']>2.0:
        bursts.append(cur); cur=[]
    cur.append((i,x))
if cur: bursts.append(cur)
for b in bursts:
    devs=set(x['dev'] for _,x in b); eps=set(x['ep'] for _,x in b)
    t1,t2=b[0][1]['ts']-t0,b[-1][1]['ts']-t0
    n_out=sum(1 for _,x in b if not (x['ep']&0x80)); n_in=len(b)-n_out
    print(f'burst idx {b[0][0]}-{b[-1][0]} t {t1:.3f}..{t2:.3f} dur {t2-t1:.3f}s devs={devs} eps={[hex(e) for e in eps]} out={n_out} in={n_in}')
