import sys,struct,hashlib,re
from parse_pre import parse
ifs,p=parse()
def collect(ep, info, start_idx):
    res=[]
    for i,x in enumerate(p):
        if i<start_idx or x['ep']!=ep or x['info']!=info: continue
        d=x['data']
        if not d or d==b'OK\x00': continue
        res.append((i,x['ts'],d))
    return res
def frames(chunks):
    buf=b''; res=[]; rem=0
    for i,ts,d in chunks:
        buf+=d
        while True:
            if len(buf)<12: break
            magic,dt,ln=struct.unpack_from('<III',buf,0)
            if magic!=0xFEEEEEEF:
                pos=buf.find(b'\xef\xee\xee\xfe')
                buf=buf[pos:] if pos>=0 else buf[-11:]
                if len(buf)<12: break
                continue
            if len(buf)<12+ln: break
            body=buf[12:12+ln]; buf=buf[12+ln:]
            res.append({'dt':dt,'len':ln,'body':body,'idx':i})
    return res,len(buf)
# find DA start: first OUT frame after jump
fo_all=collect(1,0,0); fi_all=collect(0x81,1,0)
# locate first frame magic in OUT
k0=next(k for k,(i,t,d) in enumerate(fo_all) if d[:4]==b'\xef\xee\xee\xfe')
fo,rem_o=frames(fo_all[k0:])
fi,rem_i=frames(fi_all)
print('host frames',len(fo),'rem',rem_o,'dev frames',len(fi),'rem',rem_i)
import collections
print('host frame len hist',collections.Counter((f['len'],) for f in fo).most_common(8))
print('dev frame len hist',collections.Counter((f['len'],) for f in fi).most_common(8))
print('==== HOST XML/ACK frames')
for n,f in enumerate(fo):
    b=f['body']
    if b[:5]==b'<?xml':
        s=b.rstrip(b'\0').decode('utf8','replace')
        cmd=re.search(r'<command>(.*?)</command>',s)
        extra=''
        if cmd and ('PROPERTY' in cmd.group(1) or 'SLA' in cmd.group(1)):
            extra=' :: '+re.sub(r'\s+',' ',s)[:300]
        print(f"{n:4d} len={f['len']:7d} XML {cmd.group(1) if cmd else '?'}{extra}")
    elif len(b)<=40 and not b[:4]==b'\xef\xee\xee\xfe' and f['dt']==1 and b[:2]!=b'<?':
        if all(c<128 for c in b[:40]): print(f"{n:4d} len={f['len']:7d} {b!r}")
print('==== DEV XML frames')
for n,f in enumerate(fi):
    b=f['body']
    if b[:5]==b'<?xml':
        s=b.rstrip(b'\0').decode('utf8','replace')
        if 'PROPERTY' in s or 'SLA' in s or 'ERR' in s:
            print(f"{n:4d} len={f['len']:7d} {re.sub(r'[ ]+',' ',s.replace(chr(10),' '))[:400]}")
    elif f['len']<=64 and b[:5]!=b'<?xml':
        pass
# DA2 chunks: host frames with len==4096 and dt==1 and body not xml
chunks=[f['body'] for f in fo if f['len']==4096]
print('host 4096 frames',len(chunks),'total',sum(map(len,chunks)))
open(str(__import__('pathlib').Path(__file__).resolve().parents[2]/'derived'/'pre_da2_chunks.bin'),'wb').write(b''.join(chunks))
print('sha of concat',hashlib.sha256(b''.join(chunks)).hexdigest())
