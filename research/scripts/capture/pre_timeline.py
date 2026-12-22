import sys,struct,re
sys.path.insert(0,'/tmp')
from parse_pre import parse
ifs,p=parse()
t0=p[0]['ts']
def stream(ep,info,frm):
    return [(i,x['ts']-t0,x['data']) for i,x in enumerate(p) if x['ep']==ep and x['info']==info and x['data'] and x['data']!=b'OK\x00']
def frames(chunks):
    buf=b''; res=[]
    for i,ts,d in chunks:
        buf+=d
        while True:
            if len(buf)<12: break
            magic,dt,ln=struct.unpack_from('<III',buf,0)
            if magic!=0xFEEEEEEF:
                q=buf.find(b'\xef\xee\xee\xfe',1)
                buf=buf[q:] if q>=0 else buf[-11:]
                continue
            if ln>0x400000:
                buf=buf[1:]; continue
            if len(buf)<12+ln: break
            res.append((i,ts,dt,buf[12:12+ln])); buf=buf[12+ln:]
    return res,len(buf)
def firstframe(chunks):
    k=0
    for k,(i,ts,d) in enumerate(chunks):
        if d[:4]==b'\xef\xee\xee\xfe': break
    return chunks[k:]
HO=firstframe(stream(1,0,True)); HI=firstframe(stream(0x81,1,True))
fo,ro=frames(HO); fi,ri=frames(HI)
print('host frames',len(fo),'rem',ro,'| dev frames',len(fi),'rem',ri)
def show(tag,fr):
    for i,ts,dt,b in fr:
        if b[:5]==b'<?xml':
            s=b.decode('utf8','replace')
            res=re.search(r'<result>(.*?)</result>',s); msg=re.search(r'<message>(.*?)</message>',s)
            cmd=re.search(r'<command>(.*?)</command>',s); key=re.search(r'<key>(.*?)</key>',s)
            info=re.search(r'<info>(.*?)</info>',s); sf=re.search(r'<source_file>(.*?)</source_file>',s); fp=re.search(r'<file_path>(.*?)</file_path>',s)
            extra=[]
            for nm,m in (('key',key),('info',info),('src',sf),('path',fp),('res',res),('msg',msg)):
                if m: extra.append(f"{nm}={m.group(1)}")
            print(f"  t={ts/1e6:7.4f} {tag} {cmd.group(1) if cmd else '?':38s} {' '.join(extra)[:200]}")
        elif len(b)<=20 and b[:4]!=b'\xef\xee\xee\xfe' and all(32<=c<127 or c==0 for c in b):
            pass
print('==== ALL XML frames chronological (host <da> requests and device <host> commands)')
show('H>',fo); show('D>',fi)
