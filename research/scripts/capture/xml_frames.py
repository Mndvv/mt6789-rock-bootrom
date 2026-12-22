import struct,sys,re
sys.path.insert(0,'/tmp'); from parse_pcap import parse
ifs,p=parse()
def stream(ep, info, start_idx):
 out=[]
 for i,x in enumerate(p):
  if i<start_idx or x['dev']!=8 or x['ep']!=ep or x['info']!=info or not x['data']: continue
  out.append((i,x['ts'],x['data']))
 return out
def frames(chunks):
 buf=b''; meta=[]; res=[]
 for i,ts,d in chunks:
  buf+=d; meta.append((len(buf),i,ts))
  while len(buf)>=12:
   magic,dt,ln=struct.unpack_from('<III',buf,0)
   if magic!=0xFEEEEEEF:
    # resync
    pos=buf.find(b'\xef\xee\xee\xfe')
    if pos<0: buf=buf[-11:]; break
    buf=buf[pos:]; continue
   hl=12
   if dt==2:
    if len(buf)<16: break
    hl=16; ln-=4
   if len(buf)<hl+ln: break
   body=buf[hl:hl+ln]; buf=buf[hl+ln:]
   # meta first packet covering end
   res.append({'dt':dt,'len':ln,'body':body})
 return res, len(buf)
# find starts
so=stream(1,0,0); si=stream(0x81,1,0)
fo_start=next(k for k,(i,ts,d) in enumerate(so) if d.startswith(b'\xef\xee\xee\xfe'))
# inbound first magic after BROM handshake
fi_start=next(k for k,(i,ts,d) in enumerate(si) if d.startswith(b'\xef\xee\xee\xfe'))
fo,_=frames(so[fo_start:]); fi,_=frames(si[fi_start:])
if __name__=='__main__':
 print('host frames',len(fo),'dev frames',len(fi))
 for tag,fs in [('HOST',fo),('DEV',fi)]:
  print('====',tag)
  for n,f in enumerate(fs):
   b=f['body']
   if b[:5]==b'<?xml':
    s=b.rstrip(b'\0').decode('utf8','replace')
    cmd=re.search(r'<command>(.*?)</command>',s)
    print(f"{n:3d} dt={f['dt']} len={f['len']:7d} XML cmd={cmd.group(1) if cmd else '?'} :: {s[:180]!r}")
   elif len(b)<=20: print(f"{n:3d} dt={f['dt']} len={f['len']:7d} {b!r}")
   else: print(f"{n:3d} dt={f['dt']} len={f['len']:7d} BIN {b[:32].hex()}")
