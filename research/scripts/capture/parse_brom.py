import struct
from pathlib import Path
P=str(Path(__file__).resolve().parents[2] / 'inputs' / 'flash.pcapng')
def _sec(raw, tsres):
 return raw / (10 ** tsres) if isinstance(tsres, int) and tsres < 128 else raw * tsres
def parse(path=P):
 data=open(path,'rb').read(); o=0; ifaces=[]; out=[]
 while o+12<=len(data):
  bt,bl=struct.unpack_from('<II',data,o)
  if bl<12 or o+bl>len(data): break
  if bt==1:
   lt,res,snap=struct.unpack_from('<HHI',data,o+8); opts=data[o+16:o+bl-4]; oo=0; name=''; tsres=6
   while oo+4<=len(opts):
    oc,ol=struct.unpack_from('<HH',opts,oo); v=opts[oo+4:oo+4+ol]
    if oc==2: name=v.rstrip(b'\0').decode('utf8','replace')
    if oc==9 and ol>=1: tsres=v[0] if v[0]<128 else (2**-(v[0]&127))
    oo+=4+((ol+3)//4)*4
   ifaces.append({'lt':lt,'name':name,'tsres':tsres})
  elif bt==6:
   iid,th,tl,cap,orig=struct.unpack_from('<IIIII',data,o+8); body=data[o+28:o+28+cap]
   if iid<len(ifaces) and ifaces[iid]['lt'] in (220,249):
    hl=struct.unpack_from('<H',body,0)[0]
    irp,status,fn=struct.unpack_from('<QIH',body,2); info=body[16]; bus,dev=struct.unpack_from('<HH',body,17); ep=body[21]; tr=body[22]; dl=struct.unpack_from('<I',body,23)[0]
    ts=_sec((th<<32)|tl, ifaces[iid]['tsres'])
    out.append({'ts':ts,'iid':iid,'irp':irp,'status':status,'fn':fn,'info':info,'bus':bus,'dev':dev,'ep':ep,'tr':tr,'dl':dl,'data':body[hl:],'name':ifaces[iid]['name']})
  o+=bl
 return ifaces,out
