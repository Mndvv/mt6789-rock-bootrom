import struct, sys, collections, datetime
P='/vercel/sandbox/uploads/4bff9ab7-65ee-4eaa-be7b-32a6f3b1642c/original/flash.pcapng'
def parse():
 data=open(P,'rb').read(); o=0; ifaces=[]; out=[]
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
   if iid==1:
    hl=struct.unpack_from('<H',body,0)[0]
    irp,status,fn=struct.unpack_from('<QIH',body,2); info=body[16]; bus,dev=struct.unpack_from('<HH',body,17); ep=body[21]; tr=body[22]; dl=struct.unpack_from('<I',body,23)[0]
    payload=body[hl:]
    ts=(th<<32|tl)/(10**ifaces[iid]['tsres'] if isinstance(ifaces[iid]['tsres'],int) and ifaces[iid]['tsres']<128 else 1/ifaces[iid]['tsres'])
    out.append({'ts':ts,'irp':irp,'status':status,'fn':fn,'info':info,'bus':bus,'dev':dev,'ep':ep,'tr':tr,'dl':dl,'data':payload})
  o+=bl
 return ifaces,out
if __name__=='__main__':
 ifs,pkts=parse(); print(len(pkts), ifs)
 t0=pkts[0]['ts']
 for i,p in enumerate(pkts[:120]):
  d=p['data']; extra=''
  if p['tr']==2 and len(d)>=8:
   bm,req=struct.unpack_from('<BB',d,0); val,idx,l=struct.unpack_from('<HHH',d,2)
   extra=f'setup bmReq={bm:02x} req={req:02x} val={val:04x} idx={idx:04x} len={l} data={d[8:].hex()}'
  else: extra=d[:40].hex()
  print(f"{i:4d} {p['ts']-t0:9.6f} tr={p['tr']:3d} ep={p['ep']:02x} info={p['info']} st={p['status']:#010x} fn={p['fn']} irp={p['irp']:#x} dl={p['dl']} cap={len(d)} {extra}")
