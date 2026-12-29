import sys,struct,hashlib,re
from parse_pre import parse
ifs,p=parse()
t0=p[0]['ts']
out=[];inn=[]
for i,x in enumerate(p):
    d=x['data']
    if not d: continue
    if x['ep']==0x1 and x['info']==0: out.append((i,x['ts']-t0,d))
    elif x['ep']==0x81 and x['info']==1: inn.append((i,x['ts']-t0,d))

# --- BROM-like command phase: until 'd5' jump
idx_d5=next(k for k,(i,t,d) in enumerate(out) if d==b'\xd5')
print('--- preloader commands (OUT singles) & key IN ---')
oi=0
for k,(i,t,d) in enumerate(out[:idx_d5+2]):
    if len(d)<=4: print(f"  OUT idx{i:4d} t={t:10.3f} {d.hex()}")
for k,(i,t,d) in enumerate(inn):
    if len(d)<=64: print(f"  IN  idx{i:4d} t={t:10.3f} {d.hex()}")

# --- DA1 upload: between d7 sig-len echo and 'd5'
# find OUT of 4-byte 00069c04 (size) then 4-byte 00000100 (siglen) then big chunks
k_size=next(k for k,(i,t,d) in enumerate(out) if d==b'\x00\x06\x9c\x04')
print('size cmd at out idx',k_size)
da1=b''
for k in range(k_size+2, idx_d5):
    i,t,d=out[k]
    da1+=d
print('uploaded total',len(da1),hex(len(da1)),'sha256',hashlib.sha256(da1).hexdigest())
print('  first 16',da1[:16].hex(),'last 16',da1[-16:].hex())
open(str(__import__('pathlib').Path(__file__).resolve().parents[2]/'derived'/'pre_da1.bin'),'wb').write(da1)
open(str(__import__('pathlib').Path(__file__).resolve().parents[2]/'derived'/'pre_da1_body.bin'),'wb').write(da1[:-0x100])
open(str(__import__('pathlib').Path(__file__).resolve().parents[2]/'derived'/'pre_da1_sig.bin'),'wb').write(da1[-0x100:])
print('body sha',hashlib.sha256(da1[:-0x100]).hexdigest(),'sig sha',hashlib.sha256(da1[-0x100:]).hexdigest())
