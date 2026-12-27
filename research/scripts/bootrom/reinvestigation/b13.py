import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
# all aligned literal words in target peripheral ranges
def scan(lo,hi):
    out=[]
    for i in range(0,len(ROM)-4,4):
        v=struct.unpack_from('<I',ROM,i)[0]
        if lo<=v<hi: out.append((hex(i),hex(v)))
    return out
print("literals in 0x1001a000..0x1001a200:", scan(0x1001a000,0x1001a200))
print("literals in 0x10007000..0x10008000:", scan(0x10007000,0x10008000))
print("literals in 0x1000a000..0x1000c000:", scan(0x1000a000,0x1000c000))
print("literals in 0x11c10000..0x11c10400:", scan(0x11c10000,0x11c10400))
# find function containing 0x408c by scanning backwards for push
def find_func(addr):
    # scan from addr-0x200 forward disasm windows: find nearest preceding push.w/push {..lr} within 0x200
    best=None
    for back in range(2,0x300,2):
        a=addr-back
        ins=list(cs.disasm(ROM[a:a+4],a))
        if not ins: continue
        i=ins[0]
        if i.mnemonic=='push' and ('lr' in i.op_str):
            # check sequential disasm reaches addr
            seq=list(cs.disasm(ROM[a:addr+0x20],a))
            if any(s.address==addr for s in seq): best=a; break
    return best
print("func containing 0x408c:", hex(find_func(0x408c)) if find_func(0x408c) else None)
f=find_func(0x408c)
if f:
    for i in cs.disasm(ROM[f:f+0x160],f):
        print(hex(i.address), i.mnemonic, i.op_str)
# find bl targets to that function
print("\ncallers (bl to %x):"%(f or 0))
for i in cs.disasm(ROM,0):
    if i.mnemonic=='bl' and i.op_str.startswith('#'):
        try:
            t=int(i.op_str[1:],16)
            if f and f<=t<f+0x140: print(hex(i.address),'->',hex(t))
        except: pass
