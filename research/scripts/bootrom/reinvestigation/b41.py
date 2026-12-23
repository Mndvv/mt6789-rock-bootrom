import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def sx(v,b): return v-(1<<b) if v&(1<<(b-1)) else v
def bl_targets():
    out=[]
    for a in range(0,len(ROM)-4,2):
        h1=struct.unpack_from('<H',ROM,a)[0]
        if (h1&0xF800)==0xF000:
            h2=struct.unpack_from('<H',ROM,a+2)[0]
            if (h2&0xD000)==0xD000:
                S=(h1>>10)&1; i10=h1&0x3FF; J1=(h2>>13)&1; J2=(h2>>11)&1
                I1=(~(J1^S))&1; I2=(~(J2^S))&1
                imm=(S<<24)|(I1<<23)|(I2<<22)|(i10<<12)|((h2&0x7FF)<<1)
                out.append((a,(a+4+sx(imm,25))&0xffffffff))
    return out
BL=bl_targets()
def callers(t): return [hex(a) for a,tg in BL if tg==t]
# find function start of 0x1198e region: scan backwards manually
start=None
for a in range(0x11800,0x1198f,2):
    ins=list(cs.disasm(ROM[a:a+4],a))
    if ins and ins[0].mnemonic=='push' and 'lr' in ins[0].op_str:
        seq=list(cs.disasm(ROM[a:0x11992],a))
        if any(s.address==0x1198e for s in seq): start=a
print("enclosing func starts:",hex(start) if start else None, "callers:",callers(start) if start else None)
# find 0x11b00? Let's list functions that contain 0x1198e by simple scan of all pushes with lr and disasm reach
# Search callers of 0x118e0 region via bl scan: target in 0x118xx-0x119xx
cands=set()
for a,tg in BL:
    if 0x11800<=tg<=0x119f0: cands.add((hex(a),hex(tg)))
print("bl into 0x11800-0x119f0:",sorted(cands))
# what is 0x101e8 loop? and 0x104a8 tail? Actually 0x119xx might be main() after verify. Look at function boundaries: search for bl to 0x118?? from entry region
for t in [0x118c0,0x11880,0x11840,0x11900,0x118a0]:
    c=callers(t)
    if c: print(hex(t),c)
