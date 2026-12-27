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
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=''
        if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra='  ; lit@%#x=%#x'%(t,struct.unpack_from('<I',ROM,t)[0])
        print('%06x: %-10s %-34s%s'%(i.address,i.mnemonic,i.op_str,extra))
# find function start containing 0x1198e: scan backwards for push {..lr} with clean reach
def find_func(addr):
    for back in range(2,0x400,2):
        a=addr-back
        ins=list(cs.disasm(ROM[a:a+4],a))
        if ins and ins[0].mnemonic=='push' and 'lr' in ins[0].op_str:
            seq=list(cs.disasm(ROM[a:addr+8],a))
            if any(s.address==addr for s in seq): return a
    return None
f=find_func(0x1198e); print("func containing 0x1198e:",hex(f) if f else None)
print("callers:",callers(f) if f else None)
print("=== 0x118e0..0x119c0 ==="); dis(0x118e0,0xe0)
print("\n=== 0x79a8 callers:",callers(0x79a8))
print("=== 0x778c callers:",callers(0x778c))
print("=== 0x14544 callers:",callers(0x14544))
print("=== 0x1453c? dis 0x14520..0x14580 ==="); dis(0x14520,0x60)
print("=== 0x7780..0x77d0 ==="); dis(0x7780,0x50)
