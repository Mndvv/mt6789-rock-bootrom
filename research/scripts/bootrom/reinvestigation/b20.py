import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def sx(v,bits):
    if v & (1<<(bits-1)): return v-(1<<bits)
    return v
def bl_targets():
    out=[]
    n=len(ROM)
    for a in range(0,n-4,2):
        h1=struct.unpack_from('<H',ROM,a)[0]
        if (h1 & 0xF800)==0xF000:
            h2=struct.unpack_from('<H',ROM,a+2)[0]
            if (h2 & 0xD000)==0xD000:  # BL or BLX 32-bit
                S=(h1>>10)&1; imm10=h1&0x3FF
                J1=(h2>>13)&1; J2=(h2>>11)&1
                I1=(~(J1^S))&1; I2=(~(J2^S))&1
                imm=(S<<24)|(I1<<23)|(I2<<22)|(imm10<<12)|((h2&0x7FF)<<1)
                imm=sx(imm,25)
                tgt=(a+4+imm)&0xffffffff
                is_blx = (h2 & 0x1000)==0  # hmm BLX imm bit? if h2 bit12==0 then BLX
                out.append((a,tgt,is_blx))
    return out
BL=bl_targets()
def callers(t):
    return [(hex(a),'blx' if x else 'bl') for a,tg,x in BL if tg==t]
for t in [0x7af0,0x7a8a,0x79a8,0x7f9c,0x7f48,0x7f58,0x806c,0x808a,0x8080,0x1004]:
    print(hex(t),"callers:",callers(t))
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=''
        if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra='  ; lit@%#x=%#x'%(t,struct.unpack_from('<I',ROM,t)[0])
        print('%06x: %-10s %-34s%s'%(i.address,i.mnemonic,i.op_str,extra))
print("\n=== 0x79a8 ==="); dis(0x79a8,0x60)
print("\n=== 0x7f9c / 0x7f48 / 0x7f58 ==="); dis(0x7f48,0x70)
print("\n=== 0x806c / 0x808a / 0x8080 ==="); dis(0x806c,0x40)
