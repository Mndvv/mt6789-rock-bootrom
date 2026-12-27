import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def sx(v,bits): return v-(1<<bits) if v&(1<<(bits-1)) else v
def bl_targets():
    out=[]
    for a in range(0,len(ROM)-4,2):
        h1=struct.unpack_from('<H',ROM,a)[0]
        if (h1 & 0xF800)==0xF000:
            h2=struct.unpack_from('<H',ROM,a+2)[0]
            if (h2 & 0xD000)==0xD000:
                S=(h1>>10)&1; imm10=h1&0x3FF
                J1=(h2>>13)&1; J2=(h2>>11)&1
                I1=(~(J1^S))&1; I2=(~(J2^S))&1
                imm=(S<<24)|(I1<<23)|(I2<<22)|(imm10<<12)|((h2&0x7FF)<<1)
                out.append((a,(a+4+sx(imm,25))&0xffffffff,(h2&0x1000)==0))
    return out
BL=bl_targets()
for t in [0x7c5e,0x7af0,0x6e50]:
    print(hex(t),[(hex(a),'blx' if x else 'bl') for a,tg,x in BL if tg==t])
# find literal loaders targeting 0x6e50 / 0x14b1c
def loaders(site):
    r=[]
    for a in range(0,len(ROM)-4,2):
        h=struct.unpack_from('<H',ROM,a)[0]; t=None
        if (h&0xF800)==0x4800: t=((a+4)&~3)+((h&0xFF)<<2)
        elif h==0xF8DF:
            h2=struct.unpack_from('<H',ROM,a+2)[0]
            if (h2&0xF000)==0xF000: t=((a+4)&~3)+(h2&0xFFF)
        elif (h&0xF800)==0xA000:  # adr
            t=((a+4)&~3)+((h&0xFF)<<2)
        if t==site: r.append(a)
    return r
for s in [0x6e50,0x14b1c,0x102cc4]:
    print("site",hex(s),"loaders:",[hex(x) for x in loaders(s)])
# Show code around loaders of 0x14b1c and 0x6e50
for a in loaders(0x14b1c)[:2]:
    print("=== around %#x ==="%a)
    for i in cs.disasm(ROM[max(0,a-0x60):a+0x50],max(0,a-0x60)):
        print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
for a in loaders(0x6e50)[:3]:
    print("=== around %#x ==="%a)
    for i in cs.disasm(ROM[max(0,a-0x60):a+0x50],max(0,a-0x60)):
        print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
