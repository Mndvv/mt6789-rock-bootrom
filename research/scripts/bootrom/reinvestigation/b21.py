import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def sx(v,bits):
    return v-(1<<bits) if v&(1<<(bits-1)) else v
def bl_targets():
    out=[]; n=len(ROM)
    for a in range(0,n-4,2):
        h1=struct.unpack_from('<H',ROM,a)[0]
        if (h1 & 0xF800)==0xF000:
            h2=struct.unpack_from('<H',ROM,a+2)[0]
            if (h2 & 0xD000)==0xD000:
                S=(h1>>10)&1; imm10=h1&0x3FF
                J1=(h2>>13)&1; J2=(h2>>11)&1
                I1=(~(J1^S))&1; I2=(~(J2^S))&1
                imm=(S<<24)|(I1<<23)|(I2<<22)|(imm10<<12)|((h2&0x7FF)<<1)
                tgt=(a+4+sx(imm,25))&0xffffffff
                out.append((a,tgt,(h2&0x1000)==0))
    return out
BL=bl_targets()
def callers(t): return [(hex(a),'blx' if x else 'bl') for a,tg,x in BL if tg==t]
for t in [0x11366,0x113e6,0x1126c,0x11308,0x11468,0x11366]:
    print(hex(t),callers(t))
# ADR/movw scan for table 0x15e00-0x15e60
print("\n=== references to 0x15e00..0x15e60 via ADR/ADD ===")
targets=range(0x15df0,0x15e60)
for a in range(0,len(ROM)-4,2):
    h=struct.unpack_from('<H',ROM,a)[0]
    if (h&0xF800)==0xA000:
        imm=(h&0xFF)<<2; t=((a+4)&~3)+imm
        if t in targets: print("adr16@%x -> %#x"%(a,t))
# movw scan via capstone on candidate halfwords 0xF240..0xF2CF
for a in range(0,len(ROM)-4,2):
    h1=struct.unpack_from('<H',ROM,a)[0]
    if (h1&0xFBF0)==0xF240 or (h1&0xFBF0)==0xF2C0:  # movw-ish
        ins=list(cs.disasm(ROM[a:a+4],a))
        if ins and 'movw' in ins[0].mnemonic:
            m=re.search(r'#(0x[0-9a-f]+)',ins[0].op_str)
            if m:
                v=int(m.group(1),16)
                if 0x15df0<=v<=0x15e60: print("movw@%x -> %#x : %s %s"%(a,v,ins[0].mnemonic,ins[0].op_str))
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=''
        if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra='  ; lit@%#x=%#x'%(t,struct.unpack_from('<I',ROM,t)[0])
        print('%06x: %-10s %-34s%s'%(i.address,i.mnemonic,i.op_str,extra))
print("\n=== 0x11598 verifier FULL ==="); dis(0x11598,0x224)
