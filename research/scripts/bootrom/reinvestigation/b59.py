import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=''
        if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra='  ; lit@%#x=%#x'%(t,struct.unpack_from('<I',ROM,t)[0])
        print('%06x: %-10s %-34s%s'%(i.address,i.mnemonic,i.op_str,extra))
print("=== 0x102e0..0x10378 (dispatch entry region) ==="); dis(0x102e0,0x98)
print("=== 0xc000..0xc060 (RGU reset funcs) ==="); dis(0xc000,0x60)
print("=== literal pool 0xc00c..0xc020 ===")
for o in range(0xc00c,0xc020,4): print(hex(o),hex(struct.unpack_from('<I',ROM,o)[0]))
print("=== callers of 0xbfa8 / 0xbfc8 / 0xbfc8-like ===")
def sx(v,b): return v-(1<<b) if v&(1<<(b-1)) else v
for a in range(0,len(ROM)-4,2):
    h1=struct.unpack_from('<H',ROM,a)[0]
    if (h1&0xF800)==0xF000:
        h2=struct.unpack_from('<H',ROM,a+2)[0]
        if (h2&0xD000)==0xD000:
            S=(h1>>10)&1; i10=h1&0x3FF; J1=(h2>>13)&1; J2=(h2>>11)&1
            I1=(~(J1^S))&1; I2=(~(J2^S))&1
            imm=(S<<24)|(I1<<23)|(I2<<22)|(i10<<12)|((h2&0x7FF)<<1)
            tgt=(a+4+sx(imm,25))&0xffffffff
            if tgt in (0xbfa8,0xbfc8,0xbff2,0xbffc): print(hex(a),'->',hex(tgt))
