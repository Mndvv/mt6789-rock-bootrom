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
print("=== 0x11960..0x119c0 (caller of 0x7c5e) ==="); dis(0x11960,0x70)
print("\n=== 0x10100..0x10230? the '0x1004' table initializer? search 0x102c14 writes ===")
# find str/strb to 0x102c14: any literal 0x102c10+4 computed? check lits at 0x1094 context
print("=== 0x1040..0x10b0 around 0x1004 ==="); dis(0x1040,0x80)
print("\n=== 0x102c10 init: where written nonzero? search for '102c10' ldr+strb patterns via capstone ===")
for a in range(0,len(ROM)-4,2):
    h=struct.unpack_from('<H',ROM,a)[0]
    t=None
    if (h&0xF800)==0x4800: t=((a+4)&~3)+((h&0xFF)<<2)
    elif h==0xF8DF:
        h2=struct.unpack_from('<H',ROM,a+2)[0]
        if (h2&0xF000)==0xF000: t=((a+4)&~3)+(h2&0xFFF)
    if t in (0x1094,0x1098):
        print("insn referencing lit@%#x: %#x"%(t,a)); dis(a-0x10,0x40)
