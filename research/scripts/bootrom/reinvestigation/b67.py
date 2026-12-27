import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=''
        if i.mnemonic in ('ldr','str','ldrb','strb') and 'pc' in i.op_str:
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra='  ; lit@%#x=%#x'%(t,struct.unpack_from('<I',ROM,t)[0])
        print('%06x: %-10s %-34s%s'%(i.address,i.mnemonic,i.op_str,extra))
print('=== 0x14894'); dis(0x14894,0x40)
print('=== callers of 0xbfa8/0xbfc8 via bl literal scan')
for a in range(0,0x20000,2):
    h=struct.unpack_from('<H',ROM,a)[0]
    if (h & 0xF800)==0xF000:
        n=struct.unpack_from('<H',ROM,a+2)[0]
        if (n & 0xF800)==0xF800:
            off=((h&0x7FF)<<12)|((n&0x7FF)<<1)
            if off&0x800000: off-=0x1000000
            tgt=(a+4+off)&0xffffffff
            if tgt in (0xbfa8,0xbfc8,0xbff2,0xbffc,0xf99a,0xf7de,0xf8e0):
                print('bl from %06x -> %06x'%(a,tgt))
