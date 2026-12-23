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
for a,n,l in [(0xbfa8,0x50,'0xbfa8'),(0xbfc8,0x50,'0xbfc8'),(0xbff2,0x20,'0xbff2'),(0xbffc,0x20,'0xbffc')]:
    print('===',l); dis(a,n)
print('=== RGU literal table near 0x15a00'); dis(0x159f0,0x40)
