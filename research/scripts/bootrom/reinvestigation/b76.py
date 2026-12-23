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
for a,n,l in [(0xf320,0x20,'0xf320'),(0xf328,0x12,'0xf328'),(0xf330,0x12,'0xf330'),(0xf338,0x12,'0xf338'),(0xf3ce,0x80,'0xf3ce'),(0xf4be,0x80,'0xf4be')]:
    print('===',l); dis(a,n)
