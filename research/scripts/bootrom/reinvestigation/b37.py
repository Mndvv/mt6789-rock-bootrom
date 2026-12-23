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
print("=== 0xe1d4 FULL ==="); dis(0xe1d4,0xa0)
print("\n=== 0x120c0 / 0x120e0 ==="); dis(0x120c0,0x40)
print("\n=== 0xf6d6, 0xf622, 0xf65e full ==="); dis(0xf6d6,0x30); dis(0xf622,0x40); dis(0xf65e,0x40)
print("\n=== 0x109d8 ==="); dis(0x109d8,0x60)
