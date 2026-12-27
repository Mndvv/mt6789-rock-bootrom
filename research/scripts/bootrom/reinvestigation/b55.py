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
print("=== around 0xc00c (0x10007000 lit) ==="); dis(0xbfa0,0xa0)
print("\n=== around 0xe70c (0x10007000 lit) ==="); dis(0xe6c0,0x80)
print("\n=== 0xdc40 / 0xdce0 / 0xdd30 (reset paths) ==="); dis(0xdc40,0x50); dis(0xdce0,0x50); dis(0xdd30,0x30)
print("\n=== 0xe500 region ==="); dis(0xe4e0,0x60)
