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
print("=== 0xde1a block with lits ==="); dis(0xde1a,0x30)
print("\n=== 0xdddc helper ==="); dis(0xdddc,0x40)
print("\n=== table 0x15dd8 (reordered bytes) ===")
print(ROM[0x15dd8:0x15e60].hex())
print("\n=== 0x15dd8 as u16s ===")
print([hex(struct.unpack_from('<H',ROM,0x15dd8+2*i)[0]) for i in range(0,0x44,2)])
