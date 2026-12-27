import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=""
        if 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra=f"  ; lit@{t:#x}={struct.unpack_from('<I',ROM,t)[0]:#x}"
        print(f"{i.address:06x}: {i.mnemonic:10s} {i.op_str:34s}{extra}")
print("=== 0xDA handler 0xf99a full ==="); dis(0xf99a,0x130)
print("\n=== ROM data 0x14a40..0x14b40 ===")
for o in range(0x14a40,0x14b40,16):
    print(hex(o), ROM[o:o+16].hex(), [hex(struct.unpack_from('<I',ROM,o+i)[0]) for i in (0,4,8,12)])
print("\n=== ROM 0x14a58 words ===")
print([hex(struct.unpack_from('<I',ROM,0x14a58+i*4)[0]) for i in range(0,16)])
