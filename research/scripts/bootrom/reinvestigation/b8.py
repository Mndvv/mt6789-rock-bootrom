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
print("=== 0xe1a0 (table lookup) ==="); dis(0xe1a0,0x90)
print("\n=== 0xe152 (?) ==="); dis(0xe152,0x60)
print("\n=== 0xe1d4 (L3CF consumer?) ==="); dis(0xe1d4,0x90)
print("\n=== 0x120f6 ==="); dis(0x120f6,0x70)
print("\n=== 0xe0c4 ==="); dis(0xe0c4,0x60)
print("\n=== table around 0x19f? vocab: 0xe1a0 may read from RAM tables ===")
