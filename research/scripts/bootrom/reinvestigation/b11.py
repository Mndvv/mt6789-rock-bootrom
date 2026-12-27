import struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80,lits=True):
    for i in cs.disasm(ROM[a:a+n],a):
        extra=""
        if lits and 'pc,' in i.op_str and i.mnemonic.startswith('ldr'):
            m=re.search(r'#(0x[0-9a-f]+)',i.op_str)
            if m:
                imm=int(m.group(1),16); t=((i.address+4)&~3)+imm
                if t+4<=len(ROM): extra=f"  ; lit@{t:#x}={struct.unpack_from('<I',ROM,t)[0]:#x}"
        print(f"{i.address:06x}: {i.mnemonic:10s} {i.op_str:34s}{extra}")
print("=== 0x6888 challenge-gen full w/ lits ==="); dis(0x6888,0x70)
print("\n=== 0x66e6 (E2 verify) lits ==="); dis(0x66e6,0x30); dis(0x66e6+0xd0,0x40); dis(0x66e6+0x190,0x70)
print("\n=== 0x710c E5 inner parse ==="); dis(0x710c,0xb0)
print("\n=== 0x706a ==="); dis(0x706a,0x60)
print("\n=== 0x5bee (sub-parser) ==="); dis(0x5bee,0xc0)
