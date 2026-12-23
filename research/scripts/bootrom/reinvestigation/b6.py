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
print("=== 0x801a (5cb8 gate) ==="); dis(0x801a,0x40)
print("\n=== 0x5c2e (fallback A) ==="); dis(0x5c2e,0x8a)
print("\n=== 0x6fe8 (fallback B) ==="); dis(0x6fe8,0xa0)
print("\n=== 0x5ee0 ==="); dis(0x5ee0,0x60)
print("\n=== 0x8030/0x803a/0x7cca crypto dispatch (5cf8) ==="); dis(0x8030,0x30); dis(0x803a,0x30); dis(0x7cca,0x40)
