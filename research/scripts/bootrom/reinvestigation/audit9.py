import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        print(f"{i.address:06x}: {i.mnemonic:8s} {i.op_str:32s} ; {i.bytes.hex()}")
print("=== 0x80a8 (gate in E0) + 0x65ea ==="); dis(0x80a8,0x60); dis(0x65ea,0x40)
print("\n=== 0x5f9c (E0 size check) ==="); dis(0x5f9c,0xa0)
print("\n=== 0x63d4 MMM main ==="); dis(0x63d4,0x200)
