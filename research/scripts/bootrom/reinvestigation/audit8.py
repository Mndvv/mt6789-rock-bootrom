import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        print(f"{i.address:06x}: {i.mnemonic:8s} {i.op_str:32s} ; {i.bytes.hex()}")
print("=== 0xf7de write handler (flag set point?) ==="); dis(0xf7de,0x120)
print("\n=== 0xf8e0 read handler ==="); dis(0xf8e0,0x100)
print("\n=== 0xfd62 E0/E8 handler ==="); dis(0xfd62,0xd0)
