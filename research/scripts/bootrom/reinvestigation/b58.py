import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a): print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
print("=== 0x10330..0x10380 (command dispatch entry, D1..D5) ==="); dis(0x10330,0x50)
print("\n=== 0x10368..0x103d0 ==="); dis(0x10368,0x70)
print("\n=== 0x100ae..0x10118 (E5) ==="); dis(0x100ae,0x30)
print("\n=== 0xf8e0 head (D1 read) ==="); dis(0xf8e0,0x20)
