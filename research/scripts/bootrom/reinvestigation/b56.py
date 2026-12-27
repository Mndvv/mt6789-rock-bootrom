import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n):
    for i in cs.disasm(ROM[a:a+n],a): print('%06x: %-10s %s'%(i.address,i.mnemonic,i.op_str))
print("=== 0xf3ce (send to host) ==="); dis(0xf3ce,0x60)
print("\n=== 0xf4be (recv from host) ==="); dis(0xf4be,0x70)
print("\n=== 0xf310 / 0xf318 / 0xf320 / 0xf328 / 0xf330 / 0xf338 ==="); dis(0xf310,0x40)
print("\n=== 0x14410 (reset?) ==="); dis(0x14410,0x30)
