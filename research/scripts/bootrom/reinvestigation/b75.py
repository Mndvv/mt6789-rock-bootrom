import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
print("dispatch table @0x10374:")
for i in range(0,0x60,4):
    v=struct.unpack_from('<I',ROM,0x10374+i)[0]
    print("  +%02x %08x"%(i,v))
print("--- 0xf960..0xf99a")
for i in cs.disasm(ROM[0xf940:0xf99a],0xf940):
    print('%06x: %-10s %-30s'%(i.address,i.mnemonic,i.op_str))
