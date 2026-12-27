import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        print(f"{i.address:06x}: {i.mnemonic:8s} {i.op_str:32s} ; {i.bytes.hex()}")
def u32(a): return struct.unpack_from("<I",ROM,a)[0]&0xffffffff
def lit(addr,imm):
    t=((addr+4)&~3)+imm; return hex(t),hex(u32(t))
print("=== 0xf700 memauth ==="); dis(0xf700,0x100)
print("\n=== 0xf6d6 D7 guard ==="); dis(0xf6d6,0x60)
print("\n=== 0xe044 range check ==="); dis(0xe044,0x80)
print("\n=== 0x11a9e scan+verify wrapper ==="); dis(0x11a9e,0x80)
print("\n=== 0x11598 verifier ==="); dis(0x11598,0x120)
print("\n=== 0x10a06 scanner ==="); dis(0x10a06,0x80)
