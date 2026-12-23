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

print("E3 lits: 0xff94",lit(0xff94,0x348)," 0xffa2",lit(0xffa2,0x340)," 0xffb8",lit(0xffb8,0x32c))
print("E2 lits: 0xfdfe",lit(0xfdfe,0x60)," 0xfe22",lit(0xfe22,0x54)," 0xfe2c",lit(0xfe2c,0x48)," 0xfe38",lit(0xfe38,0x3c))
print("E5 lits: 0x100be",lit(0x100be,0x224)," 0x100e2",lit(0x100e2,0x208))
print("\n=== 0x6888 challenge gen (called by E3) ==="); dis(0x6888,0x70)
print("\n=== 0x68f0 SLA verify wrapper ==="); dis(0x68f0,0x120)
print("\n=== 0x66ce (E2 pre-recv) ==="); dis(0x66ce,0x60)
print("\n=== 0x66e6 (E2 MMM verify) ==="); dis(0x66e6,0x120)
