import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        print(f"{i.address:06x}: {i.mnemonic:8s} {i.op_str:32s} ; {i.bytes.hex()}")
def u32(a): return struct.unpack_from("<I",ROM,a)[0]&0xffffffff
# fix lit helper: (addr+4 aligned) : Thumb PC = addr+4 unaligned? Capstone imm already absolute offset from Align(PC,4). Use bytes search method instead:
# verify known: 0x5b12 ldr r0,[pc,#0x3c4] should -> 0x103080. ((0x5b12+4)&~3)+0x3c4 = 0x5b14+0x3c4=0x5ed8 correct.
def lit(addr,imm):
    t=((addr+4)&~3)+imm; return hex(t),hex(u32(t))

# E2/E3 handlers via dispatcher: E2->0x1047e bl 0xfdee ; E3->0x10488 bl 0xff84
print("=== 0xfdee (E2 SEND_AUTH) ==="); dis(0xfdee,0x120)
print("\n=== 0xff84 (E3 SLA) ==="); dis(0xff84,0x160)
print("\n=== lits in E2 ===")
for a,imm in [(0xfdf2,0),(0xfe00,0)]:
    pass
