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

print("0x2a0 RNG?"); dis(0x2a0,0x60)
print("\n0x67f6 seed setup"); dis(0x67f6,0x90)
print("\n0x5cf8 (challenge expand)"); dis(0x5cf8,0x80)
print("\n0x8e1e / 0x8e2a PKCS compare helpers"); dis(0x8e1e,0x18); dis(0x8e2a,0x18)
print("\n0x125ec memcmp wrapper"); dis(0x125ec,0x40)
print("\n=== root key pointers 0x157dc/0x157e0 initial values (ROM data) ===")
for a in [0x157dc,0x157e0,0x8130]:
    print(hex(a), hex(u32(a)))
# find writes to 0x157dc area: literal hits
for val in [0x157dc,0x157e0]:
    hits=[hex(i) for i in range(len(ROM)-4) if ROM[i:i+4]==struct.pack("<I",val)]
    print("lit",hex(val),hits[:10])
print("\n=== 0x65fc (called in E2 before 0x8f2a) ==="); dis(0x65fc,0xea)
print("\n=== 0x10716 ==="); dis(0x10716,0x60)
print("\n=== 0x10632 chunk validate ==="); dis(0x10632,0x80)
