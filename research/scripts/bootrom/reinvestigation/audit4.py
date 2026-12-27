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

print("hex literals: 0x102ddc=",hex(0x102ddc),"0x102e0e=",hex(0x102e0e),"0x102c70=",hex(0x102c70),"0x11c10000-era")
for label,val in [("SLAflag",0x102ddc),("write-seen",0x102e0e),("chunk5",0x102c70),("0x102c6c",0x102c6c),("0x106bc4 slotbase",0x106bc4),("slot+0x94",0x106bc4+0x94)]:
    needle=struct.pack("<I",val)
    hits=[hex(i) for i in range(len(ROM)-4) if ROM[i:i+4]==needle]
    print(label,hex(val),"literal hits:",hits[:20])
print("\n0x5b12 lit 0x5ed8=",lit(0x5b12,0x3c4), "-> [that+0xc] ptr; [that+0x14] val bit?")
dis(0x5b12,0x10)
print("\n0x7fb0 lit:",lit(0x7fb0,0x17c),"0x7fa6 lit:",lit(0x7fa6,0x188))
print("\n=== 0x8e36 (RSA core called by 0x8e7e) ===")
dis(0x8e36,0x48)
print("\n=== 0x69c8 (called in D7 post-recv) ===")
dis(0x69c8,0x80)
print("\n=== 0xfc30 (called in D7 end) ===")
dis(0xfc30,0x70)
print("\n=== 0xfb3c (D5/DE handler entry?) ===")
dis(0xfb3c,0x60)
print("\n=== 0xfc64 (D7 handler entry) ===")
dis(0xfc64,0x40)
