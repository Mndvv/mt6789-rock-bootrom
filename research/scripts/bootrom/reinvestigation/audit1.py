import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
print("len",len(ROM))
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB); cs.detail=False
def dis(a,n=0x60):
    out=[]
    for i in cs.disasm(ROM[a:a+n],a):
        out.append(f"{i.address:06x}: {i.mnemonic:8s} {i.op_str}")
    return "\n".join(out)
def u32(a): return struct.unpack_from("<I",ROM,a)[0]
def u16(a): return struct.unpack_from("<H",ROM,a)[0]

# 1) sibling identity
import glob,os
base=r"C:\Users\Stark\Documents\brom_research\research\reference\bootroms"
for p in sorted(glob.glob(os.path.join(base,"*.bin"))):
    d=open(p,"rb").read()
    n=min(len(d),len(ROM)); same=sum(1 for i in range(n) if d[i]==ROM[i])
    print(os.path.basename(p), f"{same/n*100:.1f}% same as mt6789 (n={n})")

print("\n=== dispatcher region around 0x101e8 protocol loop init ===")
print(dis(0x101e8,0x80))
print("\n=== jump table 0x10374 (bytes) ===")
print(ROM[0x10374:0x10374+0x40].hex())
# try interpret as u16 offsets / u32 ptrs
for off in range(0,0x30,4):
    print(hex(0x10374+off), hex(u32(0x10374+off)), "u16lo",hex(ROM[0x10374+off]|ROM[0x10374+off+1]<<8))
print(dis(0x10374,0x40))

print("\n=== 0x5b54 SLA-required ===")
print(dis(0x5b54,0x60))
print("\n=== 0x5b22 SBC, 0x5b7a DAA ===")
print(dis(0x5b22,0x40)); print(dis(0x5b7a,0x40))
print("\n=== D6 handler 0xfa60 ===")
print(dis(0xfa60,0xc0))
print("\n=== D5/DE 0xfb9a area ===")
print(dis(0xfb9a,0x80))
print("\n=== D7 0xfca0 ===")
print(dis(0xfca0,0x80))
