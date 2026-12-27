import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        print(f"{i.address:06x}: {i.mnemonic:8s} {i.op_str:30s} ; {i.bytes.hex()}")
def u32(a): return struct.unpack_from("<I",ROM,a)[0]&0xffffffff

print("=== literals D6 ===")
# ldr r6,[pc,#imm] at 0xfa78: imm encoded; capstone op_str shows #0x3e0 . Compute target=(addr+4)&~3 + imm
for addr,imm in [(0xfa6a,0x3ec),(0xfa78,0x3e0),(0xfa7e,0x3e0),(0xfa8e,0x3d4)]:
    tgt=((addr+4)&~3)+imm
    print(hex(addr),"-> lit@",hex(tgt),"=",hex(u32(tgt)))
print("\n=== TBB decode at 0x10374 dispatcher D6..DD ===")
# subs r4,#0xd6 (0x10374); cmp #7; bhs; tbb [pc,r4] at 0x1037a (2 bytes? tbb is 32-bit thumb-2: 4 bytes 0x1037a..0x1037d?) Table base = PC+4 per ARM: (addr+4)&~3? For TBB, base is address of instruction +4.
# bytes after tbb instruction:
tbb_addr=0x1037a
# capstone size
for i in cs.disasm(ROM[tbb_addr:tbb_addr+4],tbb_addr):
    print("tbb instr",i.mnemonic,i.op_str,"size",i.size, "bytes",ROM[tbb_addr:tbb_addr+i.size].hex())
    base=tbb_addr+4  # ARM spec: PC is instr addr+4
    tbl=base
    for idx in range(8):
        off=ROM[tbl+idx]
        print(f" cmd {0xd6+idx:#x}: byte={off:#x} -> target {tbl+2*off:#06x}")
print("\n=== full dispatcher 0x10374.. ===")
dis(0x10374,0xe0)
print("\n=== 0x11ca0 jump helper ===")
dis(0x11ca0,0xa0)
print("\n=== 0x11b94 ===")
dis(0x11b94,0x80)
print("\n=== D7 entry hunt: what calls 0xfca0 / branches to fd24 ===")
dis(0xfd18,0x50)
print("\n=== 0x5b54 literals ===")
dis(0x5b54,0x30)
for addr,imm in [(0x5b66,0x374)]:
    tgt=((addr+4)&~3)+imm; print(hex(addr),"lit@",hex(tgt),hex(u32(tgt)))
print("\n=== 0x7fb0 / 0x7fa6 / 0x5b12 ===")
dis(0x7fb0,0x40); dis(0x7fa6,0x40); dis(0x5b12,0x40)
