import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def dis(a,n=0x80):
    for i in cs.disasm(ROM[a:a+n],a):
        print(f"{i.address:06x}: {i.mnemonic:8s} {i.op_str:32s} ; {i.bytes.hex()}")
def u32(a): return struct.unpack_from("<I",ROM,a)[0]&0xffffffff
def lit(addr,imm):
    t=((addr+4)&~3)+imm; return t,u32(t)

print("=== literals ===")
for a,imm in [(0x5b12,0x3c4),(0x7fb0,0x17c),(0x7fa6,0x188),(0xfca0,0x1b8),(0xfb9a-2,0x2b8)]:
    print(hex(a), lit(a,imm) if a!=0xfb98 else "")
# D5 check literal: find ldr at 0xfb9e..0xfba2
dis(0xfb8e,0x20)
print("0xfba0 lit:", lit(0xfba0,0x2b8))
print("0xfca0 lit:", lit(0xfca0,0x1b8))
print("0x7fb0 lit:", lit(0x7fb0,0x17c), " 0x7fa6:", lit(0x7fa6,0x188), " 0x5b12:", lit(0x5b12,0x3c4))
print("0x11b94 lit:", lit(0x11b94,0x270))

print("\n=== dispatcher targets 0x10404..0x104c0 ===")
dis(0x10404,0xc0)
print("\n=== second TBB at 0x10394 (cmd DE..E4?) ===")
# tbb at 0x10394 size4, base=0x10398. r4 = cmd-0xde (0..5: DE,DF,E0,E1,E2,E3) cmp #6 bhs default
base=0x10398
for idx in range(6):
    off=ROM[base+idx]
    print(f" cmd {0xde+idx:#x}: byte={off:#x} -> {base+2*off:#06x}")
print("\n=== callers of 0x8e7e (RSA verify) - scan BL thumb encodings ===")
# find all BL targets via linear disasm sweep both alignments? Use capstone linear from known funcs start 0x0.. do sweep chunked
targets={}
addr=0
ins=list(cs.disasm(ROM,0))
for i in ins:
    if i.mnemonic=="bl" and i.op_str.startswith("#"):
        try: t=int(i.op_str[1:],16)
        except: continue
        targets.setdefault(t,[]).append(i.address)
for t in [0x8e7e,0x8f2a,0x102ddc,0xf700,0xe044,0x11598,0x11a9e,0x1004,0x5b54,0xe2ee]:
    print(hex(t), [hex(x) for x in targets.get(t,[])][:20])
print("\n=== 0x8e7e RSA verify ===")
dis(0x8e7e,0x120)
