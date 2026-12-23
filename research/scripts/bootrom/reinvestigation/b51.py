import struct, sys
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
blk=ROM[0x15d5c:0x15d5c+0x224]
SENT=0x3ff00
def new_uc(magic=False):
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_write(0x102c00, blk)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I',0x0a))
    if magic:
        uc.mem_write(0x100020,struct.pack('<IIII',0x4624c527,0xcca83cbd,0x6c2f2ba2,0xc0a0ce90))
    return uc
def call(uc,addr,args=(),count=3_000_000):
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    for i,a in enumerate(args): uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i],a&0xffffffff)
    try: uc.emu_start((addr|1)&0xffffffff,SENT,count=count); err=None
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    return uc.reg_read(UC_ARM_REG_R0)&0xffffffff, err

# stub USB io so 0x7af0 can run its flow
def prep(uc):
    for a in (0xf330,0xf338,0xf328,0xf3ce,0xf4be,0xee90,0x12738,0x1287c):
        uc.mem_write(a,b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: u.reg_write(UC_ARM_REG_R0,0), begin=0xf330, end=0xf330)
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: u.reg_write(UC_ARM_REG_R0,0), begin=0xf4be, end=0xf4be)
    # stub 0x1004, 0x5b12, 0x7f9c/7f48/7f58/806c/808a/8080/8058, 0x11b94
    for a,val in [(0x1004,0),(0x5b12,0),(0x7f9c,0),(0x7f48,0),(0x7f58,0),(0x806c,0),(0x808a,0),(0x8080,0),(0x8058,0),(0x11b94,0),(0x4c8,0),(0x4b0,0),(0x338,0),(0x3c8,0),(0x48e,0),(0x11ca0,0),(0x7d5c,0)]:
        uc.mem_write(a,b'\x70\x47')
        uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,v=val: u.reg_write(UC_ARM_REG_R0,v), begin=a, end=a)
    # 0x4c8 etc are ARM? in thumb region call blx 0x4c8 - ARM code; can't stub easily. leave.

for magic in (False,True):
    uc=new_uc(magic); prep(uc)
    uc.mem_write(0x102cec,b'\x00'*8)
    r,e=call(uc,0x7a8a,())
    print(f"magic={magic}: 7a8a ret={r:#x} err={e} stateByte@102ced={uc.mem_read(0x102ced,1)[0]} magicNow={bytes(uc.mem_read(0x100020,16)).hex()}")
# Also test 0x7d5c / 0x7d6c fuse queries: what do they check? 0x1000a000 register bits
uc=new_uc(False)
uc.mem_write(0x1000a000, struct.pack('<I',0x00010000))
print("7d5c with bit16 set:",call(uc,0x7d5c,())[0])
uc.mem_write(0x1000a000, struct.pack('<I',0))
print("7d5c with 0:",call(uc,0x7d5c,())[0])
