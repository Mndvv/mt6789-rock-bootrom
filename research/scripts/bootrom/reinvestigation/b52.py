import struct, sys
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
blk=ROM[0x15d5c:0x15d5c+0x224]
SENT=0x3ff00
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_write(0x102c00, blk)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL); uc.mem_map(0x10000000,0x100000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I',0x0a))
    return uc
def call(uc,addr,args=(),count=3_000_000):
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    for i,a in enumerate(args): uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i],a&0xffffffff)
    try: uc.emu_start((addr|1)&0xffffffff,SENT,count=count); err=None
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    return uc.reg_read(UC_ARM_REG_R0)&0xffffffff, err
uc=new_uc()
uc.mem_write(0x1000a000, struct.pack('<I',0x00010000))
print("7d5c bit16:",call(uc,0x7d5c,())[0])
uc.mem_write(0x1000a000, struct.pack('<I',0))
print("7d5c 0:",call(uc,0x7d5c,())[0])
# 0x7d6c: checks bits in [0x1000a000+0xc0 etc]
uc.mem_write(0x1000a0c0, struct.pack('<I',1))
print("7d6c with a0c0=1:",call(uc,0x7d6c,())[0])
# 0x7f0c: sets bits 0x100 in regs
r,e=call(uc,0x7f0c,())
print("7f0c ret",hex(r),e,"[0x1000a0ec]=",hex(struct.unpack('<I',uc.mem_read(0x1000a0ec,4))[0]))
