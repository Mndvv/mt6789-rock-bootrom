import sys, struct
sys.path.insert(0, r"C:\Users\Stark\Documents\brom_research\research\scripts\bootrom\reinvestigation")
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
SENT=0x3ff00
MAGIC=struct.pack('<IIII',0x4624c527,0xcca83cbd,0x6c2f2ba2,0xc0a0ce90)
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_map(0x10000000,0x100000,UC_PROT_ALL)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    return uc
def call(uc,addr,count=4_000_000):
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    try: uc.emu_start((addr|1)&0xffffffff,SENT,count=count); err=None
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    return uc.reg_read(UC_ARM_REG_R0)&0xffffffff, err
for efuse in (0x0a, 0x08|0x800, 0x800, 0x0):
    uc=new_uc(); uc.mem_write(0x11c10060,struct.pack('<I',efuse))
    uc.mem_write(0x100020,MAGIC); uc.mem_write(0x102cec,b'\x00'*8)
    r,e=call(uc,0x7a8a)
    print("efuse 0x11c10060=%#05x -> 7a8a ret=%#x state=%d magic=%s err=%s"%(efuse,r,uc.mem_read(0x102ced,1)[0],uc.mem_read(0x100020,16).hex(),e))
