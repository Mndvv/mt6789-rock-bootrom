import struct, sys
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
blk=ROM[0x15d5c:0x15d5c+0x224]
print("raw init block words 0x102d50..0x102de0:")
for a in range(0x102d50,0x102de0,4):
    print("  %#x = %#010x"%(a, struct.unpack_from('<I',blk,a-0x102c00)[0]))
# emulate e110 init (copies block? no: e110 handles RESV + calls e1d4 -> patch tables)
SENT=0x3ff00
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_write(0x102c00, blk)                       # simulate 0xde1a copy
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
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
r,e=call(uc,0xe110,())
print("e110 ret",hex(r),e)
for a in range(0x102d50,0x102de0,4):
    print("  after e110 %#x = %#010x"%(a, struct.unpack('<I',uc.mem_read(a,4))[0]))
print("0x102d58/5c:", hex(struct.unpack('<I',uc.mem_read(0x102d58,4))[0]), hex(struct.unpack('<I',uc.mem_read(0x102d5c,4))[0]))
