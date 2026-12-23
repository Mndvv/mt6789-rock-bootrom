import sys, struct
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT=0x3ff00
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    return uc
def call(uc,addr,args=(),count=3_000_000):
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    for i,a in enumerate(args): uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i],a&0xffffffff)
    try: uc.emu_start((addr|1)&0xffffffff,SENT,count=count); err=None
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    return uc.reg_read(UC_ARM_REG_R0)&0xffffffff, err
# Simulate: boot1 calls e110 (init block), then host writes via DA to 0x100020.. magic, then warm reset -> e110 again
uc=new_uc()
r,e=call(uc,0xe110,())
print("boot1 e110:",hex(r),e)
print("  0x100000 (RESET?):", bytes(uc.mem_read(0x100000,8)).hex())
# host write magic via DA-style (just direct mem write to emulate the effect)
magic=struct.pack('<IIII',0x4624c527,0xcca83cbd,0x6c2f2ba2,0xc0a0ce90)
uc.mem_write(0x100020,magic)
uc.mem_write(0x100008,struct.pack('<I',0x42000002))
# warm boot -> e110 again (0x8076 efuse unknown; set efuse 0x11c10060 bit 0xb=1 to force check path in 7a8a later)
r,e=call(uc,0xe110,())
print("boot2 e110:",hex(r),e)
print("  0x100000:", bytes(uc.mem_read(0x100000,8)).hex())
print("  0x100020 magic after e110:", bytes(uc.mem_read(0x100020,16)).hex())
print("  0x100008 after e110:", bytes(uc.mem_read(0x100008,4)).hex())
print("  0x100030..40:", bytes(uc.mem_read(0x100030,16)).hex())
# Now call 0x7a8a with efuse bit 0xb set: eFuse 0x11c10000+0x60 bit 0xb
uc.mem_write(0x11c10060, struct.pack('<I',1<<0xb))
uc.mem_write(0x102cec,b'\x00'*8)
uc.mem_write(0x100020,magic)
r,e=call(uc,0x7a8a,())
print("7a8a with magic+efuse bit11:",hex(r),e, "state@102ced=",uc.mem_read(0x102ced,1)[0], "magic now:",bytes(uc.mem_read(0x100020,16)).hex())
r,e=call(uc,0x7a8a,())
print("7a8a second call:",hex(r),e, "state=",uc.mem_read(0x102ced,1)[0])
