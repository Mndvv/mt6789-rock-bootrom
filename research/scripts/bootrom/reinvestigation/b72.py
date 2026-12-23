import sys, struct
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT=0x3ff00
# attributes read by 7af0/7734 chain: map 0x10000000 too
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_map(0x10000000,0x100000,UC_PROT_ALL)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    return uc
def call(uc,addr,args=(),count=5_000_000):
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    for i,a in enumerate(args): uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i],a&0xffffffff)
    try: uc.emu_start((addr|1)&0xffffffff,SENT,count=count); err=None
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    return uc.reg_read(UC_ARM_REG_R0)&0xffffffff, err
uc=new_uc()
# capture writes around the 0x7734 cascade when 0x7af0 runs.
# First, setup as boot: copy init block to 102c00, set 102d58/5c, mode
blk=ROM[0x15d5c:0x15d5c+0x224]
uc.mem_write(0x102c00,blk)
uc.mem_write(0x102d58,struct.pack('<II',0x15a28,0xa))
uc.mem_write(0x102dcc,struct.pack('<I',0x25252525))
uc.mem_write(0x102ddc,b'\x00')
uc.mem_write(0x11c10060,struct.pack('<I',0x0a))
# writes seen into 0x1000a000 & co
wlog=[]
def onw(u,access,addr,size,val,ud):
    if 0x1000a000<=addr<0x1000b000 or 0x100000<=addr<0x100040 or 0x102c00<=addr<0x102e00:
        wlog.append((u.reg_read(UC_ARM_REG_PC),addr,size,val))
uc.hook_add(UC_HOOK_MEM_WRITE,onw)
# call 7af0 with args 0
uc.mem_write(0x100000,b'RESV')
uc.mem_write(0x100020,struct.pack('<IIII',0x4624c527,0xcca83cbd,0x6c2f2ba2,0xc0a0ce90))
r,e=call(uc,0x7af0,(0,0,0))
print("7af0 ret",hex(r),e)
for pc,a,s,v in wlog:
    if 0x1000a000<=a<0x1000b000: print("WR pc=%x addr=%x sz=%d val=%x"%(pc,a,s,v))
print("102ced state:",uc.mem_read(0x102ced,1)[0])
print("magic now:",uc.mem_read(0x100020,16).hex())
