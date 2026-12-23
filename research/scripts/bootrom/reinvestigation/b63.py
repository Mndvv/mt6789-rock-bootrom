import struct, sys
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM=open(r"C:\Users\Stark\Documents\brom_research\research\inputs\bootrom\mt6789.bootrom.bin","rb").read()
SENT=0x3ff00
def new_uc():
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.mem_map(0,0x40000,UC_PROT_ALL); uc.mem_write(0,ROM)
    uc.mem_map(0x100000,0x10000,UC_PROT_ALL)
    uc.mem_map(0x10000000,0x100000,UC_PROT_ALL)
    uc.mem_map(0x11000000,0x300000,UC_PROT_ALL)
    uc.mem_map(0x11c10000,0x1000,UC_PROT_ALL)
    uc.mem_map(0x60000000,0x100000,UC_PROT_ALL)
    uc.mem_write(0x102d58, struct.pack('<II',0x15a28,0xa))
    uc.mem_write(0x11c10060, struct.pack('<I',0x0a))
    return uc
def stub(uc,addr,fn):
    uc.mem_write(addr,b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)
def d4(addr,val,label):
    uc=new_uc(); q=[addr,1,val]; st=[]
    def pop(u): u.reg_write(UC_ARM_REG_R0,q.pop(0) if q else 0)
    def echo(u): pass
    def status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    for a,fn in [(0xf330,pop),(0xf338,echo),(0xf328,status)]: stub(uc,a,fn)
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    uc.reg_write(UC_ARM_REG_R0,1); uc.reg_write(UC_ARM_REG_R1,1)
    err=None
    try: uc.emu_start((0xf7de|1)&0xffffffff,SENT,count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    print("%-34s ret=%#x st=%s err=%s"%(label, uc.reg_read(UC_ARM_REG_R0)&0xffffffff,[hex(x) for x in st],err))
for a,l in [(0x100004,'D4 0x100004'),(0x100008,'D4 0x100008'),(0x100020,'D4 0x100020'),(0x100030,'D4 0x100030'),(0x10007000,'D4 0x10007000 (RGU)'),(0x10007014,'D4 0x10007014 (WDT_SWRST)'),(0x1001a080,'D4 0x1001a080 (sec_ao)'),(0x102ddc,'D4 0x102ddc (sla flag)')]:
    d4(a,0x41414141,l)
print()
# D1 read path (0xf8e0, r0=1?, r1=?)
def d1(addr,label):
    uc=new_uc(); q=[addr,1]; st=[]
    def pop(u): u.reg_write(UC_ARM_REG_R0,q.pop(0) if q else 0)
    def echo(u): pass
    def status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    for a,fn in [(0xf330,pop),(0xf338,echo),(0xf328,status)]: stub(uc,a,fn)
    uc.reg_write(UC_ARM_REG_SP,0x60080000); uc.reg_write(UC_ARM_REG_LR,SENT|1)
    uc.reg_write(UC_ARM_REG_R0,1); uc.reg_write(UC_ARM_REG_R1,0)
    err=None
    try: uc.emu_start((0xf8e0|1)&0xffffffff,SENT,count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC),e)
    print("%-34s ret=%#x st=%s err=%s"%(label, uc.reg_read(UC_ARM_REG_R0)&0xffffffff,[hex(x) for x in st],err))
for a,l in [(0x100008,'D1 0x100008'),(0x100020,'D1 0x100020'),(0x1000a000,'D1 0x1000a000'),(0x10007000,'D1 0x10007000'),(0x11c10060,'D1 efuse 60')]:
    d1(a,l)
