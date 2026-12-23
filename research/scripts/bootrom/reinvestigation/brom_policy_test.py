import sys, struct
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00
def new_uc(f60=0, f130=0):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11000000, 0x300000, UC_PROT_ALL)   # peripherals 0x1100xxxx mapped
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    uc.mem_write(0x102d58, struct.pack('<II', 0x15a28, 0xa))
    uc.mem_write(0x11c10060, struct.pack('<I', f60))
    uc.mem_write(0x11c10130, struct.pack('<I', f130))
    return uc
def run_write(addr, length, val, label, f60=2, f130=0, policy=True):
    uc = new_uc(f60, f130)
    if not policy: uc.mem_write(0x102d58, struct.pack('<II',0,0))
    q=[addr,length,val]; st=[]
    def pop(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def echo(u): pass
    def send(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffffffff)
    for a,fn in [(0xf330,pop),(0xf338,echo),(0xf328,send)]:
        uc.mem_write(a, b'\x70\x47')
        uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=a, end=a)
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    uc.reg_write(UC_ARM_REG_R0, 1 if length else 0); uc.reg_write(UC_ARM_REG_R1, 1)  # D4 = r0=1,r1=1
    err=None
    try: uc.emu_start(0xf7de|1, SENT, count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    ret=uc.reg_read(UC_ARM_REG_R0)
    print('%-48s ret=%#x err=%s st=%s' % (label, ret&0xffffffff, err, [hex(x) for x in st]))
def run_read(addr, length, label, f60=2, f130=0):
    uc = new_uc(f60, f130)
    q=[addr,length]; st=[]
    def pop(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def echo(u): pass
    def send(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffffffff)
    for a,fn in [(0xf330,pop),(0xf338,echo),(0xf328,send)]:
        uc.mem_write(a, b'\x70\x47')
        uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=a, end=a)
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    uc.reg_write(UC_ARM_REG_R0, 1); uc.reg_write(UC_ARM_REG_R1, 0)  # D1 = read32
    err=None
    try: uc.emu_start(0xf8e0|1, SENT, count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    print('%-48s ret=%#x err=%s st=%s' % (label, uc.reg_read(UC_ARM_REG_R0)&0xffffffff, err, [hex(x) for x in st]))
print('--- restricted (fuse 11c10060=2, 11c10130=0): like the tested device ---')
run_write(0x1001a080,1,0x444c0001,'D4 write 0x1001a080 (LD magic)')
run_write(0x1001a098,1,0x4c334346,'D4 write 0x1001a098 (FC3L magic)')
run_write(0x1001a0f0,1,0x41414141,'D4 write 0x1001a0f0')
run_write(0x1001a110,1,0x41414141,'D4 write 0x1001a110 (end, expect deny)')
run_write(0x10007000,1,0x41414141,'D4 write 0x10007000 (RGU)')
run_write(0x100a00,1,0x41414141,'D4 write 0x100a00 (expect 0x1d02)')
run_write(0x102ddc,1,1,'D4 write 0x102ddc (SLA flag, expect deny)')
run_read(0x11c10060,1,'D1 read eFuse 0x11c10060')
run_read(0x11c10130,1,'D1 read eFuse 0x11c10130')
run_read(0x1001a080,1,'D1 read 0x1001a080')
run_read(0x102ddc,1,'D1 read 0x102ddc (SLA flag)')
run_read(0x101900,1,'D1 read 0x101900 (auth blob buf)')
run_read(0x100a00,1,'D1 read 0x100a00 (E0 buf)')
print('--- unrestricted (fuse bits clear) ---')
run_write(0x102ddc,1,1,'D4 write 0x102ddc (no SLA fuse)',f60=0,f130=0)
run_write(0x100a00,1,0x41414141,'D4 write 0x100a00 (no SLA fuse)',f60=0,f130=0)
run_read(0x102ddc,1,'D1 read 0x102ddc (no SLA fuse)',f60=0,f130=0)
