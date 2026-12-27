import sys, struct
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00
def new_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11200000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    return uc
def run(r6, sl, addr, vals, label):
    uc = new_uc()
    q = list(vals); st=[]
    def pop32(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def pop8(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def echo(u): pass
    def send(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffffffff)
    for a,fn in ((0xf330,pop32),(0xf338,echo),(0xf328,send),(0xf320,pop8)):
        uc.mem_write(a, b'\x70\x47')
        uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=a, end=a)
    uc.mem_write(0x11c10060, struct.pack('<I', 8))
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    uc.reg_write(UC_ARM_REG_R0, r6); uc.reg_write(UC_ARM_REG_R1, sl)
    err=None
    try: uc.emu_start(0xf7de|1, SENT, count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    ret=uc.reg_read(UC_ARM_REG_R0)
    mem=struct.unpack('<I', uc.mem_read(0x102e0c,4))[0]
    flag=uc.mem_read(0x102e0e,1)[0]
    print('%-34s ret=%#x err=%s statuses=%s flag=%#x word@102e0c=%#010x' % (label, ret&0xffffffff, err, [hex(x) for x in st], flag, mem))
run(0, 1, 0x102e0e, [0x102e0e, 1, 0], '16bit write 0x102e0e (r6=0)')
run(1, 1, 0x102e0c, [0x102e0c, 1, 0], '32bit write 0x102e0c (r6=1)')
run(0, 1, 0x102ddc, [0x102ddc, 1, 0], '16bit write 0x102ddc (ctrl)')
run(1, 1, 0x10007000, [0x10007000, 1, 0x1234], '32bit write 0x10007000 (allowed)')
run(0, 1, 0x102e0e, [0x103400, 1, 0], '16bit write 0x103400 (region)')
