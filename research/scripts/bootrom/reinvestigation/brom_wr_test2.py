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
def run(r0, r1, vals, label, policy=True, auth=True):
    uc = new_uc()
    if policy: uc.mem_write(0x102d58, struct.pack('<II', 0x15a28, 0xa))
    q=list(vals); st=[]
    def pop32(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def pop8(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def echo(u): pass
    def send(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffffffff)
    def ret1(u): u.reg_write(UC_ARM_REG_R0, 1)
    stubs=[(0xf330,pop32),(0xf338,echo),(0xf328,send),(0xf320,pop8)]
    if auth: stubs += [(0xf622,ret1),(0xf65e,ret1)]
    for a,fn in stubs:
        uc.mem_write(a, b'\x70\x47')
        uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=a, end=a)
    uc.mem_write(0x11c10060, struct.pack('<I', 8))
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    uc.reg_write(UC_ARM_REG_R0, r0); uc.reg_write(UC_ARM_REG_R1, r1)
    err=None
    try: uc.emu_start(0xf7de|1, SENT, count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    ret=uc.reg_read(UC_ARM_REG_R0)
    w=struct.unpack('<I', uc.mem_read(0x102e0c,4))[0]
    ddc=uc.mem_read(0x102ddc,1)[0]
    print('%-44s ret=%#x err=%s st=%s word@102e0c=%#010x sla=%d' % (label, ret&0xffffffff, err, [hex(x) for x in st], w, ddc))
run(0,1,[0x102e0e,1,0],'D2 16b write 0x102e0e=0 (auth)')
run(0,0,[0x102e0e,1,0],'D3 16b write 0x102e0e=0 (auth)')
run(1,1,[0x102e0c,1,0],'D4 32b write 0x102e0c=0 (auth)')
run(0,1,[0x102ddc,1,0],'D2 16b write 0x102ddc=0 (auth)')
run(1,1,[0x102ddc,1,0],'D4 32b write 0x102ddc=0 (auth)')
run(0,1,[0x100a00,1,0],'D2 16b write 0x100a00=0 (auth)')
run(1,1,[0x10007000,1,0x1234],'D4 32b write 0x10007000 (auth)')
run(0,1,[0x102e0e,1,0],'D2 16b write 0x102e0e=0 (no auth)',auth=False)
