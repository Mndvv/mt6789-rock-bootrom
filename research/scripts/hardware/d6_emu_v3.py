import sys, struct
sys.path.insert(0,'/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00
def new_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11200000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0xc0000, UC_PROT_ALL)  # includes 0x60000000..0x600bffff; SENT 0x3ff00 is ROM area
    return uc
def call(uc, addr, args=(), count=20_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args): uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err=None
    try: uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err
def stub(uc, addr, fn):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: fn(u), begin=addr, end=addr)

def run(label, sla_passed, write_flag, boot_obj, state=4, status=0):
    uc = new_uc()
    st=[]; jm=[]; log=[]
    uc.mem_write(0x11c10060, struct.pack('<I', 0x8))  # eFuse bit3 = SLA enforced
    uc.mem_write(0x102ddc, bytes([1 if sla_passed else 0]))
    uc.mem_write(0x102e0e, bytes([1 if write_flag else 0]))
    if boot_obj:
        # 0x106bc4+0x94 -> obj slot 0x100848 ; +0x98 -> desc ptr
        uc.mem_write(0x106bc4+0x94, struct.pack('<I', 0x100848))
        uc.mem_write(0x106bc4+0x98, struct.pack('<I', 0x10025c))
        uc.mem_write(0x100848+0xd, bytes([state]))      # state >=4
        uc.mem_write(0x100848+0xe, struct.pack('<H', status))  # status idx 0
        uc.mem_write(0x100848+8, struct.pack('<I', 0x10025c))
        uc.mem_write(0x10025c+0, b'BBBB')
        uc.mem_write(0x10025c+6, struct.pack('<H', 1))
        uc.mem_write(0x10025c+0x10, struct.pack('<H', 1))  # flags bit0
        uc.mem_write(0x10025c+0x1c, struct.pack('<I', 0x201000))
        uc.mem_write(0x10025c+0x30, struct.pack('<I', 0x100))
    stub(uc, 0xf330, lambda u: None)
    stub(uc, 0xf328, lambda u: st.append(u.reg_read(UC_ARM_REG_R0)&0xffff))
    stub(uc, 0xee90, lambda u: None)
    stub(uc, 0xe4ee, lambda u: None)
    stub(uc, 0xe2ee, lambda u: jm.append((hex(u.reg_read(UC_ARM_REG_R0)), u.reg_read(UC_ARM_REG_R1))))
    r, err = call(uc, 0xfa60)
    print('%-28s ret=%#x err=%s status=%s jump=%s' % (label, r, err, [hex(x) for x in st], jm))


run('pre-SLA, noWrite, state=4 st=0', 0, 0, True, 4, 0)
run('pre-SLA, noWrite, state=3 st=0', 0, 0, True, 3, 0)
run('pre-SLA, noWrite, state=4 st=0x2088', 0, 0, True, 4, 0x2088)
run('pre-SLA, write,   bootObj',    0, 1, True, 4, 0)
run('post-SLA, write,  bootObj',    1, 1, True, 4, 0)
