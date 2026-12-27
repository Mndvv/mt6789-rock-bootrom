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
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    return uc
def call(uc, addr, args=(), count=2_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args): uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err=None
    try: uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0)&0xffffffff, err
def w32(uc,a,v): uc.mem_write(a, struct.pack('<I',v))
# eFuse: 0x11c10060 = bit1 (SLA enabled) | bit3 (SLA enforced)
uc = new_uc(); w32(uc, 0x11c10060, 0x2|0x8)
print('5b54 (eFuse bit3 set, no override):', call(uc,0x5b54))
print('5b22 (eFuse bit1 set, no override):', call(uc,0x5b22))
w32(uc, 0x10308c, 0x00300000); w32(uc, 0x103094, 0x1)
print('5b54 with [10308c]!=0 and [103094] bit0 set:', call(uc,0x5b54))
w32(uc, 0x103094, 0x10000000)
print('5b22 with [103094] bit28 set:', call(uc,0x5b22))
# cleanup check: emulate memset used in failure path
w32(uc, 0x10308c, 0x00300000); w32(uc, 0x103094, 0x1)
r,e = call(uc, 0x1287c, (0x103080, 0, 0x30))
print('after error-path memset: 10308c=%x 103094=%x'%(struct.unpack('<I',uc.mem_read(0x10308c,4))[0], struct.unpack('<I',uc.mem_read(0x103094,4))[0]))
# does a failed 0x63d4 clear a pre-seeded override? (invalid header -> early error -> memset)
uc2 = new_uc(); w32(uc2, 0x10308c, 0x1); w32(uc2, 0x103094, 0x1)
uc2.mem_write(0x100a00, b'\x00MMM'+b'\x00'*0x3fc)
r,e = call(uc2, 0x63d4, (0x100a00,))
print('63d4(bad hdr) ret=%#x %s ; 10308c=%x 103094=%x' % (r, e or '', struct.unpack('<I',uc2.mem_read(0x10308c,4))[0], struct.unpack('<I',uc2.mem_read(0x103094,4))[0]))
