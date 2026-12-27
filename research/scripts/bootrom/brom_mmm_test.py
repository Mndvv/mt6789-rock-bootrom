import sys, struct
sys.path.insert(0,'/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_PROT_ALL
from unicorn.arm_const import *

ROM = open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00

def new_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11200000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    return uc

def call(uc, addr, args=(), count=5_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000)
    uc.reg_write(UC_ARM_REG_LR, SENT | 1)
    for i,a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err=None
    try:
        uc.emu_start((addr | 1) & 0xffffffff, SENT, count=count)
    except Exception as e:
        err = 'FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err

def hdr(total_size=0x2000, chunks_len=0x2000, mode=0, hdrlen=0, f24=0xffffffff, f30=0, first_len=0x30, first_type=0):
    h = bytearray(0x40)
    h[0:4] = b'MMM\x00'
    struct.pack_into('<I', h, 4, first_len)
    if first_type:
        raise ValueError('first_type is not a header field')
    h[8:18] = b'FILE_INFO\x00'
    h[0x1b] = mode
    struct.pack_into('<I', h, 0x20, total_size)
    struct.pack_into('<I', h, 0x24, f24)
    struct.pack_into('<I', h, 0x28, chunks_len)
    struct.pack_into('<I', h, 0x2c, hdrlen)
    struct.pack_into('<I', h, 0x30, f30)
    return bytes(h)

def test_hdr(label, h):
    uc = new_uc()
    uc.mem_write(0x100a00, h.ljust(0xB00, b'\x00'))
    r1, e1 = call(uc, 0x105e0, (0x100a00,))
    r2, e2 = call(uc, 0x10632, (0x100a00,))
    print('%-42s 105e0=%#x %s  10632=%#x %s' % (label, r1 & 0xffffffff, e1 or '', r2 & 0xffffffff, e2 or ''))

if __name__ == '__main__':
    test_hdr('ok size=0x800 chunks=0x800 mode=0', hdr(0x800, 0x800))
    test_hdr('ok but declared 0x100000 (>received 0xB00)', hdr(0x100000, 0x100000, first_len=0x100000))
    test_hdr('size 0x7fffffff chunks 0x100000', hdr(0x7fffffff, 0x100000))
    test_hdr('chunks 0x100001 (>1MB)', hdr(0x100001, 0x100001))
    test_hdr('mode=2 hdrlen=0x40 size=0x100000', hdr(0x100000, 0x100000, mode=2, hdrlen=0x40))
    test_hdr('mode=0 hdrlen=0x40 (should 0x8008)', hdr(0x1000, 0x1000, mode=0, hdrlen=0x40))
