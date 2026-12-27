import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *

ROM = open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00
BLOB = 0x100a00
STOCK = 0x104800
STOCKB = open('/tmp/privesc/stock_block.bin','rb').read()

def new_uc(f60=0x0a, fuse_hash=None, sw_sha=True):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    rom = bytearray(ROM)
    if sw_sha:
        rom[0x81f0:0x81f4] = bytes([0x01,0x20,0x00,0xbf])
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, bytes(rom))
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11000000, 0x300000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x10210000, 0x20000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I', f60))
    uc.mem_write(0x11c10130, struct.pack('<I', 0))
    uc.mem_write(0x11c10810, struct.pack('<I', 0))
    if fuse_hash is not None:
        uc.mem_write(0x11c10090, fuse_hash)
    uc.mem_write(0x105c3c, struct.pack('<I', 0x109000))
    return uc

def stub(uc, addr, ret=0):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: u.reg_write(UC_ARM_REG_R0, ret), begin=addr, end=addr)

def call(uc, addr, args=(), count=200_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    pc = uc.reg_read(UC_ARM_REG_PC)
    returned = (pc & ~1) == (SENT & ~1)
    return uc.reg_read(UC_ARM_REG_R0), returned

def run(name, blob, fuse_hash, e2=True, f60=0x0a, count=300_000_000, verbose=False):
    uc = new_uc(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    uc.mem_write(STOCK, STOCKB)
    if e2: uc.mem_write(0x105c40, struct.pack('<I', STOCK))
    for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8): stub(uc, a, 0)
    n=[0]
    def engine(u,a,s,us):
        n[0]+=1
        if verbose: print('  ENG lr=%x desc=%s' % (u.reg_read(UC_ARM_REG_LR)-1,
            ' '.join('%08x'%x for x in struct.unpack('<6I', bytes(u.mem_read(u.reg_read(UC_ARM_REG_R1),0x18))))))
        r0=u.reg_read(UC_ARM_REG_R0)
        u.mem_write(r0+0xa00, struct.pack('<I', 0xffffffff))
        u.mem_write(r0+0xe9c, struct.pack('<I', 0xffffffff))
        u.mem_write(r0+0xba0, struct.pack('<I', 1))
    uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
    r, ret = call(uc, 0x63d4, (BLOB,1), count=count)
    pol = bytes(uc.mem_read(0x103080, 0x20))
    r2, ret2 = call(uc, 0x5b54, count=5_000_000) if ret else (None, False)
    print('%-42s ret=%s r63d4=%#x 5b54=%s eng=%d' % (name, ret, r&0xffffffff, (hex(r2&0xffffffff) if ret2 else 'n/a'), n[0]))
    print('   policy[0x103080..]:', pol.hex())
    return ret, r, r2

if __name__ == '__main__':
    h = hashlib.sha256(STOCKB).digest()
    blob = open('/tmp/privesc/policy.bin','rb').read()
    run('positive (E2 + correct fuse)', blob, h)
    run('no E2', blob, h, e2=False)
    run('wrong fuse hash', blob, bytes(32))
