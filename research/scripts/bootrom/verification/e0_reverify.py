import struct, sys
from pathlib import Path
sys.path.insert(0, '/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *

REPO = Path(__file__).resolve().parents[4]
ROM = (REPO / 'research/inputs/bootrom/mt6789.bootrom.bin').read_bytes()
FIX = Path(__file__).resolve().parent / 'legacy/fixtures'
SENT = 0x3ff00
BLOB = 0x100a00


def new_uc(real_ctx=True, f60=0x0a, fuse_hash=None, force_sha=True):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    rom = bytearray(ROM)
    if force_sha:
        rom[0x81f0:0x81f4] = bytes([0x01, 0x20, 0x00, 0xbf])
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL)
    uc.mem_write(0, bytes(rom))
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
    if real_ctx:
        uc.mem_write(0x105c3c, struct.pack('<4I', 0x106aac, 0x100, 0xfbd, 0x1005))
    else:
        uc.mem_write(0x105c3c, struct.pack('<I', 0x109000))
    return uc


def stub(uc, addr, ret=0, arm=False):
    uc.mem_write(addr, b'\x1e\xff\x2f\xe1' if arm else b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u, a, s, us: u.reg_write(UC_ARM_REG_R0, ret),
                begin=addr, end=addr)


def engine_ok(u, a, s, us):
    r0 = u.reg_read(UC_ARM_REG_R0)
    u.mem_write(r0 + 0xa00, struct.pack('<I', 0xffffffff))
    u.mem_write(r0 + 0xe9c, struct.pack('<I', 0xffffffff))
    u.mem_write(r0 + 0xba0, struct.pack('<I', 1))


def call(uc, addr, args=(), count=200_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000)
    uc.reg_write(UC_ARM_REG_LR, SENT | 1)
    for i, a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3][i], a & 0xffffffff)
    err = None
    try:
        uc.emu_start((addr | 1) & 0xffffffff, SENT, count=count)
    except Exception as e:
        err = 'FAULT pc=%#x %s' % (uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err


def run(name, blob, fuse_hash, real_ctx=True, engine=None, count=300_000_000):
    uc = new_uc(real_ctx=real_ctx, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e):
        stub(uc, a, 0)
    # 0x338/0x3c8 are entered with `blx` (ARM state), so the stub must be ARM `bx lr`.
    for a in (0x338, 0x3c8):
        stub(uc, a, 0, arm=True)
    if engine is not None:
        uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
    log = []
    uc.hook_add(UC_HOOK_CODE,
                lambda u, a, s, us: log.append((a, u.reg_read(UC_ARM_REG_LR) - 1, u.reg_read(UC_ARM_REG_R0)))
                if a in (0x8f2a, 0x8768, 0x82c6, 0x8658, 0x5b54, 0x61e6, 0x63b2, 0x5f20, 0xb2cc) else None)
    r, err = call(uc, 0x63d4, (BLOB, 1), count=count)
    pol = bytes(uc.mem_read(0x103080, 0x30))
    r2, err2 = call(uc, 0x5b54, count=5_000_000)
    print('%-30s r63d4=%#010x err=%s 5b54=%#x err2=%s' % (name, r & 0xffffffff, err, r2 & 0xffffffff, err2))
    print('   policy[103080..]:', pol.hex())
    print('   calls:', [(hex(a), hex(lr), hex(v & 0xffffffff)) for a, lr, v in log[:14]])


if __name__ == '__main__':
    h = (REPO / 'research/inputs/rom-packages/efuse.production.img').read_bytes()[0x1c:0x3c]
    print('fuse hash', h.hex())
    blob = (FIX / 'policy.bin').read_bytes()

    run('real ctx + faked engine', blob, h, real_ctx=True, engine=engine_ok)
    if '--real' in sys.argv:
        run('real ctx + real engine', blob, h, real_ctx=True, engine=None)
        run('old seed + real engine', blob, h, real_ctx=False, engine=None)
