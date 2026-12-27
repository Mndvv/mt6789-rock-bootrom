import hashlib, struct, sys
sys.path.insert(0, '/tmp/pydeps')
sys.path.insert(0, '/tmp/privesc')
import emu10
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *

ROM = emu10.ROM
SENT = emu10.SENT
BLOB = emu10.BLOB
STOCK = emu10.STOCK
STOCKB = emu10.STOCKB

def new_uc(f60=0x0a, fuse_hash=None, sw_sha=True):
    return emu10.new_uc(f60=f60, fuse_hash=fuse_hash, sw_sha=sw_sha)

def stub_t(uc, addr, ret=0):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: u.reg_write(UC_ARM_REG_R0, ret), begin=addr, end=addr)

def stub_a(uc, addr, ret=0):
    uc.mem_write(addr, b'\x1e\xff\x2f\xe1')  # ARM bx lr
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: u.reg_write(UC_ARM_REG_R0, ret), begin=addr, end=addr)

def stubs(uc):
    for a in (0xee90, 0xfbc, 0x1004, 0x743e):
        stub_t(uc, a, 0)
    for a in (0x338, 0x3c8):
        stub_a(uc, a, 0)

def call(uc, addr, args=(), count=200_000_000):
    return emu10.call(uc, addr, args, count=count)

def run(name, blob, fuse_hash, e2=True, f60=0x0a, count=300_000_000, trace=()):
    uc = new_uc(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    uc.mem_write(STOCK, STOCKB)
    if e2:
        uc.mem_write(0x105c40, struct.pack('<I', STOCK))
    stubs(uc)
    n = [0]
    def engine(u,a,s,us):
        n[0] += 1
        r0 = u.reg_read(UC_ARM_REG_R0)
        u.mem_write(r0+0xa00, struct.pack('<I', 0xffffffff))
        u.mem_write(r0+0xe9c, struct.pack('<I', 0xffffffff))
        u.mem_write(r0+0xba0, struct.pack('<I', 1))
    uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
    for addr, fn in trace:
        uc.hook_add(UC_HOOK_CODE, fn, begin=addr, end=addr)
    r, ret = call(uc, 0x63d4, (BLOB, 1), count=count)
    pol = bytes(uc.mem_read(0x103080, 0x20))
    r2, ret2 = call(uc, 0x5b54, count=5_000_000) if ret else (None, False)
    print('%-46s ret=%s r63d4=%#x 5b54=%s eng=%d' % (name, ret, r & 0xffffffff, (hex(r2 & 0xffffffff) if ret2 else 'n/a'), n[0]))
    print('   policy:', pol.hex())
    return uc, ret, r, r2

if __name__ == '__main__':
    h = hashlib.sha256(STOCKB).digest()
    blob = open('/tmp/privesc/policy.bin','rb').read()
    run('positive (E2 + correct fuse)', blob, h)
    run('no E2', blob, h, e2=False)
    run('wrong fuse hash', blob, bytes(32))
