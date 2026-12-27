import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
import emu
from emu import new_uc, stub, SENT, BLOB
import emu3
from emu3 import new_uc_sw

STOCK = 0x104800

def build(f60=0x0a, fuse_hash=None, blob=None, e2=True, sw_sha=True, count=100_000_000):
    if fuse_hash is None:
        fuse_hash = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    if blob is None:
        blob = open('/tmp/privesc/policy.bin','rb').read()
    rom_sw = bytearray(emu.ROM)
    if sw_sha:
        rom_sw[0x81f0:0x81f4] = bytes([0x01,0x20,0x00,0xbf])
    uc = new_uc(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(0, bytes(rom_sw))
    uc.mem_write(BLOB, blob)
    uc.mem_write(STOCK, open('/tmp/privesc/stock_block.bin','rb').read())
    if e2: uc.mem_write(0x105c40, struct.pack('<I', STOCK))
    for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8):
        stub(uc, a, 0)
    hits = {'engine':0, 'hooks':[]}
    def engine(u,a,s,us):
        hits['engine'] += 1
        u.mem_write(u.reg_read(UC_ARM_REG_R0)+0xe9c, struct.pack('<I',0xffffffff))
        u.mem_write(u.reg_read(UC_ARM_REG_R0)+0xba0, struct.pack('<I',1))
    uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
    def marks(u,a,s,us):
        hits['hooks'].append(hex(a))
    for a in (0x8f2a,0x8768,0x8658,0xb2cc,0xa4c8,0xa624):
        uc.hook_add(UC_HOOK_CODE, marks, begin=a, end=a)
    emu.call(uc, 0x63d4, (BLOB,1), count=count)
    r = uc.reg_read(UC_ARM_REG_R0)&0xffffffff
    pol = bytes(uc.mem_read(0x103080, 0x20))
    r2, e2s = emu.call(uc, 0x5b54, count=2_000_000)
    sla = r2 & 0xffffffff
    print('%-46s r63d4=%#-8x 5b54=%x engine_hits=%d crypto_fns=%s' %
          (hits['name'] if 'name' in hits else '', r, sla, hits['engine'], sorted(set(hits['hooks']))))
    print('   policy:', pol.hex())
    return r, sla, uc

if __name__ == '__main__':
    h = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    blob = open('/tmp/privesc/policy.bin','rb').read()
    print('CASE positive (E2 + correct fuse + sw sha):'); build(e2=True, fuse_hash=h)
    print('CASE negative (no E2 gate):');               build(e2=False, fuse_hash=h)
    print('CASE negative (wrong fuse hash):');          build(e2=True, fuse_hash=bytes(32))
    print('CASE control (no sw-sha patch, hw engine faked):'); build(e2=True, fuse_hash=h, sw_sha=False)
