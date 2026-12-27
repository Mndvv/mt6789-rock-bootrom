import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
import emu
from emu import new_uc, stub, SENT, BLOB
from emu3 import new_uc_sw

STOCK = 0x104800  # SRAM spot for the E2-certified key block

def run(name, f60=0x0a, fuse_hash=None, blob=None, e2=STOCK, count=100_000_000):
    if fuse_hash is None:
        fuse_hash = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    if blob is None:
        blob = open('/tmp/privesc/policy.bin','rb').read()
    uc = new_uc_sw(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    uc.mem_write(STOCK, open('/tmp/privesc/stock_block.bin','rb').read())
    if e2: uc.mem_write(0x105c40, struct.pack('<I', e2))
    for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8):
        stub(uc, a, 0)
    hits=[]
    def engine(u,a,s,us):
        u.mem_write(u.reg_read(UC_ARM_REG_R0)+0xe9c, struct.pack('<I',0xffffffff))
        u.mem_write(u.reg_read(UC_ARM_REG_R0)+0xba0, struct.pack('<I',1))
    uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
    emu.call(uc, 0x63d4, (BLOB,1), count=count)
    r = uc.reg_read(UC_ARM_REG_R0)&0xffffffff
    pol = bytes(uc.mem_read(0x103080, 0x20))
    print('== %s: r63d4=%#x' % (name, r))
    print('policy:', pol.hex())
    r2, e2s = emu.call(uc, 0x5b54, count=2_000_000)
    print('5b54 SLA-required: %#x err=%s' % (r2 & 0xffffffff, e2s))
    return uc, r

if __name__ == '__main__':
    run('positive, E2 done (handle1+4=stock key)')
