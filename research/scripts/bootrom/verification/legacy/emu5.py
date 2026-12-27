import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
import emu
from emu import new_uc, stub, SENT, BLOB
from emu3 import new_uc_sw

def run(f60=0x0a, fuse_hash=None, blob=None, count=100_000_000):
    if fuse_hash is None:
        fuse_hash = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    if blob is None:
        blob = open('/tmp/privesc/policy.bin','rb').read()
    uc = new_uc_sw(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8):
        stub(uc, a, 0)
    def at(u,a,s,us):
        r6=u.reg_read(UC_ARM_REG_R6); r4=u.reg_read(UC_ARM_REG_R4)
        r7=u.reg_read(UC_ARM_REG_R7)
        vals=u.mem_read(r6,0x48)
        print('87b2: r6=%x r4=%x r7=%x' % (r6,r4,r7))
        print('  [r6]:', ' '.join('%08x'%x for x in struct.unpack('<18I',bytes(vals))))
        print('  [r4+0x34..0x48]:', ' '.join('%08x'%x for x in struct.unpack('<6I',bytes(u.mem_read(r4+0x34,0x18)))))
        print('  [r7]:', '%08x' % struct.unpack('<I',bytes(u.mem_read(r7,4)))[0])
    uc.hook_add(UC_HOOK_CODE, at, begin=0x87b2, end=0x87b2)
    emu.call(uc, 0x63d4, (BLOB,1), count=count)
    print('r63d4=%#x' % (uc.reg_read(UC_ARM_REG_R0)&0xffffffff))

run()
