import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
import emu
from emu import new_uc, stub, SENT, BLOB
from emu3 import new_uc_sw

def run_path(f60, fuse_hash, blob, lo=0x8768, hi=0x8c00, count=100_000_000):
    uc = new_uc_sw(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8):
        stub(uc, a, 0)
    path = []
    once = []
    def trace(u,a,s,us):
        if lo <= a < hi:
            path.append(a)
    uc.hook_add(UC_HOOK_CODE, trace, begin=lo, end=hi)
    def at_8f2a(u,a,s,us):
        once.append(('8f2a r0=%x r1=%x r2=%x r3=%x' % tuple(u.reg_read(r) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3))))
    uc.hook_add(UC_HOOK_CODE, at_8f2a, begin=0x8f2a, end=0x8f2a)
    emu.call(uc, 0x63d4, (BLOB,1), count=count)
    r = uc.reg_read(UC_ARM_REG_R0)
    print('r63d4=%#x' % (r & 0xffffffff))
    print('path len', len(path))
    # compress consecutive runs
    out=[]
    for a in path:
        if out and out[-1][0]==a: out[-1][1]+=1
        else: out.append([a,1])
    print(' '.join('%x%s'%(a,('x%d'%n) if n>1 else '') for a,n in out[:200]))
    for o in once[:3]: print(o)
    return uc

if __name__ == '__main__':
    blob = open('/tmp/privesc/policy.bin','rb').read()
    h = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    run_path(0x0a, h, blob)
