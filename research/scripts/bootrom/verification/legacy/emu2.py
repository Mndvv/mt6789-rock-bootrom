import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *
import emu
from emu import new_uc, stub, ROM, SENT, BLOB

def run_instrumented(f60, fuse_hash, blob, count=200_000_000):
    uc = new_uc(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8):
        stub(uc, a, 0)
    log = []
    def watcher(u,a,s,us):
        if a in (0x8f2a,0x8768,0x8658,0x5cb8,0x5c2e,0x6176,0x61e6,0x63b2,0x5bee,0x85a6,0xb2cc,0x8e96):
            log.append((a,u.reg_read(UC_ARM_REG_R0),u.reg_read(UC_ARM_REG_LR)-1))
    uc.hook_add(UC_HOOK_CODE, watcher)
    eng = []
    def engine(u,a,s,us):
        r0=u.reg_read(UC_ARM_REG_R0); r1=u.reg_read(UC_ARM_REG_R1)
        lr=u.reg_read(UC_ARM_REG_LR)-1
        d=u.mem_read(r1,0x18)
        w=struct.unpack('<6I',bytes(d))
        eng.append((lr,w))
        st=struct.unpack('<I',u.mem_read(r0+0xe9c,4))[0]
        u.mem_write(r0+0xe9c,struct.pack('<I',st|8))
    uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
    emu.call(uc, 0x63d4, (BLOB,1), count=count)
    pol = bytes(uc.mem_read(0x103080, 0x30))
    print('events:', [(hex(a),hex(lr)) for a,_,lr in log[:30]])
    print('engine calls:', len(eng))
    for lr,w in eng[:12]:
        print('  lr=%x desc=%s' % (lr, ' '.join('%08x'%x for x in w)))
    return uc, pol, log, eng

if __name__ == '__main__':
    blob = open('/tmp/privesc/policy.bin','rb').read()
    h = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    uc, pol, log, eng = run_instrumented(0x0a, h, blob)
    print('policy:', pol.hex())
