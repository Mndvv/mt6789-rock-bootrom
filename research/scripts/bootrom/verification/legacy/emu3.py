import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
import emu
from emu import new_uc, stub, ROM, SENT, BLOB

# Patch: force software SHA table in 0x81ee (bl 0x80ca -> movs r0,#1; nop)
ROM_SW = bytearray(ROM)
ROM_SW[0x81f0:0x81f4] = bytes([0x01,0x20,0x00,0xbf])

def new_uc_sw(f60=0x0a, f130=0, fuse_hash=None):
    uc = new_uc(f60=f60, f130=f130, fuse_hash=fuse_hash)
    uc.mem_write(0, bytes(ROM_SW))
    return uc

def run_case(name, f60, fuse_hash, blob, count=100_000_000):
    uc = new_uc_sw(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8):
        stub(uc, a, 0)
    log, eng = [], []
    def watcher(u,a,s,us):
        if a in (0x8f2a,0x8768,0x8658,0x5cb8,0x5c2e,0x6176,0x61e6,0x5bee,0x8e96,0xb2cc):
            log.append((a,u.reg_read(UC_ARM_REG_LR)-1))
    uc.hook_add(UC_HOOK_CODE, watcher)
    def engine(u,a,s,us):
        r0=u.reg_read(UC_ARM_REG_R0); r1=u.reg_read(UC_ARM_REG_R1)
        lr=u.reg_read(UC_ARM_REG_LR)-1
        d=struct.unpack('<6I',bytes(u.mem_read(r1,0x18)))
        eng.append((lr,d))
        u.mem_write(r0+0xe9c, struct.pack('<I',0xffffffff))
        u.mem_write(r0+0xba0, struct.pack('<I',1))
    uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
    emu.call(uc, 0x63d4, (BLOB,1), count=count)
    r = uc.reg_read(UC_ARM_REG_R0)
    pol = bytes(uc.mem_read(0x103080, 0x30))
    print('== %s' % name)
    print('r63d4=%#x' % (r & 0xffffffff))
    print('policy:', pol.hex())
    print('events:', [(hex(a),hex(lr)) for a,lr in log[:24]])
    print('engine calls:', len(eng))
    for lr,d in eng[:10]:
        print('  lr=%x %s' % (lr, ' '.join('%08x'%x for x in d)))
    r2, err2 = emu.call(uc, 0x5b54, count=2_000_000)
    print('5b54 SLA-required: %#x err=%s' % (r2 & 0xffffffff, err2))
    return uc, pol

if __name__ == '__main__':
    blob = open('/tmp/privesc/policy.bin','rb').read()
    h = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    run_case('positive: fuse=sha(stock), f60=0x0a', 0x0a, h, blob)
    run_case('negative: fuse hash zero', 0x0a, b'\0'*32, blob)
