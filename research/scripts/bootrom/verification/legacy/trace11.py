import hashlib, struct, sys
sys.path.insert(0, '/tmp/pydeps')
sys.path.insert(0, '/tmp/privesc')
import emu10
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *

h = hashlib.sha256(emu10.STOCKB).digest()
blob = open('/tmp/privesc/policy.bin', 'rb').read()
uc = emu10.new_uc(fuse_hash=h)
uc.mem_write(emu10.BLOB, blob)
uc.mem_write(emu10.STOCK, emu10.STOCKB)
uc.mem_write(0x105c40, struct.pack('<I', emu10.STOCK))
for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8):
    emu10.stub(uc, a, 0)

def off(v):
    if emu10.BLOB <= v < emu10.BLOB + len(blob): return 'BLOB+%#x' % (v - emu10.BLOB)
    if 0x100000 <= v < 0x110000: return 'SRAM@%#x' % v
    if v < 0x40000: return 'ROM@%#x' % v
    return hex(v)

n=[0]
def engine(u, a, s, us):
    n[0] += 1
    r0=u.reg_read(UC_ARM_REG_R0)
    u.mem_write(r0+0xa00, struct.pack('<I', 0xffffffff))
    u.mem_write(r0+0xe9c, struct.pack('<I', 0xffffffff))
    u.mem_write(r0+0xba0, struct.pack('<I', 1))
uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)

def dump_at_8658(u, a, s, us):
    sp=u.reg_read(UC_ARM_REG_SP); lr=u.reg_read(UC_ARM_REG_LR)-1
    print('\n=== 0x8658 entry lr=%#x sp=%#x' % (lr, sp))
    for i,rn in enumerate((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)):
        v=u.reg_read(rn); print(' r%d=%#x (%s)' % (i,v,off(v)))
    for i in range(8):
        v=struct.unpack('<I', bytes(u.mem_read(sp+4*i,4)))[0]
        print(' [sp+%#x]=%#x (%s)' % (4*i, v, off(v)))
uc.hook_add(UC_HOOK_CODE, dump_at_8658, begin=0x8658, end=0x8658)

def dump_at_8600(u, a, s, us):
    sp=u.reg_read(UC_ARM_REG_SP); lr=u.reg_read(UC_ARM_REG_LR)-1
    print('\n--- 0x8600 entry lr=%#x' % lr)
    for i,rn in enumerate((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)):
        v=u.reg_read(rn); print(' r%d=%#x (%s)' % (i,v,off(v)))
    r3=u.reg_read(UC_ARM_REG_R3)
    for i in range(8):
        v=struct.unpack('<I', bytes(u.mem_read(r3+4*i,4)))[0]
        print(' desc[%#x]=%#x (%s)' % (4*i, v, off(v)))
    r0=u.reg_read(UC_ARM_REG_R0)
    v=struct.unpack('<I', bytes(u.mem_read(r0,4)))[0]
    print(' *r0=%#x (%s)' % (v, off(v)))
uc.hook_add(UC_HOOK_CODE, dump_at_8600, begin=0x8600, end=0x8600)

def dump_at_8bf2(u, a, s, us):
    print('=== after first 0x8658: r0=%#x' % u.reg_read(UC_ARM_REG_R0))
uc.hook_add(UC_HOOK_CODE, dump_at_8bf2, begin=0x8bf2, end=0x8bf2)

def dump_at_85a6(u, a, s, us):
    sp=u.reg_read(UC_ARM_REG_SP); lr=u.reg_read(UC_ARM_REG_LR)-1
    print('\n### 0x85a6 entry lr=%#x' % lr)
    for i,rn in enumerate((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)):
        v=u.reg_read(rn); print(' r%d=%#x (%s)' % (i,v,off(v)))
    for i in range(6):
        v=struct.unpack('<I', bytes(u.mem_read(sp+4*i,4)))[0]
        print(' [sp+%#x]=%#x (%s)' % (4*i, v, off(v)))
uc.hook_add(UC_HOOK_CODE, dump_at_85a6, begin=0x85a6, end=0x85a6)

r, ret = emu10.call(uc, 0x63d4, (emu10.BLOB,1), count=300_000_000)
pol = bytes(uc.mem_read(0x103080, 0x20))
r2, ret2 = emu10.call(uc, 0x5b54, count=5_000_000)
print('\nRESULT ret=%s r63d4=%#x 5b54=%s eng=%d pol=%s' % (ret, r&0xffffffff, hex(r2&0xffffffff) if ret2 else 'n/a', n[0], pol.hex()))
print('rom157dc=%#x rom157e0=%#x' % (struct.unpack('<I', emu10.ROM[0x157dc:0x157e0])[0], struct.unpack('<I', emu10.ROM[0x157e0:0x157e4])[0]))
print('globals [157dc]=%#x [157e0]=%#x' % (struct.unpack('<I', bytes(uc.mem_read(0x157dc,4)))[0], struct.unpack('<I', bytes(uc.mem_read(0x157e0,4)))[0]))
