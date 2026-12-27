import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
import emu
from emu import new_uc, stub, BLOB
from emu3 import new_uc_sw

STOCK = 0x104800
blob = open('/tmp/privesc/policy.bin','rb').read()
fuse_hash = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
uc = new_uc_sw(f60=0x0a, fuse_hash=fuse_hash)
uc.mem_write(BLOB, blob)
uc.mem_write(STOCK, open('/tmp/privesc/stock_block.bin','rb').read())
uc.mem_write(0x105c40, struct.pack('<I', STOCK))
for a in (0xee90,0xfbc,0x1004,0x743e,0x338,0x3c8): emu.stub(uc,a,0)
n=[0]
def engine(u,a,s,us):
    r0=u.reg_read(UC_ARM_REG_R0); r1=u.reg_read(UC_ARM_REG_R1)
    lr=u.reg_read(UC_ARM_REG_LR)-1
    d=struct.unpack('<6I',bytes(u.mem_read(r1,0x18)))
    n[0]+=1
    print('ENGINE#%d lr=%x desc=%s'%(n[0],lr,' '.join('%08x'%x for x in d)))
    print('   status@+%xe9c=%x +0xba0=%x'%(r0,struct.unpack('<I',bytes(u.mem_read(r0+0xe9c,4)))[0],struct.unpack('<I',bytes(u.mem_read(r0+0xba0,4)))[0]))
    u.mem_write(r0+0xe9c, struct.pack('<I',0xffffffff))
    u.mem_write(r0+0xba0, struct.pack('<I',1))
uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
emu.call(uc, 0x63d4, (BLOB,1), count=100_000_000)
print('r63d4=%#x'%(uc.reg_read(UC_ARM_REG_R0)&0xffffffff))
