import struct, sys
sys.path.insert(0,'/tmp/pydeps'); sys.path.insert(0,'/vercel/sandbox/repo/research/scripts/bootrom')
from brom_emu_test import new_uc, stub, call
from unicorn.arm_const import *

def d4(addr, val=1, sla_flag=0, label=''):
    uc = new_uc()
    uc.mem_write(0x11c10060, struct.pack('<I',0x08))  # SLA enabled eFuse
    uc.mem_write(0x102d58, struct.pack('<II',0x15a28,0xa))
    inp=[addr,1,val]
    st=[]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, inp.pop(0) if inp else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_nop(u): pass
    stub(uc,0xf330,h_r0); stub(uc,0xf338,h_nop); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_nop)
    for a,v in [(0xfbe6,0),(0xf6d6,0),(0x11cc8,0x12345678),(0x55c,0),(0x5b7a,1),(0x69c8,0),(0xfc30,0),(0x1287c,0)]:
        stub(uc,a,(lambda vv:(lambda uu: uu.reg_write(UC_ARM_REG_R0,vv)))(v))
    uc.mem_write(0x102ddc, bytes([sla_flag]))
    call(uc,0xf7de,())
    try:
        after=struct.unpack_from('<I',uc.mem_read(addr,4))[0]
        print('%-44s status=%s mem[%x] now=%x'%(label,[hex(s) for s in st],addr,after))
    except Exception as e:
        print('%-44s status=%s mem[%x] readback: %s'%(label,[hex(s) for s in st],addr,e))

print('D4 pre-SLA to security-critical addresses (SLA enabled, flag=0):')
for a,l in [(0x10308c,'gate word'),(0x103094,'policy word'),(0x102ddc,'SLA flag'),(0x100020,'0xDA magic'),(0x100004,'0xDA window'),(0x1001a080,'security_ao')]:
    d4(a,1,0,l)
