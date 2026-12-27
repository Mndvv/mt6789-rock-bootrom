import struct, sys
sys.path.insert(0,'/tmp/pydeps'); sys.path.insert(0,'/vercel/sandbox/repo/research/scripts/bootrom')
from brom_emu_test import new_uc, stub, call
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *

def run(seed, sla_flag, label):
    uc = new_uc()
    uc.mem_write(0x11c10060, struct.pack('<I',0x08))  # eFuse bit3 = SLA enabled
    inp = [0x200000, 0x100, 0x100]
    st=[]; ev=[]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, inp.pop(0) if inp else 0)
    def h_echo(u): pass
    def h_status(u):
        st.append(u.reg_read(UC_ARM_REG_R0)&0xffff); ev.append(('status',st[-1]))
    def h_recv(u): ev.append(('recv_da',hex(u.reg_read(UC_ARM_REG_R0)),u.reg_read(UC_ARM_REG_R1)))
    stub(uc,0xf330,h_r0); stub(uc,0xf338,h_echo); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv)
    for a,v in [(0xfbe6,0),(0xf6d6,0),(0x11cc8,0x12345678),(0x55c,0),(0x5b7a,1),(0x69c8,0),(0xfc30,0),(0x1287c,0)]:
        stub(uc,a, (lambda vv: (lambda uu: uu.reg_write(UC_ARM_REG_R0,vv)))(v))
    if seed:
        for a,v in seed.items(): uc.mem_write(a, struct.pack('<I',v))
    uc.mem_write(0x102ddc, bytes([1 if sla_flag else 0]))
    call(uc,0xfc64,())
    ev5=[e for e in ev if e[0]=='recv_da']
    r54=[]
    # read back what 0x5b54 would return: emulate it standalone below instead
    print('%-46s statuses=%s recv_da=%s'%(label,[hex(x) for x in st],ev5))

print('eFuse bit3 SET (SLA enabled). D7 handler, real 0x5b54 chain:')
run(None, False, '1 no seed, sla_flag=0  (expect DENY)')
run({0x10308c:1,0x103094:1}, False, '2 seed gate=1 policy=1, sla_flag=0')
run({0x10308c:1,0x103094:0x10255}, False, '3 seed gate=1 policy=0x10255, sla_flag=0')
run({0x10308c:1,0x103094:0}, False, '4 seed gate=1 policy=0, sla_flag=0')
run(None, True, '5 no seed, sla_flag=1  (control ACCEPT)')

# standalone: what does the real 0x5b54 return for each seed?
def probe54(seed):
    uc=new_uc()
    uc.mem_write(0x11c10060, struct.pack('<I',0x08))
    if seed:
        for a,v in seed.items(): uc.mem_write(a, struct.pack('<I',v))
    call(uc,0x5b54,())
    return uc.reg_read(UC_ARM_REG_R0)&0xffffffff
for s,l in [(None,'none'),({0x10308c:1,0x103094:1},'g1p1'),({0x10308c:1,0x103094:0x10255},'g1p_fn'),({0x10308c:1,0x103094:0},'g1p0')]:
    print('  0x5b54 seed=%-8s -> %x (0=SLA NOT required)'%(l,probe54(s)))
