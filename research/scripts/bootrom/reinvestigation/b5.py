import sys, struct, random
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00
def new_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11000000, 0x300000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I', 0x0a))
    return uc
def call(uc, addr, args=(), count=5_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err=None
    try: uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err
def stub(uc, addr, fn):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)

# --- P1: E2 entry 0x66e6 with crafted MMM blobs: does failure ever set chunk5 0x102c70 or [0x102dd8]? ---
def hdr(total=0x900, chunks=0x900, mode=2, hdrlen=0x40, f24=0xffff, f30=0, first_len=0x30, first_type=0, magic=b'\x00MMM'):
    h=bytearray(0x40); h[0:4]=magic
    struct.pack_into('<H',h,4,first_len); struct.pack_into('<H',h,6,first_type)
    h[8:18]=b'FILE_INFO\x00'; h[0x1b]=mode
    struct.pack_into('<I',h,0x20,total); struct.pack_into('<I',h,0x24,f24)
    struct.pack_into('<I',h,0x28,chunks); struct.pack_into('<I',h,0x2c,hdrlen); struct.pack_into('<I',h,0x30,f30)
    return bytes(h)
def test_e2core(payload,label):
    uc=new_uc()
    uc.mem_write(0x101900, payload.ljust(0x900,b'\x00'))
    uc.mem_write(0x102c70,b'\x00'*0x20); uc.mem_write(0x102ddc,b'\x00'); uc.mem_write(0x103080,b'\x00'*0x30)
    r,err=call(uc,0x66e6,(0x101900,))
    print(f"E2core {label:34s} ret={r&0xffffffff:#x} err={err} chunk5={bytes(uc.mem_read(0x102c70,0x10)).hex()} sla={uc.mem_read(0x102ddc,1)[0]} errWord={struct.unpack('<I',uc.mem_read(0x102dd8,4))[0]:#x}")
test_e2core(hdr(),'mode2 validshape (bad sig)')
test_e2core(hdr(mode=0),'mode0')
test_e2core(hdr(mode=5),'mode5')
test_e2core(b'\xff'*0x100,'ff blob')
test_e2core(hdr(f24=0),'f24=0')

# --- P2: E3 handler with chunk5 ABSENT but SLA fuse on: must reject before recv/verify ---
def test_e3(chunk5_present, label):
    uc=new_uc()
    st=[]; q=[0x100]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_noop(u): pass
    def h_send(u): st.append(('S',u.reg_read(UC_ARM_REG_R0)&0xffff))
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf338,h_noop); stub(uc,0xf4be,h_noop); stub(uc,0xf3ce,h_noop)
    # preset chunk5 ptr zero / nonzero
    if chunk5_present:
        uc.mem_write(0x102c70, struct.pack('<I',0x101900))
    else:
        uc.mem_write(0x102c70,b'\x00'*4)
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    err=None
    try: uc.emu_start((0xff84|1)&0xffffffff, SENT, count=3_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    print(f"E3 {label:36s} ret={uc.reg_read(UC_ARM_REG_R0)&0xffffffff:#x} err={err} st={[hex(x) if isinstance(x,int) else x for x in st]} sla={uc.mem_read(0x102ddc,1)[0]}")
test_e3(False,'chunk5 absent (expect 0x7017)')
test_e3(True,'chunk5 present, garbage challenge path')

# --- P3: D1 read handler edge: count=0, addr wrap, addr=0x102ddc ---
def test_d1(addr,cnt,label,r0mode=1):
    uc=new_uc(); st=[]; q=[addr,cnt]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_noop(u): pass
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf338,h_noop)
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    uc.reg_write(UC_ARM_REG_R0, r0mode); uc.reg_write(UC_ARM_REG_R1, 0)
    err=None
    try: uc.emu_start((0xf8e0|1)&0xffffffff, SENT, count=2_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    print(f"D1 {label:34s} ret={uc.reg_read(UC_ARM_REG_R0)&0xffffffff:#x} err={err} st={[hex(x) for x in st]}")
test_d1(0x102ddc,1,'read SLA flag')
test_d1(0xffffffff,1,'addr max (wrap?)')
test_d1(0x10000000,0,'count 0')
test_d1(0x1001a080,0x3fffffff,'huge count (cap?)')

# --- P4: line-coding overflow re-test with write-watch on 0x103030..0x103080 ---
print("\n--- linecode 0x5556 count sweep (write watch) ---")
def test_lc(count):
    uc=new_uc()
    uc.mem_write(0x11200012, struct.pack('<H',1)); uc.mem_write(0x11200018, struct.pack('<I',count))
    uc.mem_write(0x11200020, bytes(range(0x11,0x11+16)))
    uc.mem_write(0x103024,b'\xAA'*0x60)
    r,err=call(uc,0x5556,())
    after=bytes(uc.mem_read(0x103024,0x60))
    changed=[hex(0x103024+i) for i,b in enumerate(after) if b!=0xAA]
    print(f" lc count={count:#x}: ret={r&0xffffffff:#x} err={err} changed={changed}")
for c in (7,8,11,0xff,0xffffffff): test_lc(c)
