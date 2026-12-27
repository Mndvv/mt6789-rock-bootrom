import sys, struct, random
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_PROT_ALL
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

# E5 handler with ALL io stubbed incl 0xee90 (hex dump trashed stack in fuzz1 because real ee90 used garbage state)
def test_e5(payload,label):
    uc=new_uc()
    uc.mem_write(0x1021f0,b'\xEE'*0x10); uc.mem_write(0x102640,b'\xEE'*0x20)
    uc.mem_write(0x103080,b'\xBB'*0x30); uc.mem_write(0x102dd0,b'\xDD'*0x48); uc.mem_write(0x102e0e,b'\x00'*8)
    st=[]; q=[len(payload)]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_recv(u):
        a=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
        m=min(n,len(payload)); uc.mem_write(a, payload[:m].ljust(m,b'\x00'))
    def h_noop(u): pass
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv); stub(uc,0xee90,h_noop)
    r,err=call(uc,0x100ae,())
    below=bytes(uc.mem_read(0x1021f0,0x10)); above=bytes(uc.mem_read(0x102640,0x20))
    sla=uc.mem_read(0x102ddc,1)[0]
    # sla starts 0xDD(canary) -> check changed
    print(f"E5 {label:32s} ret={r&0xffffffff:#x} err={err} st={[hex(x) for x in st]} belowOk={below==b'\\xee'*0x10} aboveOk={above==b'\\xee'*0x20} slaByte={sla:#x} (0xdd=canary intact)")
test_e5(b'\x00'*16,'zeros16')
test_e5(b'A\x00','tiny')
test_e5(struct.pack('<HH',0,0x500)+b'\x00'*32,'len0 total0x500')
for seed in range(6):
    test_e5(bytes(random.Random(seed).randbytes(300)),f'rand300 seed{seed}')
test_e5(b'A'*0x440,'A*0x440')
test_e5(b'A'*0x441,'A*0x441 (over cap)')
# direct parser calls: 0x7186(text parser entry?) and scanner 0x10534 with crafted buffer contents
print("\n--- direct 0x1004 registration check (E0 post-SLA path reached?) ---")
def test_direct63d4(payload,label):
    uc=new_uc()
    uc.mem_write(0x102ddc,b'\x01')
    uc.mem_write(0x100a00, payload.ljust(0xB00,b'\x00'))
    # canary table at 0x102c10 (0x1004 writes entry there per prior) + auth blk
    uc.mem_write(0x102c10,b'\x99'*0x40); uc.mem_write(0x103080,b'\xBB'*0x30)
    r,err=call(uc,0x63d4,(0x100a00,))
    tbl=bytes(uc.mem_read(0x102c10,0x40))
    sla2=uc.mem_read(0x102ddc,1)[0]
    print(f"63d4 {label:30s} ret={r&0xffffffff:#x} err={err} tableChanged={tbl!=b'\\x99'*0x40} table={tbl[:16].hex()} slaStill={sla2}")
def hdr(total=0x2000, chunks=0x2000, mode=0, hdrlen=0, f24=0xffffffff, f30=0, first_len=0x30, first_type=0):
    h=bytearray(0x40); h[0:4]=b'\x00MMM'
    struct.pack_into('<H',h,4,first_len); struct.pack_into('<H',h,6,first_type)
    h[8:18]=b'FILE_INFO\x00'; h[0x1b]=mode
    struct.pack_into('<I',h,0x20,total); struct.pack_into('<I',h,0x24,f24)
    struct.pack_into('<I',h,0x28,chunks); struct.pack_into('<I',h,0x2c,hdrlen); struct.pack_into('<I',h,0x30,f30)
    return bytes(h)
test_direct63d4(hdr(),'mode0 hdr')
test_direct63d4(hdr(mode=2,hdrlen=0x40),'mode2 hdr')
test_direct63d4(b'\xff'*0x100,'ff blob')
