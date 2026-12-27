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
def stub(uc, addr, fn):
    uc.mem_write(addr, b'\x70\x47\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr+1)

def test_e5(payload,label):
    uc=new_uc()
    uc.mem_write(0x1021f0,bytes([0xee]*0x10)); uc.mem_write(0x102640,bytes([0xee]*0x20))
    uc.mem_write(0x103080,bytes([0xbb]*0x30)); uc.mem_write(0x102dd0,bytes([0xdd]*0x48)); uc.mem_write(0x102e0e,b'\x00'*8)
    st=[]; q=[len(payload)]; oob=[]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_recv(u):
        a=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
        m=min(n,len(payload)); uc.mem_write(a, payload[:m].ljust(m,b'\x00'))
    def h_noop(u): pass
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv); stub(uc,0xee90,h_noop)
    def wr(u,access,address,size,value,user):
        if not (0x102200<=address<0x102640) and not (0x60000000<=address<0x60100000) and not (0x100000<=address<0x102200):
            # ignore stack + handler's own buf header writes inside SRAM working set below 0x102200? record only auth-critical zones
            if (0x102640<=address<0x102800) or (0x103080<=address<0x1030b0) or (0x102c60<=address<0x102e20):
                oob.append((hex(address),size,hex(value),hex(u.reg_read(UC_ARM_REG_PC))))
    uc.hook_add(UC_HOOK_MEM_WRITE, wr)
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    err=None
    try: uc.emu_start((0x100ae|1)&0xffffffff, SENT, count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    r=uc.reg_read(UC_ARM_REG_R0)
    below=bytes(uc.mem_read(0x1021f0,0x10)); above=bytes(uc.mem_read(0x102640,0x20))
    print(f"E5 {label:30s} ret={r&0xffffffff:#x} err={err} st={[hex(x) for x in st]} belowOk={below==bytes([0xee]*0x10)} aboveOk={above==bytes([0xee]*0x20)} oobCritWrites={oob[:6]}")
for lbl,pay in [('zeros16',b'\x00'*16),('tiny',b'A\x00'),('len0total500',struct.pack('<HH',0,0x500)+b'\x00'*32),('A440',b'A'*0x440),('A441',b'A'*0x440+b'B')]:
    test_e5(pay,lbl)
for seed in range(4):
    test_e5(bytes(random.Random(seed).randbytes(300)),f'rand300 s{seed}')
# E0 pre-SLA with fixed stubs: expect 0x1d0d, no recv
print("\n--- E0 pre-SLA (fixed stubs) ---")
def test_e0(payload,label):
    uc=new_uc()
    uc.mem_write(0x103080,bytes([0xbb]*0x30)); uc.mem_write(0x102dd0,bytes([0xdd]*0x48))
    st=[]; q=[len(payload)]; recvs=[]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_recv(u):
        a=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1); recvs.append((hex(a),n)); uc.mem_write(a, payload[:n].ljust(n,b'\x00'))
    def h_noop(u): pass
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv); stub(uc,0xee90,h_noop)
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    err=None
    try: uc.emu_start((0xfd62|1)&0xffffffff, SENT, count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    print(f"E0(pre) {label:26s} ret={uc.reg_read(UC_ARM_REG_R0)&0xffffffff:#x} err={err} st={[hex(x) for x in st]} recv={recvs} ovr094={struct.unpack('<I',uc.mem_read(0x103094,4))[0]:#x}")
def hdr(total=0x2000, chunks=0x2000, mode=0, hdrlen=0, f24=0xffffffff, f30=0, first_len=0x30, first_type=0):
    h=bytearray(0x40); h[0:4]=b'\x00MMM'
    struct.pack_into('<H',h,4,first_len); struct.pack_into('<H',h,6,first_type)
    h[8:18]=b'FILE_INFO\x00'; h[0x1b]=mode
    struct.pack_into('<I',h,0x20,total); struct.pack_into('<I',h,0x24,f24)
    struct.pack_into('<I',h,0x28,chunks); struct.pack_into('<I',h,0x2c,hdrlen); struct.pack_into('<I',h,0x30,f30)
    return bytes(h)
test_e0(hdr(),'mode0')
test_e0(hdr(mode=2,hdrlen=0x40),'mode2')
test_e0(b'\xff'*0x800,'ff800')
