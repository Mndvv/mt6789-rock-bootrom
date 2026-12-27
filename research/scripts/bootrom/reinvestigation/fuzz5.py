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
    # 4-byte alignment-safe: overwrite 4 bytes with long bx lr = BDF8? Use: movs r0 stays; simplest: bx lr (2 bytes) repeated + add hook range covering 2 bytes
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us,f=fn: f(u), begin=addr, end=addr)

def test(handler, payload, label, arg0=0):
    uc=new_uc()
    uc.mem_write(0x1021f0,bytes([0xee]*0x10)); uc.mem_write(0x102640,bytes([0xee]*0x20))
    uc.mem_write(0x103080,bytes([0xbb]*0x30)); uc.mem_write(0x102dd0,bytes([0xdd]*0x48)); uc.mem_write(0x102e0e,b'\x00'*8)
    st=[]; q=[len(payload)]; recvs=[]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_recv(u):
        a=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1); recvs.append((hex(a),n))
        m=min(n,len(payload)); uc.mem_write(a, payload[:m].ljust(m,b'\x00'))
    def h_noop(u): pass
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv); stub(uc,0xee90,h_noop)
    # also stub 0xf338 echo (2-byte, aligned) to avoid indirect
    stub(uc,0xf338,h_noop)
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1); uc.reg_write(UC_ARM_REG_R0, arg0)
    err=None
    try: uc.emu_start((handler|1)&0xffffffff, SENT, count=5_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    below=bytes(uc.mem_read(0x1021f0,0x10)); above=bytes(uc.mem_read(0x102640,0x20))
    print(f"{label:34s} ret={uc.reg_read(UC_ARM_REG_R0)&0xffffffff:#x} err={err} st={[hex(x) for x in st]} recv={recvs} belowOk={below==bytes([0xee]*0x10)} aboveOk={above==bytes([0xee]*0x20)} ovr={struct.unpack('<I',uc.mem_read(0x103094,4))[0]:#010x}")

test(0x100ae, b'\x00'*16, "E5 zeros16")
test(0x100ae, b'A'*0x440, "E5 A440")
test(0x100ae, bytes(random.Random(0).randbytes(300)), "E5 rand300")
def hdr(total=0x2000, chunks=0x2000, mode=0, hdrlen=0, f24=0xffffffff, f30=0, first_len=0x30, first_type=0):
    h=bytearray(0x40); h[0:4]=b'\x00MMM'
    struct.pack_into('<H',h,4,first_len); struct.pack_into('<H',h,6,first_type)
    h[8:18]=b'FILE_INFO\x00'; h[0x1b]=mode
    struct.pack_into('<I',h,0x20,total); struct.pack_into('<I',h,0x24,f24)
    struct.pack_into('<I',h,0x28,chunks); struct.pack_into('<I',h,0x2c,hdrlen); struct.pack_into('<I',h,0x30,f30)
    return bytes(h)
test(0xfd62, hdr(), "E0 pre mode0")
test(0xfd62, hdr(mode=2,hdrlen=0x40), "E0 pre mode2")
test(0xfd62, b'\xff'*0x800, "E0 pre ff800")
# DA register access 0xf99a window check with fixed stubs
print("\n--- 0xDA window (handler 0xf99a) ---")
def test_da(mode, off, ln):
    uc=new_uc(); st=[]; q=[mode,off,ln]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_noop(u): pass
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf338,h_noop); stub(uc,0xf3ce,h_noop); stub(uc,0xf4be,h_noop)
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    err=None
    try: uc.emu_start((0xf99a|1)&0xffffffff, SENT, count=2_000_000)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    print(f" DA mode={mode} off={off:#x} len={ln} -> st={[hex(x) for x in st]} err={err} ret={uc.reg_read(UC_ARM_REG_R0)&0xffffffff:#x}")
for m,o,l in [(0,0,4),(0,0x2d80,4),(1,0,16),(1,0,17),(2,0x28,4),(3,0x28,4),(0,0xff00,4)]:
    test_da(m,o,l)
