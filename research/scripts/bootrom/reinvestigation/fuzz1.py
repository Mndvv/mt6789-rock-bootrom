import sys, struct, random
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00

# canaries: measure writes outside expected buffers during E0(no-SLA)/E2/E5
# E0 recv buffer (per old harness): 0x100a00..0x10b00 typically (0xB00)?? verify: 0x5f9c lits:
def u32(a): return struct.unpack_from("<I",ROM,a)[0]
def lit(addr,imm):
    t=((addr+4)&~3)+imm; return hex(t),hex(u32(t))
print("5f9c lits:", lit(0x5f9c,0x38c), lit(0x5f9e,0x390))
print("66ce lits:", lit(0x66ce,0x114), lit(0x66d0,0x114))
print("6f7e (E5 size) :", )
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for i in cs.disasm(ROM[0x6f7e:0x6f7e+0x30],0x6f7e):
    print(hex(i.address), i.mnemonic, i.op_str)
    if 'pc,' in i.op_str:
        import re; m=re.search(r'#(0x[0-9a-f]+)',i.op_str); imm=int(m.group(1),16)
        t=((i.address+4)&~3)+imm; print('  lit',hex(t),hex(u32(t)))

def new_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11000000, 0x300000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    # eFuse SLA-enabled like device: 0x11c10060 bits1+3 ; keep everything else 0
    uc.mem_write(0x11c10060, struct.pack('<I', 0x0a))
    return uc

def call(uc, addr, args=(), count=3_000_000):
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

# ---- F1: E0 handler 0xfd62 reached pre-SLA? stub USB IO, feed random MMM blobs ----
def test_e0(payload, label):
    uc = new_uc()
    # canary-fill SRAM critical zones
    uc.mem_write(0x102080, b'\xAA'*0x30)  # auth state? 0x103080 separate
    uc.mem_write(0x103080, b'\xBB'*0x30)
    uc.mem_write(0x102c60, b'\xCC'*0x20)  # chunk5/SLA obj area 0x102c70
    uc.mem_write(0x102dd0, b'\xDD'*0x48)  # SLA flag area
    st=[]; received=[]
    q=[len(payload)]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_echo(u): pass
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_recv(u):
        a=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
        received.append(('recv',hex(a),n))
        uc.mem_write(a, payload[:n].ljust(n,b'\x00'))
    def h_ret1(u): u.reg_write(UC_ARM_REG_R0,1)
    stub(uc,0xf330,h_r0); stub(uc,0xf338,h_echo); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv)
    # 0x80a8 real (gate reads eFuse bit13) -- keep real. 0x65ea real.
    r,err = call(uc, 0xfd62, (0,))
    sla = uc.mem_read(0x102ddc,1)[0]
    ovr = struct.unpack('<I', uc.mem_read(0x103094,4))[0]
    auth = uc.mem_read(0x103080,0x10)
    print(f"E0 {label:38s} ret={r&0xffffffff:#x} err={err} st={[hex(x) for x in st]} recv={received} slaFlag={sla} ovr={ovr:#x} authblk={auth.hex()}")
    return r,err,sla

def hdr(total=0x2000, chunks=0x2000, mode=0, hdrlen=0, f24=0xffffffff, f30=0, first_len=0x30, first_type=0):
    h=bytearray(0x40); h[0:4]=b'\x00MMM'
    struct.pack_into('<H',h,4,first_len); struct.pack_into('<H',h,6,first_type)
    h[8:18]=b'FILE_INFO\x00'; h[0x1b]=mode
    struct.pack_into('<I',h,0x20,total); struct.pack_into('<I',h,0x24,f24)
    struct.pack_into('<I',h,0x28,chunks); struct.pack_into('<I',h,0x2c,hdrlen); struct.pack_into('<I',h,0x30,f30)
    return bytes(h)

test_e0(hdr(),'valid-ish hdr mode0')
test_e0(hdr(mode=2,hdrlen=0x40),'mode2 hdrlen0x40')
test_e0(b'\xff'*0x800,'all-FF 0x800')
test_e0(b'\x00'*0x800,'all-00 0x800')
# E8 variant: r0=1
print("\n--- E8 (r0=1) ---")
# monkeypatch test to pass 1
def test_e0b(payload,label,arg):
    uc=new_uc(); st=[]; q=[len(payload)]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_recv(u):
        a=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1); uc.mem_write(a, payload[:n].ljust(n,b'\x00'))
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv)
    uc.mem_write(0x102ddc,b'\x01')  # SLA passed
    r,err=call(uc,0xfd62,(arg,))
    print(f"E8arg={arg} {label} ret={r&0xffffffff:#x} err={err} st={[hex(x) for x in st]}")
test_e0b(hdr(),'hdr mode0 postSLA',1)
test_e0b(hdr(mode=2,hdrlen=0x40),'mode2 postSLA',1)

# ---- F2: E5 handler fuzz: random/malformed TLV-ish, watch writes outside 0x102200..0x102640 ----
print("\n--- E5 fuzz (handler 0x100ae direct) ---")
def test_e5(payload,label):
    uc=new_uc()
    uc.mem_write(0x102e10,b'\x00'*8)
    # canaries just outside buffer
    uc.mem_write(0x1021f0,b'\xEE'*0x10)
    uc.mem_write(0x102640,b'\xEE'*0x20)
    uc.mem_write(0x103080,b'\xBB'*0x30)
    uc.mem_write(0x102dd0,b'\xDD'*0x48)
    st=[]; q=[len(payload)]
    def h_r0(u): u.reg_write(UC_ARM_REG_R0, q.pop(0) if q else 0)
    def h_status(u): st.append(u.reg_read(UC_ARM_REG_R0)&0xffff)
    def h_recv(u):
        a=u.reg_read(UC_ARM_REG_R0); n=u.reg_read(UC_ARM_REG_R1)
        uc.mem_write(a, payload[:min(n,len(payload))].ljust(min(n,len(payload)),b'\x00'))
    stub(uc,0xf330,h_r0); stub(uc,0xf328,h_status); stub(uc,0xf3ce,h_recv)
    r,err=call(uc,0x100ae,())
    below=uc.mem_read(0x1021f0,0x10); above=uc.mem_read(0x102640,0x20)
    sla=uc.mem_read(0x102ddc,1)[0]
    print(f"E5 {label:36s} ret={r&0xffffffff:#x} err={err} st={[hex(x) for x in st]} below={below.hex()[:8]} above={above.hex()[:8]} sla={sla} auth={uc.mem_read(0x103080,4).hex()}")
for lbl,pay in [('empty-ish',b'\x00'*16),('short',b'A\x00'),('len0 total>cap',struct.pack('<HH',0,0x500)+b'\x00'*32),('random200',bytes(random.Random(1).randbytes(200))),('A440',b'A'*0x440),('A441',b'A'*0x440+b'B')]:
    test_e5(pay,lbl)
