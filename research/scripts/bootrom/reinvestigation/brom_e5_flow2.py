import sys, struct
sys.path.insert(0,'')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_PROT_ALL
from unicorn.arm_const import *
ROM = open('C:/Users/Stark/Documents/brom_research/research/inputs/bootrom/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00
def new_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11200000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    return uc
def call(uc, addr, args=(), count=80_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args): uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err=None
    try: uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err
def stub(uc, addr, handler):
    uc.mem_write(addr, b'\x70\x47'); uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: handler(u), begin=addr, end=addr)
def sret(v): return lambda u: u.reg_write(UC_ARM_REG_R0, v)

def hdr(total, maxsz=0x100000, off2c=0x10, typ=10, sub=2):
    b = bytearray(0x40)
    b[0:4] = b'MMM\x00'
    struct.pack_into('<H', b, 4, 0x40); struct.pack_into('<H', b, 6, 0)
    b[8:8+9] = b'FILE_INFO'
    struct.pack_into('<H', b, 0x18, typ); b[0x1b] = sub
    struct.pack_into('<I', b, 0x20, maxsz)
    struct.pack_into('<I', b, 0x24, 0xffffffff)
    struct.pack_into('<I', b, 0x28, total)
    struct.pack_into('<I', b, 0x2c, off2c)
    struct.pack_into('<I', b, 0x30, 0)
    return b
def seg(typ, ln, extra=None):
    b = bytearray(ln); b[0:4] = b'MMM\x00'
    struct.pack_into('<H', b, 4, ln); struct.pack_into('<H', b, 6, typ)
    return b

def run_flow(payload, label):
    uc = new_uc(); st=[]; ev=[]; oob=[]
    n = len(payload)
    stub(uc, 0xf330, sret(n)); stub(uc, 0xf338, lambda u: None)
    stub(uc, 0xf328, lambda u: st.append(u.reg_read(UC_ARM_REG_R0)&0xffff))
    def recv(u):
        a=u.reg_read(UC_ARM_REG_R0); cnt=min(u.reg_read(UC_ARM_REG_R1), 0x440)
        u.mem_write(a, bytes(payload[:cnt]).ljust(cnt, b'\x00'))
    stub(uc, 0xf3ce, recv); stub(uc, 0xee90, lambda u: None)
    stub(uc, 0x800e, sret(1)); stub(uc, 0x706a, lambda u: (ev.append(('706a', hex(u.reg_read(UC_ARM_REG_R0)), hex(u.reg_read(UC_ARM_REG_R1)))), u.reg_write(UC_ARM_REG_R0, 0)))
    stub(uc, 0x8f1a, lambda u: (ev.append(('8f1a', hex(u.reg_read(UC_ARM_REG_R0)), hex(u.reg_read(UC_ARM_REG_R1)), u.reg_read(UC_ARM_REG_R2))), u.reg_write(UC_ARM_REG_R0, 0)))
    stub(uc, 0x8f2a, lambda u: (ev.append(('sig_verify', hex(u.reg_read(UC_ARM_REG_R2)))), u.reg_write(UC_ARM_REG_R0, 0xffff)))
    stub(uc, 0xfbc, lambda u: None); stub(uc, 0x1004, lambda u: ev.append(('1004', hex(u.reg_read(UC_ARM_REG_R2)))))
    uc.hook_add(UC_HOOK_MEM_READ, lambda u,ac,ad,sz,v,us: oob.append(hex(ad)), begin=0x102640, end=0x102680)
    r, err = call(uc, 0x100ae, ())
    print('%s: final_r0=%#x err=%s status=%s ev=%s oob=%s sla=%d' % (label, r, err, [hex(x) for x in st], ev, oob[:3], uc.mem_read(0x102ddc,1)[0]))

# 1) valid: header + type 0xb segment at 0x40 with [0x2a]=1, total 0x80
p = bytearray(0x80); p[:0x40] = hdr(total=0x80, off2c=0x10)
p[0x40:0x80] = seg(0xb, 0x40); struct.pack_into('<H', p, 0x40+0x2a, 1)
run_flow(bytes(p), 'valid+0xb')
# 2) oversized: header total=0x100000, type 9 jump segment at 0x40 len 0x400 -> scan reads 0x102640
q = bytearray(0x440); q[:0x40] = hdr(total=0x100000, maxsz=0x200000, off2c=0x10)
q[0x40:0x48] = b'MMM\x00' + struct.pack('<H', 0x400) + struct.pack('<H', 9)
run_flow(bytes(q), 'oversized-jump')
# 3) oversized but with 0xb inside: chain 0 (hdr) -> 0x40 type 9 len 0x400 -> 0x440 OOB -> ... 
q2 = bytearray(0x440); q2[:0x40] = hdr(total=0x100000, maxsz=0x200000, off2c=0x10)
q2[0x40:0x48] = b'MMM\x00' + struct.pack('<H', 0x400) + struct.pack('<H', 0xb)
struct.pack_into('<H', q2, 0x40+0x2a, 1)
run_flow(bytes(q2), 'oversized-0xb-at-0x40')
