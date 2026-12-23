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
def call(uc, addr, args=(), count=50_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args): uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err=None
    try: uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    except Exception as e: err='FAULT pc=%x %s'%(uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err
def stub(uc, addr, handler):
    uc.mem_write(addr, b'\x70\x47'); uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: handler(u), begin=addr, end=addr)
def sret(v): return lambda u: u.reg_write(UC_ARM_REG_R0, v)

def hdr(total, typ=10, sub=2, maxsz=None):
    b = bytearray(0x40)
    b[0:4] = b'MMM\x00'
    struct.pack_into('<H', b, 4, 0x40); struct.pack_into('<H', b, 6, 0)
    b[8:8+9] = b'FILE_INFO'
    struct.pack_into('<H', b, 0x18, typ); b[0x1b] = sub
    struct.pack_into('<I', b, 0x20, total if maxsz is None else maxsz)
    struct.pack_into('<I', b, 0x24, 0)
    struct.pack_into('<I', b, 0x28, total)
    return b

def run_flow(payload, label):
    uc = new_uc()
    st=[]; ev=[]; oob=[]
    n = len(payload)
    stub(uc, 0xf330, sret(n))                 # received count
    stub(uc, 0xf338, lambda u: None)          # send ack byte
    stub(uc, 0xf328, lambda u: st.append(u.reg_read(UC_ARM_REG_R0)&0xffff))
    def recv(u):
        a=u.reg_read(UC_ARM_REG_R0); cnt=min(u.reg_read(UC_ARM_REG_R1), 0x440)
        u.mem_write(a, bytes(payload[:cnt]).ljust(cnt, b'\x00')); ev.append(('recv', hex(a), cnt))
    stub(uc, 0xf3ce, recv)
    stub(uc, 0xee90, lambda u: None)
    stub(uc, 0x800e, sret(0))
    stub(uc, 0x706a, sret(0))
    stub(uc, 0x8f2a, lambda u: (ev.append(('sig_verify', hex(u.reg_read(UC_ARM_REG_R2)))), u.reg_write(UC_ARM_REG_R0, 0xffff)))
    stub(uc, 0x1004, lambda u: ev.append(('hash_or_log', hex(u.reg_read(UC_ARM_REG_R2)))))
    stub(uc, 0x5bc2, sret(0)); stub(uc, 0x8044, sret(0)); stub(uc, 0x8102, sret(1))
    uc.hook_add(UC_HOOK_MEM_READ, lambda u,ac,ad,sz,v,us: oob.append(hex(ad)), begin=0x102640, end=0x102680)
    r, err = call(uc, 0x100ae, ())
    print('%s: final_r0=%#x err=%s status_sent=%s ev=%s oob_reads=%s sla_flag=%d' % (
        label, r, err, [hex(x) for x in st], ev, oob[:3], uc.mem_read(0x102ddc,1)[0]))
    return uc

# 1) oversized declared total -> parser reads past buffer (0x102640)
p = bytearray(0x440); p[:0x40] = hdr(total=0x100000)
p[0x40:0x48] = b'MMM\x00' + struct.pack('<H', 0x400) + struct.pack('<H', 9)
run_flow(bytes(p), 'oversized-total')
# 2) well-formed in-buffer TLV (total=0x40) -> reaches signature verify (stub fails 0xffff)
p2 = hdr(total=0x40)
run_flow(bytes(p2), 'well-formed')
# 3) EEEE sentinel in-buffer, header only
p3 = bytearray(0x44); p3[:0x40] = hdr(total=0x44); struct.pack_into('<I', p3, 0x40, 0x45454545)
run_flow(bytes(p3), 'sentinel')
