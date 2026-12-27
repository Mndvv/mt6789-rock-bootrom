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
def hdr(total, maxsz=0x200000, off2c=0x10):
    b = bytearray(0x40); b[0:4] = b'MMM\x00'
    struct.pack_into('<H', b, 4, 0x40); struct.pack_into('<H', b, 6, 0)
    b[8:17] = b'FILE_INFO'
    struct.pack_into('<H', b, 0x18, 10); b[0x1b] = 2
    struct.pack_into('<I', b, 0x20, maxsz); struct.pack_into('<I', b, 0x24, 0xffffffff)
    struct.pack_into('<I', b, 0x28, total); struct.pack_into('<I', b, 0x2c, off2c)
    return b
payload = bytearray(0x440); payload[:0x40] = hdr(total=0x100000)
payload[0x40:0x48] = b'MMM\x00' + struct.pack('<H', 0x400) + struct.pack('<H', 9)

def run(word0, len_at_102644, label):
    uc = new_uc(); st=[]; oob=[]
    n=len(payload)
    stub(uc, 0xf330, sret(n)); stub(uc, 0xf338, lambda u: None)
    stub(uc, 0xf328, lambda u: st.append(u.reg_read(UC_ARM_REG_R0)&0xffff))
    def recv(u):
        a=u.reg_read(UC_ARM_REG_R0); cnt=min(u.reg_read(UC_ARM_REG_R1), 0x440)
        u.mem_write(a, bytes(payload[:cnt]).ljust(cnt, b'\x00'))
    stub(uc, 0xf3ce, recv); stub(uc, 0xee90, lambda u: None); stub(uc, 0x800e, sret(1))
    stub(uc, 0x706a, sret(0xffff)); stub(uc, 0x8f1a, sret(0)); stub(uc, 0x8f2a, sret(0xffff)); stub(uc, 0xfbc, lambda u: None); stub(uc, 0x1004, lambda u: None)
    uc.mem_write(0x102640, struct.pack('<I', word0) + struct.pack('<I', len_at_102644))
    # 0x102644 must hold the u16 length at bytes [4:6] = low16 of word at 0x102644
    uc.mem_write(0x102648, b'\x00'*0x40)
    uc.hook_add(UC_HOOK_MEM_READ, lambda u,ac,ad,sz,v,us: oob.append(hex(ad)), begin=0x102640, end=0x102680)
    r, err = call(uc, 0x100ae, ())
    print('%-28s -> host status=%s oob_reads=%d rc=%#x err=%s' % (label, [hex(x) for x in st], len(oob), r, err))

run(0x00000000, 0, 'word=0x00000000')
run(0x45454545, 0, "word='EEEE'")
run(0x004d4d4d, 0, "word='MMM\\0' len=0")
run(0x004d4d4d, 9, "word='MMM\\0' len=9")
run(0x004d4d4d, 12, "word='MMM\\0' len=12")
run(0x004d4d4d, 0x30, "word='MMM\\0' len=0x30")
run(0x12345678, 0, 'word=0x12345678')
