import sys, struct, hashlib, pathlib
sys.path.insert(0,'/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, UC_HOOK_CODE
from unicorn.arm_const import *

ROM = pathlib.Path('/vercel/sandbox/repo/research/inputs/bootrom/mt6789.bootrom.bin').read_bytes()
SENT = 0x3ff00
BLOB_ADDR = 0x100a00
E1_TOKEN = bytes.fromhex('628f2cf3048180fa2816fbd8002701ae')

def build_blob(total=0x400, hdrlen=0x100, root_flags=0xC0010000,
               c4_flags=0x81, c4_magic4=0x01, tok=E1_TOKEN):
    b = bytearray(total)
    # root chunk 0 at offset 0
    b[0:4] = b'MMM' + bytes([0x01])
    struct.pack_into('<H', b, 4, 0x38)
    struct.pack_into('<H', b, 6, 0)
    b[8:18] = b'FILE_INFO\x00'
    b[0x1b] = 2                       # mode 2
    struct.pack_into('<I', b, 0x20, total)
    struct.pack_into('<I', b, 0x24, 0xffffffff)
    chunks_len = 0x38 + 0x250
    struct.pack_into('<I', b, 0x28, chunks_len)
    struct.pack_into('<I', b, 0x2c, hdrlen)
    struct.pack_into('<I', b, 0x30, 0)
    struct.pack_into('<I', b, 0x34, root_flags)
    # chunk 4 at offset 0x38..0x288
    off = 0x38
    b[off:off+4] = b'MMM' + bytes([c4_magic4])
    struct.pack_into('<H', b, off+4, 0x250)
    struct.pack_into('<H', b, off+6, 4)
    b[off+8:off+12] = b'SCTL'
    b[off+12:off+16] = b'CERT'
    b[off+0x30:off+0x40] = tok
    b[off+0x40] = c4_flags
    # padding / hash-only expected digest at blob + (total - hdrlen)
    sb = total - hdrlen
    b[sb:sb+32] = hashlib.sha256(bytes(b[:sb])).digest()
    return bytes(b)

def new_uc(fuses60=1<<3, fuses130=0, fuses140=0, stub_delay=True):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11200000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x1000a000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I', fuses60))
    uc.mem_write(0x11c10130, struct.pack('<I', fuses130))
    uc.mem_write(0x11c10140, struct.pack('<I', fuses140))
    uc.mem_write(0x1033d4, E1_TOKEN)
    # minimal no-op stubs for hardware/policy helpers that are irrelevant to parse/verify
    for a in (0xfbc, 0x1004, 0xee90):
        uc.mem_write(a, b'\x70\x47')
    if stub_delay:
        uc.mem_write(0x743e, b'\x70\x47')
    return uc

def call(uc, addr, args=(), count=50_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err = None
    try:
        uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    except Exception as e:
        err = 'FAULT pc=%#x %s' % (uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err

def dump_state(uc):
    vals = struct.unpack('<12I', bytes(uc.mem_read(0x103080, 0x30)))
    return ' '.join('%08x'%v for v in vals)

def run(label, blob, **fuse_kw):
    uc = new_uc(**fuse_kw)
    uc.mem_write(BLOB_ADDR, blob)
    pre, e1 = call(uc, 0x5b54)
    rc, e2 = call(uc, 0x63d4, (BLOB_ADDR,))
    post, e3 = call(uc, 0x5b54)
    c4 = struct.unpack('<I', bytes(uc.mem_read(0x10308c,4)))[0]
    live14 = struct.unpack('<I', bytes(uc.mem_read(0x103094,4)))[0]
    print(f'{label}: 5b54 pre={pre:#x} E0 rc={rc:#x} post={post:#x} live[8c]={c4:#x} live[94]={live14:#x} err={e1}/{e2}/{e3}')
    print('  live 103080:', dump_state(uc))
    return uc, rc, pre, post

if __name__ == '__main__':
    print('=== hash-only forged mode-2 blob, bit7=1 (ROM cert), bit0=1, bit8=0, SLA fuse bit3=1')
    run('forge-romcert', build_blob(c4_flags=0x81), fuses60=(1<<3))
    print('=== same but bit7=0 (chunk cert path), bit0=1')
    run('forge-chunkcert', build_blob(c4_flags=0x01), fuses60=(1<<3))
    print('=== baseline corrupt digest, bit7=1 bit0=1')
    bad = bytearray(build_blob(c4_flags=0x81)); bad[0x300] ^= 1
    run('bad-digest', bytes(bad), fuses60=(1<<3))
