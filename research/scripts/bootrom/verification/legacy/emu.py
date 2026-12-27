import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import *

ROM = open('/tmp/broms/repo/mediatek/mt6789.bootrom.bin','rb').read()
SENT = 0x3ff00
BLOB = 0x100a00

def new_uc(f60=0x0a, f130=0, fuse_hash=None):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x0, 0x40000, UC_PROT_ALL); uc.mem_write(0, ROM)
    uc.mem_map(0x100000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x11000000, 0x300000, UC_PROT_ALL)
    uc.mem_map(0x11c10000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x10210000, 0x20000, UC_PROT_ALL)
    uc.mem_map(0x60000000, 0x100000, UC_PROT_ALL)
    uc.mem_write(0x11c10060, struct.pack('<I', f60))
    uc.mem_write(0x11c10130, struct.pack('<I', f130))
    uc.mem_write(0x11c10810, struct.pack('<I', 0))
    if fuse_hash is not None:
        uc.mem_write(0x11c10090, fuse_hash)
    # handle1->[0] scratch pointer for decrypted PSS block
    uc.mem_write(0x105c3c, struct.pack('<I', 0x109000))
    return uc

def stub(uc, addr, ret=0):
    uc.mem_write(addr, b'\x70\x47')
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: u.reg_write(UC_ARM_REG_R0, ret), begin=addr, end=addr)

def call(uc, addr, args=(), count=50_000_000):
    uc.reg_write(UC_ARM_REG_SP, 0x60080000); uc.reg_write(UC_ARM_REG_LR, SENT|1)
    for i,a in enumerate(args):
        uc.reg_write([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3][i], a & 0xffffffff)
    err = None
    try:
        uc.emu_start((addr|1)&0xffffffff, SENT, count=count)
    except Exception as e:
        err = 'FAULT pc=%x %s' % (uc.reg_read(UC_ARM_REG_PC), e)
    return uc.reg_read(UC_ARM_REG_R0), err

def run(f60, fuse_hash):
    blob = open('/tmp/privesc/policy.bin','rb').read()
    uc = new_uc(f60=f60, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e, 0x338, 0x3c8):
        stub(uc, a, 0)
    log = []
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,us: log.append((a,u.reg_read(UC_ARM_REG_R0))) if a in (0x8f2a,0x8768,0x8658,0x5cb8,0x5c2e,0x6176,0x61e6,0x63b2) else None)
    r, err = call(uc, 0x63d4, (BLOB, 1))
    pol = bytes(uc.mem_read(0x103080, 0x30))
    print('f60=%#x r63d4=%#x err=%s' % (f60, r & 0xffffffff, err))
    print('policy:', pol.hex())
    print('events:', [(hex(a),hex(v&0xffffffff)) for a,v in log[:20]])
    if err is None:
        r2, err2 = call(uc, 0x5b54)
        print('5b54 SLA-required:', hex(r2&0xffffffff), 'err', err2)
    return r

stock = open('/tmp/privesc/stock_block.bin','rb').read()
h = hashlib.sha256(stock).digest()
print('--- model device fuse hash = sha256(stock block) ---')
run(0x0a, h)
print('--- fuse hash zero ---')
run(0x0a, b'\0'*32)
print('--- vtable 0x15814 (f60 bits14,15 set) ---')
run(0x400a, h)
