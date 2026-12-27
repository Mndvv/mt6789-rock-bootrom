import hashlib, struct, sys
sys.path.insert(0,'/tmp/pydeps')
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
import emu
from emu import new_uc, stub, BLOB
from emu3 import new_uc_sw

STOCK = 0x104800

def pss_verify(data, sig, n_int):
    e = 0x10001
    m = pow(int.from_bytes(sig,'big'), e, n_int).to_bytes(256,'big')
    if m[-1] != 0xbc: return False
    db, h = m[:223], m[223:255]
    if db[:222-32] != b'\x00'*(222-32) or db[222-32] != 0x01: return False
    salt = db[223-32:]
    dh = hashlib.sha256(data).digest()
    hp = hashlib.sha256(b'\x00'*8 + dh + salt).digest()
    return hp == h

def key_mod(blob):
    pkg = 0x6c
    key = blob[pkg+0x18:pkg+0x18+0x20c]
    return int.from_bytes(key[0x10c:0x20c],'big')

def build(name, blob, e2=True, fuse_hash=None, count=100_000_000, real_pss=True):
    if fuse_hash is None:
        fuse_hash = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    uc = new_uc_sw(f60=0x0a, fuse_hash=fuse_hash)
    uc.mem_write(BLOB, blob)
    uc.mem_write(STOCK, open('/tmp/privesc/stock_block.bin','rb').read())
    if e2: uc.mem_write(0x105c40, struct.pack('<I', STOCK))
    for a in (0xee90,0xfbc,0x1004,0x743e,0x338,0x3c8): stub(uc,a,0)
    stats={'pss':None}
    n_int = key_mod(blob)
    def hook_8658(u,a,s,us):
        if real_pss:
            pkg = 0x6c
            data = bytes(u.mem_read(BLOB+pkg+4, 0x248))
            sig  = bytes(u.mem_read(BLOB+pkg+0x24c, 0x100))
            ok = pss_verify(data, sig, n_int)
            stats['pss'] = ok
            if ok:
                u.mem_write(0x102cf4, struct.pack('<I',0x66556655))
                u.reg_write(UC_ARM_REG_R0, 0)
            else:
                u.reg_write(UC_ARM_REG_R0, 0x6006)
            # emulate return: pop the pushed regs (11 words) -> skip function body
            sp = u.reg_read(UC_ARM_REG_SP)
            lr = struct.unpack('<I', bytes(u.mem_read(sp+0x28,4)))[0]  # pushed lr slot? pushed {r0..fp,lr}=11 regs
            u.reg_write(UC_ARM_REG_SP, sp+0x2c)
            u.reg_write(UC_ARM_REG_PC, lr|1)
    uc.hook_add(UC_HOOK_CODE, hook_8658, begin=0x8658, end=0x8658)
    def engine(u,a,s,us):
        u.mem_write(u.reg_read(UC_ARM_REG_R0)+0xe9c, struct.pack('<I',0xffffffff))
        u.mem_write(u.reg_read(UC_ARM_REG_R0)+0xba0, struct.pack('<I',1))
    uc.hook_add(UC_HOOK_CODE, engine, begin=0xc168, end=0xc168)
    emu.call(uc, 0x63d4, (BLOB,1), count=count)
    r = uc.reg_read(UC_ARM_REG_R0)&0xffffffff
    pol = bytes(uc.mem_read(0x103080, 0x20))
    r2,_ = emu.call(uc, 0x5b54, count=2_000_000)
    sla = r2 & 0xffffffff
    print('%-34s pss=%s r63d4=%#x 5b54(SLAreq)=%x' % (name, stats['pss'], r, sla))
    print('   policy:', pol.hex())
    return r, sla

if __name__ == '__main__':
    h = hashlib.sha256(open('/tmp/privesc/stock_block.bin','rb').read()).digest()
    blob = open('/tmp/privesc/policy.bin','rb').read()
    bad  = open('/tmp/privesc/policy_badsig.bin','rb').read()
    badk = open('/tmp/privesc/policy_badkey.bin','rb').read()
    build('valid self-signed blob', blob)
    build('corrupted signature', bad)
    build('corrupted key modulus', badk)
