"""Audit the E0 selector-2 ROM-key-slot path (closed 2026-12-29).

E0 selector-2 package with block4+0x40 = 0x81 (bit7 = keyblock/ROM-slot
selector, bit0 = SLA override) and root[0x34] top nibble != 0xc routes
0x5f42 to 0x5bc2() -> ROM slot 0x14b80 + ([0x11c10130]&3)*0x20c and 0x8f2a
to key descriptor 0x157e8 (software bignum, NOT the hardware RSA family).
state+0x14 is loaded from block4+0x40 before verification, so a passing
verify leaves bit0 set -> 0x5b54()==0 (SLA not required) -> 0xD7/0xD5 allowed.

Result (2026-12-29): the bignum path 0xa1f4/0x9f20 is a textbook RSA-2048
verification.  The real ARM code in Unicorn produces exactly
  out[0:0xfe] = to_msb_bytes(pow(from_msb_slot(tail), 0x10001, N))[2:]
where the 0x100-byte slot modulus is 128 LE-encoded 16-bit limbs stored
MSB-first and tail is 0x100 bytes read the same way.  0x82c6 then compares
only the first 0x20 bytes of out against SHA-256(blob[0:0x288]) (the root +
block4 "main" region, verified in emulation).  There is no PSS/padding
gate, but forging requires a 65537-th root mod the universal MediaTek ROM
key A0 (2048-bit; no private key in mtkclient/web; pairwise gcd, small
factors and primality checks clean across all six real ROM slots).  Lead
closed.

The root[0x34] top-nibble 0xc + bit25=1 variant only switches to the
standard PSS verifier 0xb2cc (fields from 0x8258(idx)/0x8204(idx)); no
weaker check.

Selector 1/3 are unreachable: 0x10750 requires either MMM\x01+size 0x250
with selector 2 or MMM\x02+size 0x34 with selector 5; 0x63d4 maps any
other combination to 0x7014 before 0x5f42/0x8f2a.

Hardware probe (2026-12-28) confirmed the ROM-slot branch on silicon with
final 0x700e (E1 token constant, pre 0x0000, checksum 0x55ab, post-D4
0x1d02).
"""
import struct, sys, hashlib
from pathlib import Path
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(HERE)); sys.path.insert(0, '/tmp/pydeps')
import e0_reverify as E
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *

AUTH = (REPO / 'research/inputs/auth_sv5.auth').read_bytes()
FUSE = (REPO / 'research/inputs/rom-packages/efuse.production.img').read_bytes()[0x1c:0x3c]
ROM = (REPO / 'research/inputs/bootrom/mt6789.bootrom.bin').read_bytes()
SLOT_A0 = ROM[0x14b80:0x14b80 + 0x20c]


def from_msb(b):
    n = 0
    for i in range(0, len(b), 2):
        n = (n << 16) | struct.unpack_from('<H', b, i)[0]
    return n


def to_msb_bytes(y, nbytes=256):
    out = bytearray()
    for i in range(nbytes // 2):
        shift = 16 * (nbytes // 2 - 1 - i)
        out += struct.pack('<H', (y >> shift) & 0xffff)
    return bytes(out)


def build_sel2(root34=0x00000000, b40=0x81, token=b'\x00' * 16, tail=b'\x00' * 0x100):
    sb = 0x288; tl = 0x100; total = sb + tl
    blob = bytearray(total); root = bytearray(AUTH[:0x38]); root[0x1b] = 2
    struct.pack_into('<I', root, 0x20, total); struct.pack_into('<I', root, 0x24, 0x40000)
    struct.pack_into('<I', root, 0x28, sb); struct.pack_into('<I', root, 0x2c, tl)
    struct.pack_into('<I', root, 0x30, 0); struct.pack_into('<I', root, 0x34, root34)
    blob[0:0x38] = root
    b4 = bytearray(0x250); b4[0:4] = b'MMM\x01'
    struct.pack_into('<H', b4, 4, 0x250); struct.pack_into('<H', b4, 6, 4)
    b4[8:12] = b'SCTL'; b4[12:16] = b'CERT'; b4[0x30:0x40] = token; b4[0x40] = b40
    blob[0x38:0x288] = b4; blob[sb:sb + tl] = tail
    return bytes(blob)


def run(b40=0x81, root34=0x00000000, tail=b'\x00' * 0x100, sel=2):
    uc = E.new_uc(real_ctx=True, f60=0x800a, fuse_hash=FUSE, force_sha=True)
    blob = bytearray(build_sel2(root34=root34, b40=b40, tail=tail))
    blob[0x1b] = sel
    uc.mem_write(E.BLOB, bytes(blob))
    for a in (0xee90, 0xfbc, 0x1004, 0x743e): E.stub(uc, a, 0)
    for a in (0x338, 0x3c8): E.stub(uc, a, 0, arm=True)
    uc.mem_write(0xd804, b'\x70\x47'); uc.mem_write(0xd626, b'\x70\x47')
    def h804(u, a, s, us): u.reg_write(UC_ARM_REG_R0, 0)
    def h626(u, a, s, us):
        sp = u.reg_read(UC_ARM_REG_SP); out = struct.unpack('<I', u.mem_read(sp, 4))[0]
        r1 = u.reg_read(UC_ARM_REG_R1); r2 = u.reg_read(UC_ARM_REG_R2)
        if r1 < 0x100000 or r2 < 0x100000:
            u.reg_write(UC_ARM_REG_R0, 0); return
        a_int = int.from_bytes(u.mem_read(r1, 0x100), 'little')
        n_int = int.from_bytes(u.mem_read(r2, 0x100), 'little')
        m = pow(a_int, 0x10001, n_int) if n_int else 0
        u.mem_write(out, m.to_bytes(0x100, 'little')); u.reg_write(UC_ARM_REG_R0, 0)
    uc.hook_add(UC_HOOK_CODE, h804, begin=0xd804, end=0xd804)
    uc.hook_add(UC_HOOK_CODE, h626, begin=0xd626, end=0xd626)
    uc.hook_add(UC_HOOK_CODE, E.engine_ok, begin=0xc168, end=0xc168)
    watch = {0x5f42: '5f42', 0x5bc2: '5bc2', 0x8f2a: '8f2a', 0x859a: '859a', 0x82c6: '82c6',
             0x9328: '9328', 0x93f6: '93f6', 0x93ec: '93ec', 0x850c: '850c', 0x84be: '84be',
             0xb2cc: 'b2cc', 0x5f20: '5f20'}
    log = []
    uc.hook_add(UC_HOOK_CODE, lambda u, a, s, us: log.append(watch[a]) if a in watch else None,
                begin=0x5b00, end=0xb300)
    r, err = E.call(uc, 0x63d4, (E.BLOB, 1), count=60_000_000)
    r2, _ = E.call(uc, 0x5b54, count=5_000_000)
    return r & 0xffffffff, r2 & 0xffffffff, log, bytes(uc.mem_read(0x106aac, 0xfe))


if __name__ == '__main__':
    print('=== full 0xfe-byte RSA match (b40=0x81, root34=0) ===')
    N = from_msb(SLOT_A0[0x10c:0x20c])
    for tail in (bytes(range(0x100)), b'\x11' * 0x100,
                 bytes((i * 7 + 3) & 0xff for i in range(0x100))):
        r, r2, log, out = run(tail=tail)
        exp = to_msb_bytes(pow(from_msb(tail), 0x10001, N))[2:]
        print('tail=%s... r63d4=%#x 5b54=%#x match=%s out[:8]=%s' %
              (tail[:4].hex(), r, r2, out == exp, out[:8].hex()))
    print('=== variant traces ===')
    for label, kw in (
        ('b40=0x81 root34=0', dict(b40=0x81, root34=0)),
        ('b40=0x80 root34=0', dict(b40=0x80, root34=0)),
        ('b40=0x01 root34=0', dict(b40=0x01, root34=0)),
        ('root34 bit25 only (0x02000000)', dict(b40=0x81, root34=0x02000000)),
        ('root34 top=0xc bit25=0 (0xc0000000)', dict(b40=0x81, root34=0xc0000000)),
        ('root34 top=0xc bit25=1 (0xc2000000)', dict(b40=0x81, root34=0xc2000000)),
        ('sel=1', dict(b40=0x81, sel=1)),
        ('sel=3', dict(b40=0x81, sel=3)),
    ):
        r, r2, log, out = run(**kw)
        print('%-38s r63d4=%#x 5b54=%#x trace=%s' % (label, r, r2, '>'.join(log[:24])))
