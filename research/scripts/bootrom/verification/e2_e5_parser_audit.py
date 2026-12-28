"""Pre-SLA E2/E5 parser memory-safety audit (Unicorn, 2026-12-29).

Exercises the real E2 auth parser `0x66e6` (buffer 0x101900, cap 0x900) and
the real E5 text/binary parser `0x7186` (buffer 0x102200, cap 0x440) with
deterministic field/length/TLV mutations and random flips.  Harness is the
faithful `e0_reverify.new_uc` context (f60=0x800a, real crypto ctx, genuine
fused sbs hash, Python modexp hooks for 0xd804/0xd626, engine_ok at 0xc168).

Watch regions are ranged write hooks covering security-relevant state only:
  0x100000..0x103fff  SRAM state/buffers (E2/E5 receive buffers, session,
                      SLA policy state 0x103080, E1/E3 tokens 0x1033d4)
  0x104258..0x10425f  magic pair (written only on 0x63d4 success)
  0x105bd0..0x105c4b  E5 global state + crypto context (0x105c3c)
  0x106bc4..0x106cff  slot descriptor table
  0x000000..0x03ffff  BootROM image
  0x11c10000..0x11c10fff  eFuse window
RSA/bignum/PSS scratch 0x104000..0x105bcf and 0x105c4c..0x106bc3 is not
watched: E2's real PSS verify writes there in baseline, and a write hook on
the software SHA-256 workspace 0x105c74..0x105cc2 perturbs Unicorn 2.1.4
(baseline E5 shifts 0x705b -> 0x705a, E2 0x0 -> 0x7009).

Normal baseline writes (filtered) are only:
  E2: 0x102c7c sentinels, 0x102cf4 engine constants, 0x102c70/74/78
      session fields, 0x10091e success/failure flag.
  E5: 0x102c7c/0x102cf4, 0x102dd8 status, 0x102ce4/0x102ce8 run ptr/size,
      0x105bd0..0x105c3f E5 global state.
Anomaly = fault/incomplete run, write outside allowed set, unexpected
accepted package (r < 0xff for E5; non-baseline r < 0xff for E2), or
`0x5b54() == 0` (baseline returns 1).  Read hooks on the byte just past each
receive buffer (0x102200 for E2, 0x102640 for E5) log OOB reads separately.

Run: python e2_e5_parser_audit.py [--mode all|e2|e5] [--count N]
"""
import argparse
import random
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(HERE))
sys.path.insert(0, '/tmp/pydeps')
import e0_reverify as E
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import *

FUSE = (REPO / 'research/inputs/rom-packages/efuse.production.img').read_bytes()[0x1c:0x3c]
AUTH = (REPO / 'research/inputs/auth_sv5.auth').read_bytes()
K1 = AUTH[0x1ac:0x3b8]

E2_BUF = 0x101900
E2_ENTRY = 0x66e6
E5_BUF = 0x102200
E5_ENTRY = 0x7186

WATCH = [
    (0x100000, 0x104000, 'core'),
    (0x104258, 0x104260, 'magic'),
    (0x105bd0, 0x105c4c, 'e5glob'),
    (0x106bc4, 0x106d00, 'slots'),
    (0x000000, 0x040000, 'rom'),
    (0x11c10000, 0x11c11000, 'efuse'),
]

ALLOWED_E2 = {
    0x102c7c, 0x102cf4,
    0x102c70, 0x102c74, 0x102c78,
    0x10091e,
}
ALLOWED_E5 = {
    0x102c7c, 0x102cf4,
    0x102dd8, 0x102ce4, 0x102ce8,
}


def make_e5_base():
    b = bytearray(0x440)
    b[0:4] = b'MMM\x00'
    struct.pack_into('<H', b, 4, 0x40)      # root chunk size
    struct.pack_into('<H', b, 6, 0)         # root id 0
    b[8:17] = b'FILE_INFO'
    struct.pack_into('<H', b, 0x18, 0xa)    # E5 version
    b[0x1b] = 2                             # selector
    struct.pack_into('<I', b, 0x20, 0x440)  # total
    struct.pack_into('<I', b, 0x24, 0xffffffff)
    struct.pack_into('<I', b, 0x28, 0x294)  # main_len
    struct.pack_into('<I', b, 0x2c, 0x100)  # tail
    struct.pack_into('<I', b, 0x30, 0)
    # TLV3 at 0x40: 0x214-byte chunk carrying the 0x20c key block at +8.
    off = 0x40
    b[off:off + 4] = b'MMM\x00'
    struct.pack_into('<H', b, off + 4, 0x214)
    struct.pack_into('<H', b, off + 6, 3)
    b[off + 8:off + 8 + 0x20c] = K1
    # TLV11 at 0x254: 0x40-byte chunk, count=1 at +0x2a, flags at +0x2c.
    off = 0x254
    b[off:off + 4] = b'MMM\x00'
    struct.pack_into('<H', b, off + 4, 0x40)
    struct.pack_into('<H', b, off + 6, 11)
    struct.pack_into('<H', b, off + 0x2a, 1)
    return bytes(b)


E5_BASE = make_e5_base()


def set_at(blob, off, data):
    b = bytearray(blob)
    if 0 <= off and off + len(data) <= len(b):
        b[off:off + len(data)] = data
    return bytes(b)


def set32(blob, off, val):
    return set_at(blob, off, struct.pack('<I', val & 0xffffffff))


def set16(blob, off, val):
    return set_at(blob, off, struct.pack('<H', val & 0xffff))


def run_one(mode, blob, limit=40_000_000):
    uc = E.new_uc(real_ctx=True, f60=0x800a, fuse_hash=FUSE, force_sha=True)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e):
        E.stub(uc, a, 0)
    for a in (0x338, 0x3c8):
        E.stub(uc, a, 0, arm=True)
    uc.mem_write(0xd804, b'\x70\x47')
    uc.mem_write(0xd626, b'\x70\x47')

    def h_d804(u, a, s, us):
        u.reg_write(UC_ARM_REG_R0, 0)

    def h_d626(u, a, s, us):
        sp = u.reg_read(UC_ARM_REG_SP)
        out = struct.unpack('<I', u.mem_read(sp, 4))[0]
        r1 = u.reg_read(UC_ARM_REG_R1)
        r2 = u.reg_read(UC_ARM_REG_R2)
        a_int = int.from_bytes(u.mem_read(r1, 0x100), 'little')
        n_int = int.from_bytes(u.mem_read(r2, 0x100), 'little')
        m = pow(a_int, 0x10001, n_int) if n_int else 0
        u.mem_write(out, m.to_bytes(0x100, 'little'))
        u.reg_write(UC_ARM_REG_R0, 0)

    uc.hook_add(UC_HOOK_CODE, h_d804, begin=0xd804, end=0xd804)
    uc.hook_add(UC_HOOK_CODE, h_d626, begin=0xd626, end=0xd626)
    uc.hook_add(UC_HOOK_CODE, E.engine_ok, begin=0xc168, end=0xc168)

    hits = []
    reads = []

    def wr(u, access, address, size, value, user, name):
        hits.append((name, address, size, value & 0xffffffff,
                     u.reg_read(UC_ARM_REG_PC)))

    for lo, hi, name in WATCH:
        uc.hook_add(UC_HOOK_MEM_WRITE,
                    lambda u, ac, ad, sz, v, ud, _n=name: wr(u, ac, ad, sz, v, ud, _n),
                    begin=lo, end=hi - 1)
    oob_lo = 0x102200 if mode == 'e2' else 0x102640
    uc.hook_add(UC_HOOK_MEM_READ,
                lambda u, ac, ad, sz, v, ud: reads.append((ad, sz, u.reg_read(UC_ARM_REG_PC))),
                begin=oob_lo, end=oob_lo + 3)

    if mode == 'e2':
        uc.mem_write(E2_BUF, bytes(blob))
        r, err = E.call(uc, E2_ENTRY, (E2_BUF,), count=limit)
    else:
        uc.mem_write(E5_BUF, bytes(blob))
        r, err = E.call(uc, E5_ENTRY, (E5_BUF, 1), count=limit)
    r &= 0xffffffff
    pc = uc.reg_read(UC_ARM_REG_PC)
    incomplete = None
    if err is None and pc != E.SENT:
        incomplete = 'INCOMPLETE pc=%#x' % pc
    r2 = None
    if err is None and incomplete is None:
        try:
            r2, _ = E.call(uc, 0x5b54, count=5_000_000)
            r2 &= 0xffffffff
        except Exception as e:
            r2 = 'EXC %s' % e
    return r, err, incomplete, hits, r2, reads


def allowed(mode, addr):
    if mode == 'e2':
        return addr in ALLOWED_E2
    return addr in ALLOWED_E5 or (0x105bd0 <= addr < 0x105c40)


def e2_cases():
    base = AUTH
    yield 'e2-baseline', base
    # Truncated uploads (simulate short receive; rest of buffer is zero).
    for n in (0, 1, 7, 8, 0x20, 0x37, 0x38, 0x3f, 0x40, 0x60, 0x1ac,
              0x1b0, 0x1b4, 0x1d0, 0x3b8, 0x3c0, 0x700, 0x7d0, 0x7d0 + 1,
              0x800, 0x8cf, 0x8d0 - 1):
        yield 'e2-trunc-%#x' % n, base[:n]
    # Root header fields.
    for v in (0, 1, 7, 8, 0x10, 0x37, 0x38, 0x39, 0x40, 0x100, 0x7d0,
              0x7d1, 0x8d0, 0xffff):
        yield 'e2-rootsize=%#x' % v, set16(base, 0x4, v)
    for v in (0, 1, 5, 0xffff):
        yield 'e2-rootid=%#x' % v, set16(base, 0x6, v)
    for off in (0, 1, 2, 3):
        yield 'e2-rootmagic@%d' % off, set_at(base, off, b'\x00')
    for off in (8, 9, 12, 15, 16):
        yield 'e2-rootname@%d' % off, set_at(base, off, b'\x00')
    for v in range(8):
        yield 'e2-sel=%d' % v, set_at(base, 0x1b, bytes([v]))
    for v in (0, 9, 10, 11, 0xffff):
        yield 'e2-f18=%#x' % v, set16(base, 0x18, v)
    v0 = struct.unpack_from('<I', base, 0x20)[0]
    for d in (-0x100, -4, -1, 1, 4, 0x30, 0x100, 0x400):
        yield 'e2-total%+x' % d, set32(base, 0x20, v0 + d)
    for v in (0, 1, 0x8cf, 0x8d0, 0x8d1, 0x900, 0x901, 0x100000,
              0x80000000, 0xffffffff):
        yield 'e2-total=%#x' % v, set32(base, 0x20, v)
    for v in (0, 1, 0x8d0, 0x40000, 0xfffffffe, 0xffffffff, 0x80000000):
        yield 'e2-f24=%#x' % v, set32(base, 0x24, v)
    v0 = struct.unpack_from('<I', base, 0x28)[0]
    for d in (-4, -1, 1, 4, 0x100):
        yield 'e2-main%+x' % d, set32(base, 0x28, v0 + d)
    for v in (0, 1, 7, 8, 0x37, 0x38, 0x7cf, 0x7d0, 0x7d1, 0x8d0,
              0x100000, 0x100001, 0xffffffff):
        yield 'e2-main=%#x' % v, set32(base, 0x28, v)
    v0 = struct.unpack_from('<I', base, 0x2c)[0]
    for d in (-4, -1, 1, 4, 0x80):
        yield 'e2-tail%+x' % d, set32(base, 0x2c, v0 + d)
    for v in (0, 1, 0xfe, 0x100, 0x101, 0x7d0, 0xffffffff):
        yield 'e2-tail=%#x' % v, set32(base, 0x2c, v)
    for v in (1, 4, 0x38, 0x7d0, 0xffffffff):
        yield 'e2-f30=%#x' % v, set32(base, 0x30, v)
    for v in (0, 1, 0x02000000, 0xc0000000, 0xc2000000, 0xc2600000,
              0xd2600000, 0x80000000, 0xffffffff):
        yield 'e2-root34=%#x' % v, set32(base, 0x34, v)
    for top in range(16):
        yield 'e2-root34top=%x' % top, set32(base, 0x34, top << 28)
    for idx in range(8):
        yield 'e2-root34idx=%d' % idx, set32(base, 0x34, 0xc2600000 | (idx << 16))
    # TLV5 header / subheader.
    for v in (0, 1, 7, 8, 0x10, 0x30, 0x34, 0x38, 0x100, 0x798, 0x799,
              0x7d0, 0x7d1, 0xffff):
        yield 'e2-tlv5size=%#x' % v, set16(base, 0x3c, v)
    for v in (0, 1, 3, 4, 5, 6, 0xffff):
        yield 'e2-tlv5id=%#x' % v, set16(base, 0x3e, v)
    for off in (0x38, 0x39, 0x3a, 0x3b):
        yield 'e2-tlv5magic@%x' % off, set_at(base, off, b'\x00')
    for v in (0, 1, 2, 0xc2626000, 0xc2626001, 0xc2626800, 0xffffffff):
        yield 'e2-sub28=%#x' % v, set32(base, 0x60, v)
    for v in (0, 1, 4, 0xffffffff):
        yield 'e2-sub2c=%#x' % v, set32(base, 0x64, v)
    for v in (0, 1, 2, 10, 11, 0xffffffff):
        yield 'e2-sub30=%#x' % v, set32(base, 0x68, v)
    for s2c, s30 in ((0, 1), (1, 1), (2, 1), (1, 10), (2, 10), (11, 10), (1, 0)):
        b = set32(base, 0x60, 1)
        b = set32(b, 0x64, s2c)
        b = set32(b, 0x68, s30)
        yield 'e2-subcombo-%x-%x' % (s2c, s30), b
    # Key block K1 / K2 / signature / token fields.
    for off in (0x1ac, 0x1ad, 0x1b0, 0x2b8, 0x2b9, 0x3ac, 0x3b7):
        b = bytearray(base)
        b[off] ^= 1
        yield 'e2-k1flip@%x' % off, bytes(b)
    for off in (0x3b8, 0x3b9, 0x4c4, 0x5c3):
        b = bytearray(base)
        b[off] ^= 1
        yield 'e2-k2flip@%x' % off, bytes(b)
    for off in (0x7d0, 0x7d1, 0x850, 0x8cf):
        b = bytearray(base)
        b[off] ^= 1
        yield 'e2-sigflip@%x' % off, bytes(b)
    # Crafted declared-length overflow: missing TLV5 id plus TLV chain that
    # ends exactly at the 0x900 buffer boundary -> 4-byte OOB header read.
    for main, total in ((0xa00, 0xb00), (0x100000, 0x100100)):
        b = set16(base, 0x3c, 0x8c8)
        b = set16(b, 0x3e, 6)
        b = set32(b, 0x28, main)
        b = set32(b, 0x20, total)
        b = set32(b, 0x2c, 0x100)
        yield 'e2-oobread-main%x' % main, b
    # Random deterministic flips.
    rng = random.Random(20261229)
    for i in range(110):
        off = rng.randrange(0, 0x7d0)
        b = bytearray(base)
        b[off] ^= 1 << rng.randrange(8)
        yield 'e2-mainflip#%d@%x' % (i, off), bytes(b)
    for i in range(35):
        off = rng.randrange(0x7d0, 0x8d0)
        b = bytearray(base)
        b[off] ^= 1 << rng.randrange(8)
        yield 'e2-tailflip#%d@%x' % (i, off), bytes(b)
    for i in range(30):
        off = rng.randrange(0, 0x70)
        b = bytearray(base)
        b[off] ^= 1 << rng.randrange(8)
        yield 'e2-hdrflip#%d@%x' % (i, off), bytes(b)


def e5_cases():
    base = E5_BASE
    yield 'e5-baseline', base
    for n in (0, 1, 7, 8, 0x20, 0x37, 0x38, 0x3f, 0x40, 0x41, 0x60,
              0x253, 0x254, 0x255, 0x293, 0x294, 0x295, 0x340, 0x43f):
        yield 'e5-trunc-%#x' % n, base[:n]
    # Root header fields.
    for v in (0, 1, 7, 8, 0x38, 0x3f, 0x40, 0x41, 0x100, 0x294, 0x295,
              0x440, 0x441, 0xffff):
        yield 'e5-rootsize=%#x' % v, set16(base, 0x4, v)
    for v in (0, 1, 3, 5, 11, 0xffff):
        yield 'e5-rootid=%#x' % v, set16(base, 0x6, v)
    for off in (0, 1, 2, 3):
        yield 'e5-rootmagic@%d' % off, set_at(base, off, b'\x00')
    for off in (8, 9, 12, 15, 16):
        yield 'e5-rootname@%d' % off, set_at(base, off, b'\x00')
    for v in (0, 9, 10, 11, 0x100, 0xffff):
        yield 'e5-ver=%#x' % v, set16(base, 0x18, v)
    for v in range(8):
        yield 'e5-sel=%d' % v, set_at(base, 0x1b, bytes([v]))
    for v in (0, 1, 0x1ff, 0x294, 0x2ff, 0x340, 0x43f, 0x440, 0x441,
              0x500, 0x1000, 0x100000, 0x80000000, 0xffffffff):
        yield 'e5-total=%#x' % v, set32(base, 0x20, v)
    for v in (0, 1, 0x80000000, 0xffffffff):
        yield 'e5-f24=%#x' % v, set32(base, 0x24, v)
    for v in (0, 1, 7, 8, 0x40, 0x50, 0x294, 0x295, 0x340, 0x440,
              0x441, 0x500, 0x1000, 0x100000, 0x100001, 0xffffffff):
        yield 'e5-main=%#x' % v, set32(base, 0x28, v)
    for v in (0, 1, 0x100, 0x101, 0x1ac, 0x294, 0x340, 0x341, 0x43f,
              0xffffffff):
        yield 'e5-tail=%#x' % v, set32(base, 0x2c, v)
    for v in (0, 1, 4, 0x40, 0x294, 0xffffffff):
        yield 'e5-f30=%#x' % v, set32(base, 0x30, v)
    for v in (0, 0x02000000, 0xc0000000, 0xc2000000, 0xc2600000,
              0xffffffff):
        yield 'e5-root34=%#x' % v, set32(base, 0x34, v)
    for top in range(16):
        yield 'e5-root34top=%x' % top, set32(base, 0x34, top << 28)
    # TLV3 header / key block.
    for v in (0, 1, 7, 8, 0x10, 0x20c, 0x20d, 0x214, 0x215, 0x294, 0xffff):
        yield 'e5-tlv3size=%#x' % v, set16(base, 0x44, v)
    for v in (0, 1, 2, 3, 4, 5, 11, 0xffff):
        yield 'e5-tlv3id=%#x' % v, set16(base, 0x46, v)
    for off in (0x40, 0x41, 0x42, 0x43):
        yield 'e5-tlv3magic@%x' % off, set_at(base, off, b'\x00')
    for off in (0x48, 0x49, 0x4c, 0x154, 0x248, 0x253):
        b = bytearray(base)
        b[off] ^= 1
        yield 'e5-tlv3kbflip@%x' % off, bytes(b)
    # TLV11 header / count / flags.
    for v in (0, 1, 7, 8, 0x10, 0x40, 0x41, 0x100, 0x1ec, 0xffff):
        yield 'e5-tlv11size=%#x' % v, set16(base, 0x258, v)
    for v in (0, 3, 11, 12, 0xffff):
        yield 'e5-tlv11id=%#x' % v, set16(base, 0x25a, v)
    for off in (0x254, 0x255, 0x256, 0x257):
        yield 'e5-tlv11magic@%x' % off, set_at(base, off, b'\x00')
    for v in (0, 1, 2, 4, 5, 6, 0xffff):
        yield 'e5-tlv11cnt=%#x' % v, set16(base, 0x27e, v)
    for v in (0, 1, 2, 0x80, 0xff):
        yield 'e5-tlv11flag=%#x' % v, set_at(base, 0x280, bytes([v]))
    for v in (0, 1, 0xffffffff):
        yield 'e5-tlv11f28=%#x' % v, set32(base, 0x27c, v)
        yield 'e5-tlv11f30=%#x' % v, set32(base, 0x284, v)
        yield 'e5-tlv11f2c=%#x' % v, set32(base, 0x280, v)
    # Crafted short-TLV / declared-length cross-checks.
    for total in (0x441, 0x500, 0x1000):
        for main in (0x294, 0x295, 0x340, 0x440, 0x441):
            b = set32(base, 0x20, total)
            b = set32(b, 0x28, main)
            yield 'e5-total%x-main%x' % (total, main), b
    for sz3, sz11 in ((8, 8), (8, 0x40), (0x10, 0x40), (0x214, 8),
                      (0x214, 0x10), (0x214, 0x3f), (0x214, 0x41)):
        b = set16(base, 0x44, sz3)
        b = set16(b, 0x258, sz11)
        yield 'e5-short-%x-%x' % (sz3, sz11), b
    # Crafted declared-length overflow: TLV chain ends exactly at the 0x440
    # buffer boundary while TLV3 (or TLV11) is missing -> 4-byte OOB read.
    for main, total in ((0x500, 0x600), (0x100000, 0x100100)):
        for missing in ('tlv3', 'tlv11'):
            b = set16(base, 0x258, 0x1ec)
            b = set32(b, 0x28, main)
            b = set32(b, 0x20, total)
            b = set32(b, 0x2c, 0x100)
            if missing == 'tlv3':
                b = set16(b, 0x46, 4)
            else:
                b = set16(b, 0x25a, 12)
            yield 'e5-oobread-%s-main%x' % (missing, main), b
    # Random deterministic flips.
    rng = random.Random(20261229)
    for i in range(110):
        off = rng.randrange(0, 0x294)
        b = bytearray(base)
        b[off] ^= 1 << rng.randrange(8)
        yield 'e5-mainflip#%d@%x' % (i, off), bytes(b)
    for i in range(25):
        off = rng.randrange(0x294, 0x340)
        b = bytearray(base)
        b[off] ^= 1 << rng.randrange(8)
        yield 'e5-gapflip#%d@%x' % (i, off), bytes(b)
    for i in range(30):
        off = rng.randrange(0x340, 0x440)
        b = bytearray(base)
        b[off] ^= 1 << rng.randrange(8)
        yield 'e5-tailflip#%d@%x' % (i, off), bytes(b)
    for i in range(30):
        off = rng.randrange(0, 0x70)
        b = bytearray(base)
        b[off] ^= 1 << rng.randrange(8)
        yield 'e5-hdrflip#%d@%x' % (i, off), bytes(b)


def audit_mode(mode, count, limit, verbose):
    cases_fn = e2_cases if mode == 'e2' else e5_cases
    base_blob = AUTH if mode == 'e2' else E5_BASE
    total = 0
    anomalies = []
    faults = []
    incompletes = []
    accepts = []
    s54 = []
    writes_bad = []
    oob_reads = []
    t0 = time.time()
    base_name = 'e2-baseline' if mode == 'e2' else 'e5-baseline'
    for name, blob in cases_fn():
        total += 1
        if count and total > count:
            break
        r, err, incomplete, hits, r2, reads = run_one(mode, blob, limit=limit)
        bad_hits = [h for h in hits if not allowed(mode, h[1])]
        is_base = (name == base_name)
        is_equiv = (bytes(blob) == base_blob)
        reasons = []
        if err is not None:
            reasons.append('FAULT')
            faults.append((name, err, r))
        if incomplete is not None:
            reasons.append('INCOMPLETE')
            incompletes.append((name, incomplete, r))
        if bad_hits:
            reasons.append('WRITE')
            writes_bad.append((name, bad_hits[:8], r))
        if reads:
            oob_reads.append((name, reads[:4], r, err))
        if not is_equiv:
            if r < 0xff:
                reasons.append('ACCEPT')
                accepts.append((name, r, err))
        if is_base:
            print('%s baseline: r=%#x err=%s incomplete=%s 5b54=%s writes=%d' %
                  (mode, r, err, incomplete, r2, len(hits)))
            if verbose:
                for h in hits:
                    print('   write %-7s %08x sz%d val=%08x pc=%x' %
                          (h[0], h[1], h[2], h[3], h[4]))
        elif r2 == 0:
            reasons.append('5B54_ZERO')
            s54.append((name, r, err))
        if reasons and not is_base and not is_equiv:
            anomalies.append(name)
            print('ANOM %-30s len=%d r=%#x err=%s inc=%s 5b54=%s hits=%s' %
                  (name, len(blob), r, err, incomplete, r2,
                   [(h[0], hex(h[1]), h[2], hex(h[3]), hex(h[4])) for h in bad_hits[:4]]))
        if verbose and not is_base and (bad_hits or r < 0xff or reads):
            print('  details %s r=%#x reads=%s hits=%s' % (
                name, r,
                [(hex(a), sz, hex(p)) for a, sz, p in reads[:8]],
                [(h[0], hex(h[1]), h[2], hex(h[3]), hex(h[4])) for h in hits[:10]]))
        if total % 50 == 0:
            print('... %s %d cases, %d anomalies, %.1fs' %
                  (mode, total, len(anomalies), time.time() - t0))
    dt = time.time() - t0
    print('DONE mode=%s cases=%d anomalies=%d faults=%d incomplete=%d '
          'unexpected_accepts=%d 5b54_zero=%d bad_writes=%d oob_read_cases=%d %.1fs' %
          (mode, total, len(anomalies), len(faults), len(incompletes),
           len(accepts), len(s54), len(writes_bad), len(oob_reads), dt))
    if oob_reads:
        for x in oob_reads[:20]:
            print('  OOBREAD', x[0], 'r=%#x' % x[2], 'err=%s' % x[3],
                  [(hex(a), sz, hex(p)) for a, sz, p in x[1]])
    if faults:
        for x in faults[:20]:
            print('  FAULT', x[0], x[1], hex(x[2]))
    if incompletes:
        for x in incompletes[:20]:
            print('  INC', x[0], x[1], hex(x[2]))
    if writes_bad:
        for x in writes_bad[:20]:
            print('  WRITE', x[0], hex(x[2]),
                  [(h[0], hex(h[1]), h[2], hex(h[3]), hex(h[4])) for h in x[1]])
    if accepts:
        for x in accepts[:20]:
            print('  ACCEPT', x[0], hex(x[1]), x[2])
    return total, anomalies


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--mode', choices=('all', 'e2', 'e5'), default='all')
    ap.add_argument('--count', type=int, default=0, help='limit cases per mode (0=all)')
    ap.add_argument('--limit', type=int, default=40_000_000,
                    help='instruction limit per run')
    ap.add_argument('--verbose', action='store_true')
    args = ap.parse_args()
    modes = ('e2', 'e5') if args.mode == 'all' else (args.mode,)
    for m in modes:
        audit_mode(m, args.count, args.limit, args.verbose)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
