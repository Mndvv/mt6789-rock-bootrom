"""Audit the reachable 0xE0/0xE8 (selector-5 / selector-2) package variants in Unicorn.

Reuses the faithful harness in e0_reverify.py (ARM stubs at 0x338/0x3c8, faked TPM
engine so 0x63d4 runs to completion and reproduces the hardware 0x700e result).
Each variant mutates the forged 2608-byte policy fixture and reports:
  - final status from 0x63d4 (0x700e = rejected, <0xff would mean accepted)
  - policy state block 0x103080..0x1030af and whether it was wiped
  - 0x5b54 (SLA-required gate) after the attempt
  - trace of the parser / verifier entry points reached
"""
import struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, '/tmp/pydeps')
import e0_reverify as E
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3

FIX = HERE / 'legacy/fixtures/policy.bin'
HASH = (E.REPO / 'research/inputs/rom-packages/efuse.production.img').read_bytes()[0x1c:0x3c]

WATCH = {
    0x63d4: '63d4',
    0x61e6: '61e6',
    0x5f42: '5f42',
    0x8f2a: '8f2a',
    0x82c6: '82c6',
    0x8768: '8768',
    0x8658: '8658',
    0x85a6: '85a6',
    0xb2cc: 'b2cc',
    0x63b2: '63b2',
    0x5f20: '5f20',
}


def run_blob(name, blob, trace_crypto=False, quiet=False):
    uc = E.new_uc(real_ctx=True, fuse_hash=HASH)
    uc.mem_write(E.BLOB, bytes(blob))
    for a in (0xee90, 0xfbc, 0x1004, 0x743e):
        E.stub(uc, a, 0)
    for a in (0x338, 0x3c8):
        E.stub(uc, a, 0, arm=True)
    uc.hook_add(UC_HOOK_CODE, E.engine_ok, begin=0xc168, end=0xc168)
    seen = []
    crypto = []

    def on_code(u, a, s, us):
        if a in WATCH:
            seen.append(WATCH[a])
        if trace_crypto and a in (0x9328, 0x93f6, 0xa4c8, 0xa590, 0xa624,
                                  0xa69c, 0xa762, 0xb138, 0xb1e8):
            crypto.append((hex(a), hex(u.reg_read(UC_ARM_REG_R0)),
                           hex(u.reg_read(UC_ARM_REG_R1))))

    uc.hook_add(UC_HOOK_CODE, on_code)
    r, err = E.call(uc, 0x63d4, (E.BLOB, 1), count=300_000_000)
    st = bytes(uc.mem_read(0x103080, 0x30))
    r2, err2 = E.call(uc, 0x5b54, count=5_000_000)
    r3, err3 = E.call(uc, 0x63b2 if False else 0x5b54, count=1_000_000)
    res = {
        'name': name,
        'r63d4': r & 0xffffffff,
        'err': err,
        'state': st,
        'wiped': st == b'\x00' * 0x30,
        'sla': r2 & 0xffffffff,
        'seen': seen,
        'crypto': crypto,
    }
    if not quiet:
        print('%-34s r=%#010x wiped=%-5s 5b54=%#x calls=%s' % (
            name, res['r63d4'], res['wiped'], res['sla'], '>'.join(dict.fromkeys(seen))))
        if trace_crypto:
            print('    crypto:', crypto)
    return res


def policy():
    return bytearray(FIX.read_bytes())


def set_word(b, off, val):
    struct.pack_into('<I', b, off, val)


def with_root34(root34):
    b = policy()
    set_word(b, 0x34, root34)
    return b


def sub5_package():
    """Rebuild the tail with subtype 5 node sizes (0x348 / 0x13c) at the same tail base."""
    src = policy()
    P = 0x6c
    b = bytearray(P) + bytearray(src[P:])
    # tail[0..4] subtype = 5
    set_word(b, P, 5)
    # node A (type 3): at P+4, data starts P+16, size u16 at block+8
    # node B (type 1): at P+0x354, size 0x52c
    # node C (type 4): at P+0x880, size 0x144 -> sub5 wants 0x13c; shrink 8 bytes and tail len
    # Keep node B/C offsets identical but adjust declared sizes and total tail length.
    a_blk = P + 4
    b_blk = P + 0x354
    c_blk = P + 0x880
    struct.pack_into('<H', b, a_blk + 8, 0x348)
    struct.pack_into('<H', b, b_blk + 8, 0x52c)
    struct.pack_into('<H', b, c_blk + 8, 0x13c)
    new_tail_len = 0x9bc
    total = P + new_tail_len
    b = b[:total]
    set_word(b, 0x20, total)
    set_word(b, 0x2c, new_tail_len)
    return b


def selector2_package():
    """Selector 2 with a non-subtype-2 block 4 of size 0x250 and tail relocated."""
    src = policy()
    P_old = 0x6c
    tail = bytes(src[P_old:])
    P = 0x288  # block4 (0x38 + 0x250) chain end
    b = bytearray(P) + bytearray(tail)
    # copy header
    b[0:0x38] = src[0:0x38]
    set_word(b, 0x1b - 0x1b + 0x18, 0x00050c02)  # selector byte at 0x1b -> 2
    b[0x1b] = 2
    set_word(b, 0x20, P + len(tail))
    set_word(b, 0x28, P)
    set_word(b, 0x2c, len(tail))
    # block4 header at 0x38: subtype != 2, size 0x250
    b[0x38:0x40] = bytes([0x4d, 0x4d, 0x4d, 0x00]) + struct.pack('<HH', 0x250, 4)
    return b


def main():
    print('fuse hash', HASH.hex())
    variants = [('baseline policy.bin', policy(), False)]

    for idx in range(8):
        variants.append(('key idx %d (0xc.. root[0x34])' % idx,
                         with_root34(0xc0000000 | (idx << 20) | (2 << 16) | 0x02000000), False))

    for idx in range(8):
        variants.append(('key idx %d, pss off' % idx,
                         with_root34(0xc0000000 | (idx << 20) | (2 << 16)), False))

    for h in range(4):
        variants.append(('hash idx %d' % h,
                         with_root34(0xc0000000 | (6 << 20) | (h << 16) | 0x02000000), False))

    variants.append(('subtype 5 tail', sub5_package(), False))

    # selector byte sweep with original block4 subtype 2
    for sel in (0, 1, 2, 3, 4, 5, 6, 7):
        b = policy()
        b[0x1b] = sel
        variants.append(('root[0x1b]=%d (block4 sub2)' % sel, b, False))

    variants.append(('selector 2 non-sub2', selector2_package(), False))

    results = []
    for name, blob, tc in variants:
        results.append(run_blob(name, blob, trace_crypto=tc))

    # crypto trace on a couple of key descriptor families
    for idx in (0, 2, 6):
        b = with_root34(0xc0000000 | (idx << 20) | (2 << 16) | 0x02000000)
        run_blob('crypto trace key idx %d' % idx, b, trace_crypto=True)

    bad = [r for r in results if r['r63d4'] < 0xff or (not r['wiped'] and r['sla'] == 0)]
    print('\nvariants=%d  accepted_or_nonwiped=%d' % (len(results), len(bad)))
    for r in bad:
        print('  ANOMALY', r['name'], hex(r['r63d4']), r['state'].hex())
    return 0 if not bad else 1


if __name__ == '__main__':
    sys.exit(main())
