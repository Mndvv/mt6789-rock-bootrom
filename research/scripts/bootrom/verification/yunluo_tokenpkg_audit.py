#!/usr/bin/env python3
"""Audit the yunluo-unbrick selector-5 subtype-7 0xB00 token package.

Source lead: https://github.com/meowchik69/yunluo-unbrick (commit f61bb9f).
The two 0xB00 packages are copied byte-for-byte into
research/inputs/yunluo-unbrick/.  This script checks, locally and offline:

  1. package size / header / TLV walk (last type-4 entry at 0xa30, token at
     0xa40) and the fixed subtype-7 verifier layout;
  2. all three PSS-SHA256 signatures with the fixed keyrecs at 0x80 / 0x28c /
     0x5ac and the main-hash pin at 0x7cc;
  3. that the last type-1 TLV node at 0x1b4 carries the ROM slot A0 public key
     at 0x1c4 in the 0x6020 comparison format (block4[0x30] bit7 branch, no
     fuse-hash pin);
  4. Unicorn emulation through 0x63d4 with f60=0x4e, EFUSE 0x11c10130=0x8440,
     0x11c10810=1 (the owner's eFuse values): matching trailing token ->
     r63d4=0, 5b54=0, policy retained; wrong token -> 0x7011, 5b54=1, policy
     wiped.  Trace shows 61e6 -> 6176 -> 61b0 -> 61bc -> 5bc2 -> 6020 and
     63b2(r0=BLOB+0xa40), with no 5cb8 call.

Run:
  python research/scripts/bootrom/verification/yunluo_tokenpkg_audit.py
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(HERE))
sys.path.insert(0, '/tmp/pydeps')

import e0_reverify as E
import e0_sigchain_audit as A
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP,
)

HASHES = {
    'tokpkg_sub7_final.bin':
        '37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec',
    'tokpkg_sub7_ver2.bin':
        'a7ac155ed70b9ffcca30b67463460b01e62cd608b685273dd3e3f1d05fbee19b',
}
BLOB = E.BLOB
ROM = (REPO / 'research/inputs/bootrom/mt6789.bootrom.bin').read_bytes()
SLOT_A0 = ROM[0x14b80:0x14b80 + 0x20c]


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def parse_pkg(b):
    if len(b) != 0xB00:
        raise AssertionError('size %#x != 0xb00' % len(b))
    file_len = struct.unpack_from('<I', b, 0x20)[0]
    sig_len = struct.unpack_from('<I', b, 0x2c)[0]
    P = file_len - sig_len
    if P != 0x6c:
        raise AssertionError('P=%#x != 0x6c' % P)
    if b[P] != 7:
        raise AssertionError('subtype %d != 7' % b[P])
    if b[0x1b] != 5:
        raise AssertionError('root selector %d != 5' % b[0x1b])
    if struct.unpack_from('<I', b, 0x34)[0] != 0xc2610000:
        raise AssertionError('unexpected attr')
    b4_30 = struct.unpack_from('<I', b, 0x38 + 0x30)[0]
    off = P + 4
    entries = []
    while off + 0x10 <= file_len and len(entries) < 4:
        magic = struct.unpack_from('<I', b, off)[0]
        if magic != 0xe291f358:
            raise AssertionError('bad TLV magic at %#x: %#x' % (off, magic))
        size = struct.unpack_from('<H', b, off + 8)[0]
        typ = (struct.unpack_from('<I', b, off + 0xc)[0] >> 16) & 0xf
        entries.append((off, size, typ))
        if size == 0:
            raise AssertionError('zero TLV size')
        off += size
    types = [t for _, _, t in entries]
    if types != [1, 1, 3, 4]:
        raise AssertionError('TLV types %r != [1,1,3,4]' % types)
    token_off = entries[-1][0] + 0x10
    if token_off != 0xa40:
        raise AssertionError('token offset %#x != 0xa40' % token_off)
    return P, b4_30, entries, token_off


def check_crypto(b, P, slot_a0=None):
    B = P + 4
    Aoff = P + 0x530
    C = P + 0x880
    kr1 = b[B + 0x10:B + 0x10 + 0x20c]
    kr2 = b[B + 0x21c:B + 0x21c + 0x20c]
    kr3 = b[Aoff + 0x10:Aoff + 0x10 + 0x20c]
    slot_a0 = SLOT_A0 if slot_a0 is None else slot_a0
    if len(slot_a0) != 0x20c:
        raise ValueError('ROM key slot must be 0x20c bytes')
    checks = {}
    checks['hash_pin'] = (
        b[Aoff + 0x230:Aoff + 0x250] == hashlib.sha256(b[:P]).digest())
    checks['sig1'] = A.pss_verify(b[B:B + 0x42c], b[B + 0x42c:B + 0x52c], kr1)
    checks['sig2'] = A.pss_verify(b[Aoff:Aoff + 0x250],
                                  b[Aoff + 0x250:Aoff + 0x350], kr2)
    checks['sig3'] = A.pss_verify(b[C:C + 0x44], b[C + 0x44:C + 0x144], kr3)

    # 0x6020(pkg_keyrec, ROM_slot_A0): type*2, field4*2, exponent 00010001,
    # and the 0x100-byte modulus byte-swapped per 16-bit limb.
    rom_kr = b[0x1c4:0x1c4 + 0x20c]
    pkg_type, pkg_len = struct.unpack_from('<II', rom_kr, 0)
    slot_type, slot_len = struct.unpack_from('<II', slot_a0, 0)
    checks['rom_a0_type'] = (pkg_type == slot_type * 2 == 4)
    checks['rom_a0_len'] = (pkg_len == slot_len * 2 == 0x100)
    checks['rom_a0_exp'] = (rom_kr[0xc:0x10] == bytes([0, 1, 0, 1]))
    mod = rom_kr[0x10c:0x20c]
    slot_mod = slot_a0[0x10c:0x20c]
    checks['rom_a0_mod'] = all(
        mod[i] == slot_mod[i + 1] and mod[i + 1] == slot_mod[i]
        for i in range(0, 0x100, 2))
    checks['fixed_nodeC_token_zero'] = (
        b[C + 0x10:C + 0x30] == b'\x00' * 32)
    # Provenance footprint: TLV headers are embedded in K1/K3 RSA moduli and
    # the overlapping fake keyrec at 0x1c4 is completed by K1 modulus header
    # bytes plus K2 header/modulus bytes carrying the public ROM A0 modulus.
    def tlv_ok(off, size, typ):
        return (b[off:off + 4] == bytes.fromhex('58f391e2') and
                struct.unpack_from('<H', b, off + 8)[0] == size and
                ((struct.unpack_from('<I', b, off + 0xc)[0] >> 16) & 0xf) == typ)
    checks['k1_tlv_in_mod'] = tlv_ok(0x1b4, 0x52c, 1)
    checks['k1_fake_hdr_in_mod'] = (
        b[0x1c4:0x1cc] == struct.pack('<II', 4, 0x100) and
        b[0x1d0:0x1d4] == bytes([0, 1, 0, 1]))
    checks['k3_tlv_in_mod'] = tlv_ok(0x6e0, 0x350, 3)
    sw = b''.join(bytes([slot_mod[i + 1], slot_mod[i]])
                  for i in range(0, 0x100, 2))
    checks['k2_mod_prefix_rom_tail'] = b[0x398:0x3d0] == sw[-0x38:]
    checks['k2_hdr_rom_head'] = b[0x2d0:0x398] == sw[:0xc8]
    checks['main_hash_pin'] = b[Aoff + 0x230:Aoff + 0x250].hex()
    checks['keyrec1_sha'] = sha256_hex(kr1)
    return checks


def emu_chain(b, token, expected):
    pkg = bytearray(b)
    pkg[0xa40:0xa60] = token
    uc = E.new_uc(real_ctx=True, f60=0x4e, fuse_hash=A.FUSE, force_sha=True)
    # Owner's live eFuse values (05 result 8 / yunluo LIVE_RUN).
    uc.mem_write(0x11c10120, struct.pack('<I', 0x1000))
    uc.mem_write(0x11c10130, struct.pack('<I', 0x8440))
    uc.mem_write(0x11c10810, struct.pack('<I', 1))
    uc.mem_write(0x1033e4, expected)
    uc.mem_write(BLOB, bytes(pkg))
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
        ai = int.from_bytes(u.mem_read(r1, 0x100), 'little')
        ni = int.from_bytes(u.mem_read(r2, 0x100), 'little')
        m = pow(ai, 0x10001, ni) if ni else 0
        u.mem_write(out, m.to_bytes(0x100, 'little'))
        u.reg_write(UC_ARM_REG_R0, 0)

    uc.hook_add(UC_HOOK_CODE, h_d804, begin=0xd804, end=0xd804)
    uc.hook_add(UC_HOOK_CODE, h_d626, begin=0xd626, end=0xd626)

    watch = {
        0x61e6: '61e6', 0x6176: '6176', 0x61b0: '61b0', 0x61bc: '61bc',
        0x5bc2: '5bc2', 0x6020: '6020', 0x61d0: '61d0', 0x5cb8: '5cb8',
        0x8f2a: '8f2a', 0x8768: '8768', 0x8658: '8658', 0x63b2: '63b2',
    }
    trace = []

    def h(u, a, s, us):
        if a in watch:
            trace.append((watch[a], u.reg_read(UC_ARM_REG_R0),
                          u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2)))

    uc.hook_add(UC_HOOK_CODE, h, begin=0x5b00, end=0x8800)
    r, err = E.call(uc, 0x63d4, (BLOB, 1), count=200_000_000)
    pol = bytes(uc.mem_read(0x103080, 0x30))
    r2, err2 = E.call(uc, 0x5b54, count=5_000_000)
    sentinel = struct.unpack('<I', uc.mem_read(0x102cf4, 4))[0]
    return {
        'r63d4': r & 0xffffffff, 'err': err,
        'r5b54': r2 & 0xffffffff, 'err2': err2,
        'sentinel': sentinel, 'policy': pol,
        'policy094': struct.unpack_from('<I', pol, 0x14)[0],
        'trace': trace,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--pkg-dir', type=Path,
                    default=REPO / 'research/inputs/yunluo-unbrick')
    args = ap.parse_args()
    for name, want in HASHES.items():
        path = args.pkg_dir / name
        b = path.read_bytes()
        got = sha256_hex(b)
        if got != want:
            raise SystemExit('%s sha256 %s != %s' % (name, got, want))
        print('==', name, 'len', len(b), 'sha256', got)
        P, b4_30, entries, token_off = parse_pkg(b)
        print('   subtype=P[%#x]=%d block4[0x30]=%#x' % (P, b[P], b4_30))
        print('   TLV:', ' '.join('%#x(type%d,size%#x)' % (off, typ, size)
                                  for off, size, typ in entries))
        print('   token_off=%#x fixed_nodeC_token@0x8fc=%s'
              % (token_off, b[0x8fc:0x91c].hex()))
        ck = check_crypto(b, P)
        for k in ('sig1', 'sig2', 'sig3', 'hash_pin', 'rom_a0_type',
                  'rom_a0_len', 'rom_a0_exp', 'rom_a0_mod',
                  'fixed_nodeC_token_zero', 'k1_tlv_in_mod',
                  'k1_fake_hdr_in_mod', 'k3_tlv_in_mod',
                  'k2_mod_prefix_rom_tail', 'k2_hdr_rom_head'):
            print('   %-24s %s' % (k, ck[k]))
            if not ck[k]:
                raise SystemExit('crypto check failed: ' + k)
        print('   keyrec1 @0x80 sha256', ck['keyrec1_sha'])
        print('   main hash pin', ck['main_hash_pin'])
        print('   version pair', struct.unpack_from('<HH', b, 0x5dc))
        if name == 'tokpkg_sub7_final.bin':
            for label, tok, exp in (
                    ('match', b'\xaa' * 32, b'\xaa' * 32),
                    ('mismatch', b'\xaa' * 32, b'\xbb' * 32)):
                res = emu_chain(b, tok, exp)
                print('   EMU %-8s r63d4=%#x r5b54=%#x sentinel=%#x '
                      'policy094=%#x err=%s/%s'
                      % (label, res['r63d4'], res['r5b54'], res['sentinel'],
                         res['policy094'], res['err'], res['err2']))
                names = [t[0] for t in res['trace']]
                print('       trace:', '->'.join(names))
                if label == 'match':
                    if res['r63d4'] != 0 or res['r5b54'] != 0:
                        raise SystemExit('match token did not bypass')
                    if not (res['policy094'] & 1) or res['sentinel'] != 0x66556655:
                        raise SystemExit('match policy/sentinel mismatch')
                    if '5cb8' in names:
                        raise SystemExit('unexpected 5cb8 fuse-pin call')
                    if not any(t[0] == '6020' and t[1] == BLOB + 0x1c4
                               and t[2] == 0x14b80 for t in res['trace']):
                        raise SystemExit('6020 keyrec/ROM A0 trace mismatch')
                    if not any(t[0] == '63b2' and t[1] == BLOB + 0xa40
                               for t in res['trace']):
                        raise SystemExit('63b2 token pointer trace mismatch')
                else:
                    if res['r63d4'] != 0x7011 or res['r5b54'] != 1:
                        raise SystemExit('mismatch token did not fail 0x7011')
                    if res['policy'] != b'\x00' * 0x30:
                        raise SystemExit('mismatch token did not wipe policy')
                for t in res['trace']:
                    if t[0] in ('5bc2', '6020', '5cb8', '63b2'):
                        print('       %-4s r0=%#x r1=%#x r2=%#x' % t)
    print('\nVERDICT: yunluo selector-5 subtype-7 package passes the local '
          'signature/ROM-slot/eFuse checks and bypasses 0x63d4 only when the '
          'uncovered trailing token at 0xa40 equals 0x1033e4 (0xE7 SOC_ID).')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
