"""Audit the selector-5 0x6176 block4[0x30] bit7 branch (closed 2026-12-29).

In 0x61e6 (selector-5 subtype 5/7 TLV parser), 0x6176(nodeB, block4[0x30])
takes the 0x61b0 branch when bit7 of block4[0x30] is set:
  0x61b0: 0x8044() (fuse 0x11c10060 bit17) must be 0 (this unit 0x4e -> 0)
  0x61bc: keyptr = 0x5bc2()  (ROM key slot A0 = 0x14b80)
  0x6020(nodeB+0x10, keyptr) compares the package keyrec1 against the ROM
          slot: keyrec[0]==4, keyrec[4]==0x100, exponent 0x00010001 BE,
          modulus == slot modulus; returns 1 on match.
If it matches, 0x6176 passes WITHOUT the eFuse SHA-256 pin (0x5cb8) and
WITHOUT needing the 3932-byte trailing nodeB clone (the package is the
2608-byte 3-entry subtype-7 layout, within the 0xB00 upload cap).

But 0x8768/0x8658 then verifies sig1 under the same keyrec1 at nodeB+0x10,
i.e. under ROM key A0.  The ROM slot is a public key (no private key in
mtkclient/web; gcd/small-factor clean), so sig1 cannot be produced and the
run still fails 0x700e.  Also descriptor 0x157e8 (root34 idx 0/1) wants a
slot-format keyrec [4]==0x80 while 0x6020 demands [4]==0x100, so no parser
confusion shortcut there.  Lead closed.
"""
import struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(HERE)); sys.path.insert(0, '/tmp/pydeps')
import e0_reverify as E
import e0_sigchain_audit as S
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *

ROM = (REPO / 'research/inputs/bootrom/mt6789.bootrom.bin').read_bytes()
SLOT_A0 = ROM[0x14b80:0x14b80 + 0x20c]


def rom_keyrec():
    kr = bytearray(0x20c)
    struct.pack_into('<II', kr, 0, 4, 0x100)
    kr[0xc:0x10] = bytes([0, 1, 0, 1])
    mod = bytearray(SLOT_A0[0x10c:0x20c])
    for i in range(0, 0x100, 2):
        mod[i], mod[i + 1] = mod[i + 1], mod[i]
    kr[0x10c:0x20c] = mod
    return bytes(kr)


def run(b4_30=0x80, root34=0xc2610000):
    kr = rom_keyrec()
    pkg = bytearray(S.build_split_pkg(kr, kr, kr, genuine_node=False, root34=root34))
    struct.pack_into('<I', pkg, 0x38 + 0x30, b4_30)
    uc = E.new_uc(real_ctx=True, f60=0x0a, fuse_hash=S.FUSE, force_sha=True)
    uc.mem_write(E.BLOB, bytes(pkg))
    for a in (0xee90, 0xfbc, 0x1004, 0x743e): E.stub(uc, a, 0)
    for a in (0x338, 0x3c8): E.stub(uc, a, 0, arm=True)
    uc.mem_write(0xd804, b'\x70\x47'); uc.mem_write(0xd626, b'\x70\x47')
    def h_d804(u, a, s, us): u.reg_write(UC_ARM_REG_R0, 0)
    def h_d626(u, a, s, us):
        sp = u.reg_read(UC_ARM_REG_SP); out = struct.unpack('<I', u.mem_read(sp, 4))[0]
        r1 = u.reg_read(UC_ARM_REG_R1); r2 = u.reg_read(UC_ARM_REG_R2)
        a_int = int.from_bytes(u.mem_read(r1, 0x100), 'little')
        n_int = int.from_bytes(u.mem_read(r2, 0x100), 'little')
        m = pow(a_int, 0x10001, n_int) if n_int else 0
        u.mem_write(out, m.to_bytes(0x100, 'little')); u.reg_write(UC_ARM_REG_R0, 0)
    uc.hook_add(UC_HOOK_CODE, h_d804, begin=0xd804, end=0xd804)
    uc.hook_add(UC_HOOK_CODE, h_d626, begin=0xd626, end=0xd626)
    watch = {0x61e6: '61e6', 0x6176: '6176', 0x61b0: '61b0', 0x61bc: '61bc',
             0x5bc2: '5bc2', 0x6020: '6020', 0x61d0: '61d0', 0x5cb8: '5cb8',
             0x8f2a: '8f2a', 0x8768: '8768', 0x8658: '8658', 0xb2cc: 'b2cc'}
    log = []
    def h(u, a, s, us):
        if a in watch:
            extra = ''
            if a == 0x6020:
                extra = ' r0=%#x r1=%#x' % (u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1))
            log.append(watch[a] + extra)
    uc.hook_add(UC_HOOK_CODE, h, begin=0x5b00, end=0x8800)
    r, err = E.call(uc, 0x63d4, (E.BLOB, 1), count=200_000_000)
    r2, _ = E.call(uc, 0x5b54, count=5_000_000)
    print('b4[0x30]=%#x root34=%#x -> r63d4=%#x 5b54=%#x err=%s' %
          (b4_30, root34, r & 0xffffffff, r2 & 0xffffffff, err))
    print('  trace:', '>'.join(log[:40]))
    return r & 0xffffffff, r2 & 0xffffffff


if __name__ == '__main__':
    run(0x01)
    run(0x80)
    run(0x80, root34=0xc0010000)
