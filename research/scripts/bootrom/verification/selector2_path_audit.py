"""Audit the selector-2 (block4 0x250) MMM package path in Unicorn.

Builds a 904-byte selector-2 package with the stock keyrec at block4+0x44 and
traces 0x10750 -> 0x5f42 -> 0x5cb8 -> 0x8f2a -> 0x82c6. The wrapper resolves
its key descriptor to block4+0x44 (0x100a7c) and the PSS verifier rejects the
package with 0x700e because no vendor signature is available for the stock key.
The probe is deterministic; no hardware access is involved.

Run: PYTHONPATH=/tmp/pydeps python3 selector2_path_audit.py [f60] [root34]
"""
import sys
import struct
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(HERE))
sys.path.insert(0, '/tmp/pydeps')
import e0_reverify as E
import e0_sigchain_audit as S
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn.arm_const import *

ROM = E.ROM
AUTH = S.AUTH
STOCK = S.STOCK
FUSE = S.FUSE
TOKEN = ROM[0x6324:0x6334]


def build_sel2(root34=0xc0200000, flags=1, magic=b'MMM\x01', token=TOKEN):
    sb = 0x288
    tl = 0x100
    total = sb + tl
    blob = bytearray(total)
    root = bytearray(AUTH[:0x38])
    root[0x1b] = 2
    struct.pack_into('<I', root, 0x20, total)
    struct.pack_into('<I', root, 0x24, 0x40000)
    struct.pack_into('<I', root, 0x28, sb)
    struct.pack_into('<I', root, 0x2c, tl)
    struct.pack_into('<I', root, 0x30, 0)
    struct.pack_into('<I', root, 0x34, root34)
    blob[0:0x38] = root
    b4 = bytearray(0x250)
    b4[0:4] = magic
    struct.pack_into('<HH', b4, 4, 0x250, 4)
    b4[8:12] = b'SCTL'
    b4[12:16] = b'CERT'
    b4[0x30:0x40] = token
    b4[0x40] = flags
    b4[0x44:0x250] = STOCK
    blob[0x38:0x288] = b4
    blob[sb:sb + 0x20] = hashlib.sha256(bytes(blob[:sb])).digest()
    return bytes(blob)


def run(blob, f60=0x200a, count=300_000_000):
    uc = E.new_uc(real_ctx=True, f60=f60, fuse_hash=FUSE, force_sha=True)
    uc.mem_write(E.BLOB, blob)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e):
        E.stub(uc, a, 0)
    for a in (0x338, 0x3c8):
        E.stub(uc, a, 0, arm=True)
    watch = {0x63d4: '63d4', 0x10750: '10750', 0x5f42: '5f42', 0x5f20: '5f20',
             0x5cb8: '5cb8', 0x8f2a: '8f2a', 0x8204: '8204', 0x8258: '8258',
             0x859a: '859a', 0x82c6: '82c6', 0x850c: '850c', 0x125ec: 'memcmp',
             0x8542: 'set_sentinel', 0x8416: 'sigstep', 0xa69d: 'a69d',
             0xa763: 'a763', 0xa759: 'a759', 0xa4c9: 'a4c9', 0xa625: 'a625',
             0xb2cc: 'b2cc'}
    log = []

    def hk(u, a, s, us):
        if a in watch:
            log.append((watch[a], a, u.reg_read(UC_ARM_REG_LR) - 1,
                        u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1),
                        u.reg_read(UC_ARM_REG_R2)))
    uc.hook_add(UC_HOOK_CODE, hk)
    fault = [None]

    def hinv(u, access, addr, size, value, us):
        fault[0] = 'INV access=%d addr=%#x size=%d pc=%#x' % (
            access, addr, size, u.reg_read(UC_ARM_REG_PC))
        return False
    uc.hook_add(UC_HOOK_MEM_INVALID, hinv)
    r, err = E.call(uc, 0x63d4, (E.BLOB, 1), count=count)
    pol = bytes(uc.mem_read(0x103080, 0x30))
    r2, err2 = E.call(uc, 0x5b54, count=5_000_000)
    sent = struct.unpack('<I', bytes(uc.mem_read(0x102cf4, 4)))[0]
    print('r63d4=%#x err=%s 5b54=%#x err2=%s sent=%#x fault=%s' % (
        r & 0xffffffff, err, r2 & 0xffffffff, err2, sent, fault[0]))
    print('policy:', pol.hex())
    for e in log[:120]:
        print('  %-11s @%x lr=%x r0=%x r1=%x r2=%x' % e)
    return uc, r & 0xffffffff, r2 & 0xffffffff


def main():
    f60 = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x200a
    root34 = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0xc0200000
    blob = build_sel2(root34=root34)
    print('f60=%#x root34=%#x len=%d sha=%s' % (
        f60, root34, len(blob), hashlib.sha256(blob).hexdigest()))
    _, r, sla = run(blob, f60=f60)
    ok = (r == 0x700e and sla == 1)
    print('RESULT: %s (selector-2 stock-key PSS rejected; SLA enforced)' % (
        'CLOSED' if ok else 'UNEXPECTED'))
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
