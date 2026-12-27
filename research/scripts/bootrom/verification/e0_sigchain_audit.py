"""Emulate the real E0/E8 subtype-7 policy package verification chain in Unicorn.

Builds a package that matches the ROM's node layout discovered by static analysis:
  root 0x38 | block4 0x34 (SCTL/CERT, subtype 2, word=1) | subtype 7 at 0x6c
  node B (type 1, 0x52c) at 0x70: keyrec1 (fuse-pinned), keyrec2, version, sig1 (tag 0x43)
  node A (type 3, 0x350) at 0x59c: keyrec3, 0x14 data, main hash pin, sig2 (tag 0x44)
  node C (type 4, 0x144) at 0x8ec: 32-byte token, 0x14 data, sig3 (tag 0x45)

The hardware bignum engine at 0x10210000 (called from 0xa624 via 0xd804/0xd626) is stubbed
and replaced by a hook that computes pow(sig, 65537, n) in Python. Hash descriptors are
forced to the software SHA-256 at 0x15828 (e0_reverify.new_uc(force_sha=True)) because the
default 0x15944 is the hardware-hash driver (same 32-byte SHA-256).
"""
import argparse, hashlib, os, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, '/tmp/pydeps')
import e0_reverify as E
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *

AUTH = (E.REPO / 'research/inputs/auth_sv5.auth').read_bytes()
STOCK = AUTH[0x1ac:0x3b8]
FUSE = (E.REPO / 'research/inputs/rom-packages/efuse.production.img').read_bytes()[0x1c:0x3c]
SB = 0x6c


def sha256(b):
    return hashlib.sha256(b).digest()


def _der_len(b, i):
    l = b[i]
    i += 1
    if l & 0x80:
        n = l & 0x7f
        l = int.from_bytes(b[i:i + n], 'big')
        i += n
    return l, i


def gen_key(tmp, name):
    pem = Path(tmp) / (name + '.pem')
    der = Path(tmp) / (name + '.der')
    subprocess.check_call(['openssl', 'genrsa', '-out', str(pem), '2048'],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(['openssl', 'rsa', '-in', str(pem), '-traditional',
                           '-outform', 'DER', '-out', str(der)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    b = der.read_bytes()
    assert b[0] == 0x30
    _, i = _der_len(b, 1)
    ints = []
    while i < len(b) and b[i] == 0x02:
        l, i = _der_len(b, i + 1)
        ints.append(int.from_bytes(b[i:i + l], 'big'))
        i += l
    ver, n, e, d = ints[0], ints[1], ints[2], ints[3]
    assert ver == 0 and n.bit_length() == 2048 and e == 65537
    return n, d


def keyrec(n, keytype=3):
    kr = bytearray(0x20c)
    struct.pack_into('<II', kr, 0, keytype, 0x100)
    exp = bytes([1, 0, 1]) if keytype == 3 else bytes([0, 1, 0, 1])
    kr[0xc:0xc + len(exp)] = exp
    kr[0x10c:0x20c] = n.to_bytes(0x100, 'big')
    return bytes(kr)


def _mgf1(seed, length):
    out, c = b'', 0
    while len(out) < length:
        out += hashlib.sha256(seed + struct.pack('>I', c)).digest()
        c += 1
    return out[:length]


def pss_sign(msg, n, d, salt=None):
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    hlen = slen = 32
    mhash = hashlib.sha256(msg).digest()
    if salt is None:
        salt = os.urandom(slen)
    H = hashlib.sha256(b'\x00' * 8 + mhash + salt).digest()
    db = b'\x00' * (em_len - slen - hlen - 2) + b'\x01' + salt
    dbmask = _mgf1(H, em_len - hlen - 1)
    masked = bytearray(a ^ b for a, b in zip(db, dbmask))
    masked[0] &= 0xff >> (8 * em_len - em_bits)
    em = bytes(masked) + H + b'\xbc'
    s = pow(int.from_bytes(em, 'big'), d, n)
    return s.to_bytes(256, 'big')


def pss_verify(msg, sig_be, keyrec_bytes):
    n = int.from_bytes(keyrec_bytes[0x10c:0x20c], 'big')
    s = int.from_bytes(sig_be, 'big')
    em = pow(s, 65537, n).to_bytes(256, 'big')
    assert em[-1] == 0xbc
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    hlen = slen = 32
    masked = bytearray(em[:-hlen - 1])
    H = em[-hlen - 1:-1]
    dbmask = _mgf1(H, em_len - hlen - 1)
    db = bytearray(a ^ b for a, b in zip(masked, dbmask))
    db[0] &= 0xff >> (8 * em_len - em_bits)
    assert all(x == 0 for x in db[:em_len - hlen - slen - 2])
    assert db[em_len - hlen - slen - 2] == 1
    salt = bytes(db[-slen:])
    mhash = hashlib.sha256(msg).digest()
    return hashlib.sha256(b'\x00' * 8 + mhash + salt).digest() == H


def build_pkg(kr1, kr2, kr3, sig1=b'\x00' * 0x100, sig2=b'\x00' * 0x100, sig3=b'\x00' * 0x100,
              root34=0xc2610000, token=b'\x00' * 32, sign_keys=None):
    """sign_keys: None -> use given sigs; or dict with 'k1','k2','k3' = (n,d) to sign regions."""
    total = 0xa30
    tail = 0x9c4
    blob = bytearray(total)
    root = bytearray(AUTH[:0x38])
    root[0x1b] = 5
    struct.pack_into('<I', root, 0x20, total)
    struct.pack_into('<I', root, 0x24, 0x40000)
    struct.pack_into('<I', root, 0x28, SB)
    struct.pack_into('<I', root, 0x2c, tail)
    struct.pack_into('<I', root, 0x30, 0)
    struct.pack_into('<I', root, 0x34, root34)
    blob[0:0x38] = root
    b4 = bytearray(0x34)
    b4[0:4] = b'MMM\x02'
    struct.pack_into('<H', b4, 4, 0x34)
    struct.pack_into('<H', b4, 6, 4)
    b4[8:12] = b'SCTL'
    b4[12:16] = b'CERT'
    struct.pack_into('<I', b4, 0x30, 1)
    blob[0x38:0x6c] = b4
    P = SB
    struct.pack_into('<I', blob, P, 7)
    B = P + 4
    blob[B:B + 4] = struct.pack('<I', 0xe291f358)
    struct.pack_into('<H', blob, B + 8, 0x52c)
    struct.pack_into('<I', blob, B + 0xc, 0x00010000)
    blob[B + 0x10:B + 0x21c] = kr1
    blob[B + 0x21c:B + 0x428] = kr2
    struct.pack_into('<HH', blob, B + 0x428, 1, 0x1f)
    A = P + 0x530
    blob[A:A + 4] = struct.pack('<I', 0xe291f358)
    struct.pack_into('<H', blob, A + 8, 0x350)
    struct.pack_into('<I', blob, A + 0xc, 0x00030000)
    blob[A + 0x10:A + 0x21c] = kr3
    blob[A + 0x230:A + 0x250] = sha256(blob[:SB])
    C = P + 0x880
    blob[C:C + 4] = struct.pack('<I', 0xe291f358)
    struct.pack_into('<H', blob, C + 8, 0x144)
    struct.pack_into('<I', blob, C + 0xc, 0x00040000)
    blob[C + 0x10:C + 0x30] = token
    if sign_keys is not None:
        n1, d1 = sign_keys['k1']
        n2, d2 = sign_keys['k2']
        n3, d3 = sign_keys['k3']
        blob[B + 0x42c:B + 0x52c] = pss_sign(bytes(blob[B:B + 0x42c]), n1, d1)
        blob[A + 0x250:A + 0x350] = pss_sign(bytes(blob[A:A + 0x250]), n2, d2)
        blob[C + 0x44:C + 0x144] = pss_sign(bytes(blob[C:C + 0x44]), n3, d3)
    else:
        blob[B + 0x42c:B + 0x52c] = sig1
        blob[A + 0x250:A + 0x350] = sig2
        blob[C + 0x44:C + 0x144] = sig3
    return bytes(blob)


def build_split_pkg(kr1, kr2, kr3, genuine_node=True, sign_keys=None,
                    root34=0xc2610000, token=b'\x00' * 32):
    """TLV-scan vs fixed-offset split: entry 1..3 are attacker nodes at fixed offsets,
    optional entry 4 is a second type-1 node whose keyrec1 is the genuine stock block.
    61e6 picks the last type-1 entry for 6176/5cb8 (fuse hash), 8768 uses fixed P+4."""
    SB = 0x6c
    P = SB
    tail = 0x9c4 + (0x52c if genuine_node else 0)
    total = P + tail
    blob = bytearray(total)
    root = bytearray(AUTH[:0x38])
    root[0x1b] = 5
    struct.pack_into('<I', root, 0x20, total)
    struct.pack_into('<I', root, 0x24, 0x40000)
    struct.pack_into('<I', root, 0x28, SB)
    struct.pack_into('<I', root, 0x2c, tail)
    struct.pack_into('<I', root, 0x30, 0)
    struct.pack_into('<I', root, 0x34, root34)
    blob[0:0x38] = root
    b4 = bytearray(0x34)
    b4[0:4] = b'MMM\x02'
    struct.pack_into('<H', b4, 4, 0x34)
    struct.pack_into('<H', b4, 6, 4)
    b4[8:12] = b'SCTL'
    b4[12:16] = b'CERT'
    struct.pack_into('<I', b4, 0x30, 1)
    blob[0x38:0x6c] = b4
    struct.pack_into('<I', blob, P, 7)
    B = P + 4
    blob[B:B + 4] = struct.pack('<I', 0xe291f358)
    struct.pack_into('<H', blob, B + 8, 0x52c)
    struct.pack_into('<I', blob, B + 0xc, 0x00010000)
    blob[B + 0x10:B + 0x21c] = kr1
    blob[B + 0x21c:B + 0x428] = kr2
    struct.pack_into('<HH', blob, B + 0x428, 1, 0x1f)
    A = P + 0x530
    blob[A:A + 4] = struct.pack('<I', 0xe291f358)
    struct.pack_into('<H', blob, A + 8, 0x350)
    struct.pack_into('<I', blob, A + 0xc, 0x00030000)
    blob[A + 0x10:A + 0x21c] = kr3
    blob[A + 0x230:A + 0x250] = sha256(blob[:SB])
    C = P + 0x880
    blob[C:C + 4] = struct.pack('<I', 0xe291f358)
    struct.pack_into('<H', blob, C + 8, 0x144)
    struct.pack_into('<I', blob, C + 0xc, 0x00040000)
    blob[C + 0x10:C + 0x30] = token
    if sign_keys is not None:
        blob[B + 0x42c:B + 0x52c] = pss_sign(bytes(blob[B:B + 0x42c]), sign_keys['k1'][0], sign_keys['k1'][1])
        blob[A + 0x250:A + 0x350] = pss_sign(bytes(blob[A:A + 0x250]), sign_keys['k2'][0], sign_keys['k2'][1])
        blob[C + 0x44:C + 0x144] = pss_sign(bytes(blob[C:C + 0x44]), sign_keys['k3'][0], sign_keys['k3'][1])
    if genuine_node:
        G = P + 0x9c4
        blob[G:G + 4] = struct.pack('<I', 0xe291f358)
        struct.pack_into('<H', blob, G + 8, 0x52c)
        struct.pack_into('<I', blob, G + 0xc, 0x00010000)
        blob[G + 0x10:G + 0x21c] = STOCK
        blob[G + 0x21c:G + 0x428] = STOCK
        struct.pack_into('<HH', blob, G + 0x428, 1, 0x1f)
    return bytes(blob)


def run_chain(name, blob, fuse_hash=FUSE, f60=0x0a, force_sha=True, verbose=False,
              count=120_000_000, extra_mem=None):
    uc = E.new_uc(real_ctx=True, f60=f60, fuse_hash=fuse_hash, force_sha=force_sha)
    uc.mem_write(E.BLOB, blob)
    for a in (0xee90, 0xfbc, 0x1004, 0x743e):
        E.stub(uc, a, 0)
    for a in (0x338, 0x3c8):
        E.stub(uc, a, 0, arm=True)
    # Replace the hardware bignum engine calls with a Python modexp.
    uc.mem_write(0xd804, b'\x70\x47')
    uc.mem_write(0xd626, b'\x70\x47')
    eng = {'d804': 0, 'd626': 0}

    def h_d804(u, a, s, us):
        eng['d804'] += 1
        u.reg_write(UC_ARM_REG_R0, 0)

    def h_d626(u, a, s, us):
        eng['d626'] += 1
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
    if extra_mem:
        for addr, data in extra_mem.items():
            uc.mem_write(addr, data)
    watch = (0x61e6, 0x8f2a, 0x8768, 0x85a6, 0x8658, 0x5cb8, 0x5c2e, 0xa4c8,
             0xa624, 0xb2cc, 0x63b2, 0x5f20, 0x66e6, 0x8e96, 0x7424)
    log = []
    uc.hook_add(UC_HOOK_CODE,
                lambda u, a, s, us: log.append((a, u.reg_read(UC_ARM_REG_LR) - 1,
                                                u.reg_read(UC_ARM_REG_R0),
                                                u.reg_read(UC_ARM_REG_R1),
                                                u.reg_read(UC_ARM_REG_R2)))
                if a in watch else None)
    r, err = E.call(uc, 0x63d4, (E.BLOB, 1), count=count)
    pol = bytes(uc.mem_read(0x103080, 0x30))
    r2, err2 = E.call(uc, 0x5b54, count=5_000_000)
    sentinel = struct.unpack('<I', uc.mem_read(0x102cf4, 4))[0]
    print('== %s' % name)
    print('   r63d4=%#010x err=%s  5b54=%#x err2=%s  sentinel=%#x  engine d804=%d d626=%d'
          % (r & 0xffffffff, err, r2 & 0xffffffff, err2, sentinel, eng['d804'], eng['d626']))
    print('   policy[103080]:', pol.hex())
    if verbose or (r & 0xffffffff) != 0:
        seen = []
        for a, lr, r0, _r1, _r2 in log[:40]:
            seen.append('%x<-%x(r0=%x)' % (a, lr, r0 & 0xffffffff))
        print('   calls:', ' '.join(seen))
    return r & 0xffffffff, r2 & 0xffffffff, pol, uc


def main():
    ap = argparse.ArgumentParser(description='Emulate the MT6789 E0/E8 subtype-7 verification chain')
    ap.add_argument('--write-split', metavar='PATH', help='write the split type-1 package (for brom_e0_test.py) and verify it')
    ap.add_argument('--check-blob', metavar='PATH', help='verify an existing policy blob against the genuine fuse hash')
    args = ap.parse_args()
    if args.check_blob:
        blob = Path(args.check_blob).read_bytes()
        print('blob: %s sha256=%s (%d bytes)' % (args.check_blob, sha256(blob).hex(), len(blob)))
        r, r2, pol, uc = run_chain('check-blob', blob, fuse_hash=FUSE, verbose=True)
        ok = (r == 0 and r2 == 0)
        print('VERDICT:', 'BYPASS (r63d4=0, 5b54=0)' if ok else 'no bypass')
        return 0 if ok else 1

    tmp = tempfile.mkdtemp(prefix='e0sig_')
    keys = {}
    for kname in ('k1', 'k2', 'k3'):
        keys[kname] = gen_key(tmp, kname)
    krs = {k: keyrec(v[0]) for k, v in keys.items()}
    print('temp keys:', tmp)
    print('genuine fuse hash:', FUSE.hex())

    if args.write_split:
        pkg = build_split_pkg(krs['k1'], krs['k2'], krs['k3'], genuine_node=True, sign_keys=keys)
        Path(args.write_split).write_bytes(pkg)
        print('wrote %s: %d bytes sha256=%s' % (args.write_split, len(pkg), sha256(pkg).hex()))
        r, r2, pol, uc = run_chain('written split package (genuine fuse)', pkg, fuse_hash=FUSE, verbose=True)
        ok = (r == 0 and r2 == 0)
        print('VERDICT:', 'BYPASS (r63d4=0, 5b54=0)' if ok else 'no bypass')
        return 0 if ok else 1

    print('\n--- 1. layout probe: genuine keyrec1, garbage sigs, genuine fuse')
    pkg = build_pkg(STOCK, STOCK, STOCK)
    run_chain('genuine-stock-garbage', pkg, fuse_hash=FUSE, verbose=True)

    print('\n--- 2. self-consistent attacker package, fuse patched to sha256(keyrec1)')
    pkg = build_pkg(krs['k1'], krs['k2'], krs['k3'], sign_keys=keys)
    run_chain('attacker-consistent fusesha(kr1)', pkg, fuse_hash=sha256(krs['k1']), verbose=True)

    print('\n--- 3. same attacker package, genuine fuse hash')
    run_chain('attacker-consistent genuine fuse', pkg, fuse_hash=FUSE, verbose=True)

    print('\n--- 4. genuine keyrec1, attacker keyrec2/3, sig1 forged by attacker k1')
    # sig1 is valid for k1 but keyrec1 is the stock key
    forged = build_pkg(STOCK, krs['k2'], krs['k3'], sign_keys=keys)
    run_chain('stock kr1 + attacker kr2/kr3', forged, fuse_hash=FUSE, verbose=True)

    print('\n--- 5. verify Python PSS matches ROM-like verify helper')
    print('   pss_verify self-test:', pss_verify(b'hello', pss_sign(b'hello', keys['k1'][0], keys['k1'][1]), krs['k1']))

    print('\n--- 6. root[0x34] key-family sweep on attacker package (fuse patched)')
    for fam in range(8):
        r34 = 0xc0000000 | (fam << 20) | (1 << 16)
        pkg = build_pkg(krs['k1'], krs['k2'], krs['k3'], sign_keys=keys, root34=r34)
        try:
            run_chain('keyfam idx=%d root34=%#x' % (fam, r34), pkg,
                      fuse_hash=sha256(krs['k1']), count=60_000_000)
        except Exception as e:
            print('   keyfam idx=%d raised %s' % (fam, e))

    print('\n--- 7. root[0x34] hash-idx sweep on attacker package (fuse patched)')
    for hidx in range(4):
        r34 = 0xc0000000 | (6 << 20) | (hidx << 16)
        pkg = build_pkg(krs['k1'], krs['k2'], krs['k3'], sign_keys=keys, root34=r34)
        run_chain('hash idx=%d root34=%#x' % (hidx, r34), pkg,
                  fuse_hash=sha256(krs['k1']), count=60_000_000)

    print('\n--- 8. keyrec type variants (type 0x100 / 4 / 3) on attacker package')
    for kt in (4, 0x100, 5, 0):
        try:
            kr_bad = keyrec(keys['k1'][0], keytype=kt)
            pkg = build_pkg(kr_bad, krs['k2'], krs['k3'], sign_keys=keys)
            run_chain('keyrec1 type=%#x' % kt, pkg, fuse_hash=sha256(kr_bad), count=60_000_000)
        except Exception as e:
            print('   type %#x raised %s' % (kt, e))

    print('\n--- 9. TLV duplicate type-1 entry: split genuine-fuse check from sig1 target')
    pkg = build_split_pkg(krs['k1'], krs['k2'], krs['k3'], genuine_node=True, sign_keys=keys)
    run_chain('SPLIT with trailing genuine node (genuine fuse)', pkg, fuse_hash=FUSE, verbose=True)
    pkg = build_split_pkg(krs['k1'], krs['k2'], krs['k3'], genuine_node=False, sign_keys=keys)
    run_chain('control without trailing node (genuine fuse)', pkg, fuse_hash=FUSE, verbose=True)

    print('\n--- 10. token variants (nodeC+0x10 vs 0x1033e4)')
    pkg = build_pkg(krs['k1'], krs['k2'], krs['k3'], sign_keys=keys, token=b'\xaa' * 32)
    run_chain('nonzero token, 1033e4=0', pkg, fuse_hash=sha256(krs['k1']))
    pkg = build_pkg(krs['k1'], krs['k2'], krs['k3'], sign_keys=keys, token=b'\xaa' * 32)
    run_chain('nonzero token, 1033e4=aa*32', pkg, fuse_hash=sha256(krs['k1']),
              extra_mem={0x1033e4: b'\xaa' * 32})


if __name__ == '__main__':
    main()
