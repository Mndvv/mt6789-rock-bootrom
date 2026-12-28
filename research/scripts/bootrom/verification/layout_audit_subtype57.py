"""Enumerate every <= 0xB00 placement of the stock 0x20c-byte keyrec in a
selector-5 subtype 5/7 package and report conflicts with the fixed verifier layout.

Layout inferred from the subtype-7 emulation trace (section 5/10 of
docs/mtk-v6-report/09-certificate-and-sla-verification-chain.md); subtype 5
uses the same offsets with 8-byte shorter node A (0x348) and node C (0x13c).

For each candidate entry offset E in [0x70, 0x6d4] with the stock keyrec at
E+0x10, the scan checks the whole stock keyrec window [S, S+0x20c) against
the bytes the verifier requires in fixed fields:
  arb   = attacker-controlled / free
  khdr  = keyrec header (type/len/exponent fixed bytes)
  kmod  = 256-byte RSA modulus (chosen by the key owner)
  sig   = PSS signature bytes (must verify under the preceding keyrec)
  hash  = main-region hash pin
  token = fixed 32-byte token compare value
It also checks whether the node version window E+0x428..+0x42c can hold a
valid version pair (ver=1, second u16 <= 0xdf).

The scan prints the single geometric fit. The candidate forces the fixed
keyrec2 slot (B+0x21c) to the stock keyrec, so sig2 must verify under the
vendor key; furthermore E=0x27c is not on the TLV walk (entry starts are
0x70, 0x59c, 0x8e4/0x8ec, 0xa20/0xa30) and overlaps the low 16 bytes of the
attacker keyrec1 modulus. No hardware-viable package follows.
"""
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
AUTH = (REPO / 'research/inputs/auth_sv5.auth').read_bytes()
STOCK = AUTH[0x1ac:0x3b8]
P = 0x6c
HDR = bytearray(0x10)
HDR[0] = 3
struct.pack_into('<I', HDR, 4, 0x100)
HDR[0xc] = 1
HDR[0xe] = 1


def layout(sub):
    if sub == 5:
        return [
            ('B_hdr', 0x70, 0x80, 'arb'),
            ('K1h', 0x80, 0x90, 'khdr'), ('K1f', 0x90, 0x18c, 'arb'), ('K1m', 0x18c, 0x28c, 'kmod'),
            ('K2h', 0x28c, 0x29c, 'khdr'), ('K2f', 0x29c, 0x398, 'arb'), ('K2m', 0x398, 0x498, 'kmod'),
            ('sig1', 0x49c, 0x59c, 'sig'),
            ('Ahdr', 0x59c, 0x5ac, 'arb'), ('K3h', 0x5ac, 0x5bc, 'khdr'), ('K3f', 0x5bc, 0x6b8, 'arb'), ('K3m', 0x6b8, 0x7b8, 'kmod'),
            ('Aext', 0x7b8, 0x7c4, 'arb'), ('hash', 0x7c4, 0x7e4, 'hash'), ('sig2', 0x7e4, 0x8e4, 'sig'),
            ('Chdr', 0x8e4, 0x8f4, 'arb'), ('token', 0x8f4, 0x914, 'token'), ('Cext', 0x914, 0x920, 'arb'), ('sig3', 0x920, 0xa20, 'sig'),
            ('tail', 0xa20, 0xb00, 'arb'),
        ]
    return [
        ('B_hdr', 0x70, 0x80, 'arb'),
        ('K1h', 0x80, 0x90, 'khdr'), ('K1f', 0x90, 0x18c, 'arb'), ('K1m', 0x18c, 0x28c, 'kmod'),
        ('K2h', 0x28c, 0x29c, 'khdr'), ('K2f', 0x29c, 0x398, 'arb'), ('K2m', 0x398, 0x498, 'kmod'),
        ('sig1', 0x49c, 0x59c, 'sig'),
        ('Ahdr', 0x59c, 0x5ac, 'arb'), ('K3h', 0x5ac, 0x5bc, 'khdr'), ('K3f', 0x5bc, 0x6b8, 'arb'), ('K3m', 0x6b8, 0x7b8, 'kmod'),
        ('Aext', 0x7b8, 0x7cc, 'arb'), ('hash', 0x7cc, 0x7ec, 'hash'), ('sig2', 0x7ec, 0x8ec, 'sig'),
        ('Chdr', 0x8ec, 0x8fc, 'arb'), ('token', 0x8fc, 0x91c, 'token'), ('Cext', 0x91c, 0x92c, 'arb'), ('sig3', 0x930, 0xa30, 'sig'),
        ('tail', 0xa30, 0xb00, 'arb'),
    ]


def kind_at(lay, pos):
    for name, a, b, k in lay:
        if a <= pos < b:
            return (k, name, pos - a)
    return None


def scan(sub):
    lay = layout(sub)
    hits = []
    for s in range(0x80, 0x6e5, 4):
        e = s - 0x10
        fail = None
        mods = {}
        for j in range(0x20c):
            pos = s + j
            val = STOCK[j]
            ka = kind_at(lay, pos)
            if ka is None:
                fail = ('none', pos)
                break
            k, n, off = ka
            if k == 'arb':
                continue
            if k == 'khdr':
                if val != HDR[off]:
                    fail = ('khdr', pos, val, HDR[off])
                    break
                continue
            if k == 'kmod':
                mods.setdefault(n, []).append((off, val))
                continue
            if k == 'token':
                if val != 0:
                    fail = ('token_nonzero', pos)
                    break
                continue
            fail = (k, pos)
            break
        if fail:
            continue
        v0 = e + 0x428
        vnote = []
        vok = False
        if v0 + 4 > 0xb00:
            vnote.append('beyond_b00')
        else:
            for ver in (1, 2):
                ok = True
                for i, req in enumerate([ver & 0xff, (ver >> 8) & 0xff, 0, 0]):
                    ka = kind_at(lay, v0 + i)
                    if ka is None:
                        ok = False
                        break
                    k, n, off = ka
                    if k == 'arb':
                        continue
                    if k == 'khdr':
                        if HDR[off] != req:
                            ok = False
                            break
                        continue
                    if k == 'kmod':
                        continue
                    ok = False
                    break
                if ok:
                    vok = True
                    vnote.append('ver%d' % ver)
                    break
        if vok:
            summ = {k: (len(v), min(o for o, _ in v), max(o for o, _ in v),
                        sum(1 for _, x in v if x == 0))
                    for k, v in mods.items()}
            hits.append((s, e, summ, vnote, v0))
    return lay, hits


def tlv_walk(sub):
    sizes = (0x52c, 0x350 if sub == 7 else 0x348, 0x144 if sub == 7 else 0x13c)
    pos = P + 4
    starts = []
    for sz in sizes:
        starts.append(pos)
        pos += sz
    return starts, pos


def main():
    print('stock keyrec sha256: %s' % __import__('hashlib').sha256(STOCK).hexdigest())
    for sub in (5, 7):
        lay, hits = scan(sub)
        starts, tail = tlv_walk(sub)
        print('==== subtype %d' % sub)
        print('  TLV entry starts:', ', '.join(hex(x) for x in starts), '(tail %#x)' % tail)
        print('  geometric candidates:', len(hits))
        for s, e, mods, vnote, v0 in hits:
            print('    S=%#x E=%#x mods=%s version=%s v0=%#x' % (s, e, mods, vnote, v0))
            print('    E on TLV walk:', e in starts,
                  '| S falls in fixed layout:',
                  [n for n, a, b, k in lay if a <= s < b])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
