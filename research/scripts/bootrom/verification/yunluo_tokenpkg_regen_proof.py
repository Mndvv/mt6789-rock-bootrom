#!/usr/bin/env python3
"""Proof-of-concept generator for a fresh yunluo 0xB00 self-signed skeleton.

Purpose
-------
Demonstrate that the package class does not need a MediaTek private key or a
leaked vendor artifact. Starting from the public selector-5 subtype-7 template,
generate three fresh constrained RSA-2048 keypairs whose moduli preserve the
deliberate structural bytes:

  K1 modulus 0x18c..0x28c: bytes 0x28..0x48 are the fixed 0x1b4 TLV header and
                            the overlapping fake keyrec 0x1c4 header.
  K2 modulus 0x398..0x498: bytes 0x00..0x38 are the fixed limb-swapped ROM A0
                            modulus tail (completes fake keyrec at 0x1c4 with
                            the unchanged 0x2d0..0x398 header area).
  K3 modulus 0x6b8..0x7b8: bytes 0x28..0x38 are the fixed 0x6e0 TLV header.

Constrained-modulus method
--------------------------
For each key, choose the free high bytes and form a 2048-bit target interval
[N0, N0 + 2^L) matching the fixed byte block, where L is the number of free
low bits (1472 for K1, 1600 for K2/K3). Pick a 1024-bit prime p near sqrt(N0);
then q must lie in

    ceil(N0 / p) <= q <= floor((N0 + 2^L - 1) / p)

an interval about 2^(L-1024) wide (2^448 or 2^576). Searching odd candidates
for primality there is fast (hundreds of trials). N = p*q automatically has
the required fixed bytes; d = 65537^-1 mod lcm(p-1, q-1).

The new K1/K2/K3 are self-contained. The unchanged public ROM A0 key material
still satisfies 0x6020. Signing the three fixed nodes with the fresh private
keys yields a package that passes the local verifier and Unicorn bypass chain
when the unsigned trailing token at 0xa40 matches the live SOC_ID.

This proves construction feasibility for *a* package with the same layout.
It does not prove how the original yunluo author obtained `final`/`ver2`.
"""
import argparse
import hashlib
import math
import sys
from pathlib import Path

from Crypto.Util.number import isPrime

REPO = Path(__file__).resolve().parents[4]
VERIFY_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(VERIFY_DIR))

import e0_sigchain_audit as A  # noqa: E402
import yunluo_tokenpkg_audit as Y  # noqa: E402

E = 65537
DEFAULT_TEMPLATE = REPO / "research/inputs/yunluo-unbrick/tokpkg_sub7_final.bin"
TEMPLATE_SHA256 = "37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec"


def next_prime(start):
    x = start | 1
    while True:
        if isPrime(x) and x % E != 1:
            return x
        x += 2


def prime_near_sqrt(n0, label):
    off = int.from_bytes(hashlib.sha256(label).digest(), "big") & ((1 << 32) - 1)
    return next_prime(math.isqrt(n0) + off)


def gen_constrained_modulus(fixed_off, fixed_bytes, label):
    fixed_len = len(fixed_bytes)
    low_len = 256 - fixed_off - fixed_len
    assert low_len > 0
    high = bytearray(
        hashlib.shake_256(label + b"|high").digest(fixed_off)
    ) if fixed_off else bytearray()
    if high:
        high[0] |= 0x80
    n0 = int.from_bytes(bytes(high) + fixed_bytes + b"\x00" * low_len, "big")
    n1 = n0 + (1 << (low_len * 8))
    assert n0.bit_length() == 2048

    p = prime_near_sqrt(n0, label + b"|p")
    assert p.bit_length() == 1024
    q_lo = (n0 + p - 1) // p
    q_hi = (n1 - 1) // p
    lo = max(q_lo, 1 << 1023)
    hi = min(q_hi, (1 << 1024) - 1)
    assert lo <= hi, "empty q interval"

    seed = int.from_bytes(
        hashlib.shake_256(label + b"|q").digest(16), "big"
    )
    q0 = lo + seed % max(1, hi - lo)
    q = next_prime(q0)
    if q > hi:
        q = next_prime(lo)
    assert lo <= q <= hi and q != p

    n = p * q
    mod_bytes = n.to_bytes(256, "big")
    assert n.bit_length() == 2048
    assert mod_bytes[fixed_off:fixed_off + fixed_len] == fixed_bytes
    d = pow(E, -1, math.lcm(p - 1, q - 1))
    return n, d, mod_bytes


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE)
    ap.add_argument("--out-pkg", type=Path)
    ap.add_argument("--label", default="yunluo-regen-proof-v1")
    args = ap.parse_args()

    template = args.template.read_bytes()
    if hashlib.sha256(template).hexdigest() != TEMPLATE_SHA256:
        raise SystemExit("unexpected template sha256")
    base = args.label.encode("ascii")
    b = bytearray(template)

    # K1 modulus: keep 0x1b4 TLV header + 0x1c4 fake keyrec header (32 bytes).
    k1_fixed = bytes(b[0x1b4:0x1d4])
    n1, d1, mod1 = gen_constrained_modulus(0x28, k1_fixed, base + b"|K1")
    # K2 modulus: keep the fixed 0x38-byte limb-swapped ROM A0 tail prefix.
    k2_fixed = bytes(b[0x398:0x3d0])
    n2, d2, mod2 = gen_constrained_modulus(0, k2_fixed, base + b"|K2")
    # K3 modulus: keep the 0x6e0 TLV header (16 bytes).
    k3_fixed = bytes(b[0x6e0:0x6f0])
    n3, d3, mod3 = gen_constrained_modulus(0x28, k3_fixed, base + b"|K3")

    b[0x18c:0x28c] = mod1
    b[0x398:0x498] = mod2
    b[0x6b8:0x7b8] = mod3
    assert b[0x7cc:0x7ec] == hashlib.sha256(b[:0x6c]).digest()

    body = bytes(b)
    sig1 = A.pss_sign(body[0x70:0x49c], n1, d1,
                      salt=hashlib.sha256(base + b"|sig1").digest())
    sig2 = A.pss_sign(body[0x59c:0x59c + 0x250], n2, d2,
                      salt=hashlib.sha256(base + b"|sig2").digest())
    sig3 = A.pss_sign(body[0x8ec:0x8ec + 0x44], n3, d3,
                      salt=hashlib.sha256(base + b"|sig3").digest())
    pkg = bytearray(body)
    pkg[0x49c:0x59c] = sig1
    pkg[0x7ec:0x8ec] = sig2
    pkg[0x930:0xa30] = sig3
    pkg = bytes(pkg)

    P, _, _, _ = Y.parse_pkg(pkg)
    ck = Y.check_crypto(pkg, P)
    keys = ("sig1", "sig2", "sig3", "hash_pin", "rom_a0_type", "rom_a0_len",
            "rom_a0_exp", "rom_a0_mod", "fixed_nodeC_token_zero",
            "k1_tlv_in_mod", "k1_fake_hdr_in_mod", "k3_tlv_in_mod",
            "k2_mod_prefix_rom_tail", "k2_hdr_rom_head")
    for key in keys:
        if not ck[key]:
            raise SystemExit("check failed: " + key)

    print("template sha256", TEMPLATE_SHA256)
    print("fresh package sha256", hashlib.sha256(pkg).hexdigest())
    print("fresh keyrec1 @0x80 sha256",
          hashlib.sha256(pkg[0x80:0x28c]).hexdigest())
    print("fresh keyrec2 modulus sha256",
          hashlib.sha256(pkg[0x398:0x498]).hexdigest())
    print("fresh keyrec3 modulus sha256",
          hashlib.sha256(pkg[0x6b8:0x7b8]).hexdigest())
    print("checks", " ".join("%s=True" % k for k in keys))

    for label, token, expected in (("match", b"\xaa" * 32, b"\xaa" * 32),
                                   ("mismatch", b"\xaa" * 32, b"\xbb" * 32)):
        res = Y.emu_chain(pkg, token, expected)
        print("emu %-8s r63d4=%#x r5b54=%#x policy094=%#x sentinel=%#x"
              % (label, res["r63d4"], res["r5b54"], res["policy094"],
                 res["sentinel"]))
        if label == "match":
            assert res["r63d4"] == 0 and res["r5b54"] == 0
            assert res["policy094"] == 0x80000081
            assert res["sentinel"] == 0x66556655
        else:
            assert res["r63d4"] == 0x7011 and res["r5b54"] == 1

    if args.out_pkg:
        args.out_pkg.parent.mkdir(parents=True, exist_ok=True)
        args.out_pkg.write_bytes(pkg)
        print("wrote", args.out_pkg)
    print("VERDICT: fresh constrained keys + signatures reproduce the bypass "
          "chain with no vendor private key")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
