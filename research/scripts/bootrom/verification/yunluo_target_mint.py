#!/usr/bin/env python3
"""Pull read-only target data and mint a target-specific yunluo 0xB00 package.

Two input paths:

  offline: supply target 0xE7 SOC_ID via `--soc-id-hex` or `--soc-id-file`
           (raw 32 bytes or 64 hex chars).
  live:    `--live` opens one BROM session and sends only read-only commands:
           0xFD GET_HW_CODE, 0xD8 target_config, 0xD1 eFuse reads, and 0xE7
           SOC_ID.  It never sends 0xE0/0xE2/0xE3/0xD4/0xD7/0xD5 and never
           writes flash/eFuse/SRAM.  Replug the phone before using the minted
           package elsewhere; 0xE0 is deliberately not sent by this script.

What gets minted
----------------
A fresh 0xB00 selector-5 subtype-7 package for the target:

  * target BootROM slot A0 is copied into the overlapping fake keyrec at
    0x1c4 (limb-swapped modulus fill at 0x2d0..0x398 plus K2 modulus prefix
    0x398..0x3d0), preserving the `0x6020` comparison;
  * K1/K2/K3 are freshly generated constrained RSA-2048 keys embedding the
    required TLV/fake-keyrec headers and target ROM-slot bytes;
  * sig1/sig2/sig3 are PSS-SHA256 signed over the fixed nodes;
  * the unsigned trailing 32-byte token at 0xa40 is set to the target SOC_ID.

Target BootROM gates
--------------------
The supplied BootROM image must contain the static selector-5 subtype-7
signatures (MMM, subtype-7 parser/verifier, block4 bit7 ROM-keyrec branch,
0x707b fuse gate).  Only the known MT6789 image gets the MT6789 Unicorn
emulator proof.  Other static candidates require `--allow-static-only-target`
and are unverified beyond the offline crypto/ROM-slot checks.  Unsupported
BootROMs are refused.

Usage:
  python research/scripts/bootrom/verification/yunluo_target_mint.py \
    --soc-id-hex <64 hex chars> --out-pkg target.bin --label my-target-v1

  python research/scripts/bootrom/verification/yunluo_target_mint.py \
    --live --wait 120 --out-pkg target.bin --out-cert target.cert \
    --capture-out target_capture.json

  # offline verification/reproducibility self-test (synthetic SOC_ID)
  python research/scripts/bootrom/verification/yunluo_target_mint.py \
    --soc-id-hex 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff \
    --label mint-selftest-v1 --out-pkg /tmp/minted.bin
"""
import argparse
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO))

import selector5_bootrom_matrix as M  # noqa: E402
import yunluo_tokenpkg_audit as Y  # noqa: E402
import yunluo_tokenpkg_regen_proof as R  # noqa: E402
import e0_sigchain_audit as A  # noqa: E402

PUBLIC_MT6789 = REPO / "research/inputs/bootrom/mt6789.bootrom.bin"
MT6789_SHA256 = "fa847757f9da27baf13567f49419a321bc1ac3280f91833c5cf82c6c8f27b687"
TOKEN_OFF = 0xA40
TOKEN_LEN = 0x20
KEYREC_LEN = 0x20C

PROFILES = {
    "final": {
        "template": REPO / "research/inputs/yunluo-unbrick/tokpkg_sub7_final.bin",
        "sha256": Y.HASHES["tokpkg_sub7_final.bin"],
        "version": (1, 0x1F),
        "efuse_10810": (1,),
    },
    "ver2": {
        "template": REPO / "research/inputs/yunluo-unbrick/tokpkg_sub7_ver2.bin",
        "sha256": Y.HASHES["tokpkg_sub7_ver2.bin"],
        "version": (2, 0xDF),
        "efuse_10810": (0xFFFFFFFF,),
    },
}

EFUSE_ADDRS = (
    ("EFUSE_60", "0x11c10060"),
    ("EFUSE_120", "0x11c10120"),
    ("EFUSE_130", "0x11c10130"),
    ("EFUSE_10810", "0x11c10810"),
)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def xor16_le(data):
    """XOR of little-endian 16-bit words (BROM/SPFT E0 checksum)."""
    x = 0
    even = len(data) & ~1
    for i in range(0, even, 2):
        x ^= struct.unpack_from("<H", data, i)[0]
    if len(data) & 1:
        x ^= data[-1]
    return x & 0xFFFF


def parse_u32(text):
    return int(str(text), 0)


def parse_soc_id(args):
    if args.soc_id_hex:
        text = args.soc_id_hex.strip().replace(":", "").replace(" ", "")
        try:
            socid = bytes.fromhex(text)
        except ValueError as exc:
            raise ValueError("bad --soc-id-hex: %s" % exc)
    elif args.soc_id_file:
        raw = Path(args.soc_id_file).read_bytes()
        if len(raw) == 32:
            socid = raw
        else:
            text = raw.decode("ascii", "strict").strip()
            text = text.replace(":", "").replace(" ", "")
            socid = bytes.fromhex(text)
    else:
        raise ValueError("supply --live, --soc-id-hex, or --soc-id-file")
    if len(socid) != 32:
        raise ValueError("SOC_ID length %d != 32 bytes" % len(socid))
    return socid


def offline_efuses(args):
    out = {}
    for name, attr in (
        ("EFUSE_60", "efuse_60"),
        ("EFUSE_120", "efuse_120"),
        ("EFUSE_130", "efuse_130"),
        ("EFUSE_10810", "efuse_10810"),
    ):
        val = getattr(args, attr)
        if val is not None:
            out[name] = parse_u32(val)
    return out


def check_efuse_preconditions(rf):
    """Same preconditions as brom_yunluo_test.py's live run path."""
    errors = []
    v60 = rf.get("EFUSE_60")
    if v60 is not None:
        if v60 & (1 << 17):
            errors.append("EFUSE_60 bit17 != 0")
        if v60 & (1 << 15):
            errors.append("EFUSE_60 bit15 != 0")
    v130 = rf.get("EFUSE_130")
    if v130 is not None:
        if v130 & 3:
            errors.append("EFUSE_130 low2 != 0 (slot A0 precondition)")
        if v130 & (1 << 4):
            errors.append("EFUSE_130 bit4 != 0")
    return errors


def pull_live(args):
    """Read-only BROM pull: 0xFD, 0xD8, 0xD1 x4, 0xE7. No 0xE0 or writes."""
    import brom_yunluo_test as BY

    link, brom = BY.connect(args)
    try:
        hw = brom.hwcode()
        if hw is None or hw[1] > 0xFF:
            raise RuntimeError("hwcode read failed")
        hwcode, hwst = hw
        if hwcode != 0x1208 and not args.allow_other_hwcode:
            raise RuntimeError(
                "unexpected hwcode 0x%04x (expected MT6789 0x1208); "
                "refusing by default (use --allow-other-hwcode only if you "
                "supplied that target's BootROM and accept static-only risk)" % hwcode)
        tc, d8st = BY.read_d8(brom)
        rf = {}
        for name, text_addr in EFUSE_ADDRS:
            addr = int(text_addr, 16)
            try:
                rf[name] = BY.read32(brom, addr)
                print("  %s @%#010x = %#010x"
                      % (name, addr, rf[name]))
            except Exception as exc:
                rf[name] = None
                print("  %s @%#010x = READFAIL (%s)"
                      % (name, addr, exc))
        socid, e7st = BY.read_e7(brom)
        print("0xE7 SOC_ID: len=32 status=0x%04x sha256=%s"
              % (e7st, sha256_hex(socid)))
        return {
            "hwcode": hwcode,
            "hw_status": hwst,
            "target_config": tc,
            "d8_status": d8st,
            "efuses": rf,
            "socid": socid,
            "e7_status": e7st,
        }
    finally:
        try:
            link.close()
        except Exception:
            pass


def choose_profile(requested, efuses):
    v = efuses.get("EFUSE_10810")
    if requested == "auto":
        if v is None:
            print("profile: auto -> final (no EFUSE_10810 value supplied)")
            return "final"
        if v == 1:
            print("profile: auto -> final (EFUSE_10810=1)")
            return "final"
        if v == 0xFFFFFFFF:
            print("profile: auto -> ver2 (EFUSE_10810=0xffffffff)")
            return "ver2"
        raise RuntimeError(
            "EFUSE_10810=%#x is neither 1 (final) nor 0xffffffff (ver2); "
            "pass --profile explicitly only if you have target evidence" % v)
    expected = None
    if v == 1:
        expected = "final"
    elif v == 0xFFFFFFFF:
        expected = "ver2"
    if expected and expected != requested:
        print("WARNING: --profile %s disagrees with EFUSE_10810=%#x (%s)"
              % (requested, v, expected))
    return requested


def load_target_bootrom(path, allow_static_only):
    path = Path(path)
    blob = path.read_bytes()
    digest = sha256_hex(blob)
    features = M.scan_bootrom(blob)
    print("bootrom: %s (%d bytes) sha256=%s"
          % (path, len(blob), digest))
    print("  features: MMM=%s sel5_sub5=%s sel5_sub7=%s verifier_sub7=%s "
          "bit7_keyrec=%s gate_707b=%s sentinel=%s"
          % (features["mmm_magic"],
             features["sel5_parser_sub5"], features["sel5_parser_sub7"],
             features["sel5_verifier_sub7"],
             features["block4_bit7_rom_keyrec"],
             features["fuse_gate_707b"], features["sentinel_both"]))
    if not features["candidate_selector5_sub7"] or not features["fuse_gate_707b"]:
        raise RuntimeError(
            "target BootROM lacks the selector-5 subtype-7 + block4 bit7 "
            "ROM-keyrec layout required by the yunluo 0xB00 package")
    base = features["key_table_base"]
    if base is None:
        raise RuntimeError("no 0x20c-stride ROM key table found in BootROM")
    slot = blob[base:base + KEYREC_LEN]
    if len(slot) != KEYREC_LEN:
        raise RuntimeError("truncated ROM key slot at %#x" % base)
    typ, ln = struct.unpack_from("<II", slot, 0)
    if typ != 2 or ln != 0x80:
        raise RuntimeError("unexpected ROM slot header type=%#x len=%#x"
                           % (typ, ln))
    if slot[0xC:0x10] != bytes([1, 0, 1, 0]):
        raise RuntimeError("unexpected ROM slot exponent bytes %s"
                           % slot[0xC:0x10].hex())
    if not features["sentinel_both"]:
        print("  WARNING: 0x66556655/0x55665566 sentinels absent in this "
              "BootROM; path is not emulator/live-verified")
    verified = (digest == MT6789_SHA256)
    if not verified and not allow_static_only:
        raise RuntimeError(
            "target BootROM is not the known MT6789 image; static candidate "
            "only. Rerun with --allow-static-only-target to mint without the "
            "MT6789 Unicorn proof")
    print("  slot A0 @%#x: type=%d len=%#x modulus_sha256=%s"
          % (base, typ, ln, sha256_hex(slot[0x10C:0x20C])))
    print("  verification: %s"
          % ("MT6789 Unicorn-capable image" if verified
             else "STATIC-ONLY candidate; MT6789 emulator skipped"))
    return {
        "path": str(path),
        "blob": blob,
        "sha256": digest,
        "features": features,
        "slot_offset": base,
        "slot": slot,
        "verified_mt6789": verified,
    }


def mint_package(template, slot, socid, label):
    if len(template) != 0xB00:
        raise ValueError("template size %#x != 0xb00" % len(template))
    if len(slot) != KEYREC_LEN:
        raise ValueError("slot size %#x != 0x20c" % len(slot))
    slot_type, slot_len = struct.unpack_from("<II", slot, 0)
    if slot_type != 2 or slot_len != 0x80:
        raise ValueError("unexpected slot type/len")
    sw = b"".join(bytes([slot[0x10C + i + 1], slot[0x10C + i]])
                  for i in range(0, 0x100, 2))

    b = bytearray(template)
    # Structural checks copied from the signed template layout.
    if b[0x1B4:0x1B8] != bytes.fromhex("58f391e2"):
        raise ValueError("missing 0x1b4 type-1 TLV magic")
    if struct.unpack_from("<H", b, 0x1BC)[0] != 0x52C:
        raise ValueError("unexpected 0x1b4 TLV size")
    if ((struct.unpack_from("<I", b, 0x1C0)[0] >> 16) & 0xF) != 1:
        raise ValueError("unexpected 0x1b4 TLV type")
    if b[0x1C4:0x1CC] != struct.pack("<II", slot_type * 2, slot_len * 2):
        raise ValueError("unexpected overlapping fake keyrec header")
    if b[0x1D0:0x1D4] != bytes([0, 1, 0, 1]):
        raise ValueError("unexpected overlapping fake keyrec exponent")
    if b[0x6E0:0x6E4] != bytes.fromhex("58f391e2"):
        raise ValueError("missing 0x6e0 type-3 TLV magic")
    if struct.unpack_from("<H", b, 0x6E8)[0] != 0x350:
        raise ValueError("unexpected 0x6e0 TLV size")
    if ((struct.unpack_from("<I", b, 0x6EC)[0] >> 16) & 0xF) != 3:
        raise ValueError("unexpected 0x6e0 TLV type")

    # Target ROM slot modulus fill into the fake keyrec at 0x1c4.
    b[0x2D0:0x398] = sw[:0xC8]

    base = label.encode("ascii")
    # K1 modulus keeps the 0x1b4 TLV header + 0x1c4 fake keyrec header.
    k1_fixed = bytes(b[0x1B4:0x1D4])
    n1, d1, mod1 = R.gen_constrained_modulus(0x28, k1_fixed, base + b"|K1")
    # K2 modulus starts with the target ROM slot modulus tail (0x38 bytes).
    k2_fixed = sw[0xC8:0x100]
    n2, d2, mod2 = R.gen_constrained_modulus(0, k2_fixed, base + b"|K2")
    # K3 modulus keeps the 0x6e0 TLV header.
    k3_fixed = bytes(b[0x6E0:0x6F0])
    n3, d3, mod3 = R.gen_constrained_modulus(0x28, k3_fixed, base + b"|K3")

    b[0x18C:0x28C] = mod1
    b[0x398:0x498] = mod2
    b[0x6B8:0x7B8] = mod3
    b[TOKEN_OFF:TOKEN_OFF + TOKEN_LEN] = socid
    body = bytes(b)

    sig1 = A.pss_sign(body[0x70:0x49C], n1, d1,
                      salt=hashlib.sha256(base + b"|sig1").digest())
    sig2 = A.pss_sign(body[0x59C:0x59C + 0x250], n2, d2,
                      salt=hashlib.sha256(base + b"|sig2").digest())
    sig3 = A.pss_sign(body[0x8EC:0x8EC + 0x44], n3, d3,
                      salt=hashlib.sha256(base + b"|sig3").digest())
    pkg = bytearray(body)
    pkg[0x49C:0x59C] = sig1
    pkg[0x7EC:0x8EC] = sig2
    pkg[0x930:0xA30] = sig3
    return bytes(pkg)


def verify_package(pkg, slot, socid, profile_name, run_emulator):
    prof = PROFILES[profile_name]
    P, b4_30, entries, token_off = Y.parse_pkg(pkg)
    if b4_30 != 0x81:
        raise RuntimeError("block4[0x30]=%#x != 0x81" % b4_30)
    if token_off != TOKEN_OFF:
        raise RuntimeError("token offset %#x != 0xa40" % token_off)
    ver = struct.unpack_from("<HH", pkg, 0x5DC)
    if ver != prof["version"]:
        raise RuntimeError("version pair %r != expected %r"
                           % (ver, prof["version"]))
    if pkg[TOKEN_OFF:TOKEN_OFF + TOKEN_LEN] != socid:
        raise RuntimeError("embedded token != target SOC_ID")
    ck = Y.check_crypto(pkg, P, slot_a0=slot)
    failed = [k for k, v in ck.items() if isinstance(v, bool) and not v]
    if failed:
        raise RuntimeError("crypto/layout checks failed: %s" % ", ".join(failed))

    print("minted package: len=%d sha256=%s xor16=0x%04x"
          % (len(pkg), sha256_hex(pkg), xor16_le(pkg)))
    print("  P=%#x block4[0x30]=%#x TLV=%s token_off=%#x version=(%d,0x%x)"
          % (P, b4_30,
             " ".join("%#x(type%d,size%#x)" % (o, t, s)
                      for o, s, t in entries),
             token_off, ver[0], ver[1]))
    print("  keyrec1 @0x80 sha256=%s"
          % sha256_hex(pkg[0x80:0x80 + KEYREC_LEN]))
    print("  keyrec2 modulus sha256=%s"
          % sha256_hex(pkg[0x398:0x498]))
    print("  keyrec3 modulus sha256=%s"
          % sha256_hex(pkg[0x6B8:0x7B8]))
    print("  checks all true (%d boolean checks)" % sum(
        1 for v in ck.values() if isinstance(v, bool)))

    emu = None
    if run_emulator:
        bad = bytearray(socid)
        bad[0] ^= 0xFF
        res_match = Y.emu_chain(pkg, socid, socid)
        res_bad = Y.emu_chain(pkg, socid, bytes(bad))
        print("  EMU match    r63d4=%#x r5b54=%#x policy094=%#x sentinel=%#x"
              % (res_match["r63d4"], res_match["r5b54"],
                 res_match["policy094"], res_match["sentinel"]))
        print("  EMU mismatch r63d4=%#x r5b54=%#x policy094=%#x sentinel=%#x"
              % (res_bad["r63d4"], res_bad["r5b54"],
                 res_bad["policy094"], res_bad["sentinel"]))
        if res_match["r63d4"] != 0 or res_match["r5b54"] != 0:
            raise RuntimeError("matching token did not bypass")
        if res_match["policy094"] != 0x80000081:
            raise RuntimeError("matching token policy094 mismatch")
        if res_match["sentinel"] != 0x66556655:
            raise RuntimeError("matching token sentinel mismatch")
        if res_bad["r63d4"] != 0x7011 or res_bad["r5b54"] != 1:
            raise RuntimeError("mismatch token did not fail 0x7011")
        emu = {
            "match": {k: res_match[k] for k in
                      ("r63d4", "r5b54", "policy094", "sentinel")},
            "mismatch": {k: res_bad[k] for k in
                         ("r63d4", "r5b54", "policy094", "sentinel")},
        }
    else:
        print("  EMU skipped: target BootROM is not the known MT6789 image")
    return {
        "P": P,
        "block4_30": b4_30,
        "entries": entries,
        "token_off": token_off,
        "version": list(ver),
        "package_sha256": sha256_hex(pkg),
        "xor16": xor16_le(pkg),
        "keyrec1_sha256": sha256_hex(pkg[0x80:0x80 + KEYREC_LEN]),
        "keyrec2_modulus_sha256": sha256_hex(pkg[0x398:0x498]),
        "keyrec3_modulus_sha256": sha256_hex(pkg[0x6B8:0x7B8]),
        "checks": {k: v for k, v in ck.items() if isinstance(v, bool)},
        "emulator": emu,
    }


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--live", action="store_true",
                     help="read-only BROM pull (0xFD/0xD8/0xD1/0xE7; no 0xE0/writes)")
    src.add_argument("--soc-id-hex", help="target 0xE7 SOC_ID as 64 hex chars")
    src.add_argument("--soc-id-file", type=Path,
                     help="file containing raw 32-byte SOC_ID or 64 hex chars")
    ap.add_argument("--bootrom", type=Path, default=PUBLIC_MT6789,
                    help="target BootROM dump (default: public MT6789)")
    ap.add_argument("--allow-static-only-target", action="store_true",
                    help="allow a non-MT6789 static selector-5 candidate (no emulator proof)")
    ap.add_argument("--profile", choices=["auto", "final", "ver2"],
                    default="auto", help="package version profile (default: auto)")
    ap.add_argument("--efuse-60", help="offline EFUSE_60 value (hex/int), optional")
    ap.add_argument("--efuse-120", help="offline EFUSE_120 value (hex/int), optional")
    ap.add_argument("--efuse-130", help="offline EFUSE_130 value (hex/int), optional")
    ap.add_argument("--efuse-10810", help="offline EFUSE_10810 value (hex/int), optional")
    ap.add_argument("--label", help="deterministic keygen label (default: random per run)")
    ap.add_argument("--show-socid", action="store_true",
                    help="print full 32-byte SOC_ID hex (default: SHA-256 only)")
    ap.add_argument("--out-pkg", type=Path,
                    help="write minted 0xB00 package bytes")
    ap.add_argument("--out-cert", type=Path,
                    help="write minted bytes as an SPFT6 cert-file (same bytes)")
    ap.add_argument("--capture-out", type=Path,
                    help="write JSON target/mint metadata (read-only capture)")
    ap.add_argument("--port", help="serial/VCOM port for --live (e.g. COM7)")
    ap.add_argument("--wait", type=float, default=120.0,
                    help="seconds to wait for a live BROM session (default 120)")
    ap.add_argument("--libusb", metavar="DLL",
                    help="libusb DLL path for --live (Windows)")
    ap.add_argument("--allow-other-hwcode", action="store_true",
                    help="allow --live hwcode != 0x1208 (still requires target BootROM)")
    args = ap.parse_args()

    if args.live and any(x is not None for x in
                         (args.efuse_60, args.efuse_120,
                          args.efuse_130, args.efuse_10810)):
        ap.error("--efuse-* are offline inputs only; --live pulls them from BROM")

    info = {}
    if args.live:
        print("=== read-only live target pull (no 0xE0, no writes) ===")
        live = pull_live(args)
        info["source"] = "live"
        info["hwcode"] = live["hwcode"]
        info["hw_status"] = live["hw_status"]
        info["target_config"] = live["target_config"]
        info["d8_status"] = live["d8_status"]
        info["e7_status"] = live["e7_status"]
        info["efuses"] = live["efuses"]
        socid = live["socid"]
        efuses = live["efuses"]
        missing = [k for k in ("EFUSE_60", "EFUSE_130", "EFUSE_10810")
                   if efuses.get(k) is None]
        if missing:
            raise RuntimeError("live pull missed required eFuses: %s"
                               % ", ".join(missing))
        print("target_config=0x%08x D8_status=0x%04x SLA_bit=%d"
              % (live["target_config"], live["d8_status"],
                 bool(live["target_config"] & 2)))
    else:
        socid = parse_soc_id(args)
        efuses = offline_efuses(args)
        info["source"] = "offline"
        info["efuses"] = efuses
        print("target input: offline")

    errs = check_efuse_preconditions(efuses)
    if errs:
        raise RuntimeError("eFuse precondition failure: " + "; ".join(errs))
    if not efuses:
        print("eFuse preconditions: NOT CHECKED (no live pull / --efuse-* supplied)")

    print("SOC_ID: len=32 sha256=%s" % sha256_hex(socid))
    if args.show_socid:
        print("  SOC_ID hex: %s" % socid.hex())
    else:
        print("  SOC_ID hex: hidden (use --show-socid to print/capture)")

    profile_name = choose_profile(args.profile, efuses)
    prof = PROFILES[profile_name]
    template = prof["template"].read_bytes()
    if sha256_hex(template) != prof["sha256"]:
        raise RuntimeError("template sha256 mismatch: %s"
                           % sha256_hex(template))
    print("profile: %s version=(%d,0x%x) template=%s sha256=%s"
          % (profile_name, prof["version"][0], prof["version"][1],
             prof["template"], prof["sha256"]))

    target = load_target_bootrom(args.bootrom, args.allow_static_only_target)
    label = args.label or ("yunluo-target-%s-%s"
                           % (profile_name, os.urandom(8).hex()))
    if not label.isascii():
        raise RuntimeError("--label must be ASCII")
    print("keygen label: %s" % label)

    pkg = mint_package(template, target["slot"], socid, label)
    checks = verify_package(pkg, target["slot"], socid, profile_name,
                            run_emulator=target["verified_mt6789"])

    if args.out_pkg:
        args.out_pkg.parent.mkdir(parents=True, exist_ok=True)
        args.out_pkg.write_bytes(pkg)
        print("wrote package:", args.out_pkg.resolve())
    if args.out_cert:
        args.out_cert.parent.mkdir(parents=True, exist_ok=True)
        args.out_cert.write_bytes(pkg)
        print("wrote cert-file:", args.out_cert.resolve())
    if not args.out_pkg and not args.out_cert:
        print("no --out-pkg/--out-cert requested; package not written")

    features = target["features"]
    capture = {
        "schema": "yunluo-target-mint-v1",
        "source": info["source"],
        "hwcode": info.get("hwcode"),
        "target_config": info.get("target_config"),
        "d8_status": info.get("d8_status"),
        "e7_status": info.get("e7_status"),
        "efuses": efuses,
        "soc_id_sha256": sha256_hex(socid),
        "soc_id_hex": socid.hex() if args.show_socid else None,
        "bootrom": {
            "path": target["path"],
            "sha256": target["sha256"],
            "slot_offset": target["slot_offset"],
            "slot_sha256": sha256_hex(target["slot"]),
            "features": features,
            "verified_mt6789": target["verified_mt6789"],
        },
        "profile": profile_name,
        "template_sha256": prof["sha256"],
        "label": label,
        "result": checks,
    }
    if args.capture_out:
        args.capture_out.parent.mkdir(parents=True, exist_ok=True)
        args.capture_out.write_text(json.dumps(capture, indent=2) + "\n",
                                    encoding="utf-8")
        print("wrote capture:", args.capture_out.resolve())

    if target["verified_mt6789"]:
        print("VERDICT: minted target-specific package passed layout/PSS/"
              "ROM-slot audit and MT6789 Unicorn match/mismatch chain; "
              "no 0xE0 was sent here.")
    else:
        print("VERDICT: STATIC-ONLY mint passed offline layout/PSS/ROM-slot "
              "audit against target BootROM; no emulator or hardware proof "
              "for this BootROM.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
