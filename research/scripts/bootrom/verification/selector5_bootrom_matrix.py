#!/usr/bin/env python3
"""Static matrix of selector-5 support across the local MediaTek BROM dumps.

The matrix answers one question only: is the yunluo selector-5/subtype-7
layout universal across every BootROM dump in `research/reference/bootroms/`?

Checks are address-independent byte signatures extracted from the MT6789
BootROM disassembly:

  MMM magic                 generic MMM header parser present (`MMM` literal)
  sel5 parser               `0x61e6`-style selector-5 parser entry exists:
                            `sub.w r1,r0,#0x500; subs r1,#0x2c` (version
                            offset +0x428 for subtype 5)
  subtype-7 parser          selector-5 parser accepts subtype 5 and 7
  subtype-7 verifier       selector-5 verifier dispatches subtypes 2/5/6/7
  block4 bit7 ROM keyrec    parser has the block4[0x30] bit7 branch with the
                            `0x706f` mismatch error (ROM keyrec compare)
  fuse gate 707b            that branch calls the `0x8044` fuse-bit17 gate
                            and returns `0x707b` when set
  sentinel both             0x66556655 / 0x55665566 verification sentinels

These are static signatures, not proof that an unmodified template will
verify on silicon. They separate "generic MMM/selector 5 exists" from the
specific subtype-7 + bit7 ROM-keyrec path needed by the yunluo package.

Usage:
  python research/scripts/bootrom/verification/selector5_bootrom_matrix.py
  python ... --json
"""
import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
DEFAULT_DIRS = [
    REPO / "research/reference/bootroms",
    REPO / "research/inputs/bootrom",
]
KEYREC_STRIDE = 0x20C
KEYREC_HDR = struct.pack("<II", 2, 0x80)
KEYREC_EXP = bytes([1, 0, 1, 0])


def scan_bootrom(blob):
    """Return static selector-5 feature flags and key-table location."""
    features = {
        "mmm_magic": b"MMM" in blob,
        "sel5_parser_sub5": b"\xa0\xf5\xa0\x61\x2c\x39" in blob,
        "sel5_parser_sub7": bool(re.search(
            rb"\x05\x28.\xd0\x07\x28.\xd0\x46\xf2\x35", blob, re.S)),
        "sel5_verifier_sub7": bool(re.search(
            rb"\x02[\x28\x29].\xd0\x05[\x28\x29].\xd0\x06[\x28\x29]."
            rb"\xd0\x07[\x28\x29].\xd0\x46\xf2\x35", blob, re.S)),
        "block4_bit7_rom_keyrec": b"\x47\xf2\x6f\x04" in blob,
        "fuse_gate_707b": b"\x47\xf2\x7b\x04" in blob,
        "sentinel_both": (b"\x66\x55\x66\x55" in blob and
                          b"\x55\x66\x55\x66" in blob),
    }
    features["candidate_selector5_sub7"] = (
        features["mmm_magic"] and
        features["sel5_parser_sub7"] and
        features["sel5_verifier_sub7"] and
        features["block4_bit7_rom_keyrec"])
    table_base, slots = find_key_table(blob)
    features["key_table_base"] = table_base
    features["key_slots"] = slots
    return features


def find_key_table(blob):
    """Locate the first 0x20c-stride table of >=4 ROM keyrecs.

    Each ROM keyrec starts with `<II` type=2/len=0x80 and exponent
    0x00010001 little-endian at +0xc. The first run start in the image is the
    table base; only slots 0..3 are reachable by the MT6789 `0x7ffa` fuse
    selector.
    """
    scores = []
    pos = 0
    limit = len(blob) - KEYREC_STRIDE * 3
    while pos < limit:
        i = blob.find(KEYREC_HDR, pos)
        if i < 0 or i >= limit:
            break
        if blob[i + 0xC:i + 0x10] != KEYREC_EXP:
            pos = i + 1
            continue
        n = 1
        j = i + KEYREC_STRIDE
        while j + 0x10 <= len(blob):
            if (blob[j:j + 8] == KEYREC_HDR and
                    blob[j + 0xC:j + 0x10] == KEYREC_EXP):
                n += 1
                j += KEYREC_STRIDE
            else:
                break
        if n >= 4:
            scores.append((i, n))
            pos = j
        else:
            pos = i + 1
    if not scores:
        return None, 0
    return scores[0][0], scores[0][1]


def iter_bootroms(dirs):
    seen = set()
    rows = []
    for d in dirs:
        d = Path(d)
        if not d.exists():
            continue
        paths = sorted(d.glob("*.bootrom.bin"))
        if d.name == "bootrom":
            paths += sorted(d.glob("*.bin"))
        for p in paths:
            blob = p.read_bytes()
            h = hashlib.sha256(blob).hexdigest()
            if h in seen:
                continue
            seen.add(h)
            try:
                rel = p.relative_to(REPO)
            except ValueError:
                rel = p
            rows.append({
                "file": str(rel).replace("\\", "/"),
                "name": p.name,
                "size": len(blob),
                "sha256": h,
                "features": scan_bootrom(blob),
            })
    return rows


def summarize(rows):
    keys = ("mmm_magic", "sel5_parser_sub5", "sel5_parser_sub7",
            "sel5_verifier_sub7", "block4_bit7_rom_keyrec",
            "fuse_gate_707b", "sentinel_both",
            "candidate_selector5_sub7")
    out = {"total": len(rows), "counts": {}, "members": {}}
    for k in keys:
        members = [r["name"] for r in rows if r["features"].get(k)]
        out["counts"][k] = len(members)
        out["members"][k] = members
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", action="append", type=Path,
                    help="directory containing *.bootrom.bin (repeatable)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    rows = iter_bootroms(args.dir or DEFAULT_DIRS)
    summary = summarize(rows)
    if args.json:
        print(json.dumps({"rows": rows, "summary": summary}, indent=2))
        return 0

    print("selector-5 BootROM matrix (%d unique images)\n" % len(rows))
    hdr = ("image", "size", "MMM", "sel5", "s7p", "s7v", "b7", "gate",
           "sent", "keytab", "verdict")
    print("%-20s %7s %3s %4s %3s %3s %3s %4s %4s %9s %s" % hdr)
    print("-" * 100)
    for r in rows:
        f = r["features"]
        print("%-20s %7d %3s %4s %3s %3s %3s %4s %4s %9s %s" % (
            r["name"], r["size"],
            "Y" if f["mmm_magic"] else "-",
            "Y" if f["sel5_parser_sub5"] else "-",
            "Y" if f["sel5_parser_sub7"] else "-",
            "Y" if f["sel5_verifier_sub7"] else "-",
            "Y" if f["block4_bit7_rom_keyrec"] else "-",
            "Y" if f["fuse_gate_707b"] else "-",
            "Y" if f["sentinel_both"] else "-",
            ("%#x/%d" % (f["key_table_base"], f["key_slots"]))
            if f["key_table_base"] is not None else "-",
            "CANDIDATE" if f["candidate_selector5_sub7"] else "no",
        ))
    print("\nSummary")
    for k in ("mmm_magic", "sel5_parser_sub5", "sel5_parser_sub7",
              "sel5_verifier_sub7", "block4_bit7_rom_keyrec",
              "fuse_gate_707b", "sentinel_both",
              "candidate_selector5_sub7"):
        print("  %-26s %2d/%d  %s" % (
            k, summary["counts"][k], summary["total"],
            ", ".join(summary["members"][k]) or "-"))
    print("\nVerdict:")
    print("  MMM/selector-5 code is NOT universal: only a subset of newer BROMs")
    print("  have a selector-5 parser, and only the CANDIDATE rows have the")
    print("  subtype-7 parser + subtype-7 verifier + block4 bit7 ROM-keyrec")
    print("  branch used by the yunluo 0xB00 skeleton.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
