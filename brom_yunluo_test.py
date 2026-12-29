#!/usr/bin/env python3
"""Guarded MT6789 BROM SLA bypass test using the yunluo 0xB00 token package.

Implements the live-verified flow from the public
`meowchik69/yunluo-unbrick` project (commit f61bb9f) on the owner's
MT6789/hwcode 0x1208 unit:

  read hwcode (0xFD), D8 target_config, eFuse preconditions (D1)
  read live 0xE7 SOC_ID (32 bytes; value not logged by default)
  choose tokpkg_sub7_final.bin (EFUSE 0x11c10810 == 1) or ver2 fallback
  patch the 32-byte trailing token at 0xA40 with the live SOC_ID
  send ONE 0xE0 package (len 0xB00)
  read D8 target_config after; success = final status 0000 and SLA bit1 clear

IMPORTANT SAFETY:
  * `0xE0` has a one-shot byte (0x102e0f) per BROM session. Run `run` only
    when a fresh BROM session is attached; replug the phone to retry.
  * The `run` mode requires `--execute`; without it the script is dry-run
    and never opens the device.
  * No flash/eFuse write is performed. D1 reads and D8 reads are read-only.
  * `--auth FILE` optionally performs SEND_AUTH (no SEND_DA/JUMP_DA) after a
    successful bypass to confirm same-session auth acceptance.
  * `--da FILE --jump-da` optionally sends the local stock DA1 (parsed from
    DA_BR.bin) after SEND_AUTH and jumps to it; this does not itself flash.
    The DA1 then speaks XML DA on `0e8d:0003`. A hung DA1 needs a power cycle.

Modes:
  info      (default) offline package hash/layout/token check; no device I/O
  read-e7   connect and read hwcode/D8/eFuses/0xE7 SOC_ID only; does not
            consume the 0xE0 one-shot
  run       perform the guarded BROM SLA bypass test (`--execute` required)

Usage:
  python brom_yunluo_test.py info
  python brom_yunluo_test.py read-e7 --wait 120
  python brom_yunluo_test.py run --execute --wait 120
  python brom_yunluo_test.py run --execute --wait 120 --port COM7

For a tricky BROM entry: start the script first, then enter BROM while it is
waiting. It uses the same brom_d6_test.open_brom / serial-or-USB backend as
brom_e0_test.py and sends the package through brom_e0_test.BromE0.
"""

import argparse
import hashlib
import os
import struct
import sys
import time
from pathlib import Path

try:
    import brom_d6_test as d6
    import brom_e0_test as e0mod
except Exception as e:  # pragma: no cover
    sys.stderr.write("ERROR: keep brom_d6_test.py and brom_e0_test.py in the same folder (%s)\n" % e)
    raise SystemExit(2)

HERE = Path(__file__).resolve().parent
PKG_DIR = HERE / "research" / "inputs" / "yunluo-unbrick"

PKGS = {
    "final": (
        PKG_DIR / "tokpkg_sub7_final.bin",
        "37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec",
        (1, 0x1F),
    ),
    "ver2": (
        PKG_DIR / "tokpkg_sub7_ver2.bin",
        "a7ac155ed70b9ffcca30b67463460b01e62cd608b685273dd3e3f1d05fbee19b",
        (2, 0xDF),
    ),
}

AUTH_SV5_SHA256 = "f75f4387b279e27271cbf9c838837dd73620c75870bcf76bb56c1fc51f1f6c34"
TOKEN_OFF = 0xA40
EFUSE_60 = 0x11C10060
EFUSE_120 = 0x11C10120
EFUSE_130 = 0x11C10130
EFUSE_10810 = 0x11C10810


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def parse_token_pkg(blob, expected_version):
    if len(blob) != 0xB00:
        raise RuntimeError("package size %#x != 0xb00" % len(blob))
    file_len = struct.unpack_from("<I", blob, 0x20)[0]
    sig_len = struct.unpack_from("<I", blob, 0x2C)[0]
    if struct.unpack_from("<H", blob, 0x18)[0] != 5:
        raise RuntimeError("unexpected FileInfo file_type")
    if struct.unpack_from("<I", blob, 0x34)[0] != 0xC2610000:
        raise RuntimeError("unexpected FileInfo attr")
    P = file_len - sig_len
    if P != 0x6C:
        raise RuntimeError("P=%#x != 0x6c" % P)
    if blob[P] != 7:
        raise RuntimeError("subtype %d != 7" % blob[P])
    if blob[0x1B] != 5:
        raise RuntimeError("root selector %d != 5" % blob[0x1B])
    if blob[0x38 + 0x30] != 0x81:
        raise RuntimeError("block4[0x30]=%#x != 0x81" % blob[0x38 + 0x30])
    off = P + 4
    entries = []
    while off + 0x10 <= file_len and len(entries) < 4:
        if struct.unpack_from("<I", blob, off)[0] != 0xE291F358:
            raise RuntimeError("bad TLV magic at %#x" % off)
        size = struct.unpack_from("<H", blob, off + 8)[0]
        typ = (struct.unpack_from("<I", blob, off + 0xC)[0] >> 16) & 0xF
        if size == 0:
            raise RuntimeError("zero TLV size at %#x" % off)
        entries.append((off, size, typ))
        off += size
    if [t for _, _, t in entries] != [1, 1, 3, 4]:
        raise RuntimeError("unexpected TLV types %r" % ([t for _, _, t in entries],))
    token_off = entries[-1][0] + 0x10
    if token_off != TOKEN_OFF:
        raise RuntimeError("token offset %#x != 0xa40" % token_off)
    ver = struct.unpack_from("<HH", blob, 0x5DC)
    if ver != expected_version:
        raise RuntimeError("version pair %r != expected %r" % (ver, expected_version))
    return entries, token_off, ver


def load_package(kind, explicit=None):
    path, want_sha, want_ver = PKGS[kind]
    if explicit:
        path = Path(explicit)
        want_sha = None
    blob = path.read_bytes()
    got = sha256_hex(blob)
    if want_sha and got != want_sha:
        raise RuntimeError("%s sha256 %s != %s" % (path, got, want_sha))
    entries, token_off, ver = parse_token_pkg(blob, want_ver)
    return blob, path, got, entries, token_off, ver


def read_e7(brom):
    if not brom.echo(b"\xe7"):
        raise RuntimeError("0xE7 echo failed")
    ln = struct.unpack(">I", brom.link.read_exact(4, 2.0))[0]
    if ln != 0x20:
        raise RuntimeError("0xE7 length %#x != 0x20" % ln)
    socid = brom.link.read_exact(ln, 2.0)
    st = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    if st > 0xFF:
        raise RuntimeError("0xE7 status 0x%04x" % st)
    return socid, st


def read_d8(brom):
    if not brom.echo(b"\xd8"):
        raise RuntimeError("0xD8 echo failed")
    raw = brom.link.read_exact(6, 2.0)
    tc, st = struct.unpack(">IH", raw)
    if st > 0xFF:
        raise RuntimeError("0xD8 status 0x%04x" % st)
    return tc, st


def read32(brom, addr):
    if not brom.echo(b"\xd1"):
        raise RuntimeError("0xD1 echo failed")
    if not brom.echo(struct.pack(">I", addr)):
        raise RuntimeError("0xD1 addr echo failed at %#x" % addr)
    if not brom.echo(struct.pack(">I", 1)):
        raise RuntimeError("0xD1 count echo failed at %#x" % addr)
    st1 = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    if st1 > 0xFF:
        raise RuntimeError("0xD1 status1 0x%04x at %#x" % (st1, addr))
    val = struct.unpack(">I", brom.link.read_exact(4, 2.0))[0]
    st2 = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    if st2 > 0xFF:
        raise RuntimeError("0xD1 status2 0x%04x at %#x" % (st2, addr))
    return val


def send_auth(brom, auth):
    """SEND_AUTH (0xE2) only; no SEND_DA/JUMP_DA and no flashing."""
    if not brom.echo(b"\xe2"):
        raise RuntimeError("0xE2 echo failed")
    if not brom.echo(struct.pack(">I", len(auth))):
        raise RuntimeError("0xE2 length echo failed")
    st1 = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    print("  auth pre-upload status: %s" % e0mod.explain(st1))
    if st1 != 0:
        return st1, None
    brom.link.write(auth)
    try:
        brom.link.write(b"")
    except Exception:
        pass
    time.sleep(0.035)
    cks = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    st2 = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    print("  auth checksum 0x%04x expected 0x%04x; final status: %s"
          % (cks, e0mod.xor16(auth), e0mod.explain(st2)))
    return st1, st2


def extract_da1(path):
    """Extract the DA1 region (including its signature) from a DA_BR.bin."""
    data = Path(path).read_bytes()
    if len(data) < 0x6C:
        raise RuntimeError("DA file too small")
    if struct.unpack_from("<I", data, 0x68)[0] != 1:
        raise RuntimeError("unexpected DA entry count")
    off = 0x6C
    (magic, hwcode, _hwsub, _hwver, _swver, _res1, _pagesize, _res3,
     _eri, erc) = struct.unpack_from("<HHHHHHHHHH", data, off)
    if magic != 0xDADA:
        raise RuntimeError("bad DA magic 0x%04x" % magic)
    if hwcode != 0x1208:
        raise RuntimeError("DA hwcode 0x%04x != 0x1208" % hwcode)
    for i in range(erc):
        buf, ln, addr, _soff, siglen = struct.unpack_from(
            "<IIIII", data, off + 0x14 + i * 20)
        if addr == 0x200000 and ln >= 0x10000:
            if buf + ln > len(data):
                raise RuntimeError("DA1 region out of bounds")
            if siglen == 0 or siglen > ln:
                raise RuntimeError("invalid DA1 siglen %#x" % siglen)
            return data[buf:buf + ln], ln, siglen
    raise RuntimeError("DA1 region (addr 0x200000) not found")


def send_da(brom, addr, data, siglen):
    """SEND_DA (0xD7): upload DA1 bytes, no flash write."""
    if not brom.echo(b"\xd7"):
        raise RuntimeError("0xD7 echo failed")
    for val, name in ((addr, "addr"), (len(data), "len"), (siglen, "siglen")):
        raw = struct.pack(">I", val)
        if not brom.echo(raw):
            raise RuntimeError("0xD7 %s echo failed" % name)
    st1 = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    print("  DA pre-upload status: %s" % e0mod.explain(st1))
    if st1 != 0:
        return st1, None
    pos = 0
    while pos < len(data):
        brom.link.write(data[pos:pos + 0x200])
        pos += 0x200
    try:
        brom.link.write(b"")
    except Exception:
        pass
    cks = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    st2 = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    print("  DA checksum 0x%04x expected 0x%04x; final status: %s"
          % (cks, e0mod.xor16(data), e0mod.explain(st2)))
    return st1, st2


def jump_da(brom, addr):
    """JUMP_DA (0xD5): jump to the uploaded DA1; no flash write."""
    if not brom.echo(b"\xd5"):
        raise RuntimeError("0xD5 echo failed")
    if not brom.echo(struct.pack(">I", addr)):
        raise RuntimeError("0xD5 addr echo failed")
    st = struct.unpack(">H", brom.link.read_exact(2, 2.0))[0]
    print("  JUMP_DA status: %s" % e0mod.explain(st))
    return st


def patch_token(blob, socid, token_off=TOKEN_OFF):
    if len(socid) != 0x20:
        raise RuntimeError("SOC_ID length %d != 32" % len(socid))
    out = bytearray(blob)
    out[token_off:token_off + 0x20] = socid
    return bytes(out)


def show_pkg(name, blob, path, digest, entries, token_off, ver):
    print("package: %s (%s)" % (name, path))
    print("  len %d sha256 %s" % (len(blob), digest))
    print("  TLV: %s" % " ".join("%#x(type%d,size%#x)" % (o, t, s)
                                 for o, s, t in entries))
    print("  token_off=%#x version=(%d,0x%x)" % (token_off, ver[0], ver[1]))


def connect(args):
    d6.args_port = args.port
    d6.LIBUSB_DLL = args.libusb
    link, brom = d6.open_brom(args)
    return link, brom


def cmd_info(args):
    kind = "ver2" if args.ver2 else "final"
    blob, path, digest, entries, token_off, ver = load_package(kind, args.pkg)
    show_pkg(kind, blob, path, digest, entries, token_off, ver)
    tok = blob[token_off:token_off + 0x20]
    print("  initial token: %s..." % tok[:8].hex())
    print("  primary selection: EFUSE_10810==1 -> final; "
          "EFUSE_10810==0xffffffff -> ver2")
    return 0


def cmd_device(args, run_bypass):
    if run_bypass and not args.execute:
        print("REFUSING run without --execute (dry-run; no device opened).")
        print("Re-run with: python brom_yunluo_test.py run --execute --wait 60")
        return 2
    if args.jump_da and not args.da:
        print("ERROR: --jump-da requires --da FILE.")
        return 2
    if args.da and not args.auth:
        print("ERROR: --da requires --auth FILE (SEND_AUTH must precede SEND_DA).")
        return 2
    link, brom = connect(args)
    try:
        hw = brom.hwcode()
        if hw is None or hw[1] > 0xFF:
            raise RuntimeError("hwcode failed")
        if hw[0] != 0x1208:
            print("warning: hwcode 0x%04x != expected MT6789 0x1208" % hw[0])
        if hw[0] != 0x1208 and run_bypass:
            raise RuntimeError("unexpected hwcode; refusing to consume 0xE0")
        tc, d8st = read_d8(brom)
        print("target_config before: 0x%08x (SLA=%s, D8 status 0x%04x)"
              % (tc, bool(tc & 2), d8st))

        rf = {}
        for addr, name in ((EFUSE_60, "EFUSE_60"), (EFUSE_120, "EFUSE_120"),
                           (EFUSE_130, "EFUSE_130"), (EFUSE_10810, "EFUSE_10810")):
            try:
                rf[name] = read32(brom, addr)
                print("  %s @%#010x = %#010x" % (name, addr, rf[name]))
            except Exception as exc:
                print("  %s @%#010x = READFAIL (%s)" % (name, addr, exc))
        ok = True
        if "EFUSE_60" in rf:
            if rf["EFUSE_60"] & (1 << 17):
                ok = False
                print("[!] precondition FAIL: EFUSE_60 bit17 != 0")
            if rf["EFUSE_60"] & (1 << 15):
                ok = False
                print("[!] precondition FAIL: EFUSE_60 bit15 != 0")
        if "EFUSE_130" in rf:
            if rf["EFUSE_130"] & 3:
                ok = False
                print("[!] precondition FAIL: EFUSE_130 low2=%#x"
                      % (rf["EFUSE_130"] & 3))
            if rf["EFUSE_130"] & (1 << 4):
                ok = False
                print("[!] precondition FAIL: EFUSE_130 bit4 != 0")

        if args.pkg:
            kind = "ver2" if args.ver2 else "final"
        elif rf.get("EFUSE_10810") == 0xFFFFFFFF:
            kind = "ver2"
        else:
            kind = "final"
        blob, path, digest, entries, token_off, ver = load_package(kind, args.pkg)
        show_pkg(kind, blob, path, digest, entries, token_off, ver)

        socid, e7st = read_e7(brom)
        print("0xE7 SOC_ID: len=32 status=0x%04x sha256=%s" % (e7st, sha256_hex(socid)))
        if args.show_socid:
            print("  SOC_ID hex:", socid.hex())
        if not run_bypass:
            print("RESULT: read-only inspection complete; 0xE0 not sent.")
            return 0
        if not ok:
            raise RuntimeError("eFuse preconditions mismatch; refusing to consume 0xE0")

        patched = patch_token(blob, socid, token_off)
        print("patched token at %#x; patched blob sha256=%s xor16=0x%04x"
              % (token_off, sha256_hex(patched), e0mod.xor16(patched)))
        e0 = e0mod.BromE0(brom)
        res = e0.attempt(0xE0, patched)
        print()
        if "status" not in res:
            print("RESULT: incomplete E0 exchange (pre=0x%04x); 0x102e0f likely consumed."
                  % res.get("pre", 0))
            return 1
        try:
            tc2, d8st2 = read_d8(brom)
            print("target_config after: 0x%08x (SLA=%s, D8 status 0x%04x)"
                  % (tc2, bool(tc2 & 2), d8st2))
        except Exception as exc:
            tc2 = None
            print("D8 after failed: %s" % exc)

        if res["status"] == 0 and tc2 is not None and not (tc2 & 2):
            print("RESULT: BROM SLA BYPASSED (E0 final status 0000; SLA bit1 cleared).")
            auth_ok = False
            if args.auth:
                auth = Path(args.auth).read_bytes()
                if args.auth and sha256_hex(auth) != AUTH_SV5_SHA256:
                    print("warning: auth sha256 %s != known stock %s"
                          % (sha256_hex(auth), AUTH_SV5_SHA256))
                print("auth: %s len=%d sha256=%s"
                      % (args.auth, len(auth), sha256_hex(auth)))
                st1, st2 = send_auth(brom, auth)
                if st2 == 0:
                    auth_ok = True
                    print("RESULT: SEND_AUTH accepted in the same BROM session.")
                elif st2 is None:
                    print("RESULT: SEND_AUTH refused before upload (st1=%s)."
                          % e0mod.explain(st1))
                else:
                    print("RESULT: SEND_AUTH not accepted (st1=%s st2=%s)."
                          % (e0mod.explain(st1), e0mod.explain(st2)))
            elif args.d4_after:
                st = e0mod.d4_probe(brom, "post-bypass SLA probe")
                if st is not None and st <= 0xFF:
                    print("  0xD4 write32 status 0x%04x accepted -> SLA not enforced in this session." % st)
            if args.da:
                if not auth_ok:
                    print("RESULT: not sending DA because SEND_AUTH was not accepted.")
                    return 1
                da1, da_len, da_siglen = extract_da1(args.da)
                print("DA1: %s region_len=%#x siglen=%#x sha256=%s"
                      % (args.da, da_len, da_siglen, sha256_hex(da1)))
                st1, st2 = send_da(brom, 0x200000, da1, da_siglen)
                if st2 != 0:
                    if st2 is None:
                        print("RESULT: SEND_DA refused before upload (st1=%s)."
                              % e0mod.explain(st1))
                    else:
                        print("RESULT: SEND_DA not accepted (st1=%s st2=%s)."
                              % (e0mod.explain(st1), e0mod.explain(st2)))
                    return 1
                print("RESULT: SEND_DA accepted in the same BROM session.")
                if args.jump_da:
                    st = jump_da(brom, 0x200000)
                    if st != 0:
                        print("RESULT: JUMP_DA not accepted (%s)."
                              % e0mod.explain(st))
                        return 1
                    print("RESULT: JUMP_DA accepted; DA1 should now enumerate as XML DA.")
            elif args.d4_after:
                pass
        elif res["status"] == 0:
            print("RESULT: E0 final status 0000 but D8 SLA bit still set; unexpected.")
            return 1
        else:
            print("RESULT: E0 rejected, final status %s; SLA remains."
                  % e0mod.explain(res["status"]))
            if res["status"] == 0x7011:
                print("  token mismatch: 0x63b2 compared [ctx+0x10] with [0x1033e4].")
            return 1
        print("note: 0x102e0f one-shot is consumed; replug the phone before another E0/E8 try.")
        return 0
    finally:
        try:
            link.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(description="Guarded yunluo 0xB00 BROM SLA bypass test")
    ap.add_argument("mode", nargs="?", default="info",
                    choices=["info", "read-e7", "run"])
    ap.add_argument("--pkg", metavar="FILE",
                    help="override package path (hash check skipped; layout/version still checked)")
    ap.add_argument("--ver2", action="store_true",
                    help="select tokpkg_sub7_ver2.bin (fallback when EFUSE_10810==0xffffffff)")
    ap.add_argument("--execute", action="store_true",
                    help="required for `run`: actually send the one-shot 0xE0 package")
    ap.add_argument("--auth", metavar="FILE",
                    help="optional: send SEND_AUTH after successful bypass (no SEND_DA/flash)")
    ap.add_argument("--da", metavar="FILE",
                    help="optional: after accepted SEND_AUTH, send local DA1 from DA_BR.bin via SEND_DA")
    ap.add_argument("--jump-da", action="store_true",
                    help="optional: after accepted SEND_DA, send JUMP_DA to 0x200000 (no flash)")
    ap.add_argument("--d4-after", action="store_true",
                    help="optional: run post-bypass 0xD4 write32 probe if --auth is not used")
    ap.add_argument("--show-socid", action="store_true",
                    help="print full 32-byte SOC_ID hex (default prints SHA-256 only)")
    ap.add_argument("--port", help="serial/VCOM port (e.g. COM7 or /dev/ttyACM0)")
    ap.add_argument("--wait", type=float, default=120.0,
                    help="seconds to wait for/connect to a BROM session (default 120)")
    ap.add_argument("--libusb", metavar="DLL", help="path to libusb DLL (Windows)")
    args = ap.parse_args()

    d6.args_port = args.port
    d6.LIBUSB_DLL = args.libusb
    try:
        if args.mode == "info":
            return cmd_info(args)
        return cmd_device(args, run_bypass=(args.mode == "run"))
    except KeyboardInterrupt:
        print("\ninterrupted (Ctrl+C)")
        return 130
    except Exception as exc:
        import traceback
        tb = traceback.extract_tb(exc.__traceback__)
        loc = " (%s:%d)" % (os.path.basename(tb[-1].filename), tb[-1].lineno) if tb else ""
        print("ERROR: %s: %s%s" % (type(exc).__name__, exc, loc))
        if os.environ.get("BROM_DEBUG"):
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
