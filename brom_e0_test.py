#!/usr/bin/env python3
"""MT6789 BootROM 0xE0 / 0xE8 MMM policy-package hardware test.

The 0xE0/0xE8 handler (BootROM 0xfd62, arg=0 for 0xE0 and 1 for 0xE8) uses
this wire format (all words big-endian):

  host: 0xE0 (or 0xE8)         echoed by ROM
  host: 4-byte length          echoed by ROM
  rom:  2-byte status word
          0x0000  accepted, policy blob upload follows (fresh session)
          0x1d0d  gate refused: only when 0x80a8()!=0 (0x11c10130 bit 13
                  clear) and 0x65ea()==0 (state+0x14 bit 8 set); a fresh
                  session returns 0x65ea()==1 and is allowed
          0x1d0c  one-shot byte 0x102e0f already used this session
          other   length-check error from 0x5f9c
  if status <= 0xff:
    host: `length` bytes of the policy package (forged policy.bin)
    rom:  2-byte XOR-16 checksum of the uploaded buffer (0xf3ce/f340)
    rom:  2-byte final status from 0x63d4 (0x0000 = accepted, else error;
           0x700e = 0x8f2a cryptographic verifier rejected the package)
    E8 only: 2-byte extra word read from [0x102dd8]

The one-shot byte is consumed when the gate passes, before the package is
verified, so E0/E8 can be attempted only once per BROM session: replug the
phone to retry.  Nothing is written to flash or eFuse; BROM SRAM changes
are lost on reboot.

Modes:
  e0      send the embedded forged policy package with 0xE0 (default)
  e8      same handler via 0xE8; also prints the [0x102dd8] word
  split   send the embedded split type-1 bypass package (3932 bytes) with 0xE0
  probe   baseline 0xD4 write32 check only (no E0/E8, no one-shot consumed)

After an E0/E8 attempt the script repeats a 0xD4 write32 to 0x100a00:
  0x1d02  write denied, SLA still enforced
  0x0000  write accepted, SLA no longer required (policy override worked)

Transport: identical to brom_d6_test.py (imports it; keep both files in the
same folder).  Auto-detects BROM USB 0x0e8d:0x0003 via pyusb, or a
MediaTek/VCOM serial port with --port COM7 / --port /dev/ttyACM0.
"""

import argparse
import base64
import hashlib
import os
import struct
import sys
import time
import zlib

try:
    import brom_d6_test as d6
except Exception as e:  # pragma: no cover
    sys.stderr.write("ERROR: brom_e0_test.py needs brom_d6_test.py in the same folder (%s)\n" % e)
    raise SystemExit(2)

Timeout = d6.Timeout
LinkDown = d6.LinkDown

POLICY_SHA256 = "641862ce10fa140c5c56cb65ba6de4c1aba93129895ed14eaa0a58f036a30c57"

# zlib-compressed forged subtype-7 policy package (policy.bin, 2608 bytes).
POLICY_B64 = """
eNrz9fVltGBgYHDz9HGN9/Rz8weyGYGYlYGH1YBDgcGAC8hhYGHIAZJHOBmgIOGQr68vkwlQ
PNg5xMfZNSiEgQAAmckOxBGfJz4C8QOYQSSYgJCMMHWMDCMZnHi4S+z7K+Ef/R+0DwZuXbNw
w0RmY+n1SWUc857PYWmY/POuOu9ks+C9PEaT5DZ/sJP0T2sPYPoUGvI25ci1rqufN+145i24
bdYElXm53Vu+/zdfLlOwdWH98rOLX+lffqL1PCv3g9bE1QW33y9g2jPb+Y9ximC95iK59vs+
t3YZHr6k2vBH9Eno3MrciC8H3HmPJP7U2L3kdrIju8o/76oa7QOPfJ4opnlzHWe/fMJYKtX8
9en78XkrpbP/Nc+ov1SrslFC4OavVxpPV9vYJLmpvN7JY2HvMcUw5vXR8EPsE+ftM3uppO3f
45H7qH7hstMf70RP+TCl7Oxyd4OON/9/f/dqzPQSEDW0W5bM7wkLh//rSr+93vSbXcBk9crt
PcZLq0SucklNZ37UOHH3Yb95Cn0aBgxxfeK1+/mfJx3qYzdrlbH8uebMGdaHYrHvDBscN2ku
1A17ZHZe7Fjtqoc34o4rV7cxO5y6tS6s/erMs3xrEk+a3+/c+XR+58N9EXr739/aNX3i+WlR
xrw+jg/Vti7fadi17eSNQgudf6dd3D59v/H76mHz22HK7dviz681SHj+4GBgq/SWfUJiEiUi
clOTxCqOt1mfNj0c6MfgUvYmMpH/wAbmdbdWX3kgtfSAj/RPXbOJQmfjZ7klRfLOm2vw+4e2
wtmrDbYsy7tXB3zYu1yEPa+p/cA1prJrVuXTV7Gf/12il2nA01c3bQnLxToRrnOfIttbmOq3
3Zgqx/dYnWWb7oSig2wTZoSK3uWChRMsP+mwQnLPaF5CgPv3fNefaWqZmfqm9NS7+yumHrW/
9Jp1u7DRw9UlkrwCNwQkFrun7gyXtBUQWqPxxGQCH7f4rJY/NQeEe1Oy7a/YzzgyiVV/df+e
2VV+7kJtR049dyi46cWTskts8pHka4Kv0zzNyplUzvz637/TjFG/8wfXzC+LC1/tdv8p82vB
vwcr+cwMP4t/VX6W7m7w94hDw9L4xABR9dYYrVUtmuqcJ8wW+x2ScPnTGbf/b7qu2SvNncoV
WpNum7rouhTevCh35wPb6gd/j924c5Wt++8+BvlM+fAJ3E2miWmWiV6/V2ywjW1dsy085FXU
Ntu6m/x6P69dLhG/2dD5hOvrsirrP7ssFR3CTI3rYw7dZBgFowBe/8qP+DCAlZUujJA2zSgg
HQAAhymiDw==
"""

SPLIT_SHA256 = "4cfff20a629a09463415c5b20c17aab012c8acc53487431ec15df2d423d567fe"

# zlib-compressed split type-1 policy package (3932 bytes): the TLV scan 0x61e6
# hashes the trailing genuine type-1 node (fuse SHA-256 check), while 0x8768
# verifies sig1/sig2/sig3 against the attacker keyrecs at the fixed offsets.
SPLIT_POLICY_B64 = """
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
ng==
"""

STATUS_HINTS = {
    0x0000: "accepted",
    0x1D0C: "one-shot 0x102e0f already used this BROM session (replug to retry)",
    0x1D0D: "E0/E8 gate refused (0x80a8()!=0 and 0x65ea()==0; verified-policy state active)",
    0x1D02: "SLA required / write denied",
    0x700E: "0x63d4 verifier failure at 0x64ec (0x8f2a rejected the package)",
    0x7011: "0x63b2 token mismatch: sig chain + fuse hash passed, token != [0x1033e4]",
    0x706C: "0x5cb8 fuse-hash check failed (keyrec1 is not the genuine stock key)",
}


def policy_blob(path=None, split=False):
    if path:
        data = open(path, "rb").read()
        src = path
    elif split:
        data = zlib.decompress(base64.b64decode(SPLIT_POLICY_B64))
        src = "embedded split type-1 policy"
    else:
        data = zlib.decompress(base64.b64decode(POLICY_B64))
        src = "embedded forged policy"
    if not path:
        expected = SPLIT_SHA256 if split else POLICY_SHA256
        got = hashlib.sha256(data).hexdigest()
        if got != expected:
            raise RuntimeError("policy sha256 mismatch: got %s expected %s (%s)" % (got, expected, src))
    return data, src


def xor16(buf):
    """XOR-16 checksum computed by the ROM receive helper 0xf3ce/f340."""
    x = 0
    even = len(buf) & ~1
    for i in range(0, even, 2):
        x ^= struct.unpack_from("<H", buf, i)[0]
    if len(buf) & 1:
        x ^= buf[-1]
    return x & 0xFFFF


def explain(st):
    hint = STATUS_HINTS.get(st)
    return "0x%04x%s" % (st, " (%s)" % hint if hint else "")


class BromE0:
    """0xE0 / 0xE8 policy-package upload on top of a d6.Brom instance."""

    def __init__(self, brom):
        self.brom = brom
        self.link = brom.link

    def _status(self, timeout_s=2.0):
        return struct.unpack(">H", self.link.read_exact(2, timeout_s))[0]

    def attempt(self, cmd, blob, tail_timeout=1.0):
        """Send 0xE0 or 0xE8 with `blob`. Returns a result dict."""
        res = {"cmd": cmd, "uploaded": False}
        print("sending 0x%02X with %d-byte policy package..." % (cmd, len(blob)))
        if not self.brom.echo(bytes([cmd])):
            raise RuntimeError("0x%02X command echo failed" % cmd)
        if not self.brom.echo(struct.pack(">I", len(blob))):
            raise RuntimeError("0x%02X length echo failed" % cmd)

        pre = self._status()
        res["pre"] = pre
        print("  pre-upload status: %s" % explain(pre))
        if pre > 0xFF:
            return res

        self.link.write(blob)
        res["uploaded"] = True

        try:
            cks = self._status(3.0)
        except Timeout:
            print("  upload accepted, but no checksum word arrived (device may have reset/dropped)")
            return res
        res["checksum"] = cks
        exp = xor16(blob)
        res["checksum_ok"] = (cks == exp)
        print("  upload checksum : 0x%04x (expected 0x%04x)%s" % (
            cks, exp, "" if cks == exp else "  <-- MISMATCH"))

        st = self._status(3.0)
        res["status"] = st
        print("  final status    : %s" % explain(st))

        if cmd == 0xE8:
            try:
                extra = self._status(tail_timeout)
                res["extra"] = extra
                print("  extra [0x102dd8]: 0x%04x" % extra)
            except Timeout:
                print("  extra [0x102dd8]: (no word received)")
        return res


def d4_probe(brom, label):
    print("%s: 0xD4 write32 0x100a00 <- 0x41414141 ..." % label)
    try:
        st = brom.write32(0x100A00, 0x41414141)
    except (Timeout, LinkDown) as e:
        print("  link error: %s" % e)
        return None
    if st is None:
        print("  no status (echo failed)")
        return None
    print("  status: %s" % explain(st))
    return st


def cmd_probe(args):
    link, brom = d6.open_brom(args)
    try:
        st = d4_probe(brom, "SLA probe")
        if st == 0:
            print("RESULT: 0xD4 write32 accepted -> SLA is not enforced in this session")
        elif st is not None and st > 0xFF:
            print("RESULT: 0xD4 write32 denied (0x%04x) -> SLA enforced" % st)
    finally:
        link.close()
    return 0


def cmd_attempt(args, cmd):
    blob, src = policy_blob(args.policy, split=(args.mode == "split"))
    print("policy source:", src)
    print("policy sha256: %s (%d bytes)" % (hashlib.sha256(blob).hexdigest(), len(blob)))
    link, brom = d6.open_brom(args)
    try:
        base = None
        if not args.no_probe:
            base = d4_probe(brom, "baseline SLA probe")
        print()
        e0 = BromE0(brom)
        res = e0.attempt(cmd, blob)

        if not args.no_probe:
            print()
            after = d4_probe(brom, "post-attempt SLA probe")
        else:
            after = None

        print()
        if res.get("pre", 0) > 0xFF:
            print("RESULT: 0x%02X refused before blob upload (%s)" % (cmd, explain(res["pre"])))
            if res["pre"] == 0x1D0D:
                print("  Gate refused because 0x80a8()!=0 and 0x65ea()==0 (verified policy")
                print("  state bit 8 set); a fresh session normally allows the upload.")
        elif res.get("status") == 0:
            print("RESULT: policy package ACCEPTED (final status 0x0000).")
            if res.get("extra") is not None:
                print("  E8 extra word [0x102dd8]: 0x%04x" % res["extra"])
            if after == 0:
                print("  Post-attempt 0xD4 write32 was accepted -> SLA no longer required in this session!")
            elif after is not None:
                print("  Post-attempt 0xD4 write32 status %s -> SLA still enforced." % explain(after))
        elif "status" in res:
            print("RESULT: package uploaded and rejected by 0x63d4 (final status %s)." % explain(res["status"]))
            if res["status"] == 0x7011:
                print("  The fuse-hash check and all three PSS signatures passed; only the")
                print("  token check (nodeC+0x10 vs 0x1033e4) failed. Send this output.")
            if res.get("extra") is not None:
                print("  E8 extra word [0x102dd8]: 0x%04x" % res["extra"])
            if after is not None and after == 0:
                print("  WARNING: 0xD4 write32 accepted nevertheless; check baseline probe.")
        else:
            print("RESULT: incomplete exchange (no final status).")
        if res.get("uploaded"):
            print("note: 0x102e0f one-shot is now set; replug the phone before another E0/E8 try.")
        if base == 0:
            print("note: baseline already had SLA not required (0xD4 accepted before E0/E8).")
    finally:
        link.close()
    return 0


def main():
    ap = argparse.ArgumentParser(description="MT6789 BootROM 0xE0/0xE8 MMM policy-package test")
    ap.add_argument("mode", nargs="?", default="e0", choices=["e0", "e8", "probe", "split"])
    ap.add_argument("--port", help="serial/VCOM port (e.g. COM7 or /dev/ttyACM0); default auto-detects BROM USB or serial")
    ap.add_argument("--wait", type=float, default=30.0, help="seconds to wait for/connect to a BROM session")
    ap.add_argument("--libusb", metavar="DLL", help="path to libusb-1.0.dll or libusb0.dll (Windows)")
    ap.add_argument("--policy", metavar="FILE", help="override the embedded policy.bin with a custom blob")
    ap.add_argument("--no-probe", action="store_true", help="skip the before/after 0xD4 write32 SLA probes")
    args = ap.parse_args()
    d6.args_port = args.port
    d6.LIBUSB_DLL = args.libusb
    try:
        if args.mode == "probe":
            rc = cmd_probe(args)
        else:
            rc = cmd_attempt(args, 0xE8 if args.mode == "e8" else 0xE0)
    except KeyboardInterrupt:
        print("\ninterrupted (Ctrl+C)")
        return 130
    except Exception as e:
        import traceback
        tb = traceback.extract_tb(e.__traceback__)
        loc = " (%s:%d)" % (os.path.basename(tb[-1].filename), tb[-1].lineno) if tb else ""
        print("ERROR: %s: %s%s" % (type(e).__name__, e, loc))
        if os.environ.get("BROM_DEBUG"):
            traceback.print_exc()
        return 1
    return rc or 0


if __name__ == "__main__":
    sys.exit(main())
