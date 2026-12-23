#!/usr/bin/env python3
"""MT6789 BootROM 0xDA pre-SLA SRAM window test (hardware).

Re-investigation finding (2026-12-22): command 0xDA ("register access" in
older BROMs) is reachable WITHOUT SLA and writes/reads SRAM through a small
window table, bypassing the 0xD4 memory policy (0xf700):

  0xDA (0xf99a) wire format, big-endian 4-byte words:
    host: 0xDA (echoed by ROM)
    host: mode   (echoed)   bit0 = 1 write / 0 read, bit1 = window select
    host: offset (echoed)   relative to the selected window base
    host: length (echoed)
    rom:  status (2 bytes)
          status 0x1d1a = offset out of range, 0x1d1b = bad length,
          0x1d1c = offset+length overflow
    if status <= 0xff:
      read  (bit0=0): rom -> host  `length` bytes, then 2-byte status
      write (bit0=1): host -> rom  `length` bytes, then 2-byte status

  window select (bit1): 1 -> base 0x100004, span 0x2c (0x100004..0x100030)
                         0 -> base 0x100030, span 0x10 (0x100030..0x100040)
  write mode also sets the 0x102e0e "write seen" flag used by the 0xD6 gate.
  The 0x100000..0x100004 "RESV" word is NOT reachable.

What is in the windows (static + emulation):
  0x100004..0x100008  (unknown / canary slot, persists across warm boot)
  0x100008            fuse-mask word read by 0x11366 (chunk 0x11 auth) only
                      when [0x102dcc]==0x25252525 (boot mode 2 from
                      [0x1000a000]&0xf)
  0x100020..0x100030  16-byte magic consumed by 0x7a8a:
                      0x4624c527, 0xcca83cbd, 0x6c2f2ba2, 0xc0a0ce90
                      gated by eFuse 0x11c10060 bit 11 (0x8076):
                        bit clear -> 0x7a8a returns 1 unconditionally
                        bit set   -> magic must match, then zeroes it and
                                     sets state byte 0x102ced=1, returns 1
  0x100030..0x100040  always zeroed by boot init 0xe110

Boot init 0xe110 wipes 0x100000..0x100030 ONLY when [0x100000] != "RESV"
(0x56534552); otherwise it only zeroes 0x100030..0x100040.  "RESV" is left
there by the first boot, so pre-SLA DA writes to 0x100004..0x10002f survive
a warm reset and are seen by the next BROM boot (scan+verify runs 0x7af0 ->
0x7a8a before the protocol loop).

Modes (each needs a fresh BROM session unless stated: power off, hold
vol+/vol- (or all keys), plug USB, then run the script):

  read      dump both DA windows pre-SLA.  Read-only, nothing changed.

  write     write a canary at 0x100004 and the mask at 0x100008 via 0xDA,
            read back.  Add --magic to also write the 16-byte magic at
            0x100020.  No reset.

  persist   write canary+mask, read back, warm-reset via 0xD4 to the
            0x10007000 RGU/WDT block, wait for a new BROM session and dump
            the windows again.  Shows whether BROM SRAM survives the reset.

  magic     like persist but also writes the 16-byte magic.  After the
            warm reset the read-back tells the story:
              canary intact, magic zeroed -> 0x7a8a ran and consumed it
                (eFuse 0x11c10060 bit 11 is set; the 0x7af0 path got fp=1)
              canary intact, magic intact -> 0x7a8a returned 1 without
                consuming (eFuse bit 11 clear)
              canary zeroed -> SRAM was wiped by the reset; inconclusive.

  reset     only perform the warm reset and wait for BROM again.

  check     alias for read (run after a manual reset/replug).

Everything written is volatile BROM SRAM only; nothing touches flash or
eFuse.  Power off (or remove power) to discard.  Writing the magic makes
the next BROM boot take the 0x7af0 branch (0x79a8 -> 0x7734/0x778c which
pokes 0x1000a0d8 config bits); its side effects are not fully known - use
the `magic` mode only if you want to test that path.

Transport: identical to brom_d6_test.py (imports it; keep both files in the
same folder).  Auto-detects BROM USB 0x0e8d:0x0003 via pyusb, or a
MediaTek/VCOM serial port with --port COM7 / --port /dev/ttyACM0.
"""

import argparse
import os
import struct
import sys
import time

try:
    import brom_d6_test as d6
except Exception as e:  # pragma: no cover
    sys.stderr.write("ERROR: brom_da_test.py needs brom_d6_test.py in the same folder (%s)\n" % e)
    raise SystemExit(2)

Timeout = d6.Timeout
LinkDown = d6.LinkDown

WIN1_BASE = 0x100004
WIN1_SPAN = 0x2C
WIN0_BASE = 0x100030
WIN0_SPAN = 0x10
MAGIC = struct.pack("<IIII", 0x4624C527, 0xCCA83CBD, 0x6C2F2BA2, 0xC0A0CE90)

RGU_BASE = 0x10007000
RGU_OFF_MODE = 0x00
RGU_OFF_RESTART = 0x08
RGU_OFF_SWRST = 0x14
RGU_WDT_MODE_RESET = 0x22000005
RGU_WDT_SWRST_KEY = 0x1209
RGU_WDT_RESTART_KEY = 0x1971


def _be32(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


def _le32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


class BromDA:
    """0xDA window access on top of a d6.Brom instance."""

    def __init__(self, brom):
        self.brom = brom
        self.link = brom.link

    def _echo(self, data):
        return self.brom.echo(data)

    def _status(self, timeout_s=2.0):
        return struct.unpack(">H", self.link.read_exact(2, timeout_s))[0]

    def transfer(self, mode, offset, length, data=None, data_timeout=2.0):
        """One 0xDA request. Returns (status, payload).

        For reads payload is the `length` bytes returned by the ROM.
        For writes data must be `length` bytes; payload is b"".
        `status` is the first status word (an error > 0xff stops there) or
        the final status word after the payload.
        """
        is_write = bool(mode & 1)
        if is_write:
            if data is None or len(data) != length:
                raise ValueError("write needs exactly %d bytes" % length)
        if not self._echo(b"\xda"):
            raise RuntimeError("0xDA command echo failed")
        for w in (mode, offset, length):
            if not self._echo(_be32(w)):
                raise RuntimeError("0xDA argument echo failed (mode=%#x off=%#x len=%#x)" % (mode, offset, length))
        st = self._status()
        if st > 0xFF:
            return st, b""
        if is_write:
            self.link.write(data)
            st2 = self._status()
            return st2, b""
        payload = self.link.read_exact(length, data_timeout) if length else b""
        st2 = self._status()
        return st2, payload

    def read_win1(self, offset, length):
        if offset < 0 or length < 0 or offset + length > WIN1_SPAN:
            raise ValueError("win1 range [%#x,%#x) outside 0x%x..0x%x" % (offset, offset + length, WIN1_BASE, WIN1_BASE + WIN1_SPAN))
        return self.transfer(0x2, offset, length)

    def write_win1(self, offset, data):
        if offset < 0 or offset + len(data) > WIN1_SPAN or not data:
            raise ValueError("win1 range outside 0x%x..0x%x" % (WIN1_BASE, WIN1_BASE + WIN1_SPAN))
        return self.transfer(0x3, offset, len(data), data)

    def read_win0(self, offset, length):
        if offset < 0 or length < 0 or offset + length > WIN0_SPAN:
            raise ValueError("win0 range outside 0x%x..0x%x" % (WIN0_BASE, WIN0_BASE + WIN0_SPAN))
        return self.transfer(0x0, offset, length)

    def write_win0(self, offset, data):
        if offset < 0 or offset + len(data) > WIN0_SPAN or not data:
            raise ValueError("win0 range outside 0x%x..0x%x" % (WIN0_BASE, WIN0_BASE + WIN0_SPAN))
        return self.transfer(0x1, offset, len(data), data)


def hexdump_line(addr, data):
    hexs = " ".join("%02x" % b for b in data)
    txt = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return "  %08x  %-32s  |%s|" % (addr, hexs, txt)


def dump_windows(da):
    print("0xDA window 1 (mode 2, base 0x%08x span 0x%x):" % (WIN1_BASE, WIN1_SPAN))
    st, d1 = da.read_win1(0, WIN1_SPAN)
    if st > 0xFF:
        print("  ERROR status 0x%04x" % st)
        d1 = b""
    else:
        print("  status 0x%04x" % st)
        for i in range(0, len(d1), 16):
            print(hexdump_line(WIN1_BASE + i, d1[i:i + 16]))
    print("0xDA window 0 (mode 0, base 0x%08x span 0x%x):" % (WIN0_BASE, WIN0_SPAN))
    st, d0 = da.read_win0(0, WIN0_SPAN)
    if st > 0xFF:
        print("  ERROR status 0x%04x" % st)
        d0 = b""
    else:
        print("  status 0x%04x" % st)
        for i in range(0, len(d0), 16):
            print(hexdump_line(WIN0_BASE + i, d0[i:i + 16]))
    return d1, d0


def summarize(d1):
    if len(d1) < WIN1_SPAN:
        print("  (no window 1 data)")
        return
    canary = _le32(d1, 0x00)      # 0x100004
    mask = _le32(d1, 0x04)        # 0x100008
    magic = d1[0x1C:0x2C]         # 0x100020..0x10002c
    print("  0x100004 canary : 0x%08x" % canary)
    print("  0x100008 mask   : 0x%08x" % mask)
    print("  0x100020 magic  : %s%s" % (magic.hex(), "  <-- MATCHES" if magic == MAGIC else ""))
    print("  0x100020..2c as LE words: " + " ".join("0x%08x" % _le32(magic, i) for i in range(0, 16, 4)))


def write_steps(da, canary, mask, magic):
    print("writing canary 0x%08x at 0x100004 ..." % canary)
    st, _ = da.write_win1(0x00, struct.pack("<I", canary))
    print("  status 0x%04x" % st)
    if mask:
        print("writing mask 0x%08x at 0x100008 ..." % mask)
        st, _ = da.write_win1(0x04, struct.pack("<I", mask))
        print("  status 0x%04x" % st)
    if magic:
        print("writing 16-byte magic at 0x100020 ...")
        st, _ = da.write_win1(0x1C, MAGIC)
        print("  status 0x%04x" % st)
    print("read-back:")
    dump_windows(da)


def do_reset(da, style="rgu"):
    """Warm-reset the SoC through the pre-SLA-allowed RGU/WDT block (0xD4).

    The ROM's own reset sequences:
      0xbfc8: [0x10007004]=len, [0x10007008]=0x1971, [0x10007000]=0x22000005
      0xbfa8: [0x10007000]=(old&~8)|0x22000000, [0x10007014]=0x1209
    We write MODE=0x22000005 then SWRST=0x1209; if the link survives we also
    try the alternate mode 0x22000014 then SWRST again.
    Returns True if the link dropped / writes failed (reset likely happened),
    False if the device answered everything.
    """
    print("warm reset via 0xD4 writes to 0x%08x (RGU/WDT)..." % RGU_BASE)
    attempts = [
        (RGU_OFF_MODE, RGU_WDT_MODE_RESET),
        (RGU_OFF_SWRST, RGU_WDT_SWRST_KEY),
    ]
    if style == "full":
        attempts = [
            (RGU_OFF_RESTART, RGU_WDT_RESTART_KEY),
            (RGU_OFF_MODE, 0x22000014),
            (RGU_OFF_SWRST, RGU_WDT_SWRST_KEY),
        ]
    alive = True
    for off, val in attempts:
        if not alive:
            break
        try:
            st = da.brom.write32(RGU_BASE + off, val)
            print("  D4 write32 0x%08x <- 0x%08x -> status %s" % (
                RGU_BASE + off, val, "None" if st is None else "0x%04x" % st))
            if st is None:
                alive = False
        except (Timeout, LinkDown) as e:
            print("  0xD4 write32 0x%08x <- 0x%08x: link gone (%s) -> reset likely" % (
                RGU_BASE + off, val, e))
            alive = False
    if alive:
        print("  device still answered after the reset writes")
    return not alive


def reopen_brom(args):
    """Wait for a new BROM session after a reset and return (link, da)."""
    deadline = time.time() + args.wait
    print("waiting up to %.1fs for BROM USB 0e8d:0003 (or serial) after reset..." % args.wait)
    while True:
        left = deadline - time.time()
        if left <= 0:
            break
        args2 = argparse.Namespace(**vars(args))
        args2.wait = left
        try:
            link, brom = d6.open_brom(args2)
            return link, BromDA(brom)
        except RuntimeError:
            continue
        except Exception as e:
            d6.note_once("reopen: %s: %s" % (type(e).__name__, e))
            time.sleep(0.1)
    raise RuntimeError("no new BROM session within %.1fs (hold the BROM keys through the reset)" % args.wait)


def cmd_read(args):
    link, brom = d6.open_brom(args)
    try:
        da = BromDA(brom)
        d1, _ = dump_windows(da)
        summarize(d1)
    finally:
        link.close()
    return 0


def cmd_write(args):
    link, brom = d6.open_brom(args)
    try:
        da = BromDA(brom)
        print("pre-write dump:")
        dump_windows(da)
        write_steps(da, args.canary, args.mask, args.magic)
    finally:
        link.close()
    return 0


def _read_after_reset(args):
    try:
        link, da = reopen_brom(args)
    except RuntimeError as e:
        print("ERROR: %s" % e)
        print("If the phone is still off/BROM, replug it holding vol+/vol- and run: "
              "python brom_da_test.py check")
        return None, None
    return link, da


def cmd_reset(args):
    link, brom = d6.open_brom(args)
    try:
        da = BromDA(brom)
        do_reset(da, args.style)
    finally:
        try:
            link.close()
        except Exception:
            pass
    if not args.no_wait:
        link2, da2 = _read_after_reset(args)
        if link2 is not None:
            print("BROM came back after reset; reading windows:")
            d1, _ = dump_windows(da2)
            summarize(d1)
            link2.close()
    return 0


def cmd_persist(args):
    link, brom = d6.open_brom(args)
    try:
        da = BromDA(brom)
        print("baseline dump:")
        dump_windows(da)
        write_steps(da, args.canary, args.mask, False)
        print()
        do_reset(da, args.style)
    finally:
        try:
            link.close()
        except Exception:
            pass
    time.sleep(0.2)
    link2, da2 = _read_after_reset(args)
    if link2 is None:
        return 1
    try:
        print("after reset:")
        d1, _ = dump_windows(da2)
        summarize(d1)
        if len(d1) == WIN1_SPAN:
            got = _le32(d1, 0x00)
            print()
            print("RESULT: canary 0x%08x %s (expected 0x%08x) -> SRAM %s across warm reset" % (
                got, "survived" if got == args.canary else "did NOT survive",
                args.canary, "persists" if got == args.canary else "was wiped"))
    finally:
        link2.close()
    return 0


def cmd_magic(args):
    link, brom = d6.open_brom(args)
    try:
        da = BromDA(brom)
        print("baseline dump:")
        dump_windows(da)
        write_steps(da, args.canary, args.mask, True)
        print()
        do_reset(da, args.style)
    finally:
        try:
            link.close()
        except Exception:
            pass
    time.sleep(0.2)
    link2, da2 = _read_after_reset(args)
    if link2 is None:
        return 1
    try:
        print("after reset:")
        d1, _ = dump_windows(da2)
        summarize(d1)
        if len(d1) == WIN1_SPAN:
            canary = _le32(d1, 0x00)
            magic = d1[0x1C:0x2C]
            print()
            if canary != args.canary:
                print("RESULT: canary was wiped -> SRAM did not survive the reset; "
                      "magic result inconclusive (magic now %s)" % magic.hex())
            elif magic == MAGIC:
                print("RESULT: SRAM survived; magic STILL PRESENT -> 0x7a8a returned 1 without "
                      "consuming it (eFuse 0x11c10060 bit 11 is clear, or 0x7af0 did not run)")
            elif magic == b"\x00" * 16:
                print("RESULT: SRAM survived; magic was CONSUMED at boot -> 0x7a8a matched it, "
                      "zeroed it and set 0x102ced=1 (eFuse 0x11c10060 bit 11 set; 0x7af0 ran with fp=1)")
            else:
                print("RESULT: SRAM survived; magic changed to %s (unexpected)" % magic.hex())
    finally:
        link2.close()
    return 0


def main():
    ap = argparse.ArgumentParser(description="MT6789 BootROM 0xDA pre-SLA SRAM window test")
    ap.add_argument("mode", nargs="?", default="read",
                    choices=["read", "check", "write", "persist", "magic", "reset"])
    ap.add_argument("--port", help="serial/VCOM port (e.g. COM7 or /dev/ttyACM0); default auto-detects BROM USB or serial")
    ap.add_argument("--wait", type=float, default=30.0, help="seconds to wait for/connect to a BROM session")
    ap.add_argument("--libusb", metavar="DLL", help="path to libusb-1.0.dll or libusb0.dll (Windows)")
    ap.add_argument("--canary", type=lambda s: int(s, 0), default=0xA5A55A5A,
                    help="32-bit canary written at 0x100004 (default 0xA5A55A5A)")
    ap.add_argument("--mask", type=lambda s: int(s, 0), default=0x42000002,
                    help="32-bit mask written at 0x100008 (default 0x42000002; use 0 to skip)")
    ap.add_argument("--magic", action="store_true", help="(write mode) also write the 16-byte magic at 0x100020")
    ap.add_argument("--style", choices=["rgu", "full"], default="rgu",
                    help="warm reset write sequence (rgu: MODE=0x22000005 then SWRST=0x1209; full: RESTART+alt MODE+SWRST)")
    ap.add_argument("--no-wait", action="store_true", help="(reset mode) do not wait for BROM to come back")
    args = ap.parse_args()
    d6.args_port = args.port
    d6.LIBUSB_DLL = args.libusb
    fn = {"read": cmd_read, "check": cmd_read, "write": cmd_write,
          "persist": cmd_persist, "magic": cmd_magic, "reset": cmd_reset}[args.mode]
    try:
        rc = fn(args)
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
