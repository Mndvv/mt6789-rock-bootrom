#!/usr/bin/env python3
"""Test the MT6789 BROM 0xD6 (JUMP_BL) pre-write SLA gate bypass.

In the MT6789 V6 BootROM, 0xD6 only requires SLA when a write command was
already sent in the current BROM session (byte 0x102e0e in SRAM):

    if (sla_required() && [0x102ddc] == 0 && [0x102e0e] != 0) -> reject 0x1d0d

0x102ddc is "SLA passed"; 0x102e0e is set by 0xD2/0xD3/0xD4 and by 0xDA writes.
So a fresh session that sends 0xD6 before any write should skip the SLA check
and jump to the verified preloader slot.

Modes (each needs a fresh BROM session: power off, hold vol+ / vol- (or all
keys), plug USB, then run the script):

  probe   (default) no writes at all: 0xFD (GET_HW_CODE) then 0xD6.
          Expected if the bypass is live: status 0x0000, then the device
          drops off BROM (it jumps into the preloader and boots).
          Expected if the gate is solid: status 0x1d0d and device stays.

  block   first send a policy-denied 0xD4 write32 to 0x100a00 (it is rejected
          with 0x1d02 but still sets the write-seen flag), then 0xD6.
          Expected: 0x0000 then 0x1d0d, device stays in BROM.

  both    run probe, then wait for you to replug into BROM and run block.

Transport: auto-detects the BROM USB device (0x0e8d:0x0003) via pyusb as soon
as it enumerates (polls every ~20 ms, no manual port needed), or a MediaTek /
ttyACM / ttyUSB serial port with --port COM7 / --port /dev/ttyACM0 (omitting
--port also falls back to an auto-detected serial port).

Watchdog: BROM resets itself if the host does not talk to it soon after plug-in,
and on newer SoCs the USB-DL window is short. The script waits for the device
and sends the handshake in the same tight loop, with short timeouts, so the
first byte goes out within milliseconds of the port appearing. Use --wait N to
keep polling for a fresh BROM session (default 30 s). If the device drops before
any status word, that is reported separately from a 0xD6 jump (a jump
re-enumerates as MediaTek preloader USB 0x0e8d:0x2000; a watchdog reset does
not).
"""

import argparse
import os
import struct
import sys
import time

VID = 0x0E8D
PID_BROM = 0x0003
PID_PRELOADER = 0x2000
KNOWN_PIDS = {
    0x0003: "brom", 0x2000: "preloader", 0x2001: "da",
    0x20FF: "preloader", 0x3000: "preloader", 0x6000: "preloader",
}
_ERR_SEEN = set()


class Timeout(Exception):
    pass


class LinkDown(Exception):
    pass


def note_once(msg):
    if msg not in _ERR_SEEN:
        _ERR_SEEN.add(msg)
        print("note:", msg)


LIBUSB_DLL = None
_USB_BACKEND = None
_USB_BACKEND_TRIED = False


def _win_dll_locations():
    dirs = []
    try:
        dirs.append(os.path.dirname(os.path.abspath(__file__)))
    except Exception:
        pass
    windir = os.environ.get("SystemRoot") or r"C:\Windows"
    dirs += [
        os.path.join(windir, "System32"),
        os.path.join(windir, "SysWOW64"),
        os.path.join(windir, "System32", "DriverStore", "FileRepository"),
        r"C:\Program Files\libusb",
        r"C:\Program Files (x86)\libusb",
        r"C:\Program Files (x86)\LibUSB-Win32",
        r"C:\libusb",
    ]
    dirs += [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
    out = []
    for d in dirs:
        if d and os.path.isdir(d) and d not in out:
            out.append(d)
    return out


def _dll_names_for(candidate):
    c = candidate.lower()
    if c in ("usb-1.0", "libusb-1.0", "libusb1", "libusb-1.0.dll"):
        return ["libusb-1.0.dll"]
    if c in ("libusb0", "usb-0.1", "libusb0.dll"):
        return ["libusb0.dll"]
    if c == "usb":
        return ["libusb-1.0.dll", "libusb0.dll"]
    return [c if c.endswith(".dll") else c + ".dll"]


def _find_win_dll(candidate):
    if LIBUSB_DLL:
        return LIBUSB_DLL if candidate.lower() != "libusb0" or LIBUSB_DLL.lower().endswith("libusb0.dll") else None
    names = _dll_names_for(candidate)
    for d in _win_dll_locations():
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return p
    return None


def usb_backend():
    global _USB_BACKEND, _USB_BACKEND_TRIED
    if _USB_BACKEND_TRIED:
        return _USB_BACKEND
    _USB_BACKEND_TRIED = True
    try:
        import usb.core
        # usb.backend is a subpackage attribute that only exists once a backend
        # module is imported; without this, usb.backend raises AttributeError.
        import usb.backend.libusb1 as libusb1
        import usb.backend.libusb0 as libusb0
    except Exception as e:
        note_once("pyusb unavailable (%s). Install it with: pip install pyusb" % e)
        return None
    finders = []
    if LIBUSB_DLL:
        if not os.path.isfile(LIBUSB_DLL):
            note_once("--libusb path not found: %s" % LIBUSB_DLL)
        finders.append(_find_win_dll)
    try:
        import libusb_package
        finders.append(libusb_package.find)
    except Exception:
        pass
    if sys.platform.startswith("win"):
        finders.append(_find_win_dll)
    finders.append(None)
    for finder in finders:
        for mod, label in ((libusb1, "libusb-1.0"), (libusb0, "libusb0")):
            try:
                b = mod.get_backend(find_library=finder)
            except Exception:
                b = None
            if b is not None:
                _USB_BACKEND = b
                note_once("usb backend loaded: %s" % label)
                return b
    note_once("libusb backend unavailable: no loadable libusb-1.0.dll or libusb0.dll. "
              "On Windows put libusb-1.0.dll next to this script, install it with "
              "'pip install libusb-package', or pass --libusb C:\\path\\to\\libusb-1.0.dll. "
              "Zadig installs the device driver (WinUSB or libusb-win32); the DLL is separate, "
              "or use the stock MediaTek VCOM COM port.")
    return None


class UsbLink:
    def __init__(self, vid=VID, pid=PID_BROM):
        import usb.core
        import usb.util
        backend = usb_backend()
        if backend is None:
            raise RuntimeError("libusb backend not available")
        dev = usb.core.find(idVendor=vid, idProduct=pid, backend=backend)
        if dev is None:
            raise RuntimeError(
                "BROM 0e8d:0003 not visible to libusb (on Windows it is only visible when "
                "bound to WinUSB/libusb; with the stock MediaTek VCOM driver use the COM port)"
            )
        self.dev = dev
        for _ in range(2):
            try:
                dev.set_configuration()
                break
            except Exception as e:
                note_once("set_configuration: %s" % e)
        try:
            cfg = dev.get_active_configuration()
        except Exception:
            cfgs = dev.configurations()
            if not cfgs:
                raise RuntimeError("no USB configuration descriptor for 0e8d:0003")
            cfg = cfgs[0]
        # BROM is a CDC-ACM device: intf 0 (class 0x02) is control, the data
        # interface (class 0x0A, usually intf 1) carries the bulk IN/OUT pair.
        ctrl_if = None
        bulk_if = None
        ep_out = ep_in = None
        for intf in cfg:
            if intf.bInterfaceClass == 0x02 and ctrl_if is None:
                ctrl_if = intf
            i_in = i_out = None
            for ep in intf:
                if usb.util.endpoint_type(ep.bmAttributes) != usb.util.ENDPOINT_TYPE_BULK:
                    continue
                if ep.bEndpointAddress & 0x80:
                    i_in = ep
                else:
                    i_out = ep
            if i_in is not None and i_out is not None and \
                    (bulk_if is None or intf.bInterfaceClass == 0x0A):
                bulk_if, ep_in, ep_out = intf, i_in, i_out
        if bulk_if is None:
            raise RuntimeError("no interface with bulk IN+OUT endpoints on 0e8d:0003")
        try:
            if dev.is_kernel_driver_active(bulk_if.bInterfaceNumber):
                dev.detach_kernel_driver(bulk_if.bInterfaceNumber)
        except Exception:
            pass
        if ctrl_if is not None and ctrl_if.bInterfaceNumber != bulk_if.bInterfaceNumber:
            try:
                usb.util.claim_interface(dev, ctrl_if.bInterfaceNumber)
            except Exception as e:
                note_once("claim control interface %d: %s" % (ctrl_if.bInterfaceNumber, e))
        try:
            usb.util.claim_interface(dev, bulk_if.bInterfaceNumber)
        except Exception as e:
            raise RuntimeError(
                "claim interface %d failed: %s (on Windows the driver bound to 0e8d:0003 "
                "must be WinUSB/libusb; close Antumbra/mtkclient and retry)"
                % (bulk_if.bInterfaceNumber, e)
            )
        self.ep_out = ep_out
        self.ep_in = ep_in

    def write(self, data):
        import usb.core
        try:
            self.ep_out.write(data, timeout=1500)
        except usb.core.USBError as e:
            raise LinkDown(str(e))

    def read_some(self, n, timeout_s):
        import usb.core
        ms = max(1, int(timeout_s * 1000))
        try:
            return bytes(self.ep_in.read(n, timeout=ms))
        except usb.core.USBError as e:
            if getattr(e, "errno", None) == 110 or "timed out" in str(e).lower() \
                    or e.__class__.__name__ == "USBTimeoutError":
                raise Timeout(str(e))
            raise LinkDown(str(e))

    def read_exact(self, n, timeout_s):
        buf = bytearray()
        end = time.time() + timeout_s
        while len(buf) < n:
            left = end - time.time()
            if left <= 0:
                raise Timeout("need %d bytes, got %d" % (n, len(buf)))
            buf += self.read_some(n - len(buf), min(left, 0.5))
        return bytes(buf)

    def close(self):
        import usb.util
        try:
            usb.util.dispose_resources(self.dev)
        except Exception:
            pass


class SerialLink:
    def __init__(self, port, baud=115200):
        import serial
        # Like penumbra's serial backend on BROM: do not touch DTR/RTS.
        ser = serial.Serial()
        ser.port = port
        ser.baudrate = baud
        ser.timeout = 0.5
        ser.write_timeout = 1.5
        ser.dsrdtr = False
        ser.rtscts = False
        ser._dtr_state = False
        ser._rts_state = False
        ser.open()
        self.ser = ser

    def write(self, data):
        try:
            self.ser.write(data)
            self.ser.flush()
        except Exception as e:
            raise LinkDown(str(e))

    def read_some(self, n, timeout_s):
        self.ser.timeout = timeout_s
        try:
            data = self.ser.read(n)
        except Exception as e:
            raise LinkDown(str(e))
        if not data:
            raise Timeout("serial read timeout")
        return bytes(data)

    def read_exact(self, n, timeout_s):
        buf = bytearray()
        end = time.time() + timeout_s
        while len(buf) < n:
            left = end - time.time()
            if left <= 0:
                raise Timeout("need %d bytes, got %d" % (n, len(buf)))
            buf += self.read_some(n - len(buf), min(left, 0.5))
        return bytes(buf)

    def close(self):
        try:
            self.ser.close()
        except Exception:
            pass


class Brom:
    def __init__(self, link):
        self.link = link

    def handshake(self, tries=3, byte_timeout=0.25):
        seq = b"\xa0\x0a\x50\x05"
        expect = bytes((~b) & 0xFF for b in seq)
        for _ in range(tries):
            got = b""
            try:
                for b in seq:
                    self.link.write(bytes([b]))
                    got += self.link.read_exact(1, byte_timeout)
            except (Timeout, LinkDown):
                got = b""
            if got == expect:
                print("handshake ok:", got.hex())
                return True
        return False

    def echo(self, data, timeout_s=2.0):
        self.link.write(data)
        r = self.link.read_exact(len(data), timeout_s)
        if r != data:
            print("  echo mismatch: sent %s got %s" % (data.hex(), r.hex()))
            return False
        return True

    def hwcode(self):
        if not self.echo(b"\xfd"):
            return None
        res = self.link.read_exact(4, 2.0)
        hw, st = struct.unpack(">HH", res)
        return hw, st

    def write32(self, addr, value):
        if not self.echo(b"\xd4"):
            return None
        if not self.echo(struct.pack(">I", addr)):
            return None
        if not self.echo(struct.pack(">I", 1)):
            return None
        st = struct.unpack(">H", self.link.read_exact(2, 2.0))[0]
        if st <= 0xFF:
            if not self.echo(struct.pack(">I", value)):
                return st
            st2 = struct.unpack(">H", self.link.read_exact(2, 2.0))[0]
            return st2
        return st

    def jump_bl(self, window_s=3.0):
        """Send 0xD6 and collect status words until timeout/drop."""
        if not self.echo(b"\xd6"):
            return None, "echo"
        words = []
        dropped = False
        end = time.time() + window_s
        while time.time() < end:
            try:
                w = self.link.read_exact(2, min(0.8, max(0.05, end - time.time())))
            except Timeout:
                break
            except LinkDown as e:
                dropped = True
                print("  link dropped:", e)
                break
            val = struct.unpack(">H", w)[0]
            words.append(val)
            print("  status word: 0x%04x" % val)
            if val == 0x1D0D or (val >= 0x100 and len(words) > 1):
                try:
                    w2 = self.link.read_exact(2, 0.3)
                    print("  trailing bytes:", w2.hex())
                except (Timeout, LinkDown):
                    pass
                break
        return words, dropped


def serial_ports():
    try:
        from serial.tools import list_ports
        return list(list_ports.comports())
    except Exception as e:
        note_once("pyserial unavailable: %s (pip install pyserial)" % e)
        return []


def mtk_usb_ids():
    try:
        import usb.core
        backend = usb_backend()
        if backend is None:
            return []
        devs = usb.core.find(find_all=True, idVendor=VID, backend=backend)
        return [(d.idVendor, d.idProduct) for d in devs]
    except Exception as e:
        note_once("usb enumeration failed: %s" % e)
        return []


def mtk_pids():
    pids = [pid for _, pid in mtk_usb_ids()]
    for p in serial_ports():
        vid = getattr(p, "vid", None)
        pid = getattr(p, "pid", None)
        if vid == VID and pid is not None and pid not in pids:
            pids.append(pid)
    return pids


def brom_present():
    return PID_BROM in mtk_pids()


def find_serial_port():
    brom = []
    mtk = []
    others = []
    # penumbra scans serial ports in reverse: the newest / highest COM port first.
    for p in reversed(serial_ports()):
        vid = getattr(p, "vid", None)
        pid = getattr(p, "pid", None)
        if vid == VID:
            if pid == PID_BROM:
                brom.append(p.device)
            else:
                mtk.append(p.device)
            continue
        desc = " ".join(str(x) for x in (p.description, p.manufacturer, p.product, p.hwid) if x)
        if vid is None and "mediatek" in desc.lower():
            mtk.append(p.device)
        elif sys.platform.startswith("linux") and \
                (p.device.startswith("/dev/ttyACM") or p.device.startswith("/dev/ttyUSB")):
            others.append(p.device)
    if brom:
        return brom[0]
    if mtk:
        return mtk[0]
    return others[0] if len(others) == 1 else None


def print_diagnostics():
    print("diagnostics: devices visible to libusb (need WinUSB/libusb driver on Windows):")
    try:
        import usb.core
        import usb.util
        backend = usb_backend()
        devs = list(usb.core.find(find_all=True, backend=backend)) if backend is not None else []
        if not devs:
            print("  (none)")
        for d in devs:
            try:
                prod = usb.util.get_string(d, d.iProduct) or ""
            except Exception:
                prod = ""
            print("  %04x:%04x %s" % (d.idVendor, d.idProduct, prod))
    except Exception as e:
        print("  usb error:", e)
    print("diagnostics: serial/COM ports (stock MediaTek VCOM driver shows BROM as 0e8d:0003 here):")
    ports = serial_ports()
    if not ports:
        print("  (none)")
    for p in ports:
        print("  %s vid=%s pid=%s %s" % (
            p.device,
            "%04x" % p.vid if getattr(p, "vid", None) is not None else "?",
            "%04x" % p.pid if getattr(p, "pid", None) is not None else "?",
            getattr(p, "description", "") or ""))


def try_open(args):
    """One fast attempt: open whatever is present and handshake immediately."""
    link = None
    if args.port:
        try:
            link = SerialLink(args.port)
        except Exception as e:
            note_once("open serial %s: %s" % (args.port, e))
            return None
    else:
        if any(pid == PID_BROM for _, pid in mtk_usb_ids()):
            try:
                link = UsbLink()
            except Exception as e:
                note_once("USB open failed: %s" % e)
                link = None
        if link is None:
            p = find_serial_port()
            if p:
                try:
                    link = SerialLink(p)
                    print("using serial port", p)
                except Exception as e:
                    note_once("open serial %s: %s" % (p, e))
                    link = None
        if link is None:
            return None
    brom = Brom(link)
    try:
        if not brom.handshake():
            link.close()
            return None
    except LinkDown:
        link.close()
        return None
    return link, brom


def open_brom(args):
    deadline = time.time() + args.wait
    announced = False
    t_seen = None
    while True:
        r = None
        try:
            if t_seen is None and (brom_present() or find_serial_port() is not None):
                t_seen = time.time()
            r = try_open(args)
        except Exception as e:
            note_once("detect error: %s: %s" % (type(e).__name__, e))
        if r is not None:
            link, brom = r
            hw = None
            try:
                hw = brom.hwcode()
            except (Timeout, LinkDown) as e:
                note_once("hwcode failed: %s" % e)
            if hw is not None:
                ms = int((time.time() - t_seen) * 1000) if t_seen else -1
                print("hwcode=0x%04x status=0x%04x (connected %d ms after device seen)" % (hw[0], hw[1], ms))
                if hw[0] != 0x1208:
                    print("warning: expected MT6789 hwcode 0x1208, continuing anyway")
                if hw[1] > 0xFF:
                    link.close()
                    raise RuntimeError("GET_HW_CODE returned error status 0x%04x" % hw[1])
                return link, brom
            link.close()
        if time.time() >= deadline:
            print_diagnostics()
            raise RuntimeError(
                "no BROM session within %.1fs (no answer to handshake; a watchdog reset or "
                "short USB-DL window can cause this - replug and rerun)" % args.wait)
        if not announced:
            print("waiting up to %.1fs for BROM USB 0e8d:0003 (or MediaTek/ACM serial)... "
                  "plug the phone in now" % args.wait)
            announced = True
        time.sleep(0.02)


def watch_reenumeration(seconds=3.0):
    """After a drop, look for a non-BROM MediaTek USB ID (e.g. preloader 0x2000)."""
    end = time.time() + seconds
    seen = []
    while time.time() < end:
        pids = mtk_pids()
        if pids and pids != seen:
            seen = pids
            print("  MediaTek USB IDs now: %s" % ", ".join("0e8d:%04x" % p for p in pids))
            if any(p != PID_BROM for p in pids):
                return pids
        time.sleep(0.05)
    return seen


def classify_probe(words, dropped, waited):
    if not words:
        if dropped:
            pids = watch_reenumeration()
            if PID_PRELOADER in pids:
                print("RESULT: device dropped and re-enumerated as preloader (0e8d:%04x) -> jumped." % PID_PRELOADER)
                return "jump"
            if any(p != PID_BROM for p in pids):
                print("RESULT: device dropped and re-enumerated with %s -> left BROM (jump or reboot)." %
                      ", ".join("0e8d:%04x" % p for p in pids))
                return "jump_or_reboot"
            print("RESULT: device left BROM with no status word and did not re-enumerate as a MediaTek "
                  "USB device. Could be a 0xD6 jump, a watchdog reset, or a normal reboot; inconclusive.")
            return "unknown"
        print("RESULT: no status word received. Try again / check cable.")
        return "unknown"
    if any(w == 0x1D0D for w in words):
        print("RESULT: 0x1d0d -> SLA gate ENFORCED (no jump).")
        return "blocked"
    errs = [w for w in words[1:] if w >= 0x100]
    if errs:
        print("RESULT: gate passed (no 0x1d0d) but slot resolve/verify failed: 0x%04x. No jump." % errs[-1])
        return "slot_error"
    time.sleep(1.5)
    if args_usb(args_port):
        if not brom_present():
            print("RESULT: gate passed, 0xD6 accepted, device left BROM -> jumped into preloader.")
            return "jump"
    print("RESULT: gate passed, 0xD6 accepted. Device still present after %.1fs; it may have "
          "jumped (serial link stays open) or the jump is pending." % waited)
    return "jump_or_alive"


def args_usb(port):
    return port is None


def cmd_probe(args):
    link, brom = open_brom(args)
    try:
        print("sending 0xD6 with NO prior write in this session...")
        words, dropped = brom.jump_bl(args.window)
        return classify_probe(words, dropped, args.window)
    finally:
        link.close()


def cmd_block(args):
    link, brom = open_brom(args)
    try:
        print("sending policy-denied 0xD4 write32 to 0x100a00 (sets write-seen flag)...")
        st = brom.write32(0x100A00, 0x41414141)
        print("  D4 status: 0x%04x" % (st if st is not None else -1))
        if st is not None and st <= 0xFF:
            print("  note: write was accepted (unexpected); flag is set regardless")
        print("sending 0xD6 after the write...")
        words, dropped = brom.jump_bl(args.window)
        if any(w == 0x1D0D for w in words):
            print("RESULT: 0x1d0d -> SLA gate enforced once write flag is set (control OK).")
            return "blocked"
        if words and not any(w >= 0x100 for w in words[1:]):
            print("RESULT: no 0x1d0d even after a write: words=%s dropped=%s" %
                  ([hex(w) for w in words], dropped))
            return "unexpected_jump"
        print("RESULT: words=%s dropped=%s" % ([hex(w) for w in words], dropped))
        return "other"
    finally:
        link.close()


def cmd_both(args):
    r1 = cmd_probe(args)
    print("\nNow power off the phone, hold vol+/vol- (or all keys), plug USB to re-enter BROM.")
    if args.wait < 10:
        args.wait = 30.0
    print("Waiting up to %.0fs for a fresh BROM session (connects the moment it appears)..." % args.wait)
    r2 = cmd_block(args)
    print("\nsummary: probe=%s block=%s" % (r1, r2))
    return 0


def main():
    ap = argparse.ArgumentParser(description="MT6789 BROM 0xD6 pre-write SLA gate test")
    ap.add_argument("mode", nargs="?", default="probe", choices=["probe", "block", "both"])
    ap.add_argument("--port", help="serial/VCOM port (e.g. COM7 or /dev/ttyACM0); default auto-detects BROM USB or serial")
    ap.add_argument("--wait", type=float, default=30.0, help="seconds to wait for/connect to a fresh BROM session")
    ap.add_argument("--window", type=float, default=3.0, help="seconds to collect status words")
    ap.add_argument("--libusb", metavar="DLL", help="path to libusb-1.0.dll or libusb0.dll (Windows)")
    args = ap.parse_args()
    global args_port, LIBUSB_DLL
    args_port = args.port
    LIBUSB_DLL = args.libusb
    fn = {"probe": cmd_probe, "block": cmd_block, "both": cmd_both}[args.mode]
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
    return 0


if __name__ == "__main__":
    sys.exit(main())
