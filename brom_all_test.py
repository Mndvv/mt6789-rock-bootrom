#!/usr/bin/env python3
"""MT6789 V6 BootROM all-in-one hardware diagnostic script.

Standalone (no sibling imports). Supports USB libusb on 0e8d:0003 and the
stock MediaTek VCOM/ACM serial port. Every physical test must run in a fresh
BROM session; suite/all enforce an unplug/replug between tests.

Commands:
  python brom_all_test.py list
  python brom_all_test.py suite --wait 400
  python brom_all_test.py all --wait 400
  python brom_all_test.py test info --wait 400
  python brom_all_test.py --self-test
"""

import argparse
import base64
import hashlib
import os
import struct
import sys
import time
import zlib

VID = 0x0E8D
PID_BROM = 0x0003
PID_PRELOADER = 0x2000
KNOWN_PIDS = {0x0003: "brom", 0x2000: "preloader", 0x2001: "da"}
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
    note_once("libusb backend unavailable: no loadable libusb-1.0.dll or libusb0.dll")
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

    def read32(self, addr, count=1):
        res = {"error": None, "status": None, "final": None, "words": []}
        if not self.echo(b"\xd1"):
            res["error"] = "command echo failed"
            return res
        if not self.echo(struct.pack(">I", addr)):
            res["error"] = "address echo failed"
            return res
        if not self.echo(struct.pack(">I", count)):
            res["error"] = "length echo failed"
            return res
        try:
            res["status"] = struct.unpack(">H", self.link.read_exact(2, 2.0))[0]
        except (Timeout, LinkDown) as e:
            res["error"] = "no status: %s" % e
            return res
        if res["status"] > 0xFF:
            res["final"] = res["status"]
            return res
        try:
            raw = self.link.read_exact(4 * count, 2.0)
            res["final"] = struct.unpack(">H", self.link.read_exact(2, 2.0))[0]
        except (Timeout, LinkDown) as e:
            res["error"] = "data/final read failed: %s" % e
            return res
        res["words"] = [struct.unpack(">I", raw[4 * i:4 * i + 4])[0] for i in range(count)]
        return res

    def token16(self):
        res = {"error": None, "token": None, "status": None}
        if not self.echo(b"\xe1"):
            res["error"] = "command echo failed"
            return res
        try:
            n = struct.unpack(">I", self.link.read_exact(4, 2.0))[0]
            res["token"] = self.link.read_exact(n, 2.0)
            res["status"] = struct.unpack(">H", self.link.read_exact(2, 2.0))[0]
        except (Timeout, LinkDown) as e:
            res["error"] = "E1 read failed: %s" % e
            return res
        return res

    def jump_bl(self, window_s=3.0):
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


def open_brom(args, timeout=None):
    wait = args.wait if timeout is None else timeout
    deadline = time.time() + wait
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
            raise RuntimeError("no BROM session within %.1fs (replug and rerun)" % wait)
        if not announced:
            print("waiting up to %.1fs for BROM USB 0e8d:0003 (or MediaTek/ACM serial)... "
                  "plug the phone in now" % wait)
            announced = True
        time.sleep(0.02)


def watch_reenumeration(seconds=3.0):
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


def device_visible(args):
    if args.port:
        return any(getattr(p, "device", None) == args.port for p in serial_ports())
    if any(vid == VID for vid, _ in mtk_usb_ids()):
        return True
    for p in serial_ports():
        if getattr(p, "vid", None) == VID:
            return True
        desc = " ".join(str(x) for x in (p.description, p.manufacturer, p.product, p.hwid) if x)
        if "mediatek" in desc.lower():
            return True
    return False


def wait_for_replug(args, label):
    print("\n=== FRESH BROM SESSION: %s ===" % label)
    print("Unplug the phone, wait 1s, then hold the BROM keys and plug USB in.")
    deadline = time.time() + args.wait
    if device_visible(args):
        print("waiting for the old session to disappear...")
        while time.time() < deadline and device_visible(args):
            time.sleep(0.05)
        if device_visible(args):
            print("warning: old device still visible after %.1fs; will connect anyway" % args.wait)
            return
    print("fresh session expected; plug the phone in when ready.")


# ------------------------- wire commands -------------------------

STATUS_HINTS = {
    0x0000: "accepted / success",
    0x1D02: "SLA required / write denied",
    0x1D0C: "one-shot already used this session (replug)",
    0x1D0D: "E0/E8 gate refused or 0xD6 blocked",
    0x700E: "0x63d4 package verifier rejected (0x8f2a)",
    0x700F: "upload length 0 or >0xB00 cap (0x100a00..0x101500)",
    0x7011: "token compare mismatch",
    0x7012: "subtype-5 tail parse rejection",
    0x7014: "package selector/structural rejection",
    0x7016: "E2 length invalid (0 or >0x900)",
    0x706C: "0x63d4 generic fail (0x5f42/0x61e6/0x5cb8 mapped via sl)",
    0x6035: "0x61e6 subtype/tail rejection (0x63d4 maps it to 0x706c)",
    0x6038: "0xa6cc E8 chunk-header rejection stored at [0x102dd8]",
}


def fmt_status(st):
    return "None" if st is None else "0x%04x" % st


def explain(st):
    if st is None:
        return "no status"
    return STATUS_HINTS.get(st, "unlisted status")


def xor16(buf):
    out = 0
    i = 0
    while i + 1 < len(buf):
        out ^= buf[i] | (buf[i + 1] << 8)
        i += 2
    if i < len(buf):
        out ^= buf[i]
    return out & 0xFFFF


def _be32(n):
    return struct.pack(">I", n)


def _le32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


POLICY_B64 = """
eNrz9fVltGBgYHDz9HGN9/Rz8weyGYGYlYGH1YBDgcGAC8hhYGHIAZJHOBmgIOGQr68vkwlQPNg5
xMfZNSiEgQAAmckOxBGfJz4C8QOYQSSYgJCMMHWMDCMZnHi4S+z7K+Ef/R+0DwZuXbNww0RmY+n1
SWUc857PYWmY/POuOu9ks+C9PEaT5DZ/sJP0T2sPYPoUGvI25ci1rqufN+145i24bdYElXm53Vu+
/zdfLlOwdWH98rOLX+lffqL1PCv3g9bE1QW33y9g2jPb+Y9ximC95iK59vs+t3YZHr6k2vBH9Eno
3MrciC8H3HmPJP7U2L3kdrIju8o/76oa7QOPfJ4opnlzHWe/fMJYKtX89en78XkrpbP/Nc+ov1Sr
slFC4OavVxpPV9vYJLmpvN7JY2HvMcUw5vXR8EPsE+ftM3uppO3f45H7qH7hstMf70RP+TCl7Oxy
d4OON/9/f/dqzPQSEDW0W5bM7wkLh//rSr+93vSbXcBk9crtPcZLq0SucklNZ37UOHH3Yb95Cn0a
BgxxfeK1+/mfJx3qYzdrlbH8uebMGdaHYrHvDBscN2ku1A17ZHZe7Fjtqoc34o4rV7cxO5y6tS6s
/erMs3xrEk+a3+/c+XR+58N9EXr739/aNX3i+WlRxrw+jg/Vti7fadi17eSNQgudf6dd3D59v/H7
6mHz22HK7dviz681SHj+4GBgq/SWfUJiEiUiclOTxCqOt1mfNj0c6MfgUvYmMpH/wAbmdbdWX3kg
tfSAj/RPXbOJQmfjZ7klRfLOm2vw+4e2wtmrDbYsy7tXB3zYu1yEPa+p/cA1prJrVuXTV7Gf/12i
l2nA01c3bQnLxToRrnOfIttbmOq33Zgqx/dYnWWb7oSig2wTZoSK3uWChRMsP+mwQnLPaF5CgPv3
fNefaWqZmfqm9NS7+yumHrW/9Jp1u7DRw9UlkrwCNwQkFrun7gyXtBUQWqPxxGQCH7f4rJY/NQeE
e1Oy7a/YzzgyiVV/df+e2VV+7kJtR049dyi46cWTskts8pHka4Kv0zzNyplUzvz637/TjFG/8wfX
zC+LC1/tdv8p82vBvwcr+cwMP4t/VX6W7m7w94hDw9L4xABR9dYYrVUtmuqcJ8wW+x2ScPnTGbf/
b7qu2SvNncoVWpNum7rouhTevCh35wPb6gd/j924c5Wt++8+BvlM+fAJ3E2miWmWiV6/V2ywjW1d
sy085FXUNtu6m/x6P69dLhG/2dD5hOvrsirrP7ssFR3CTI3rYw7dZBgFowBe/8qP+DCAlZUujJA2
zSggHQAAhymiDw==
"""

SPLIT_POLICY_B64 = """
eNrtlmdQE9gWxxMwGAMkNA1ZWYNCDEWKEEBEeglB2gOCKCWEEsSIEAQlgIAYuhSXoiBVpCyELoQm
uICgSDMLSA0SMCjdpSgCurj7nPc+vJ2deV/X38y5955zZ+6HO/9z5m9mZgY8BQAAjHCmhgScuZHF
3hm4FyAAH0gRLA5wgO0lgH2Ay3vrKhTwb4htZmZmXJi9urW+jam+oZUN4G/4+ub+vbBbu8P+mp8A
/Vnl/nb5xwYE/JNZqWm+wlm6uJ/RXh6Ke6MlGsHX61Jjt0R44B+TvBalpcb+gtjuDyy4TTL0feQd
7dsVctb5aMi0NFYsn91kqy0jwhE7LJYwqom85hqlPC/sErw/3NHgA6Xo4i/UGx+ETBSPo+Pd57jG
eE5eC/fxlYDMuUwWsYyKAsIc6sID07gjh8tLicGswpvR+yrEFXMH4weOJTyKeWSYJSMwRKIc0gP2
m9v3FonLaQbUc/uHbaR5AzmFrxLu6kUkJMkeFGHum6r0EgB0Xnexv+IvUzROCHKQt32xVe/cyiW7
41w4PNI8oJrdNOxvUk8pceQJOCSLFzs4w6eld2Ykr2ftHBq5GS33MfS7Fv7Dc8xGLaldmBbUE+ex
8EI11nFWhkJcKcLpHyoL6lSfjFhzE1eUNm83FLFHjOzyllLPrl6FIYKmG2bH5wGhuujoz+XgQgi/
Jg/N3r9aIhEinXPKFv+kP1Xv43sRwlNTPHb9JgVYzgtX1oB7vm1gePY9fvNo0FefI7lB9rvaguPY
cckyYKn7YfqUW7WJu79W2PCNvOyxEzdWvAL18tc6oQ5+N1vI4gzSbZAWgcXrkW9aL4rVtRd02Nc6
GENiH/6m9g44r+RiA01wquorV0FHCxW/LTD1iN8pMqElCXLFwjn1Av1S6SpGy26AAHXaIkcmli3Q
rVUz7fyyZeeYkno0RAEIQAKYmaLIClMtVr0jVleQQq6aXqGJSNLYsvasI6s21ckTPjPKPmxes96m
oWudi7foB5+4r+QDsNMvBVGXmMDskMHx1QFcSfFQXFafic7C84yehhvrcA9+/Jdlqcal4Q4h4auT
Sh+DCn2RoByzK2jcmSgo1hRl2YpjdaWnVL3YsMmMjpuvOS2h1wzUIe5qD2k+fMw/K8A/yTWPWrUE
Jk5yXtFkw9xKNouoR8ZEobe60E4LS5TFhVPGZclZxT55ztulim01ZZldlMPrGmL2VvmMO/woxpHL
8px+I4+uSSpQvIS4wTzAJMwIAfguZDeK473X8+7QyZCkIZfKZ+7L4bOkb7PS8o/G4P4+K/+LN5CG
+JatUfIHDgNDv/mOkHPjOCu1YDymy5bwOl7kUhSz2YsJv1CJyfZhmh/D3MVfUAJNktxe04Wf9kTq
lsvyGMN8Zvk62KxKaxgpu0bLaTAuxWOajcO05mZYmshHVf+oGujk+Wp4/ZKdGlW7BdenYKd3/rmV
TGNprasIzjo0iJWdfNd24XrcUHAj9AowK1snUGlwXQBOf8wyfsAXvPmbY7D9DYKlU96BzNj3xXjY
1NT7ZDNPFrr9Vmn2mVyK5yzIU7Jj65NlizDg+MG1235PIrr7x48dOP7DMWjNS28D0cYqNmliM5Oi
nFx+JvZmJyjNtQchcpsbQzWEgOW8jIwP/68/0R9AnXWaembRxlYBS042heXQT49dVQnfMNoZRai/
7j1vtzkXR1eC8ohWrDVoRHNeoUSKTVuzqGKYXqzuqPaSIZ4RApuTiEVVKYcZgT8QIgzViOfrfcLL
reFoi9BTz6AS6Yuhqye4o3JmkERyRgd553TBuxDzahPdz3q8R9c5XNKatQMuFuA8jxUM+pNo98Oy
5MwZ8LOxYXmlovhf3mc+SByDqjhVK3ef8Pb1FnxKBYaZ30aTJ8AdrkdLuj9vJ/yr2/oV0CUNNlWR
lbbiKM1AJk2Dssj3cShMkty9BD+3muwH95pK63/QGMqR86t6qIBwmt8k0ZLGUuYkk5kNu28DkZkP
gyukUS1RvSA6On8w1RlVGNbWxU6VX6E0wSdWpr/1kwHwT0/z/5CBkhiUiIWoDDEdQ6iU5QHjJQ/B
gD7kdurk8+KfT2g5XDi5OOSCkMafBvuO8ayq57K5Uvuuv3vhuH1E6r56l0f71A2Ly2ypSALCSe4p
n1exH6Vp/Hlez1srbbD9m5X0ACgINlaTK/kBdvzOvmspZK/OMmnbm23IJ8HorboaxOOylvYz5ePL
CnGCgjOnql5kWlSTW/ZPJfmpHaKaOj+6py8vIqTmvwWIk0ohZHiWd8FRGhZhg5UTSd7497rthYf7
lZM173vCGc27dRyyM/HHAHfhtuxSK0atRg52oD1tnWtpwJrqKhQ+6+msXUeXJDjcc0gR+0JVrsZ3
WZFupRTsnoz87t/+mimWWUVPOC3dfdG/e3mqOPWpNnMBxBBWmi71Q/ALjAiI5mPdG84hNAWE6FKz
mCQoLzyDthP8RDjejaw9qH2v4yeQQmli8/1Ac6xQZEf3nI7PqAmfW+Oh5A7XYcEFEk71Opdkz6cv
iQ2qQIWYj5D09XzKfBN2S+xT7ufXP0NVT67BNyQ4HljF3Q6dsAIC0fIgOsJBpoQmjT7wTDXfvE3U
YCfGqXXXQ051XrpBIkDmp3EVAzkDyujLIxOrPKWvdztHJoZ44nZbAEhP5Lkk3nAVIkmdaLJdXKnp
GEGvO2czf6FOM2QUJr81/KsffDQsZhayURiosdOoflTHVkU51KFt9LsWvmvhmxa++rd/Or8DYhUW
ng==
"""

SEL2_B64 = """
eNrz9fVltGBgYHDz9HGN9/Rz8weyGYGYlYGHyYBDgaGDGchhYGHoYIJKgIHCAV+gvgAmFoZg5xAf
Z9egEAYC4IqxAEOOjgADgygQcwmAjQIbDTWTEWH4iAT37/muP9PUMjP1Tempd/dXTD1qf+k163Zh
o4erSyR5BW4ISCx2T90ZLmkrILRG44nJBD5u8Vktf2oOCPemZNtfsZ9xZBKr/ur+PbOr/NyF2o6c
eu5QcNOLJ2WX2OQjydcEX6d5mpUzqZz59b9/pxmjfucPrplfFhe+2u3+U+bXgn8PVvKZGX4W/6r8
LN3d4O8Rh4al8YkBouqtMVqrWjTVOU+YLfY7JOHypzNu/990XbNXmjuVK7Qm3TZ10XUpvHlR7s4H
ttUP/h67cecqW/fffQzymfLhE7ibTBPTLBO9fq/YYBvbumZbeMirqG22dTf59X5eu1wifrOh8wnX
12VV1n92WSo6hJka18ccunnzy405Vhenc92M/vxuTtskh9lqy1MvruQT77onXVzNJ8073OMfAIEk
mOQ=
"""

AUTH_B64 = """
eNrz9fVltGBgYHDz9HGN9/Rz8weyGYGYlYGHyYBDgeECB5DDwMJwgR0qAQYJh3yB+mawszL4hngz
4AUJSYcYRgFVADMDIg4YEZExIsH9e77rzzS1zEx9U3rq3f0VU4/aX3rNul3Y6OHqEklegRsCEovd
U3eGS9oKCK3ReGIygY9bfFbLn5oDwr0p2fZX7GccmcSqv7p/z+wqP3ehtiOnnjsU3PTiSdklNvlI
8jXB12meZuVMKmd+/e/facao3/mDa+aXxYWvdrv/lPm14N+DlXxmhp/Fvyo/S3c3+HvEoWFpfGKA
qHprjNaqFk11zhNmi/0OSbj86Yzb/zdd1+yV5k7lCq1Jt01ddF0Kb16Uu/OBbfWDv8du3LnK1v13
H4N8pnz4BO4m08Q0y0Sv3ys22Ma2rtkWHvIqaptt3U1+vZ/XLpeI32zofML1dVmV9Z9dlooOYabG
9TGHbo6mBQQ4UKb4cWqgiK5t7NyrIqxXb5gUXHWsS5PZ/NVdV89r1tNk1/2O7WL/6rcuPeDIx7+R
rShSmXWN28EdjCpsd5m6v2XUW96JWe/aNOtBvnjElENcj6OMrQvnTlt6vb5VIW3Ff/FTf5SCOw+I
ikx6UJ9+omnHXOHpP7dmHXpadJr94Jmvl/5EsrOY39ltKvNgm21OmbZT3bacCTft83VOp115/yn5
wK1y0+h5T5jyeRrCZknusLw8o987dIPT853lBi39y3RPORUxlR2TObxthpjfc8fZFy12xKxjUSxZ
7mkhecJ4qpX/ZLb+r6nyhslWWrcv/o6/ce0u3/7NYWJ5mw33Pu2VU2pZ4H7EiU1HbutoWkCAi2sD
3rBk/j7f0p507daG/NS1Ko8VHt15ZHWO+0vTUR4F4+RaHxuhIM2auO+PNkXqL9e7PfOq4e0MflMh
z5OLZ7tIvJ3/ztZIXUU0J9ReoEP4fhj7U2nDV0qbN1475a30K32ZWJ5L/vmF2hUxN8I6psrozOLh
/ykiyZmYb5gVvnbqaXflK1KSfVs4FGz1TVYx9TYxh+bbPOg4k6f8WzbjZpKG2sSphh+9+Y2+vD8Q
xNl2ZPLjkgvlURrxz27wuewUErsZcajfdoH5664374+/091b6mszufCVlvI0wcrdV7dEsJw7d/zU
2klCmnx+vLvcandfznS1Y9CVLbhT+1h/TcX8o1G6s1WTX1mI7/eZadfvkOTIKbnvxCyDgpaYv251
z02dq7+HXzV3ec7Lu8J9UXlT9+Wwnpf5P/0/N7BsWLR72/2AJ0mGTKdU58x7xL3QeMHdJyFrd4pI
vRZcIvLcZ+Vsgw+GtcrVPD/763ZX/azqCZL1i5ZIWn/+ooN6m8LbJqG6ufN/ZMs8+Dhnn0Xc3uDP
JhXTrny6Jbfph+D+nA1yV+XWHpX5fMdv0xSX09IL/4dLaDOzLXw/xTOS4eKBxTanpJfuTtaKbvFa
9GfL0l7ja6dOf/7F7343eNvWzSpT1lVx5BzR7g4utfXkPbno/pHGyzvCLlqJJr6I7frQWtR45de9
E3U+i16m6Hw6/iGxmnHKRLb3zhZZnH8ACG77eA==
"""

POLICY_SHA256 = "641862ce10fa140c5c56cb65ba6de4c1aba93129895ed14eaa0a58f036a30c57"
SPLIT_SHA256 = "4cfff20a629a09463415c5b20c17aab012c8acc53487431ec15df2d423d567fe"
SEL2_SHA256 = "1bcbeed54952bfc4ac60940557f300e38476dff5ed4f03c02d4cfe3d54ebdf58"
AUTH_SHA256 = "f75f4387b279e27271cbf9c038837dd73620c75870bcf76bb56c1fc51f1f6c34"

# Captured BROM SLA session (research/outputs/brom_log.txt, flash.pcapng):
# E3 challenge 0bd45579... and the 256-byte issuer signature that answers it.
# Signature was checked against key block 2 (auth_sv5.auth subhdr+0x380):
# pow(sig, 65537, n) ends with the captured 16-byte challenge.
CAPTURED_E3_CHALLENGE = bytes.fromhex("0bd45579bdb33883ad322ba0ab9df359")
CAPTURED_E3_SIG = bytes.fromhex(
    "628112a5e0df2975e51471cd7b69ff3858b0bebe54b4dd3f214e06cb0d5d9124"
    "a6bf40935ff6cf866738ca6bb2dd5961b5757c5e6cb6920763881521969002ba"
    "5ae34ef1ba51a6bac1628e407cb8e23bd612c4fa0bf6aa2f39f11f22f280cebe"
    "b94f303af060cce7bb8ddb591a19776a39cf46b0514b0a0d86adb9f5dd7349e5"
    "a5f9491363875c403dd36f734494aefed02d1accf3beb1e03dc63dd9ace3ec65"
    "c037abe7c4cfe1afa11e9119b3318b4f6c209004328d50b5aff822a8cfff39b1"
    "d347284ab8b1b5f2cca05cab5a457dd48ab3f010046dad41c709ff45de1106190"
    "5134bd779d81b36af93715680c8ffe71703acfd3e564c36b2a33ba6e6c31b85")


def _blob(b64, sha=None):
    raw = zlib.decompress(base64.b64decode("".join(b64.split())))
    if sha is not None and hashlib.sha256(raw).hexdigest() != sha:
        raise RuntimeError("embedded blob checksum mismatch")
    return raw


def blob_policy():
    return _blob(POLICY_B64, POLICY_SHA256)


def blob_split():
    return _blob(SPLIT_POLICY_B64, SPLIT_SHA256)


def blob_sel2():
    return _blob(SEL2_B64, SEL2_SHA256)


def blob_auth():
    return _blob(AUTH_B64, AUTH_SHA256)


def blob_sel2_romkey(token, b40=0x81, root34=0x00000000):
    sb = 0x288
    tl = 0x100
    total = sb + tl
    root = bytearray(blob_auth()[:0x38])
    root[0x1B] = 2
    struct.pack_into("<I", root, 0x20, total)
    struct.pack_into("<I", root, 0x24, 0x40000)
    struct.pack_into("<I", root, 0x28, sb)
    struct.pack_into("<I", root, 0x2C, tl)
    struct.pack_into("<I", root, 0x30, 0)
    struct.pack_into("<I", root, 0x34, root34)
    blob = bytearray(total)
    blob[0:0x38] = root
    b4 = bytearray(0x250)
    b4[0:4] = b"MMM\x01"
    struct.pack_into("<H", b4, 4, 0x250)
    struct.pack_into("<H", b4, 6, 4)
    b4[8:12] = b"SCTL"
    b4[12:16] = b"CERT"
    b4[0x30:0x40] = (bytes(token) + b"\x00" * 16)[:16]
    b4[0x40] = b40
    blob[0x38:0x288] = b4
    return bytes(blob)


class BromE0:
    def __init__(self, brom):
        self.brom = brom
        self.link = brom.link

    def _status(self, timeout_s=2.0):
        return struct.unpack(">H", self.link.read_exact(2, timeout_s))[0]

    def attempt(self, cmd, blob, tail_timeout=2.0):
        res = {"cmd": cmd, "uploaded": False, "pre": None, "checksum": None,
               "checksum_ok": False, "status": None, "extra": None, "error": None}
        if not self.brom.echo(bytes([cmd])):
            res["error"] = "command echo failed"
            return res
        if not self.brom.echo(_be32(len(blob))):
            res["error"] = "length echo failed"
            return res
        try:
            res["pre"] = self._status(2.0)
        except Timeout:
            res["error"] = "no pre-upload status"
            return res
        print("  pre-upload status: %s (%s)" % (fmt_status(res["pre"]), explain(res["pre"])))
        if res["pre"] > 0xFF:
            return res
        self.link.write(blob)
        res["uploaded"] = True
        try:
            res["checksum"] = self._status(3.0)
        except Timeout:
            res["error"] = "no upload checksum"
            return res
        calc = xor16(blob)
        res["checksum_ok"] = (res["checksum"] == calc)
        print("  upload checksum : %s (expected %s) %s" % (
            fmt_status(res["checksum"]), fmt_status(calc),
            "OK" if res["checksum_ok"] else "MISMATCH"))
        try:
            res["status"] = self._status(tail_timeout)
        except Timeout:
            res["error"] = "no final status"
            return res
        print("  final status    : %s (%s)" % (fmt_status(res["status"]), explain(res["status"])))
        if cmd == 0xE8:
            try:
                res["extra"] = self._status(1.0)
                print("  E8 status word  : %s ([0x102dd8])" % fmt_status(res["extra"]))
            except Timeout:
                print("  E8 status word  : (timed out)")
        return res


class BromE2:
    def __init__(self, brom):
        self.brom = brom
        self.link = brom.link

    def _status(self, timeout_s=2.0):
        return struct.unpack(">H", self.link.read_exact(2, timeout_s))[0]

    def attempt(self, blob):
        res = {"uploaded": False, "pre": None, "checksum": None,
               "checksum_ok": False, "status": None, "error": None}
        if not self.brom.echo(b"\xe2"):
            res["error"] = "command echo failed"
            return res
        if not self.brom.echo(_be32(len(blob))):
            res["error"] = "length echo failed"
            return res
        try:
            res["pre"] = self._status(2.0)
        except Timeout:
            res["error"] = "no pre-upload status"
            return res
        print("  pre-upload status: %s (%s)" % (fmt_status(res["pre"]), explain(res["pre"])))
        if res["pre"] > 0xFF:
            return res
        self.link.write(blob)
        res["uploaded"] = True
        try:
            res["checksum"] = self._status(3.0)
        except Timeout:
            res["error"] = "no upload checksum"
            return res
        calc = xor16(blob)
        res["checksum_ok"] = (res["checksum"] == calc)
        print("  upload checksum : %s (expected %s) %s" % (
            fmt_status(res["checksum"]), fmt_status(calc),
            "OK" if res["checksum_ok"] else "MISMATCH"))
        try:
            res["status"] = self._status(3.0)
        except Timeout:
            res["error"] = "no final status"
            return res
        print("  final status    : %s (%s)" % (fmt_status(res["status"]), explain(res["status"])))
        return res


class BromE3:
    def __init__(self, brom):
        self.brom = brom
        self.link = brom.link

    def _status(self, timeout_s=2.0):
        return struct.unpack(">H", self.link.read_exact(2, timeout_s))[0]

    def get_challenge(self):
        res = {"error": None, "status": None, "len": None, "challenge": None}
        if not self.brom.echo(b"\xe3"):
            res["error"] = "command echo failed"
            return res
        try:
            res["status"] = self._status(2.0)
        except Timeout:
            res["error"] = "no E3 status"
            return res
        print("  E3 status: %s (%s)" % (fmt_status(res["status"]), explain(res["status"])))
        if res["status"] > 0xFF:
            return res
        try:
            res["len"] = struct.unpack(">I", self.link.read_exact(4, 2.0))[0]
            res["challenge"] = self.link.read_exact(res["len"], 2.0)
        except (Timeout, LinkDown) as e:
            res["error"] = "challenge read failed: %s" % e
            return res
        return res

    def respond(self, sig):
        res = {"error": None, "len_echo": None, "status": None, "final": None}
        if not self.brom.echo(_be32(len(sig))):
            res["error"] = "response length echo failed"
            return res
        try:
            res["status"] = self._status(2.0)
        except (Timeout, LinkDown) as e:
            res["error"] = "no response status: %s" % e
            return res
        print("  E3 response status: %s" % fmt_status(res["status"]))
        if res["status"] > 0xFF:
            return res
        try:
            self.link.write(sig)
            res["final"] = self._status(4.0)
        except (Timeout, LinkDown) as e:
            res["error"] = "no final status: %s" % e
        return res


class BromDA:
    def __init__(self, brom):
        self.brom = brom
        self.link = brom.link

    def _echo(self, data):
        return self.brom.echo(data)

    def _status(self, timeout_s=2.0):
        return struct.unpack(">H", self.link.read_exact(2, timeout_s))[0]

    def transfer(self, mode, offset, length, data=None, data_timeout=2.0):
        is_write = bool(mode & 1)
        if is_write:
            if data is None or len(data) != length:
                raise ValueError("write needs exactly %d bytes" % length)
        if not self._echo(b"\xda"):
            raise RuntimeError("0xDA command echo failed")
        for w in (mode, offset, length):
            if not self._echo(_be32(w)):
                raise RuntimeError("0xDA argument echo failed")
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
            raise ValueError("win1 range outside window")
        return self.transfer(0x2, offset, length)

    def write_win1(self, offset, data):
        if offset < 0 or offset + len(data) > WIN1_SPAN or not data:
            raise ValueError("win1 range outside window")
        return self.transfer(0x3, offset, len(data), data)

    def read_win0(self, offset, length):
        if offset < 0 or length < 0 or offset + length > WIN0_SPAN:
            raise ValueError("win0 range outside window")
        return self.transfer(0x0, offset, length)

    def write_win0(self, offset, data):
        if offset < 0 or offset + len(data) > WIN0_SPAN or not data:
            raise ValueError("win0 range outside window")
        return self.transfer(0x1, offset, len(data), data)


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


def hexdump_line(addr, data):
    hexs = " ".join("%02x" % b for b in data)
    txt = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return "  %08x  %-32s  |%s|" % (addr, hexs, txt)


def dump_windows(da):
    print("0xDA window 1 (base 0x%08x span 0x%x):" % (WIN1_BASE, WIN1_SPAN))
    st, d1 = da.read_win1(0, WIN1_SPAN)
    if st > 0xFF:
        print("  ERROR status %s (%s)" % (fmt_status(st), explain(st)))
        d1 = b""
    else:
        print("  status %s" % fmt_status(st))
        for i in range(0, len(d1), 16):
            print(hexdump_line(WIN1_BASE + i, d1[i:i + 16]))
    print("0xDA window 0 (base 0x%08x span 0x%x):" % (WIN0_BASE, WIN0_SPAN))
    st, d0 = da.read_win0(0, WIN0_SPAN)
    if st > 0xFF:
        print("  ERROR status %s (%s)" % (fmt_status(st), explain(st)))
        d0 = b""
    else:
        print("  status %s" % fmt_status(st))
        for i in range(0, len(d0), 16):
            print(hexdump_line(WIN0_BASE + i, d0[i:i + 16]))
    return d1, d0


def summarize_windows(d1):
    if len(d1) < WIN1_SPAN:
        print("  (no complete window 1 data)")
        return
    canary = _le32(d1, 0x00)
    mask = _le32(d1, 0x04)
    magic = d1[0x1C:0x2C]
    print("  0x100004 canary : 0x%08x" % canary)
    print("  0x100008 mask   : 0x%08x" % mask)
    print("  0x100020 magic  : %s%s" % (magic.hex(), "  <-- MATCHES" if magic == MAGIC else ""))


def do_reset(da, style="rgu"):
    print("warm reset via 0xD4 writes to 0x%08x (RGU/WDT)..." % RGU_BASE)
    attempts = [(RGU_OFF_MODE, RGU_WDT_MODE_RESET), (RGU_OFF_SWRST, RGU_WDT_SWRST_KEY)]
    if style == "full":
        attempts = [(RGU_OFF_RESTART, RGU_WDT_RESTART_KEY),
                    (RGU_OFF_MODE, 0x22000014), (RGU_OFF_SWRST, RGU_WDT_SWRST_KEY)]
    alive = True
    for off, val in attempts:
        if not alive:
            break
        try:
            st = da.brom.write32(RGU_BASE + off, val)
            print("  D4 write32 0x%08x <- 0x%08x -> %s (%s)" % (
                RGU_BASE + off, val, fmt_status(st), explain(st)))
            if st is None:
                alive = False
        except (Timeout, LinkDown) as e:
            print("  0xD4 write32 0x%08x <- 0x%08x: link gone (%s) -> reset likely" % (
                RGU_BASE + off, val, e))
            alive = False
    if alive:
        print("  device still answered after the reset writes")
        time.sleep(0.25)
        try:
            st = da.brom.write32(RGU_BASE + RGU_OFF_SWRST, RGU_WDT_SWRST_KEY)
            print("  post-write probe: device still answered (%s)" % fmt_status(st))
        except (Timeout, LinkDown) as e:
            print("  post-write probe: link gone (%s) -> reset likely" % e)
            alive = False
    return not alive


# ------------------------- judgement helpers -------------------------

def judge_probe_map(results):
    leads = []
    mismatches = []
    for label, addr, value, expect, st in results:
        allowed = (st is not None and st <= 0xFF)
        if expect == "deny":
            if allowed:
                leads.append("%s: 0x%08x accepted unexpectedly with %s" % (label, addr, fmt_status(st)))
        elif expect == "allow":
            if st is not None and not allowed:
                mismatches.append("%s: 0x%08x denied (%s)" % (label, addr, fmt_status(st)))
    if leads:
        return "LEAD", "; ".join(leads)
    if mismatches:
        return "MISMATCH", "; ".join(mismatches)
    return "PASS", "policy map matches expected allow/deny boundaries"


def classify_d6(words, dropped, expect_block):
    if expect_block:
        if words and any(w == 0x1D0D for w in words):
            return "PASS", "0xD6 blocked with 0x1d0d after policy-denied write"
        return "LEAD", "0xD6 was not blocked (words=%s dropped=%s)" % (
            ",".join("0x%04x" % w for w in (words or [])), dropped)
    if words and any(w == 0x1D0D for w in words):
        return "MISMATCH", "fresh-session 0xD6 returned 0x1d0d (known quirk did not reproduce)"
    if not words:
        if dropped:
            return "PASS", "fresh-session 0xD6 accepted and link dropped (known gate quirk)"
        return "INFO", "no status word received"
    errs = [w for w in words[1:] if w >= 0x100]
    if errs:
        return "INFO", "gate passed but later slot/verify failed with 0x%04x" % errs[-1]
    if words[0] == 0:
        return "PASS", "fresh-session 0xD6 accepted without SLA (known gate quirk)"
    return "INFO", "unexpected status sequence %s" % ",".join("0x%04x" % w for w in words)


def classify_e0(res, post_st, exp_pre=0x0000, exp_final=0x700E, allow_any_error=False):
    if res.get("error"):
        return "ERROR", res["error"]
    pre = res.get("pre")
    if exp_pre > 0xFF:
        if pre == exp_pre:
            return "PASS", "pre-upload %s matched expected refusal before upload" % fmt_status(pre)
        if pre is not None and pre <= 0xFF:
            return "LEAD", "expected pre refusal %s but got accepted %s" % (fmt_status(exp_pre), fmt_status(pre))
        return "INFO", "expected pre refusal %s, got %s" % (fmt_status(exp_pre), fmt_status(pre))
    if pre is None:
        return "ERROR", "missing pre-upload status"
    if pre > 0xFF:
        return "MISMATCH", "expected pre-upload 0x0000, got refusal %s" % fmt_status(pre)
    if not res.get("checksum_ok"):
        return "MISMATCH", "upload checksum mismatch (%s)" % fmt_status(res.get("checksum"))
    final = res.get("status")
    if final is None:
        return "ERROR", "missing final status"
    if final == 0:
        return "LEAD", "package ACCEPTED with final status 0x0000"
    exact = (exp_final is not None and final == exp_final)
    any_err = (allow_any_error and final > 0xFF)
    if not (exact or any_err):
        return "INFO", "unexpected final %s (%s)" % (fmt_status(final), explain(final))
    if post_st is None:
        return "ERROR", "post-attempt D4 probe returned no status"
    if post_st <= 0xFF:
        return "LEAD", "post-attempt D4 write accepted (%s) -> SLA/policy state changed" % fmt_status(post_st)
    return "PASS", "rejected with %s; post-D4 still denied (%s)" % (
        fmt_status(final), fmt_status(post_st))


def classify_e2(res, post_st):
    if res.get("error"):
        return "ERROR", res["error"]
    pre = res.get("pre")
    if pre is None:
        return "ERROR", "missing pre-upload status"
    if pre > 0xFF:
        return "INFO", "E2 refused before upload: %s (%s)" % (fmt_status(pre), explain(pre))
    if not res.get("checksum_ok"):
        return "MISMATCH", "upload checksum mismatch (%s)" % fmt_status(res.get("checksum"))
    final = res.get("status")
    if final is None:
        return "ERROR", "missing final status"
    if final == 0:
        if post_st is None:
            return "ERROR", "auth accepted but post-D4 probe returned no status"
        if post_st <= 0xFF:
            return "LEAD", "stock auth accepted and post-D4 write accepted (%s)" % fmt_status(post_st)
        return "PASS", "stock auth accepted (expected); post-D4 still denied (%s)" % fmt_status(post_st)
    return "INFO", "stock auth rejected with %s (%s)" % (fmt_status(final), explain(final))


# ------------------------- hardware tests -------------------------

POLICY_MAP = [
    ("policy-protected RAM 0x100a00", 0x100A00, 0x41414141, "deny"),
    ("just below security_ao", 0x1001A07C, 0x00000000, "deny"),
    ("security_ao LD magic", 0x1001A080, 0x00000000, "allow"),
    ("security_ao L3CF override", 0x1001A098, 0x00000000, "allow"),
    ("security_ao pool", 0x1001A0F0, 0x00000000, "allow"),
    ("past security_ao", 0x1001A110, 0x41414141, "deny"),
    ("receive buffer edge", 0x101500, 0x41414141, "deny"),
    ("SLA passed flag", 0x102DDC, 0x41414141, "deny"),
    ("MMM sentinel", 0x102CF4, 0x41414141, "deny"),
    ("write-seen flag", 0x102E0E, 0x41414141, "deny"),
    ("policy block 0x103080", 0x103080, 0x41414141, "deny"),
    ("eFuse", 0x11C10000, 0x41414141, "deny"),
]

SUITE_ORDER = [
    "info", "fuse_map", "d6_fresh", "d6_block",
    "e0_forged", "e0_sel2", "e0_sel2_romkey", "e0_cap0b00", "e0_cap0b01", "e0_split",
    "e0_sub2", "e0_sub6", "e8_forged", "e2_auth", "e3_nonce",
    "da_read", "da_persist", "ao_persist",
]
ALL_ORDER = SUITE_ORDER + ["da_magic"]


def test_info(args, link, brom):
    print_diagnostics()
    results = []
    for label, addr, value, expect in POLICY_MAP:
        try:
            st = brom.write32(addr, value)
        except (Timeout, LinkDown) as e:
            print("  %-30s 0x%08x <- 0x%08x : TRANSPORT %s" % (label, addr, value, e))
            results.append((label, addr, value, expect, None))
            continue
        allowed = (st is not None and st <= 0xFF)
        print("  %-30s 0x%08x <- 0x%08x : %s -> %s (expected %s)" % (
            label, addr, value, fmt_status(st), explain(st),
            "allow" if expect == "allow" else "deny"))
        print("      observed: %s" % ("WRITE ACCEPTED" if allowed else "write denied"))
        results.append((label, addr, value, expect, st))
    print("\n0xDA windows on the same fresh session:")
    da = BromDA(brom)
    d1, _ = dump_windows(da)
    summarize_windows(d1)
    verdict, note = judge_probe_map(results)
    if verdict == "LEAD":
        print("RESULT: NEW LEAD - %s" % note)
    elif verdict == "MISMATCH":
        print("RESULT: MODEL MISMATCH - %s" % note)
    else:
        print("RESULT: PASS - %s" % note)
    print("note: D4 writes above set the write-seen flag; use a fresh session for 0xD6 tests.")
    return verdict, note


FUSE_HASH_EXPECTED = "d1d93cd45f2d24d97bf5373c3b5468e953265e94f78ae5e22a2d6550efc6c691"

FUSE_WORDS = [
    ("0x11c10000 (misc ctrl)", 0x11C10000),
    ("0x11c10060 (SLA/SBC/DAA bits)", 0x11C10060),
    ("0x11c10120 (alt-table bit2)", 0x11C10120),
    ("0x11c10130 (bit4 hash desc, bit14 L3CF)", 0x11C10130),
    ("0x11c10140 (E3 seed word 0)", 0x11C10140),
    ("0x11c10144 (E3 seed word 1)", 0x11C10144),
    ("0x11c10810 (version floor popcount)", 0x11C10810),
]


def _bits(word, mask):
    return [b for b in range(32) if (word >> b) & 1 and ((mask >> b) & 1)]


def _set_bits(word):
    return ",".join(str(b) for b in range(32) if (word >> b) & 1) or "-"


def test_fuse_map(args, link, brom):
    ok = True
    vals = {}
    print("read-only 0xD1 read32 of eFuse words (pre-SLA):")
    for label, addr in FUSE_WORDS:
        r = brom.read32(addr, 1)
        if r.get("error") or r.get("status") != 0 or len(r.get("words", [])) != 1:
            print("  %-42s -> %s (%s)" % (label, fmt_status(r.get("status")),
                                           r.get("error") or "read failed"))
            ok = False
            continue
        v = r["words"][0]
        vals[addr] = v
        print("  %-42s 0x%08x  (set bits: %s)" % (label, v, _set_bits(v)))
    r = brom.read32(0x11C10090, 8)
    if r.get("error") or r.get("status") != 0 or len(r.get("words", [])) != 8:
        print("  sbc_pub_key_hash 0x11c10090..0xaf      -> %s (%s)" % (
            fmt_status(r.get("status")), r.get("error") or "read failed"))
        ok = False
    else:
        words = r["words"]
        print("  sbc_pub_key_hash raw words             %s" % " ".join("%08x" % w for w in words))
        hx = "".join(w.to_bytes(4, "little").hex() for w in words)
        print("  sbc_pub_key_hash (memory byte order)   %s" % hx)
        print("  expected (SHA-256 of auth keyblock1)   %s  %s" % (
            FUSE_HASH_EXPECTED, "MATCH" if hx == FUSE_HASH_EXPECTED else "MISMATCH"))
    if 0x11C10060 in vals:
        w = vals[0x11C10060]
        print("  decode 0x11c10060: SLA(bit3)=%d alt-hash(bit7)=%d hashsel(bit13)=%d "
              "keysel(bit14)=%d swrsa(bit15)=%d otp-reject(bit17)=%d" % (
                  (w >> 3) & 1, (w >> 7) & 1, (w >> 13) & 1, (w >> 14) & 1,
                  (w >> 15) & 1, (w >> 17) & 1))
    if 0x11C10120 in vals:
        w = vals[0x11C10120]
        print("  decode 0x11c10120: alt-hash(bit2)=%d sbc(bit8)=%d daa(bit9)=%d bit12=%d" % (
            (w >> 2) & 1, (w >> 8) & 1, (w >> 9) & 1, (w >> 12) & 1))
    if 0x11C10130 in vals:
        w = vals[0x11C10130]
        print("  decode 0x11c10130: hashsel(bit4)=%d bit6=%d bit10(0x7fce)=%d "
              "L3CF-switch(bit14)=%d bit15=%d" % (
                  (w >> 4) & 1, (w >> 6) & 1, (w >> 10) & 1, (w >> 14) & 1, (w >> 15) & 1))
    if 0x11C10810 in vals:
        pc = bin(vals[0x11C10810]).count("1")
        print("  decode 0x11c10810: popcount=%d (version floor for 0x60a8)" % pc)
    if not ok:
        return "ERROR", "one or more eFuse D1 reads failed"
    note = "eFuse words read via 0xD1 pre-SLA (SLA bit=%d, alt-hash bit=%d, L3CF-switch bit14=%d)" % (
        (vals.get(0x11C10060, 0) >> 3) & 1,
        ((vals.get(0x11C10060, 0) >> 7) & 1) | ((vals.get(0x11C10120, 0) >> 2) & 1),
        ((vals.get(0x11C10130, 0) >> 14) & 1))
    print("RESULT: PASS - %s" % note)
    return "PASS", note


AO_CANARY_SPOTS = [
    ("0x1001a084 (AO free word)", 0x1001A084, 0xA5A55A5A),
    ("0x1001a098 (L3CF compare word)", 0x1001A098, 0x5A5AA5A5),
]


def _ao_read(brom, addr):
    r = brom.read32(addr, 1)
    got = r["words"][0] if r.get("words") else None
    return r, got


def test_ao_persist(args, link, brom):
    print("security_ao window canary write + --style full warm reset + D1 read-back")
    print("baseline D1 reads:")
    for label, addr, val in AO_CANARY_SPOTS:
        r, got = _ao_read(brom, addr)
        print("  %-34s -> status %s, value %s" % (
            label, fmt_status(r.get("status")),
            ("0x%08x" % got) if got is not None else str(r.get("error"))))
    print("writing canaries via 0xD4:")
    for label, addr, val in AO_CANARY_SPOTS:
        st = brom.write32(addr, val)
        print("  %-34s <- 0x%08x -> %s (%s)" % (label, val, fmt_status(st), explain(st)))
        if st is None or st > 0xFF:
            return "ERROR", "D4 write to %s was not accepted (%s)" % (label, fmt_status(st))
    print("in-session D1 read-back:")
    for label, addr, val in AO_CANARY_SPOTS:
        r, got = _ao_read(brom, addr)
        print("  %-34s -> %s (expected 0x%08x)" % (
            label, ("0x%08x" % got) if got is not None else str(r.get("error")), val))
        if got != val:
            return "ERROR", "in-session D1 read-back mismatch at %s" % label
    da = BromDA(brom)
    reset_ok = do_reset(da, getattr(args, "style", "rgu"))
    link.close()
    wait_for_replug(args, "ao_persist post-reset read")
    link2, brom2 = open_brom(args)
    try:
        print("after reset:")
        after = {}
        for label, addr, val in AO_CANARY_SPOTS:
            r, got = _ao_read(brom2, addr)
            after[label] = got
            print("  %-34s -> %s" % (
                label, ("0x%08x" % got) if got is not None else str(r.get("error"))))
        survived = [lbl for lbl, addr, val in AO_CANARY_SPOTS if after.get(lbl) == val]
        if not reset_ok:
            note = "reset did not fire (link never dropped); AO persistence untested"
            print("RESULT: INFO - %s" % note)
            return "INFO", note
        if survived:
            note = ("reset fired; security_ao canary survived at %s -> AO block persists "
                    "across warm reset; next-boot readers 0x120c0/0x408c can be driven pre-SLA"
                    % ", ".join(survived))
            print("RESULT: LEAD - %s" % note)
            return "LEAD", note
        note = "reset fired; security_ao canaries cleared by warm reset"
        print("RESULT: PASS - %s" % note)
        return "PASS", note
    finally:
        link2.close()


def test_d6_fresh(args, link, brom):
    print("sending 0xD6 with NO prior write in this fresh session...")
    words, dropped = brom.jump_bl()
    time.sleep(1.0)
    pids = watch_reenumeration(2.0)
    verdict, note = classify_d6(words, dropped, expect_block=False)
    print("observed MediaTek IDs after 0xD6: %s" % (
        ", ".join("0e8d:%04x" % p for p in pids) or "(none)"))
    print("RESULT: %s - %s" % (verdict, note))
    return verdict, note


def test_d6_block(args, link, brom):
    print("sending policy-denied 0xD4 write32 to 0x100a00 (sets write-seen)...")
    st = brom.write32(0x100A00, 0x41414141)
    print("  D4 status: %s (%s)" % (fmt_status(st), explain(st)))
    if st is None:
        return "ERROR", "baseline D4 probe timed out"
    if st <= 0xFF:
        print("  NOTE: baseline write was accepted (unexpected; SLA may be off)")
    print("sending 0xD6 after the write...")
    words, dropped = brom.jump_bl()
    verdict, note = classify_d6(words, dropped, expect_block=True)
    if st <= 0xFF and verdict == "LEAD":
        note += "; baseline write was accepted, SLA may already be off"
    print("RESULT: %s - %s" % (verdict, note))
    return verdict, note


def _post_d4(brom):
    try:
        st = brom.write32(0x100A00, 0x41414141)
    except (Timeout, LinkDown) as e:
        print("  post-attempt D4 probe transport error: %s" % e)
        return None
    print("  post-attempt D4 probe: %s (%s)" % (fmt_status(st), explain(st)))
    return st


def _run_e0_case(args, link, brom, cmd, blob, label, exp_pre=0x0000,
                 exp_final=0x700E, allow_any_error=False):
    print("%s: %d-byte blob, sha256=%s" % (
        label, len(blob), hashlib.sha256(blob).hexdigest()))
    print("baseline D4 probe before upload:")
    base = brom.write32(0x100A00, 0x41414141)
    print("  baseline status: %s (%s)" % (fmt_status(base), explain(base)))
    if base is None:
        return "ERROR", "baseline D4 probe timed out"
    print("sending 0x%02X package..." % cmd)
    e0 = BromE0(brom)
    res = e0.attempt(cmd, blob)
    post = _post_d4(brom) if res.get("uploaded") else base
    verdict, note = classify_e0(res, post, exp_pre=exp_pre, exp_final=exp_final,
                                allow_any_error=allow_any_error)
    print("RESULT: %s - %s" % (verdict, note))
    return verdict, note


def test_e0_forged(args, link, brom):
    return _run_e0_case(args, link, brom, 0xE0, blob_policy(),
                        "forged selector-5/subtype-7 policy", exp_final=0x700E)


def test_e0_sel2(args, link, brom):
    return _run_e0_case(args, link, brom, 0xE0, blob_sel2(),
                        "selector-2 package with stock keyrec", exp_final=0x700E)


def test_e0_cap0b00(args, link, brom):
    blob = blob_policy()
    blob = blob + b"\x00" * (0xB00 - len(blob))
    return _run_e0_case(args, link, brom, 0xE0, blob,
                        "policy padded to exact 0xB00 upload cap",
                        exp_final=None, allow_any_error=True)


def test_e0_cap0b01(args, link, brom):
    blob = blob_policy()
    blob = blob + b"\x00" * (0xB01 - len(blob))
    return _run_e0_case(args, link, brom, 0xE0, blob,
                        "policy padded to 0xB01 (one over upload cap)",
                        exp_pre=0x700F)


def test_e0_split(args, link, brom):
    return _run_e0_case(args, link, brom, 0xE0, blob_split(),
                        "previously built split bypass package (3932 bytes)",
                        exp_pre=0x700F)


def test_e0_sub2(args, link, brom):
    blob = bytearray(blob_policy())
    blob[0x6C] = 2
    return _run_e0_case(args, link, brom, 0xE0, bytes(blob),
                        "selector-5 policy with subtype byte patched to 2",
                        exp_final=None, allow_any_error=True)


def test_e0_sub6(args, link, brom):
    blob = bytearray(blob_policy())
    blob[0x6C] = 6
    return _run_e0_case(args, link, brom, 0xE0, bytes(blob),
                        "selector-5 policy with subtype byte patched to 6",
                        exp_final=None, allow_any_error=True)


def test_e8_forged(args, link, brom):
    return _run_e0_case(args, link, brom, 0xE8, blob_policy(),
                        "forged policy sent via 0xE8",
                        exp_final=0x700E)


def test_e0_sel2_romkey(args, link, brom):
    print("E0 selector-2 ROM-key-slot probe: block4+0x40=0x81 (bit7 ROM key + bit0")
    print("SLA override), root[0x34]=0 (software key descriptor 0x157e8),")
    print("block4+0x30 = E1 16-byte token, zero tail. Expect verifier 0x700e if the")
    print("ROM-slot branch (0x5f42->0x5bc2->0x14b80) is reached; 0x706c if blocked.")
    tok = brom.token16()
    if tok.get("error") or not tok.get("token"):
        return "ERROR", "E1 token fetch failed: %s" % (tok.get("error") or "no token")
    token = tok["token"]
    print("E1 token : %s (%d bytes, status %s)" % (
        token.hex(), len(token), fmt_status(tok.get("status"))))
    base = brom.write32(0x100A00, 0x41414141)
    print("baseline D4 probe: %s (%s)" % (fmt_status(base), explain(base)))
    if base is None:
        return "ERROR", "baseline D4 probe timed out"
    blob = blob_sel2_romkey(token)
    print("package  : %d bytes sha256=%s" % (len(blob), hashlib.sha256(blob).hexdigest()))
    res = BromE0(brom).attempt(0xE0, blob)
    post = _post_d4(brom) if res.get("uploaded") else base
    final = res.get("status")
    if res.get("error"):
        return "ERROR", res["error"]
    if final is not None and final < 0xFF:
        return "LEAD", "E0 selector-2 ROM-key package ACCEPTED (%s) -> check 5b54/D7" % fmt_status(final)
    if post is not None and post <= 0xFF:
        return "LEAD", "post-D4 accepted (%s) after E0 selector-2 ROM-key attempt" % fmt_status(post)
    if final == 0x700E:
        note = ("reached 0x8f2a verifier (0x700e) -> ROM-slot branch active on silicon; "
                "tail must satisfy ROM-key bignum check (post-D4 %s)" % fmt_status(post))
        print("RESULT: PASS - %s" % note)
        return "PASS", note
    note = "verifier returned %s (%s); post-D4 %s (ROM-slot path not reached?)" % (
        fmt_status(final), explain(final), fmt_status(post))
    print("RESULT: INFO - %s" % note)
    return "INFO", note


def test_e2_auth(args, link, brom):
    blob = blob_auth()
    print("stock auth blob: %d bytes, sha256=%s" % (
        len(blob), hashlib.sha256(blob).hexdigest()))
    print("baseline D4 probe before E2:")
    base = brom.write32(0x100A00, 0x41414141)
    print("  baseline status: %s (%s)" % (fmt_status(base), explain(base)))
    if base is None:
        return "ERROR", "baseline D4 probe timed out"
    print("sending 0xE2 SEND_AUTH...")
    res = BromE2(brom).attempt(blob)
    post = _post_d4(brom) if res.get("uploaded") else base
    verdict, note = classify_e2(res, post)
    print("RESULT: %s - %s" % (verdict, note))
    return verdict, note


def test_e3_nonce(args, link, brom):
    blob = blob_auth()
    print("captured E3 challenge : %s" % CAPTURED_E3_CHALLENGE.hex())
    print("captured E3 signature : %s... (%d bytes, valid under auth keyblock2)" % (
        CAPTURED_E3_SIG[:8].hex(), len(CAPTURED_E3_SIG)))
    print("sending 0xE2 stock auth...")
    res = BromE2(brom).attempt(blob)
    if res.get("error") or res.get("status") != 0:
        note = "E2 auth did not succeed (%s); E3 challenge not reached" % (
            res.get("error") or fmt_status(res.get("status")))
        print("RESULT: INFO - %s" % note)
        return "INFO", note
    e3 = BromE3(brom)
    ch = e3.get_challenge()
    if ch.get("error"):
        note = ch["error"]
        print("RESULT: ERROR - %s" % note)
        return "ERROR", note
    if ch.get("status") != 0 or ch.get("len") != 16 or not ch.get("challenge"):
        note = "E3 did not issue a 16-byte challenge (status %s, len %s)" % (
            fmt_status(ch.get("status")), ch.get("len"))
        print("RESULT: INFO - %s" % note)
        return "INFO", note
    chal = ch["challenge"]
    print("  challenge: %s (%d bytes)" % (chal.hex(), len(chal)))
    logp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "e3_nonces.log")
    prior = []
    try:
        with open(logp, "r", encoding="ascii", errors="replace") as f:
            for line in f:
                parts = line.split()
                if parts:
                    prior.append(parts[0])
    except OSError:
        pass
    seen = chal.hex() in prior
    try:
        with open(logp, "a", encoding="ascii") as f:
            f.write("%s %s\n" % (chal.hex(), time.strftime("%Y-%m-%dT%H:%M:%S")))
    except OSError:
        pass
    matches_capture = (chal == CAPTURED_E3_CHALLENGE)
    print("  matches captured challenge : %s" % matches_capture)
    print("  matches earlier samples    : %s (%d prior samples in %s)" % (
        seen, len(prior), os.path.basename(logp)))
    if matches_capture or seen:
        sig = CAPTURED_E3_SIG if matches_capture else b"\x00" * 256
        r = e3.respond(sig)
        print("  response final: %s (%s)" % (fmt_status(r.get("final")), explain(r.get("final"))))
        if r.get("final") == 0:
            post = _post_d4(brom)
            print("  post-E3 D4 probe: %s (%s)" % (fmt_status(post), explain(post)))
            if post is not None and post <= 0xFF:
                note = ("E3 challenge REPEATED (%s); captured signature accepted; "
                        "post-D4 accepted (%s) -> SLA bypass by replay" % (chal.hex(), fmt_status(post)))
                print("RESULT: LEAD - %s" % note)
                return "LEAD", note
            note = "E3 signature accepted for repeated challenge %s (post-D4 %s)" % (
                chal.hex(), fmt_status(post))
            print("RESULT: LEAD - %s" % note)
            return "LEAD", note
        note = "challenge repeated but signature was rejected (%s)" % fmt_status(r.get("final"))
        print("RESULT: MISMATCH - %s" % note)
        return "MISMATCH", note
    r = e3.respond(b"\x00" * 256)
    print("  control signature (256 zero bytes) final: %s (%s)" % (
        fmt_status(r.get("final")), explain(r.get("final"))))
    if r.get("final") == 0:
        post = _post_d4(brom)
        note = "zero signature accepted for challenge %s -> SLA bypass (post-D4 %s)" % (
            chal.hex(), fmt_status(post))
        print("RESULT: LEAD - %s" % note)
        return "LEAD", note
    post = _post_d4(brom)
    print("  post-E3 D4 probe: %s (%s)" % (fmt_status(post), explain(post)))
    if post is not None and post <= 0xFF:
        note = "SLA appears satisfied after rejected E3 signature: post-D4 %s" % fmt_status(post)
        print("RESULT: LEAD - %s" % note)
        return "LEAD", note
    note = ("fresh challenge %s differs from captured and prior samples; E3 rejected zero sig (%s); "
            "SLA enforced (%s)" % (chal.hex(), fmt_status(r.get("final")), fmt_status(post)))
    print("RESULT: PASS - %s" % note)
    return "PASS", note


def test_da_read(args, link, brom):
    da = BromDA(brom)
    d1, d0 = dump_windows(da)
    summarize_windows(d1)
    if len(d1) == WIN1_SPAN and len(d0) == WIN0_SPAN:
        return "PASS", "0xDA windows readable pre-SLA"
    return "ERROR", "short 0xDA window read"


def _write_canary(da, canary=0xA5A55A5A, mask=0x42000002, magic=False):
    print("writing canary 0x%08x at 0x100004 ..." % canary)
    st, _ = da.write_win1(0x00, struct.pack("<I", canary))
    print("  status %s (%s)" % (fmt_status(st), explain(st)))
    print("writing mask 0x%08x at 0x100008 ..." % mask)
    st2, _ = da.write_win1(0x04, struct.pack("<I", mask))
    print("  status %s (%s)" % (fmt_status(st2), explain(st2)))
    st3 = None
    if magic:
        print("writing 16-byte DA magic at 0x100020 ...")
        st3, _ = da.write_win1(0x1C, MAGIC)
        print("  status %s (%s)" % (fmt_status(st3), explain(st3)))
    st_r, d1 = da.read_win1(0, WIN1_SPAN)
    ok = (st_r <= 0xFF and len(d1) == WIN1_SPAN and
          _le32(d1, 0x00) == canary and _le32(d1, 0x04) == mask and
          (not magic or d1[0x1C:0x2C] == MAGIC))
    print("  read-back verify: %s" % ("OK" if ok else "FAILED"))
    return ok, st3


def test_da_persist(args, link, brom):
    da = BromDA(brom)
    print("baseline dump:")
    dump_windows(da)
    ok, _ = _write_canary(da)
    if not ok:
        return "ERROR", "0xDA write/read-back failed"
    print()
    reset_ok = do_reset(da, getattr(args, "style", "rgu"))
    link.close()
    wait_for_replug(args, "da_persist post-reset read")
    link2, brom2 = open_brom(args)
    try:
        print("after reset:")
        da2 = BromDA(brom2)
        d1, _ = dump_windows(da2)
        summarize_windows(d1)
        if len(d1) != WIN1_SPAN:
            return "ERROR", "short post-reset window read"
        got = _le32(d1, 0x00)
        if not reset_ok:
            note = ("reset did not fire (link never dropped); window1 canary 0x%08x "
                    "is from the same live session, warm-reset persistence untested" % got)
            print("RESULT: INFO - %s" % note)
            return "INFO", note
        if got == 0xA5A55A5A:
            note = "reset fired; canary survived warm reset -> SRAM window persists"
            print("RESULT: PASS - %s" % note)
            return "PASS", note
        note = "reset fired; canary did NOT survive warm reset (got 0x%08x); SRAM window cleared" % got
        print("RESULT: PASS - %s" % note)
        return "PASS", note
    finally:
        link2.close()


def test_da_magic(args, link, brom):
    print("WARNING: this writes the 16-byte DA magic at 0x100020 and warm-resets.")
    print("It is a diagnostic for what the ROM consumes across reset; flash is not touched.")
    da = BromDA(brom)
    print("baseline dump:")
    dump_windows(da)
    ok, st_magic = _write_canary(da, magic=True)
    if not ok:
        return "ERROR", "0xDA write/read-back failed"
    if st_magic is not None and st_magic > 0xFF:
        return "INFO", "DA magic write denied %s (%s)" % (fmt_status(st_magic), explain(st_magic))
    print()
    reset_ok = do_reset(da, getattr(args, "style", "rgu"))
    link.close()
    wait_for_replug(args, "da_magic post-reset read")
    link2, brom2 = open_brom(args)
    try:
        print("after reset:")
        da2 = BromDA(brom2)
        d1, _ = dump_windows(da2)
        summarize_windows(d1)
        if len(d1) != WIN1_SPAN:
            return "ERROR", "short post-reset window read"
        canary = _le32(d1, 0x00)
        magic = d1[0x1C:0x2C]
        if not reset_ok:
            return "INFO", "reset did not fire (link never dropped); canary/magic persistence across reset untested"
        if canary != 0xA5A55A5A:
            return "INFO", "window cleared by reset; magic consumption inconclusive"
        if magic == MAGIC:
            return "INFO", "canary and magic survived; no observable consume on reset"
        if magic == b"\x00" * 16:
            return "PASS", "canary survived, magic was consumed (0x100020 zeroed)"
        return "INFO", "canary survived, magic changed to %s" % magic.hex()
    finally:
        link2.close()


TESTS = {
    "info": test_info,
    "fuse_map": test_fuse_map,
    "d6_fresh": test_d6_fresh,
    "d6_block": test_d6_block,
    "e0_forged": test_e0_forged,
    "e0_sel2": test_e0_sel2,
    "e0_sel2_romkey": test_e0_sel2_romkey,
    "e0_cap0b00": test_e0_cap0b00,
    "e0_cap0b01": test_e0_cap0b01,
    "e0_split": test_e0_split,
    "e0_sub2": test_e0_sub2,
    "e0_sub6": test_e0_sub6,
    "e8_forged": test_e8_forged,
    "e2_auth": test_e2_auth,
    "e3_nonce": test_e3_nonce,
    "da_read": test_da_read,
    "da_persist": test_da_persist,
    "da_magic": test_da_magic,
    "ao_persist": test_ao_persist,
}

TEST_DESCRIPTIONS = {
    "info": "D4 policy allow/deny map + 0xDA window dump (fresh session)",
    "fuse_map": "read-only D1 dump of eFuse words + sbc_pub_key_hash",
    "d6_fresh": "0xD6 with no prior write (known pre-write SLA gate quirk)",
    "d6_block": "policy-denied D4 write then 0xD6 (expect 0x1d0d)",
    "e0_forged": "forged selector-5/subtype-7 policy via 0xE0",
    "e0_sel2": "selector-2 package with stock keyrec via 0xE0",
    "e0_sel2_romkey": "selector-2 ROM-key-slot path (block4+0x40=0x81, root34=0, E1 token)",
    "e0_cap0b00": "policy padded to exact 0xB00 upload cap",
    "e0_cap0b01": "policy padded one byte over cap (expect pre 0x700f)",
    "e0_split": "3932-byte split bypass package via 0xE0 (expect pre 0x700f)",
    "e0_sub2": "selector-5 policy with subtype byte patched to 2",
    "e0_sub6": "selector-5 policy with subtype byte patched to 6",
    "e8_forged": "forged policy via 0xE8 + [0x102dd8] word",
    "e2_auth": "stock auth_sv5.auth via 0xE2, then post-D4 SLA probe",
    "e3_nonce": "E2 + E3 challenge sample; replay captured signature if nonce repeats",
    "da_read": "read-only 0xDA window dump",
    "da_persist": "0xDA canary/mask write + warm reset + persistence check",
    "da_magic": "0xDA magic write + warm reset (diagnostic side effects)",
    "ao_persist": "security_ao canary write + warm reset + D1 persistence check",
}


# ------------------------- self-test -------------------------

class FakeLink:
    def __init__(self):
        self.rx = bytearray()
        self.writes = []
        self.closed = False

    def feed(self, data):
        self.rx += data

    def write(self, data):
        self.writes.append(bytes(data))

    def read_exact(self, n, timeout_s):
        if len(self.rx) < n:
            raise Timeout("fake need %d got %d" % (n, len(self.rx)))
        out = bytes(self.rx[:n])
        del self.rx[:n]
        return out

    def close(self):
        self.closed = True


def _selftest():
    pol = blob_policy()
    split = blob_split()
    sel2 = blob_sel2()
    auth = blob_auth()
    assert len(pol) == 2608 and pol[0x6C] == 7 and pol[0x1B] == 5
    assert len(split) == 3932 and len(sel2) == 904 and len(auth) == 2256
    cap00 = pol + b"\x00" * (0xB00 - len(pol))
    cap01 = pol + b"\x00" * (0xB01 - len(pol))
    assert len(cap00) == 2816 and len(cap01) == 2817
    sub2 = bytearray(pol)
    sub2[0x6C] = 2
    assert sub2[0x6C] == 2

    # E0 happy path: pre 0, checksum, final 0x700e.
    link = FakeLink()
    link.feed(b"\xe0" + _be32(len(pol)) + b"\x00\x00" +
              struct.pack(">H", xor16(pol)) + b"\x70\x0e")
    res = BromE0(Brom(link)).attempt(0xE0, pol)
    assert res["pre"] == 0 and res["checksum_ok"] and res["status"] == 0x700E
    assert not res["error"]

    # E8 extra word comes after final status.
    link = FakeLink()
    link.feed(b"\xe8" + _be32(len(pol)) + b"\x00\x00" +
              struct.pack(">H", xor16(pol)) + b"\x70\x0e\x55\x66")
    res = BromE0(Brom(link)).attempt(0xE8, pol)
    assert res["status"] == 0x700E and res["extra"] == 0x5566

    # E0 refusal before upload (cap 0xB01).
    link = FakeLink()
    link.feed(b"\xe0" + _be32(len(cap01)) + b"\x70\x0f")
    res = BromE0(Brom(link)).attempt(0xE0, cap01)
    assert res["pre"] == 0x700F and not res["uploaded"] and res["status"] is None

    # E2 framing: pre 0, checksum, final 0.
    link = FakeLink()
    link.feed(b"\xe2" + _be32(len(auth)) + b"\x00\x00" +
              struct.pack(">H", xor16(auth)) + b"\x00\x00")
    res = BromE2(Brom(link)).attempt(auth)
    assert res["pre"] == 0 and res["checksum_ok"] and res["status"] == 0

    # Judgement logic.
    assert classify_d6([0], False, False)[0] == "PASS"
    assert classify_d6([0x1D0D], False, False)[0] == "MISMATCH"
    assert classify_d6([0x1D0D], False, True)[0] == "PASS"
    assert classify_d6([0], False, True)[0] == "LEAD"

    ok_e0 = {"error": None, "pre": 0, "uploaded": True, "checksum_ok": True, "status": 0x700E}
    assert classify_e0(ok_e0, 0x1D02)[0] == "PASS"
    assert classify_e0(dict(ok_e0, status=0), 0x1D02)[0] == "LEAD"
    assert classify_e0(ok_e0, 0)[0] == "LEAD"
    refused = {"error": None, "pre": 0x700F, "uploaded": False, "checksum_ok": False, "status": None}
    assert classify_e0(refused, 0x1D02, exp_pre=0x700F)[0] == "PASS"
    accepted_pre = {"error": None, "pre": 0, "uploaded": False, "checksum_ok": False, "status": None}
    assert classify_e0(accepted_pre, 0x1D02, exp_pre=0x700F)[0] == "LEAD"

    ok_e2 = {"error": None, "pre": 0, "uploaded": True, "checksum_ok": True, "status": 0}
    assert classify_e2(ok_e2, 0x1D02)[0] == "PASS"
    assert classify_e2(ok_e2, 0)[0] == "LEAD"

    # E3 framing: echo, status, 4-byte len, 16-byte challenge; then len echo,
    # status, final status after the 256-byte signature.
    chal = bytes.fromhex("0bd45579bdb33883ad322ba0ab9df359")
    link = FakeLink()
    link.feed(b"\xe3\x00\x00\x00\x00\x00\x10" + chal +
              b"\x00\x00\x01\x00\x00\x00\x70\x0e")
    e3 = BromE3(Brom(link))
    ch = e3.get_challenge()
    assert ch["error"] is None and ch["status"] == 0 and ch["len"] == 16
    assert ch["challenge"] == chal
    r = e3.respond(b"\x00" * 256)
    assert r["error"] is None and r["status"] == 0 and r["final"] == 0x700E
    assert len(CAPTURED_E3_SIG) == 256 and CAPTURED_E3_CHALLENGE == chal

    map_bad = [("x", 0x100A00, 0, "deny", 0)]
    assert judge_probe_map(map_bad)[0] == "LEAD"
    assert judge_probe_map([("x", 0x100A00, 0, "deny", 0x1D02)])[0] == "PASS"

    # D4 and DA framing through the real wire classes.
    link = FakeLink()
    link.feed(b"\xd4\x00\x10\x0a\x00\x00\x00\x00\x01\x1d\x02")
    st = Brom(link).write32(0x100A00, 0x41414141)
    assert st == 0x1D02

    # D1 read32 framing: echo, addr echo, len echo, status, words, final status.
    link = FakeLink()
    link.feed(b"\xd1\x10\x01\xa0\x80\x00\x00\x00\x01\x00\x00"
              b"\x11\x22\x33\x44\x00\x00")
    r = Brom(link).read32(0x1001A080, 1)
    assert r["error"] is None and r["status"] == 0 and r["final"] == 0
    assert r["words"] == [0x11223344]
    link = FakeLink()
    link.feed(b"\xd1\x00\x10\x2d\xdc\x00\x00\x00\x01\x1d\x08")
    r = Brom(link).read32(0x102DDC, 1)
    assert r["status"] == 0x1D08 and r["final"] == 0x1D08 and r["words"] == []

    # E1 token framing + selector-2 ROM-key package builder.
    tok = bytes(range(16))
    link = FakeLink()
    link.feed(b"\xe1\x00\x00\x00\x10" + tok + b"\x00\x00")
    r = Brom(link).token16()
    assert r["error"] is None and r["token"] == tok and r["status"] == 0
    blob = blob_sel2_romkey(tok)
    assert len(blob) == 0x388 and blob[0x1B] == 2 and blob[0x38 + 0x40] == 0x81
    assert blob[0x38:0x3C] == b"MMM\x01"
    assert blob[0x38 + 0x30:0x38 + 0x40] == tok
    link = FakeLink()
    link.feed(b"\xda\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x04" +
              b"\x00\x00" + b"\x11\x22\x33\x44" + b"\x00\x00")
    st, data = BromDA(Brom(link)).read_win1(0, 4)
    assert st == 0 and data == b"\x11\x22\x33\x44"

    print("SELFTEST OK: blobs, framing, variant sizes and verdict logic")
    return 0


# ------------------------- runner -------------------------

def _run_named(name, args):
    fn = TESTS[name]
    wait_for_replug(args, name)
    link, brom = open_brom(args)
    try:
        return fn(args, link, brom)
    finally:
        try:
            link.close()
        except Exception:
            pass


def main():
    global LIBUSB_DLL
    ap = argparse.ArgumentParser(description="MT6789 V6 BROM all-in-one hardware diagnostic")
    ap.add_argument("command", nargs="?", default="list",
                    help="list, suite, all, test <name>, or selftest")
    ap.add_argument("name", nargs="?", help="test name for 'test'")
    ap.add_argument("--wait", type=float, default=120.0, help="seconds to wait per plug/reset")
    ap.add_argument("--port", help="serial/COM port (e.g. COM7 or /dev/ttyACM0)")
    ap.add_argument("--libusb", help="path to libusb-1.0.dll / libusb0.dll")
    ap.add_argument("--style", choices=["rgu", "full"], default="rgu",
                    help="RGU warm-reset write sequence (full adds WDT restart key 0x1971)")
    ap.add_argument("--self-test", action="store_true", help="run offline mock-link tests")
    args = ap.parse_args()
    if args.libusb:
        LIBUSB_DLL = args.libusb
    if args.self_test or args.command in ("selftest", "self-test"):
        return _selftest()
    if args.command == "list":
        print("Available tests:")
        for n in ALL_ORDER:
            print("  %-12s %s" % (n, TEST_DESCRIPTIONS.get(n, "")))
        print("\nSUITE: %s" % ", ".join(SUITE_ORDER))
        print("ALL  : %s" % ", ".join(ALL_ORDER))
        print("\nEvery test runs in a fresh BROM session; the runner prompts replug.")
        return 0
    if args.command == "test":
        if not args.name or args.name not in TESTS:
            print("ERROR: give a valid test name; see 'list'", file=sys.stderr)
            return 2
        order = [args.name]
    elif args.command in ("suite", "all", "all-test"):
        order = ALL_ORDER if args.command in ("all", "all-test") else SUITE_ORDER
    else:
        print("ERROR: unknown command %r; see --help" % args.command, file=sys.stderr)
        return 2

    results = []
    print("MT6789 BROM all-in-one diagnostic: %d test(s), wait=%.0fs" % (len(order), args.wait))
    print("Phone must be unplugged now (or unplug it when prompted).")
    for i, name in enumerate(order, 1):
        print("\n" + "=" * 68)
        print("TEST %d/%d: %s" % (i, len(order), name))
        print("=" * 68)
        try:
            verdict, note = _run_named(name, args)
        except Exception as e:
            verdict, note = "ERROR", "%s: %s" % (type(e).__name__, e)
            print("ERROR: %s" % note)
        results.append((name, verdict, note))
        print("  [%s] %s: %s" % (verdict, name, note))

    print("\n" + "=" * 68)
    print("SUMMARY")
    print("=" * 68)
    for name, verdict, note in results:
        print("%-12s %-8s %s" % (name, verdict, note))
    leads = [r for r in results if r[1] in ("LEAD", "MISMATCH")]
    errors = [r for r in results if r[1] == "ERROR"]
    if leads:
        print("\nSTRONG LEADS / MISMATCHES:")
        for name, verdict, note in leads:
            print("  %s [%s] %s" % (name, verdict, note))
    if errors:
        print("\nERRORS: %d test(s) did not complete." % len(errors))
    else:
        print("\nNo test errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
