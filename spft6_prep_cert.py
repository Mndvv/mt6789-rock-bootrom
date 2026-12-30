#!/usr/bin/env python3
"""Prepare a device-specific yunluo token package as an SPFT6 cert-file.

Why this script does not open the device or send 0xE0 itself:
  unmodified SP Flash Tool v6 always starts `Connection::connect()` with
  `conn_brom()` (handshake + BROM security flow).  It cannot attach to a BROM
  session that a separate script already handshook and modified.  Instead,
  stock SPFT6 v6.2404's flash.dll sends 0xE0 itself when `<cert-file>` (or
  `-e`/`--cert_file`) is non-empty, then sends 0xE2 auth, then skips 0xE3
  because the accepted package clears D8 bit 1 (`target_config 0xe7 -> 0xe5`).
  So the prep step is only: patch the package's trailing 32-byte SoC token at
  0xA40 and hand the resulting file to stock SPFT6 as its Certification File.

This script is offline-only: it never opens USB/serial and never sends BROM
commands.  It validates the package layout, patches the token, checks the
SPFT E0 checksum (XOR of little-endian 16-bit words), and can emit a read-only
SPFT6 console-mode XML (`READ-PARTITION`, no flash/eFuse write).

Example (owner device SoC ID from the 2026-12-30 bypass run):
  python spft6_prep_cert.py ^
    --soc-id-hex c62ed214006ae7df1317146206ae12a5bb3e2f641a8f3fb407610b5264a62dd9 ^
    --out-cert research/inputs/yunluo-unbrick/tokpkg_sub7_final_owner.cert ^
    --config-out research/outputs/hardware/spft6_read_misc_owner.xml ^
    --flash-xml "C:\\Users\\Stark\\Downloads\\OS1.0.3ULUIDXM-M5_RepairFWKit\\images\\download_agent\\flash.xml" ^
    --partition misc ^
    --output-file research/outputs/hardware/spft6_read_misc_owner.bin ^
    --xsd "C:\\Users\\Stark\\AppData\\Local\\Temp\\opencode\\spft6\\extracted\\SP_Flash_Tool_V6.2404_Win\\console_mode.xsd"

Then on a fresh BROM session:
  SPFlashToolV6.exe -i research/outputs/hardware/spft6_read_misc_owner.xml

For a real USB flash later, omit READ-PARTITION and use SPFT6's normal
download/flash XML; keep the same `<cert-file>` and `<auth-file>`.
"""

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_PKG = HERE / "research/inputs/yunluo-unbrick/tokpkg_sub7_final.bin"
DEFAULT_AUTH = HERE / "research/inputs/auth_sv5.auth"
DEFAULT_LOG_DIR = HERE / "research/outputs/hardware/spft6_logs"

STOCK_HASHES = {
    "tokpkg_sub7_final.bin":
        "37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec",
    "tokpkg_sub7_ver2.bin":
        "a7ac155ed70b9ffcca30b67463460b01e62cd608b685273dd3e3f1d05fbee19b",
}
TOKEN_OFF = 0xA40
TOKEN_LEN = 0x20
FILE_LEN = 0xB00


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def xor16_le(data):
    """XOR of little-endian 16-bit words, matching BROM 0xf3ce/f340."""
    x = 0
    even = len(data) & ~1
    for i in range(0, even, 2):
        x ^= struct.unpack_from("<H", data, i)[0]
    if len(data) & 1:
        x ^= data[-1]
    return x & 0xFFFF


def parse_pkg(blob):
    """Validate the selector-5 subtype-7 0xB00 layout; return TLV list."""
    if len(blob) != FILE_LEN:
        raise ValueError("package size %#x != 0x%x" % (len(blob), FILE_LEN))
    if struct.unpack_from("<H", blob, 0x18)[0] != 5:
        raise ValueError("unexpected FileInfo file_type")
    file_len = struct.unpack_from("<I", blob, 0x20)[0]
    sig_len = struct.unpack_from("<I", blob, 0x2C)[0]
    P = file_len - sig_len
    if P != 0x6C:
        raise ValueError("P=%#x != 0x6c" % P)
    if blob[P] != 7:
        raise ValueError("subtype %d != 7" % blob[P])
    if blob[0x1B] != 5:
        raise ValueError("root selector %d != 5" % blob[0x1B])
    if struct.unpack_from("<I", blob, 0x34)[0] != 0xC2610000:
        raise ValueError("unexpected FileInfo attr")
    if struct.unpack_from("<I", blob, 0x38 + 0x30)[0] != 0x81:
        raise ValueError("block4[0x30] != 0x81 (not the ROM-slot branch)")
    off = P + 4
    entries = []
    while off + 0x10 <= file_len and len(entries) < 4:
        magic = struct.unpack_from("<I", blob, off)[0]
        if magic != 0xE291F358:
            raise ValueError("bad TLV magic at %#x: %#x" % (off, magic))
        size = struct.unpack_from("<H", blob, off + 8)[0]
        typ = (struct.unpack_from("<I", blob, off + 0xC)[0] >> 16) & 0xF
        if size == 0:
            raise ValueError("zero TLV size at %#x" % off)
        entries.append((off, size, typ))
        off += size
    if [t for _, _, t in entries] != [1, 1, 3, 4]:
        raise ValueError("unexpected TLV types %r" % ([t for _, _, t in entries],))
    token_off = entries[-1][0] + 0x10
    if token_off != TOKEN_OFF:
        raise ValueError("token offset %#x != 0x%x" % (token_off, TOKEN_OFF))
    # The verifier's fixed node-C token at 0x8fc is zero in stock packages.
    if blob[0x8FC:0x91C] != b"\x00" * 0x20:
        raise ValueError("fixed nodeC token at 0x8fc is not zero")
    # Main hash pin covers the signed prefix through P (0x6c).
    if blob[0x7CC:0x7EC] != hashlib.sha256(blob[:P]).digest():
        raise ValueError("main hash pin mismatch at 0x7cc")
    return P, entries, token_off


def read_soc_id(args):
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
            text = raw.decode("ascii", "strict").strip().replace(":", "").replace(" ", "")
            socid = bytes.fromhex(text)
    else:
        raise ValueError("supply --soc-id-hex or --soc-id-file")
    if len(socid) != 32:
        raise ValueError("SoC ID length %d != 32 bytes" % len(socid))
    return socid


def build_config(cert_path, auth_path, flash_xml_path, partition, output_path,
                 log_path, timeout_ms, log_channel):
    import xml.etree.ElementTree as ET

    root = ET.Element("cflashtool-config", version="1.0")
    general = ET.SubElement(root, "general")
    connect = ET.SubElement(general, "connect-args", {
        "version": "1.0",
        "com_port_type": "USB-PCIE",
        "com_port_name": "",
        "baud_rate": "115200",
        "timeout_ms": str(timeout_ms),
        "conn_stage": "2nd DA",
    })
    ET.SubElement(connect, "flash-xml").text = str(flash_xml_path)
    ET.SubElement(connect, "auth-file").text = str(auth_path)
    ET.SubElement(connect, "cert-file").text = str(cert_path)

    ET.SubElement(general, "runtime-parameter", {
        "version": "1.0",
        "da_log_level": "INFO",
        "system_os": "WINDOWS",
        "battery_status": "0",
        "log_channel": log_channel,
        "checksum_level": "1",
        "initialize_dram": "YES",
    })
    ET.SubElement(general, "log-info", {
        "version": "1.0",
        "log_path": str(log_path),
        "clean_hours": "720",
    })

    commands = ET.SubElement(root, "commands")
    read = ET.SubElement(commands, "READ-PARTITION", {
        "version": "1.0",
        "partition": partition,
    })
    ET.SubElement(read, "target-file", {
        "version": "1.0",
        "file_type": "LOCAL_FILE",
        "file_name": str(output_path),
    })
    tree = ET.ElementTree(root)
    ET.indent(tree, space="    ")
    return tree


def validate_xml(tree, xsd_path):
    try:
        from lxml import etree as LET
    except Exception:
        return "skipped (lxml not installed)"
    schema_doc = LET.parse(str(xsd_path))
    schema = LET.XMLSchema(schema_doc)
    import xml.etree.ElementTree as ET
    xml_bytes = ET.tostring(tree.getroot(), encoding="utf-8")
    xml_doc = LET.fromstring(xml_bytes)
    schema.assertValid(xml_doc)
    return "ok"


def main():
    ap = argparse.ArgumentParser(
        description="Offline SPFT6 cert-file prep for yunluo 0xB00 SLA token package")
    ap.add_argument("--pkg", type=Path, default=DEFAULT_PKG,
                    help="source 0xB00 stock token package (default: final)")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--soc-id-hex", help="live 0xE7 SoC ID as 64 hex chars")
    src.add_argument("--soc-id-file", type=Path,
                     help="file containing raw 32-byte SoC ID or 64 hex chars")
    ap.add_argument("--show-socid", action="store_true",
                    help="also print the full 32-byte SoC ID hex")
    ap.add_argument("--out-cert", type=Path,
                    help="output cert-file path (default: <pkg-stem>_owner.cert)")
    ap.add_argument("--config-out", type=Path,
                    help="optional SPFT6 console-mode XML path (read-only READ-PARTITION)")
    ap.add_argument("--flash-xml", type=Path,
                    help="repair-kit download_agent/flash.xml (required with --config-out)")
    ap.add_argument("--auth-file", type=Path, default=DEFAULT_AUTH,
                    help="SPFT6 auth-file (default: research/inputs/auth_sv5.auth)")
    ap.add_argument("--partition", default="misc",
                    help="partition to READ-PARTITION in generated config (default: misc)")
    ap.add_argument("--output-file", type=Path,
                    help="readback output file (default: research/outputs/hardware/spft6_read_<partition>.bin)")
    ap.add_argument("--log-path", type=Path, default=DEFAULT_LOG_DIR,
                    help="SPFT6 log directory in generated config")
    ap.add_argument("--timeout-ms", type=int, default=600000,
                    help="connect timeout_ms in generated config (default: 600000)")
    ap.add_argument("--log-channel", choices=["USB", "UART"], default="USB",
                    help="DA log channel in generated config (default: USB)")
    ap.add_argument("--xsd", type=Path,
                    help="console_mode.xsd to validate generated config (optional)")
    args = ap.parse_args()

    pkg_path = args.pkg.resolve()
    blob = pkg_path.read_bytes()
    src_hash = sha256_hex(blob)
    known = STOCK_HASHES.get(pkg_path.name)
    if known and src_hash != known:
        raise SystemExit("ERROR: %s sha256 %s != known stock %s"
                         % (pkg_path.name, src_hash, known))
    P, entries, token_off = parse_pkg(blob)
    socid = read_soc_id(args)

    patched = bytearray(blob)
    patched[token_off:token_off + TOKEN_LEN] = socid
    patched = bytes(patched)
    out_hash = sha256_hex(patched)
    out_xor16 = xor16_le(patched)

    out_path = (args.out_cert or pkg_path.with_name(pkg_path.stem + "_owner.cert")).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(patched)

    print("package: %s" % pkg_path)
    print("  len=%d sha256=%s" % (len(blob), src_hash))
    print("  P=%#x TLV=%s token_off=%#x" % (
        P, " ".join("%#x(type%d,size%#x)" % (o, t, s) for o, s, t in entries),
        token_off))
    print("SoC ID: len=%d sha256=%s" % (len(socid), sha256_hex(socid)))
    if args.show_socid:
        print("  SOC_ID hex=%s" % socid.hex())
    print("cert-file: %s" % out_path)
    print("  len=%d sha256=%s xor16=0x%04x"
          % (len(patched), out_hash, out_xor16))
    if (pkg_path.name == "tokpkg_sub7_final.bin"
            and socid.hex() == "c62ed214006ae7df1317146206ae12a5bb3e2f641a8f3fb407610b5264a62dd9"):
        print("  owner expected: sha256=d56ccae421ccacce80801939970950d76fff615ff7c829e83aa8b7efe0f2d8c7 xor16=0xab7d")
        if (out_hash != "d56ccae421ccacce80801939970950d76fff615ff7c829e83aa8b7efe0f2d8c7"
                or out_xor16 != 0xAB7D):
            raise SystemExit("ERROR: owner cert hash/checksum mismatch")

    if args.config_out:
        if not args.flash_xml:
            raise SystemExit("ERROR: --config-out requires --flash-xml")
        if not args.auth_file.is_file():
            raise SystemExit("ERROR: auth-file not found: %s" % args.auth_file)
        flash_xml = args.flash_xml.resolve()
        if not flash_xml.is_file():
            raise SystemExit("ERROR: flash-xml not found: %s" % flash_xml)
        output_path = (args.output_file or
                       HERE / ("research/outputs/hardware/spft6_read_%s.bin"
                               % "".join(ch if ch.isalnum() else "_" for ch in args.partition))
                       ).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        log_path = args.log_path.resolve()
        log_path.mkdir(parents=True, exist_ok=True)
        tree = build_config(out_path, args.auth_file.resolve(), flash_xml,
                            args.partition, output_path, log_path,
                            args.timeout_ms, args.log_channel)
        if args.xsd:
            status = validate_xml(tree, args.xsd.resolve())
        else:
            status = "not checked (pass --xsd)"
        cfg_path = args.config_out.resolve()
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        tree.write(cfg_path, encoding="utf-8", xml_declaration=True)
        print("config: %s (xsd=%s)" % (cfg_path, status))
        print("  READ-PARTITION %s -> %s" % (args.partition, output_path))
        print("  SPFT6: SPFlashToolV6.exe -i %s" % cfg_path)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        raise SystemExit("ERROR: %s" % exc)
