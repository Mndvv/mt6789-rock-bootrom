# 08 — Retail ROM packages, eFuse image and factory preloader (2026-12-27)

Two full firmware packages supplied by the owner were analysed to see whether the
retail images contain anything that helps pass, ignore or disable BROM SLA.

| Package | Source | Size | SHA-256 |
|---|---|---:|---|
| Production ROM (7z) | `drive.google.com/file/d/147VHYxQnYtDnuQtyI3GtMamtkZYt1lI1` | 4,490,447,453 | `1b133537a675c3c10cbe1cfb52be86e3d708cbfaa80b7efe83d93c9811a0c692` |
| Factory engineering ROM (RAR v5) | `drive.google.com/file/d/1A1C-LhhjImGqqGzsmtvRGyzQw8I9KfOr` | 1,306,185,359 | `7a7049371d424a1d7d9f4df6fc97290ec59bfbe83079828a0f91d785ff79a12d` |

Production build metadata (`misc.production.txt`): `device=rock`,
`build_number=V816.0.7.0.ULUIDXM`, `userdata_version=20241021.0000.00`,
`mi_os_build_version=OS1.0.7.0.ULUIDXM`. Factory build metadata
(`misc.factory.txt`): `build_number=FACTORY-ROCK-0817`,
`userdata_version=20220817.0000.00`.

## Relation to the already-analysed artifacts  [FILE]

- `auth_sv5.auth` in the production package is byte-identical to the owner's
  upload and the BROM capture blob (`f75f4387...1f6c34`).
- `download_agent/DA_BR.bin` is byte-identical to the owner's upload
  (`9fbe2e9a...8ef3f3`).
- The factory preloader in the engineering ROM is byte-identical to the uploaded
  factory preloader (`b28232a1...f78512`, 392,904 bytes, `0x5fec8`), with USBDL
  strings and the USB descriptor blob at file `0x5eef0..0x5ef7f` (VA
  `0x25fe00..0x25fe8f`, load base `0x200f10`).
- The production preloader in the ROM is 382,664 bytes (`0x5d6c8`) and differs
  from the uploaded production preloader (`e533d127...d27f58`) in only 295
  bytes: a version string at `0x4d018` (`03.6...` → `10.1...`) and a 281-byte
  signature block at `0x5d5a8..0x5d6c8`. Code is the same; no USBDL strings or
  USB/CDC descriptor block are present.
- All other extracted images (`lk`, `tee`, `gz`, `md1img`, `dpm`, `rescue`,
  `scp`, `sspm`, `mcupm`, `spmfw`, `vbmeta`) differ between the two packages
  (separate builds); `oem_misc1.img` is identical.

Archived evidence (small files only; the 4.5 GB and 1.3 GB archives themselves
are not committed): `research/inputs/rom-packages/`. That folder also contains
`sha256.production-extracted.txt` and `sha256.factory-extracted.txt` with hashes
for every extracted image.

## The `efuse` flash partition  [FILE]

`MT6789_Android_scatter.txt` lists partition `efuse` (SYS39, `0x36c00000`,
`NORMAL_ROM`, `file_name: efuse.img`, `is_download: true`). Both packages ship a
512-byte `efuse.img`.

Layout of `efuse.img`:

| Offset | Bytes | Production | Factory | Notes |
|---|---:|---|---|---|
| `0x00` | 8 | `87654321abcdef90` | `f6e2b190c9a8d573` | magic checked by preloader ("efuse image magic key is incorrect!") |
| `0x1c` | 32 | `d1d93cd4...efc6c691` | identical | only 32-byte blob in the image |
| `0x70` | 1 | `0x4e` | identical | config data byte |
| `0x90` | 1 | `0x05` | identical | config data byte |
| `0x1e0` | 32 | `2d2d18e8...712ac077` | `05f0d1f3...5afb82a` | footer = SHA-256 of bytes `0x000..0x1e0` (recomputed and verified) |

`efuse.img` SHA-256: production `5e97c4a01ac2056a636e33b68dc07b8bed72d0629637973f5d60b41d5c14af30`,
factory `ace0a99bd248ed62d2a2084c6e41185f9d4699b463c4d7995f0aaac9511304af`.
Only bytes `0x00..0x07` (magic) and the footer hash differ between the two
files; the body (`0x08..0x1df`, including the 32-byte `0x1c` value) is identical.

The 32-byte value at `0x1c` is confirmed as the `sbc_pub_key_hash` anchor
(`09` section 1): it is byte-identical to `SHA-256` of the 0x20c-byte key block
at `auth_sv5.auth+0x1ac` (`subhdr+0x174`, K1, modulus `dfde4daf...`). The
key block at `auth+0x3b8` (`subhdr+0x380`, K2) is a **different** vendor key
(modulus `c07621f1...`, SHA-256 `2e6d0b98...`); it is not the fuse hash
target, and is trusted because it lies inside the K1-PSS-signed E2 main. The
ROM compares key-block hashes against the fuse via `0x7fe2` (copying eight
words from `0x11c10090..0x11c100af`) and `0x5c2e`. It does **not** match
`SHA-256` of any 256-byte block in the production preloader and does not match
any of the 180 key hex blobs in mtkclient's `sla_keys.py` [FILE]. The preloader
string `[EFUSE] sbc_pub_key_hash[%d] = %x` / `sbc_key_hash is correct` refers to
the same field.

## Preloader eFuse-blow flow  [FILE][STATIC strings]

The production preloader contains a full `da_efuse_blow` / `efuse_blow_all`
implementation, including:

- image checks: magic key, footer image hash, config data;
- fuse field list printed before blowing: `sbc_en`, `daa_en`, `sla_en`,
  `jtag_dis`, `Enable_SW_JTAG_CON`, `Disable_Rom_Cmd`, `md1_sbc_en`,
  `c2k_sbc_en`, `sbc_pub_key_hash[%d]`, and lock bits `sec_ctrl_lock`,
  `sbc_pubk_hash_lock`;
- guard `[EFUSE] Error: SBC & DAA & (EN_JTAG_CON or Dis_JTAG) should be 1, forbidden blow`;
- storage helpers `efuse_storage_read in efuse_part_start_offset=%d`,
  `efuse_secure_read in efuse_part_start_offset=%d`, `call blkdev_read`;
- blow status markings `S_EFUSE_MARK_RUNTIME_BYPASS`, `S_EFUSE_MARK_SKIP`,
  log partition writing, result verification, and `Trigger HW reset after blow`.

Security relevance:

- This code is part of the preloader/DA download flow. It runs only after the
  preloader has been reached (i.e. after BROM DAA + SLA on a locked device, or
  via the factory USBDL preloader), and it is a **write-only fuse programmer**
  with a hardware reset at the end. It cannot clear or alter already-blown
  fuses.
- The BROM itself reads fuse bits from the hardware eFuse controller
  (`0x11c10000` region, SLA-enable bit3 of `0x11c10060`, see section 02). The
  UFS `efuse` partition is read by the preloader via `blkdev_read`, not by BROM.
  Flashing a different `efuse.img` therefore does not affect the BROM SLA gate.
- `Disable_Rom_Cmd` exists in this fuse map and the preloader has the string
  `[%s] BR cmd is disabled`; it is a hardening fuse that narrows BROM command
  availability, not a way to bypass authentication.

## Other package contents checked

- `md1img.img` (52,428,800 B in both): modem image, differs per build. Grep for
  `usbdl`, `sla_en`, `daa_en`, `sbc_pub`, `efuse_storage` found no matches.
- `pi_img.img` (16,336 B production / 12,720 B factory): contains two small
  self-signed X.509 certificates (`cert1` / `cert2`, subject
  `AU / Some-State / Mediatek`, validity 2015–2035, RSA-1024-like, embedded key
  material) and repeated `pi_img` markers. Looks like a provisioning/test image
  shipped in both builds; no relation to SLA found.
- `oem_misc1.img`: identical between packages; no security-relevant strings.
- `fw_checklist.bin` (factory): ASCII list of SK hynix / YMTC flash part names.
- `anti_version.txt` (factory): `1`.
- `provision.xml` (both): identical provisioning table.

## Verdict

The ROM packages add useful ground truth — the exact fuse field map, the
`efuse.img` format and its self-hash, the `sbc_pub_key_hash` value, and the
confirmation that the captures' DA/auth come from this stock firmware set — but
they do **not** provide a BROM SLA bypass, a way to ignore the SLA fuse, or a
signed object usable to pass the SLA challenge without the vendor key. The
`da_efuse_blow` code is reachable only from an already-running preloader/DA and
only blows fuses.

The `0xE0` policy-package and E2/E5 parser leads are closed for the forged and
duplicate-type-1 packages tested here: the hardware run confirmed the
fresh-session wrapper allowed the forged upload (`pre-upload 0x0000`) and the
real `0x63d4` verifier rejected it with `0x700e` (`0xD4` probe still `0x1d02`,
see `05`); the 2026-12-29 `e2_e5_parser_audit.py` found no write/control-flow
primitive in E2/E5 parsing, only read-only OOB/DoS (`04` L3/L5/L15/L17, `09`
section 15). At the time of this package analysis no BROM SLA bypass was known;
this was superseded on 2026-12-30 by the live-verified `yunluo-unbrick` `0xB00`
trailing-token package (`09` section 18, `04` L21).

Capture/preloader caveat: both `FLASHpre.pcapng` and the `flash.pcapng` reboot
tail enumerate `0e8d:2000` with descriptors that match the factory preloader
blob exactly, while the production preloader has no descriptor/USBDL code. The
captures therefore do not prove the phone's flash preloader provenance; that
contradiction remains open (`01`, `03`, `04` L19).
