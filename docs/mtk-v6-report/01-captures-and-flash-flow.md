# 01 — Captures and flash flow

## Device profile [CAPTURE]

| Field | Value | Where seen |
|---|---|---|
| SoC | MediaTek MT6789 | `0xFD` -> `0x1208` |
| Hardware code | `0x1208` | `0xFD` (GET_HW_CODE) |
| BL version words | `0x008a`, `0x00ca`, `0`, `0` | `0xFC` |
| ME ID | 16 bytes | `0xE1` |
| SoC ID | 32 bytes `c62ed214...a62dd9` | `0xE7` (both captures) |
| Target config | `0x000000E7` (`flash`), `0x00000007` (`FLASHpre`) | `0xD8` |
| Storage / RAM / battery | UFS, 4 GiB RAM, 4200 mV | DA2 `CMD:GET-HW-INFO` |
| Firmware (`flash.pcapng`) | `OS1.0.7.0.ULUIDXM` | DA2 `WRITE-PARTITIONS` host path `\\192.168.1.125\databackup\rom5\rock_id_global_images_OS1.0.7.0.ULUIDXM_14.0\images\MT6789_Android_scatter.xml` |
| Firmware (`FLASHpre.pcapng`) | `OS1.0.3ULUIDXM-M5_RepairFWKit` | DA2 `WRITE-PARTITIONS` host path `D:\Oprek\OS1.0.3ULUIDXM-M5_RepairFWKit\images\MT6789_Android_scatter.xml` |

`0xE7 = 0b1110_0111` sets bits 0, 1, 2, 5, 6, 7. In the BootROM `0xD8` handler
(`0xff10`) each bit comes from a predicate call: bit0 `0x5b22` (SBC), bit1
`0x5b54` (SLA), bit2 `0x5b7a` (DAA), bit5 `0xf622`, bit6 `0xf65e`, bit7 `0xf69a`,
and bit4 `0x6f5c`/`0x6f30`. mtkclient decodes the set bits as SBC, SLA, DAA,
root-cert, memory-read and memory-write enforcement. `flash.pcapng` shows full
BROM config `0xE7`; `FLASHpre.pcapng` shows `0x07` (SBC | SLA | DAA) from the
preloader USB path. In both captures DA2 reports `DA.SLA=DISABLED`.

## Capture identities and USB device mapping [CAPTURE]

| Capture | Start UTC | Span | Phone devices |
|---|---|---|---|
| `FLASHpre.pcapng` | 2025-12-21 09:13:53 | 7.482 s | dev52 `0e8d:2000` bulk CDC ACM from t=0; dev53 `0e8d:2000` control-only re-enumeration at 7.4295 s |
| `flash.pcapng` | 2026-03-16 22:08:06 | 66.924 s | dev8 `0e8d:0003` BROM at 39.3816..60.4077 s; dev9 `0e8d:2000` control-only at 64.8995..64.9212 s |

Important corrections to earlier report versions:

- `FLASHpre.pcapng` is the **earlier** capture (2025-12-21), not the later one.
  It starts directly in the factory-style preloader download mode `0e8d:2000`
  (bulk OUT `0x01` / bulk IN `0x81`, interrupt `0x84`). It does **not** start at
  DA2 and does **not** omit DA1: it performs handshake, `FD`/`FC`/`E7`/`D8`,
  `D7 SEND_DA`, `D5 JUMP_DA`, DA1 XML setup, `BOOT-TO` download of DA2, then DA2.
  There is **no `E2` DAA and no `E3` SLA** on the wire because this is not BROM.
- `flash.pcapng` does not contain a preloader mass-storage stage. The persistent
  bus-2 devices dev4 (`0bda:0129`) and dev5 (`21c4:0cc7`) are unrelated USB card
  readers present throughout the capture. The phone's BROM (`0e8d:0003`, dev8)
  appears directly at t=39.3816 s; handshake starts at 39.4064 s.
- The `flash.pcapng` tail after `CMD:REBOOT` is: dev8 link drops at ~60.4077 s,
  then dev9 enumerates as `0e8d:2000` at 64.8995 s with an 18-byte device
  descriptor and a 70-byte config descriptor that are byte-for-byte the factory
  preloader descriptor assembly (see below). Only 12 packets are seen; dev9
  answers `a1 21` with `00 10 0e 00 00 00 08` and receives `21 22`; no BROM
  handshake follows before capture end. The capture does **not** prove which
  preloader image was in flash.

BootROM handshake bytes: host `A0` -> `5F`, `0A` -> `F5`, `50` -> `AF`,
`05` -> `FA`.

## `flash.pcapng` — BROM path, full timeline [CAPTURE]

BROM commands before the jump (relative time in the capture):

```text
39.3816  phone enumerates as MTK BROM CDC 0e8d:0003 (bulk 0x01/0x81, int 0x84)
39.4064  handshake A0->5F, 0A->F5, 50->AF, 05->FA

3. BROM identification and policy queries
   FD -> hw code 0x1208 (MT6789), status 0
   FC -> 0x008a, 0x00ca, 0, 0
   FE -> GET_BL_VER echo
   E1 -> 16-byte ME ID
   E7 -> 32-byte SoC ID
   D8 -> target config 0x000000E7
   FE, E1, E7, D8 repeated once

4. BROM authentication
   E2 SEND_AUTH:
     host sends length 0x000008D0 (2256) big-endian
     host sends 2256-byte GFH auth blob ("MMM\x01 ... FILE_INFO ...")
     device replies 0xDA30, then status 0

   E3 SLA:
     device returns status 0, challenge length 16 (big-endian)
     device sends 16-byte challenge: 0bd45579bdb33883ad322ba0ab9df359
     ~7.3 s pause while host signs
     host sends response length 0x00000100 (big-endian)
     device echoes length + status 0
     host sends 256-byte RSA signature (first bytes 637bde69...)
     device returns status 0

5. Load V6 DA stage 1 through BROM
   D7 SEND_DA:
     address      0x00200000 (big-endian)
     length       0x00069C04 (433,156 bytes)
     sig length   0x00000100 (256)
     52 x 8192-byte blocks + 7,172-byte tail
     device returns checksum 0x2592, status 0
   D5 JUMP_DA -> address 0x00200000, status 0

6. DA stage 1 starts XML channel after ~0.55 s
   Magic 0xFEEEEEEF frames, datatype 1, XML CMD:* + "OK" acknowledgements
   CMD:SET-RUNTIME-PARAMETER -> OK
   CMD:HOST-SUPPORTED-COMMANDS -> OK
   CMD:NOTIFY-INIT-HW -> takes ~10.6 s, initializes UFS, then OK
   CMD:SET-HOST-INFO -> OK
   CMD:BOOT-TO -> downloads DA stage 2, 0x50844 bytes (329,796)
     4096-byte blocks, each acknowledged with "OK@0"

7. DA stage 2 (the V6 XML DA) starts (~48.05 s)
   CMD:SET-RUNTIME-PARAMETER -> ERR!UNSUPPORTED
   CMD:HOST-SUPPORTED-COMMANDS -> ERR!UNSUPPORTED
   CMD:NOTIFY-INIT-HW -> OK (message "Unsupported command.")
   CMD:SET-HOST-INFO -> OK   (host timestamp 2026.03.17T05.09.05)
   CMD:GET-SYS-PROPERTY DA.SLA -> <item key="DA.SLA">DISABLED</item>
   CMD:GET-HW-INFO -> UFS, 4 GiB RAM, battery 4200 mV
   CMD:WRITE-PARTITIONS -> flash_list contains only logo_a -> logo.bin
```

`GET-HW-INFO` response fields: `<storage>UFS</storage>`,
`<ram_size>0x100000000</ram_size>`, `<battery_voltage>4200</battery_voltage>`,
`<ufs_cid>484E385430363245484B58303339000000000000</ufs_cid>`,
`<ufs_fwver>A002</ufs_fwver>`.

DA2 then flashes `logo_a`:

```text
   CMD:WRITE-PARTITIONS, scatter XML declared length 114,262 bytes
   DA checks FILE-SYS-OPERATION EXISTS for:
      logo-verified.bin -> NOT-EXISTS
      logo.sig          -> NOT-EXISTS
   CMD:DOWNLOAD-FILE logo.bin (0x1CDAD0 bytes)
   CMD:WRITE-PARTITIONS logo_a
   CMD:END   -> OK
   CMD:REBOOT -> OK          (~60.405 s; dev8 link error ~60.4077 s)
```

Notes:

- The capture was taken with Windows USBPcap; the pcap itself truncates large
  payloads to 65,508 bytes, but the DA1 and DA2 XML payloads were fully
  reassembled from their block framing.
- `flash.pcapng` writes **only** `logo_a`; packet sequence of `WRITE-PARTITIONS`
  proves no preloader, partition-table, RPMB, eFuse, `seccfg`, unlock or
  bootloader-config write happens.
- `CMD:SECURITY-SET-FLASH-POLICY` and `CMD:SECURITY-SET-ALLINONE-SIGNATURE`
  are never sent.
- Tail dev9 `0e8d:2000` descriptors are exact factory preloader runtime output:
  dev desc from `0x25fe00`; the 70-byte config is the runtime concatenation of
  factory blob fragments `0x25fe1b`, `0x25fe24`, `0x25fe74`, `0x25fe7c`,
  `0x25fe2d`, `0x25fe40`, `0x25fe45`, `0x25fddb`, `0x25fde0`, `0x25fe60`
  (HS copies at `0x25fe68`/`0x25fe84`). Production `preloader_rock.production.bin`
  has no USBDL/descriptor strings, so the capture's tail stage behaves like the
  factory preloader even though `preloader_rock.factory.bin` itself was not
  flashed in `flash.pcapng` (and the owner's phone is supposed to hold the
  production preloader). Provenance of the flash preloader is therefore
  **unresolved**; see `03`.

## Is this an authorized, exploit-free flash? (question 2)

Yes. The evidence for an intended, authorized path:

1. **DAA was active and passed.** Host sent the 2256-byte (`0x8D0`) blob
   starting with `MMM\x01 ... FILE_INFO`, the standard `auth_sv5.auth` format
   (identical to the separately uploaded `auth_sv5.auth`, sha256
   `f75f4387...1f6c34`). BROM replied `0xDA30` then status `0`. DA1 was sent
   with `0xD7` with a 256-byte signature length `0x100`; the device accepted and
   allowed `0xD5 JUMP_DA`.
2. **BROM SLA was active and passed.** Device issued a 16-byte challenge and the
   host spent ~7.3 s computing a 256-byte signature with the entropy of a real
   RSA signature (not a dummy). BROM returned status `0`.
3. **Session order is normal**: BROM enumeration -> handshake -> policy queries
   -> auth -> DA upload. No pre-auth BROM memory write, no malformed control
   transfer, no vendor-request abuse, no BROM register-access command `0xDA`.
4. **No known exploit artifacts:**
   - No `CMD:SECURITY-SET-ALLINONE-SIGNATURE` -> no HeapBait pattern.
   - No crafted `BOOT-TO` into a DA1 memory address, no `DA_HASH_MISMATCH`
     retry loop, no repeated boot. There is exactly one direct `BOOT-TO` to
     `0x40000000` downloading a normal `0x50844`-byte DA2 -> rules out the
     Carbonara pattern.
   - No DA extension loading after DA2 starts.
   - No Kamakiri `0xE0` path (see `02`/`04`).
5. The flash result itself (logo_a written from logo.bin) is expected for an
   intentional flashing-tool run.

## `FLASHpre.pcapng` — preloader download mode, full timeline [CAPTURE]

This is the **earlier** session (2025-12-21, `OS1.0.3` repair kit). It does not
start in BROM and does not start at DA2. At t=0 the phone is already in
`0e8d:2000` with the exact factory CDC ACM device/config descriptors, and the
MTK handshake/command protocol runs on that interface:

```text
t=0.0000  dev52 0e8d:2000: exact factory 18-byte device desc, 70-byte config
t~0.65    host handshake on CDC bulk OUT 0x01 / IN 0x81
          A0->5F, 0A->F5, 50->AF, 05->FA
t~0.687   FD -> 0x1208, FC -> 0x8a/0xca, E7 -> 32-byte SoC ID
          D8 -> target config 0x00000007
          FD, FC, E7 repeated
t~0.839   D7 SEND_DA address 0x00200000 length 0x00069C04 siglen 0x00000100
          433,156-byte DA1 uploaded; no E2 auth, no E3 SLA issued
t~1.108   D5 JUMP_DA -> 0x00200000
t~1.36    DA1 XML begins (0x50844-byte DA2 via BOOT-TO)
          H> SET-HOST-INFO time 20251221T161354
          H> BOOT-TO src=MEM://0x5fe3ce0:0x50844
t~1.76    DA2 XML begins
          GET-SYS-PROPERTY DA.SLA -> DISABLED
          GET-HW-INFO -> OK
          EMMC-CONTROL -> OK
          WRITE-PARTITIONS path ...\OS1.0.3ULUIDXM-M5_RepairFWKit\images\MT6789_Android_scatter.xml
          checks pi_img.sig -> NOT-EXISTS, pi_img-verified.img -> NOT-EXISTS
          DOWNLOAD-FILE pi_img_a pi_img.img (0xCD80 bytes)
          WRITE-PARTITIONS pi_img_a
          REBOOT -> OK (~2.73 s, dev52 ends 2.8655 s)
t=7.4295  dev53 0e8d:2000 appears (same exact factory descriptors, control only)
          GET_DESCRIPTOR device/config, SET_CONFIGURATION; a1 21 -> 00100e00000008;
          21 22; capture ends 7.4820 s
```

Notes:

- No `E2` (DAA) and no `E3` (SLA) bytes appear anywhere in `FLASHpre.pcapng`.
  There is also no `BOOT-TO src=MEM://0x5fe3ce0:0x50844` *without* a preceding
  D7/D5 DA1 stage; that earlier description was wrong.
- The `FLASHpre` device descriptors are the same factory-style 18+70-byte pair as
  `flash.pcapng` tail dev9. `FLASHpre` therefore demonstrates a working factory
  preloader download mode with D7/D5 DA1 upload and no host authentication, but
  it does not show how a locked production-preloader phone enters that mode.
- `FLASHpre` writes `pi_img_a` (`pi_img.img`) only; no BROM/partition-table/eFuse
  write.

## `FLASHpre.pcapng` — comparison table [CAPTURE]

| Item | `flash.pcapng` (BROM) | `FLASHpre.pcapng` (preloader mode) |
|---|---|---|
| Date / start UTC | 2026-03-16 22:08:06 | 2025-12-21 09:13:53 |
| Start point | BROM `0e8d:0003` at 39.3816 s | preloader `0e8d:2000` at t=0 |
| BROM `0xE2` DAA | sent and verified | not applicable (not BROM) |
| BROM `0xE3` SLA | challenge + 256-byte RSA signature | **not on the wire** |
| Handshake / ID / config | A0.. / FD FC E7 D8 (`0xE7`) | A0.. / FD FC E7 D8 (`0x07`) |
| DA1 stage | 0x69c04 via BROM D7/D5 | 0x69c04 via preloader D7/D5 |
| DA2 | 0x50844, `DA.SLA=DISABLED` | 0x50844, `DA.SLA=DISABLED` |
| Host firmware folder | `OS1.0.7.0.ULUIDXM` | `OS1.0.3ULUIDXM-M5_RepairFWKit` |
| Partition written | `logo_a` (`logo.bin`) | `pi_img_a` (`pi_img.img`) |
| Image signature check | `logo-verified.bin`, `logo.sig` NOT-EXISTS, written anyway | `pi_img.sig`, `pi_img-verified.img` NOT-EXISTS, written anyway |
| Host timestamp | `2026.03.17T05.09.05` | `20251221T161354` |

Conclusion: `FLASHpre` shows the preloader download-mode stack and the same
absence of DA-level authentication, with DAA/SLA not involved because the
session never entered BROM. The security consequence is in `03` and `04`:
preloader download mode performs no host authentication; what protects the
preloader download path (if anything) is DA image verification, not SLA.

## Factory preloader USB descriptor proof [FILE][CAPTURE]

Both `flash.pcapng` tail dev9 and `FLASHpre` dev52/dev53 enumerate with the exact
descriptor byte pair captured from the USB control endpoint:

- 18-byte device descriptor: factory blob VA `0x25fe00` (file offset
  `0x5eef0` under load base `0x200f10`).
- 70-byte config descriptor: runtime concatenation of 10 non-contiguous factory
  blob fragments: config `0x25fe1b`, data interface `0x25fe24`, bulk OUT
  `0x25fe74`, bulk IN `0x25fe7c`, comm interface `0x25fe2d`, CDC header
  `0x25fe40`, call-management `0x25fe45`, union `0x25fddb`, ACM `0x25fde0`,
  interrupt EP `0x25fe60` (HS copies at `0x25fe68`/`0x25fe84`).

Factory runtime descriptor init is VA `0x23e218` (file `0x3d308`); it builds
descriptor nodes in RAM (`0x2f9404` root, `0x2f942c` config, interfaces
`0x2f94a8/0x2f94b0/0x2f94b8/0x2f94c0/0x2f94dc`, endpoints `0x2f9438`),
writes UTF-16 strings via `0x23e46c`, switches to high-speed endpoint arrays at
`0x23e4bc`, then calls `0x23e510 -> 0x23dcfc`.

Production `preloader_rock.production.bin` (382,664 B, sha256
`e533d127...d27f58`) has no USBDL strings and no CDC/USB descriptor block.
Factory `preloader_rock.factory.bin` (392,904 B, sha256
`b28232a1...f78512`) has the complete descriptor blob and USBDL strings.

Preloader load/entry mapping resolved (both builds):

- MMM `FILE_INFO` root `[0x1c]` = load base `0x200f10` (not `0x200000`).
- `VA = 0x200f10 + file_offset`.
- root `[0x28]` = `0xf0` main offset; main starts at file `0xf0` / VA `0x201000`
  with `00 00 00 00`, then Thumb branch at file `0xf4` / VA `0x201004`
  (`ea000005`) -> file `0x110` / VA `0x201020`.
- Startup code at VA `0x201020` loads `r6` from pool at file `0x2e8` =
  `0x201000`; earlier `0x200110` target was a base-offset error.
- Preloader MMM root: selector 5, `mlen=0xf0`, `tlen=0x66c`, total `0x5d6c8`
  (prod) / `0x5fec8` (factory), `f24=0x80000`, `f30=0xf0`, `f34=0xc2600001`.

Because the captured `0e8d:2000` descriptors cannot come from the production
preloader binary (no descriptors), the capture's download-mode preloader looks
factory-style. This contradicts the owner's statement that the phone carries the
production preloader; whether the phone had a factory preloader, a modified
preloader, or another stage in flash is unresolved. Factory-preloader paths are
excluded from the BROM SLA research per owner.

## How accurate is mtkclient's V6 / SLA knowledge?

Checked against upstream `bkerler/mtkclient` at commit
`f591dcffa90684ea6e6973c373dd06a8a0a5c640` (2026-11-25) and public write-ups
(see `06-references.md`).

**Accurate for `flash.pcapng`**

- V6 detection path (`MTK_DA_v6` loader header -> XML mode) and the two-stage
  design.
- BROM handshake, `GET_HW_CODE`, `GET_SOC_ID`, `GET_TARGET_CONFIG` bit decoding,
  and `SEND_AUTH` framing (`0xE2`, 2256-byte length, `0xDA30` reply).
- `SEND_DA` (`0xD7`) field order and big-endian encoding, `JUMP_DA` (`0xD5`),
  upload size/address handling.
- XML transport framing (`0xFEEEEEEF`, datatype, length, `OK` acks), stage-2
  `BOOT-TO`, `DA.SLA` property parsing and the `DISABLED` path.
- Treats BROM SLA and DA XML SLA as separate decisions.

**Not accurate for this capture**

- **BROM `0xE3` response framing**: mtkclient's `handle_sla()` writes the
  response length little-endian, while the real host sends big-endian
  `00 00 01 00`. It also reads the final status as 4 bytes, while this BROM
  returns a 2-byte `0000`. As written, mtkclient's BROM SLA exchange would
  desynchronize against this capture.
- **DA XML SLA command set**: mtkclient's `xml_lib.py` assumes DA-level SLA uses
  `CMD:SECURITY-SET-FLASH-POLICY` with a 256-byte signature. The DA2 payload in
  `flash.pcapng` advertises only `CMD:SECURITY-SET-ALLINONE-SIGNATURE` among its
  security commands, and never uses either because `DA.SLA=DISABLED`.
- **"V6" does not imply "DA SLA enabled"**: this capture has BROM SLA enabled
  (`0xE7`) but DA XML SLA disabled. mtkclient issue #364 shows other V6 devices
  with DA SLA enabled.
- In `mtk_preloader.py` the non-BROM `handle_sla` branch returns `True` without
  sending anything (lines 858-859); target-config bit meanings are at
  lines 675-702. This matches the observed `FLASHpre` capture (no SLA on wire).

## "ALL-IN-ONE signature" — what it is

In the V6 XML DA protocol, `CMD:SECURITY-SET-ALLINONE-SIGNATURE` sends the DA a
single signature bundle: one file carrying cryptographic signatures covering
many or all partitions, so the DA can authenticate downloaded images during
flashing without requesting a signature for each image. It is the V6 DA's
image-authentication mechanism (alongside `CMD:SECURITY-SET-FLASH-POLICY` used
by other V6 DA builds).

Facts for this device:

- DA2's `HOST-SUPPORTED-COMMANDS` lists `CMD:SECURITY-SET-ALLINONE-SIGNATURE`
  [CAPTURE].
- It is **never invoked** in either capture; DA2 reports `DA.SLA=DISABLED`
  [CAPTURE].
- The DA's image-verification check for the flashed images returns
  `NOT-EXISTS` (`logo-verified.bin`, `logo.sig`), and the write still succeeds
  [CAPTURE].
- The lack of any ALLINONE command in the capture is also why the session is
  not a HeapBait run (HeapBait is a public V6 DA vulnerability that lives in
  the ALL-IN-ONE/DA2 signature parsing path; see `06-references.md`).
