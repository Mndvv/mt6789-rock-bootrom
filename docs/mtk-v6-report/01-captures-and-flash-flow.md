# 01 — Captures and flash flow

## Device profile [CAPTURE]

| Field | Value | Where seen |
|---|---|---|
| SoC | MediaTek MT6789 | `0xFD` -> `0x1208` |
| Hardware code | `0x1208` | `0xFD` (GET_HW_CODE) |
| BL version words | `0x008a`, `0x00ca`, `0`, `0` | `0xFC` |
| ME ID | 16 bytes | `0xE1` |
| SoC ID | 32 bytes | `0xE7` |
| Target config | `0x000000E7` | `0xD8` |
| Storage / RAM / battery | UFS, 4 GiB RAM, 4200 mV | DA2 `CMD:GET-HW-INFO` |
| Firmware (BROM capture) | `OS1.0.7.0.ULUIDXM` | DA2 `LOG`/`WRITE-PARTITIONS` context |
| Firmware (preloader capture) | `OS1.0.3ULUIDXM-M5_RepairFWKit` | DA2 `WRITE-PARTITIONS` host path |

`0xE7 = 0b1110_0111` sets bits 0, 1, 2, 5, 6, 7. In the BootROM `0xD8` handler
(`0xff10`) each bit comes from a predicate call: bit0 `0x5b22` (SBC), bit1
`0x5b54` (SLA), bit2 `0x5b7a` (DAA), bit5 `0xf622`, bit6 `0xf65e`, bit7 `0xf69a`,
and bit4 `0x6f5c`/`0x6f30`. mtkclient decodes the set bits as SBC, SLA, DAA,
root-cert, memory-read and memory-write enforcement. The second capture's DA2
reports `0x07` for the BROM (SBC | SLA | DAA), with DA-level SLA disabled.

USB transport: the phone first enumerates as the **preloader mass-storage device
`21c4:0cc7`** (bulk 0x02/0x81). Host repeatedly polls SCSI `USBS` for about
39 s, then the device resets and re-enumerates as the **MTK BROM CDC device
`0e8d:0003`** (bulk 0x01/0x81, interrupt 0x84), CDC line coding 115200 8N1.
BootROM handshake bytes: host `A0` -> `5F`, `0A` -> `F5`, `50` -> `AF`,
`05` -> `FA`.

## `flash.pcapng` — BROM path, full timeline [CAPTURE]

BROM commands before the jump (relative time in the capture):

```text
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

7. DA stage 2 (the V6 XML DA) starts
   CMD:SET-RUNTIME-PARAMETER -> ERR!UNSUPPORTED
   CMD:HOST-SUPPORTED-COMMANDS -> ERR!UNSUPPORTED
   CMD:NOTIFY-INIT-HW -> OK (message "Unsupported command.")
   CMD:SET-HOST-INFO -> OK
   CMD:GET-SYS-PROPERTY DA.SLA -> <item key="DA.SLA">DISABLED</item>
   CMD:GET-HW-INFO -> UFS, 4 GiB RAM, battery 4200 mV
   CMD:WRITE-PARTITIONS -> flash_list contains only logo_a -> logo.bin
```

DA2 then flashes `logo_a`:

```text
   CMD:WRITE-PARTITIONS, scatter XML declared length 114,262 bytes
   DA checks FILE-SYS-OPERATION EXISTS for:
      logo-verified.bin -> NOT-EXISTS
      logo.sig          -> NOT-EXISTS
   CMD:DOWNLOAD-FILE logo.bin (0x1CDAD0 bytes)
   CMD:WRITE-PARTITIONS logo_a
   CMD:END   -> OK
   CMD:REBOOT -> OK          (capture ends ~66.9 s)
```

Notes:

- The capture was taken with Windows USBPcap; the pcap itself truncates large
  payloads to 65,508 bytes, but the DA1 and DA2 XML payloads were fully
  reassembled from their block framing.
- The DA1 serial number in `SET-HOST-INFO` is `20251221T161354`
  (BROM capture: same host, the earlier run).
- The flash writes only `logo_a`; no partition-table, RPMB, eFuse, `seccfg`,
  unlock or bootloader-config write happens.
- `CMD:SECURITY-SET-FLASH-POLICY` and `CMD:SECURITY-SET-ALLINONE-SIGNATURE`
  are never sent.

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
3. **Session order is normal**: preloader mass-storage polling -> BROM
   enumeration -> handshake -> policy queries -> auth -> DA upload. No pre-auth
   BROM memory write, no malformed control transfer, no vendor-request abuse,
   no BROM register-access command `0xDA`.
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

## `FLASHpre.pcapng` — preloader/DA2 path, full timeline [CAPTURE]

This is a **separate, later session** (different firmware folder, different
partition, different host timestamp). It starts at the DA2 stage, not at BROM:

```text
H> CMD:HOST-SUPPORTED-COMMANDS
D> CMD:START
H> CMD:BOOT-TO src=MEM://0x5fe3ce0:0x50844           <- straight to DA2 (0x50844 B)
D> CMD:OK
H> CMD:SET-HOST-INFO  (timestamp 20251221T161354, AO.BOOT-MODE=1)
D> CMD:OK
H> CMD:GET-SYS-PROPERTY DA.SLA
D> CMD:END  res=OK  msg=...DISABLED...
H> CMD:GET-HW-INFO
D> CMD:END  res=OK
H> CMD:WRITE-PARTITIONS  src=D:\Oprek\OS1.0.3ULUIDXM-M5_RepairFWKit\images\MT6789_Android_scatter.xml
D> CMD:START
D> CMD:START
...
   CMD:DOWNLOAD-FILE pi_img.bin
   CMD:WRITE-PARTITIONS pi_img_a
   CMD:END  -> OK
   CMD:REBOOT -> OK
```

Meaning of the differences:

| Item | `flash.pcapng` (BROM) | `FLASHpre.pcapng` (preloader) |
|---|---|---|
| Start point | BROM, full chain | DA2 only, `BOOT-TO src=MEM://0x5fe3ce0:0x50844` |
| BROM `0xE2` DAA | sent and verified | not applicable (BROM already handed off) |
| BROM `0xE3` SLA | challenge + 256-byte RSA signature | **not on the wire at all** |
| DA1 stage | present (0x69c04) | skipped |
| DA2 | 0x50844, `DA.SLA=DISABLED` | 0x50844, `DA.SLA=DISABLED` |
| Host firmware folder | `OS1.0.7.0.ULUIDXM` | `OS1.0.3ULUIDXM-M5_RepairFWKit` |
| Partition written | `logo_a` (`logo.bin`) | `pi_img_a` (`pi_img.bin`) |
| Image signature check | `logo-verified.bin`, `logo.sig` NOT-EXISTS, written anyway | no `pi_img.sig`, no verified-file check, written anyway |
| Host timestamp | 20251221T161354 | 20251221T161354 (second run in the same session) |

Conclusion: the preloader capture shows the **same DA stack and same absence of
DA-level authentication**, but with BROM SLA and DAA *not* involved at all,
because the session began in the preloader's download mode. The security
consequence is in `03` and `04`: preloader download mode enforces DAA only
(the preloader verifies DA1/DA2) and performs no host authentication.

## How accurate is mtkclient's V6 / SLA knowledge?

Checked against upstream `bkerler/mtkclient` at commit
`f591dcffa90684ea6e6973c373dd06a8a0a5c640` (2026-11-25) and public write-ups
(see `06-references.md`).

**Accurate for this capture**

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
  this capture advertises only `CMD:SECURITY-SET-ALLINONE-SIGNATURE` among its
  security commands, and never uses either because `DA.SLA=DISABLED`.
- **"V6" does not imply "DA SLA enabled"**: this capture has BROM SLA enabled
  (`0xE7`) but DA XML SLA disabled. mtkclient issue #364 shows other V6 devices
  with DA SLA enabled.
- In `mtk_preloader.py` the non-BROM `handle_sla` branch returns `True` without
  sending anything (lines 858-859); target-config bit meanings are at
  lines 675-702. This matches the observed preloader capture (no SLA on wire).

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
