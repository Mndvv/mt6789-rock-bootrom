# 03 — Secure boot chain and authentication mechanism on this device

## Chain overview

```text
            (immutable, in SRAM/ROM)                 (flash partition, preloader)
  +-----------------------+   0xD6 jump to      +--------------------------+
  |  BootROM (MT6789)     |  verified slot ---> |  Preloader (production)  |
  |  - scan+verify slots  |                     |  - USBDL removed         |
  |  - DAA (0xE2)         |                     |  - normal boot: UFS ->   |
  |  - SLA (0xE3)         |                     |    tee / Android         |
  |  - memory policy      |                     |  - download mode:        |
  +-----------+-----------+                     |    accepts signed DA     |
              |                                 +-------------+------------+
              | 0xD7 SEND_DA / 0xD5 JUMP_DA                   | (preloader capture)
              v                                               v
  +-----------------------+   XML BOOT-TO       +--------------------------+
  |  DA stage 1 (DA1)     | ------------------> |  DA stage 2 (DA2, XML)   |
  |  signed by OEM DA key |   0x50844 bytes     |  DA.SLA = DISABLED       |
  +-----------------------+                     |  writes partitions       |
                                                +-------------+------------+
                                                              |
                                                              v
                                                  OS verified boot (not captured)
```

The chain is "BootROM verifies what runs next; what runs next verifies the
layer after it". Authentication of the **host** (SLA) exists only in BootROM on
this device.

## Layer by layer

### 1. BootROM

- Before entering the USB protocol loop (`0x101e8`), the ROM runs its
  scan+verify wrapper (`0x11a9e`, called at `0xe89c`) over its boot slots
  (`0x106bc4`). Only a slot that reaches state 4 / status 0 can be jumped to.
- Host-facing authentication:
  - **DAA** (`0xE2`): host sends a 2256-byte certification blob; BROM verifies
    the Download Agent's signature against the OEM key before accepting a DA
    upload (`0xD7 SEND_DA`, `0xD5 JUMP_DA`).
  - **SLA** (`0xE3`): 16-byte challenge, host returns a 256-byte RSA signature;
    the `0x102ddc` "SLA passed" flag is set only if `0x8e7e` verifies.
- Memory policy before SLA: host writes limited to RGU `0x10007000` and
  `security_ao` `0x1001a080..0x1001a10f` (see `02`).
- `0xD8` target config on this unit: `0xE7` (SBC, SLA, DAA, root-cert,
  memory-read, memory-write bits set).

### 2. Preloader

- Loaded/jumped to via BootROM `0xD6`. The jump target is the verified slot's
  descriptor (`[desc+0x1c] + [desc+0x30]`), not host-controlled.
- **Production preloader** (`preloader_rock.bin`, sha256 `e533d127...`):
  382,664 bytes, stock 2024 build. USB download (USBDL) is compiled out; only a
  single stray `usbdl` string remains. The owner confirmed this is the build on
  the phone.
- **Factory/engineering preloader** (`preloader_rock.bin`, sha256 `b28232a1...`):
  392,904 bytes. Still contains the whole USBDL path: strings `usbdl_verify_da`,
  `usbdl_flush`, `usbdl_send_da`, `usbdl_jump_da`, `usbdl_vfy_da:disabled`,
  `USB CDC ACM for preloader`, `sec_level`, `root_key_ver`, `sbc_en`.
  - Its security configuration word (`sec_usbdl_enabled` field) is `0x11`
    (ATTR_SUSBDL_ENABLE); `0x00` = disabled, `0x22` = S-CHIP only.
  - The `usbdl_verify_da` symbol shows the path includes DA verification code;
    the owner states the engineering build does not enforce it. Whether this
    build accepts an unsigned DA on the locked device was not tested on
    hardware (open item).
- Preloader download mode (as seen in `FLASHpre.pcapng`): no host
  authentication at all — the session goes straight to `BOOT-TO` into DA2.
  The only protection is DAA-style verification of the DA image.
- The preloader embeds the DA signing key (public key) used to verify the DA
  it loads; the `auth_sv5.auth` bundle carries the certificate/chain side.

### 3. DA stage 1 (DA1)

- 0x69C04 bytes on the wire (`0xD7` at address `0x00200000`, 256-byte signature),
  body sha256 `3b7b304e...7704b5ca`, DAA signature sha256 `e8d53084...546efc`.
- Runs the XML protocol: `SET-RUNTIME-PARAMETER`, `HOST-SUPPORTED-COMMANDS`,
  `NOTIFY-INIT-HW` (UFS init, ~10.6 s), `SET-HOST-INFO`, then `BOOT-TO`
  downloads DA2 (`0x50844` bytes) into memory.
- DA1 verifies DA2 before `BOOT-TO` completes (a normal DA1).
- Public V6 DA1 research (see `06`) shows DA1 XML parsers have had memory-safety
  bugs; none is exercised in this capture.

### 4. DA stage 2 (DA2)

- 329,796-byte XML DA. In both captures it reports
  `CMD:GET-SYS-PROPERTY DA.SLA -> DISABLED`.
- It advertises `CMD:SECURITY-SET-ALLINONE-SIGNATURE` among supported security
  commands, but neither `ALLINONE` nor `FLASH-POLICY` is ever sent.
- Image authentication is not enforced for the flash: DA2 queries
  `FILE-SYS-OPERATION EXISTS` for `logo-verified.bin` and `logo.sig`, gets
  `NOT-EXISTS`, and still proceeds to `WRITE-PARTITIONS`.
- This stage is where the preloader capture starts (via `BOOT-TO
  src=MEM://0x5fe3ce0:0x50844`), so no BROM DAA/SLA traffic appears on its wire.

## BROM SLA: exactly what is checked [CAPTURE]/[FILE]

1. `0xE2` auth blob: 2256 bytes (`0x8D0`), identical to the uploaded
   `auth_sv5.auth` (`MMM\x01 ... FILE_INFO` structure, sha256
   `f75f4387...1f6c34`). At offset `0x4C4` it holds the 2048-bit RSA modulus.
   The key block at `+0x1ac` (`subhdr+0x174`) is hash-pinned to the fused
   `sbc_pub_key_hash` (`efuse.img[0x1c:0x3c]`), and the E2 handler parses selector 2, TLV id 5,
   and verifies the certificate chain with `0x8f2a`/`0x8768` (see `09`).
   BROM returns `0xDA30` then status 0.
2. `0xE3`: BROM returns status 0, length 16, then the challenge
   `0bd45579bdb33883ad322ba0ab9df359`.
3. Host sends length `0x00000100` (big-endian), the BROM echoes the length and
   status 0, then the host sends the 256-byte signature (first bytes
   `637bde69...`).
4. Verification result (BROM side detail in `09`): the handler `0xff84` sends
   a fresh 16-byte challenge (slot 0..3 at `0x102c84`), receives the `0x100`-byte
   signature, verifies it with the RSA core `0x8e7e` against the E2-verified
   key block at `subhdr+0x380`, and compares only the last 16 bytes of the raw
   output (`0x106aac+0xf0`) against the challenge; there is no PKCS#1 padding
   check in ROM. Success sets `[0x102ddc] = 1`. Raising the signature to
   e = 65537 with that modulus gives exactly

   ```
   00 01 FF x237 00 || 0bd45579bdb33883ad322ba0ab9df359
   ```

   i.e. raw PKCS#1 v1.5 type-1 padding of the 16-byte challenge only.
   - No hash (no DigestInfo), no SoC ID / ME ID / operation / partition
     binding, no nonce inside the signed block other than the challenge.
   - Plain e = 65537 RSA, no 16-bit byte-pair swapping (mtkclient's historical
     SLA quirk) and this modulus is not one of mtkclient's 44 extracted keys.
   - The ~7.3 s delay between challenge and response is consistent with an
     external/HSM-backed signing service, not an on-host key.
   - The signature is only as fresh as the challenge. If the device's 16-byte
     RNG output repeats (or is predictable), the same signature replays.
     Challenge freshness across sessions was not tested from the captures;
     the hardware sampler is `brom_all_test.py e3_nonce` (`04` L16, 09 §3.3).

## What each layer authenticates (summary)

| Layer | Verifies next layer? | Authenticates host? | Notes |
|---|---|---|---|
| BootROM | yes (slots via `0x11a9e`: scanner `0x10a06` + verifier `0x11598`) | yes: DAA (`0xE2`) + SLA (`0xE3`) | DAA checks DA1 cert chain; SLA checks 16-byte challenge signature |
| Preloader | yes (DAA of DA it loads) | **no** (download mode) | production: USBDL removed; factory: USBDL present |
| DA1 | yes (DA2 via `BOOT-TO`) | no | XML protocol |
| DA2 | only if asked (`ALLINONE`/`FLASH-POLICY`) | no (`DA.SLA=DISABLED`) | image auth checks return NOT-EXISTS; write proceeds |
| OS verified boot | — | — | not in captures |

## Consequences

1. On this device there is exactly **one host-authentication event per flash
   session**: the BROM `0xE3` challenge-response. After `JUMP_DA` the host is
   never authenticated again.
2. If the session starts in preloader download mode (as `FLASHpre.pcapng`
   does), there is **no host authentication at all**.
3. Because `DA.SLA=DISABLED`, the DA2 writes partitions with no image
   signature check on this unit (`logo-verified.bin`/`logo.sig` are not
   required to exist). That is how a stock repair-kit flash works here; it
   also means the "authorization" in this capture is only the BROM check of
   the *flash tool*'s DA, not of the image data.
4. BROM itself was not broken in this investigation: no way was found to
   obtain code execution, change the SLA/DAA flags, or write to a protected
   range before SLA. The weaknesses are in the design of SLA (challenge-only
   signature) and in the layers under BROM.
