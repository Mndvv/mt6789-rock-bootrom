# MediaTek MT6789 ("v6" SLA-enabled) security analysis report

Complete write-up of the investigation into the two flash captures provided by the
device owner (`flash.pcapng` = BROM path, `FLASHpre.pcapng` = preloader path),
the leaked production and factory preloaders, the vendor DA container, and the
MT6789 BootROM dump.

**Device:** MediaTek MT6789 (hardware code `0x1208`), UFS storage, 4 GiB RAM,
Android firmware `OS1.0.7.0.ULUIDXM` (`FLASHpre.pcapng`: `OS1.0.3ULUIDXM-M5_RepairFWKit`).

**Bottom line**

1. `flash.pcapng` shows a genuine, authorized MediaTek V6 BROM flow: BootROM
   DAA verified the signed DA1, BROM SLA issued a 16-byte challenge and the
   host answered with a real 2048-bit RSA signature, then DA1 verified DA2.
   `FLASHpre.pcapng` is an earlier preloader-download-mode capture
   (`0e8d:2000`, exact factory descriptors): it runs D7/D5 DA1 upload and DA2
   but has **no E2 DAA or E3 SLA** on the wire. There is no trace of HeapBait,
   Carbonara, Kamakiri or any other known exploit in either capture.
2. The BROM SLA response signs **only the 16-byte challenge** (raw PKCS#1 v1.5
   type-1 padding, e = 65537). It is not bound to a hash, SoC ID, ME ID or
   operation. That is the main structural weakness of the scheme: one valid
   signature is replayable if the 16-byte challenge repeats.
3. One real logic flaw was found in the MT6789 BootROM: the `0xD6` (jump to
   preloader) command only enforces SLA if a write command was issued earlier
   in the session (`0xfa60`, checks at `0xfa74` / `0xfabe`). Confirmed in
   Unicorn emulation and on the owner's physical device. It is **not** a BROM
   bypass: the only jump target is the already-verified preloader.
4. The chain below BootROM is where the weaknesses are: the preloader download
   (USBDL) mode has no SLA at all (only DA-image checking), the production
   preloader has USBDL/descriptors compiled out while the factory preloader
   still has them, and the DA2 in this capture reports `DA.SLA=DISABLED` and
   writes `logo_a` without any image authentication (`logo-verified.bin` /
   `logo.sig` do not exist). Captured download mode uses exact factory
   descriptors, contradicting the production-preloader statement; provenance
   is unresolved.
5. A BootROM SLA verification bypass was found in **emulation** on 2026-12-27:
   a selector-5 subtype-7 policy package with duplicate type-1 TLV entries
   exploits a parser disagreement between `0x61e6` (last type-1 keyrec is hashed
   against the fuse) and `0x8768` (fixed-offset attacker keyrecs are verified).
   With the genuine fuse hash, `0x63d4` returns 0 and `0x5b54()` (SLA required)
   returns 0. The 3932-byte package exceeds the `0xE0` upload cap (`0xB00` =
   2816 bytes): the device rejected it with `0x700f` before upload on 2026-12-28
   and SLA stayed enforced (`0xD4` -> `0x1d02`). No hardware-viable bypass was
   found; see `09` sections 10–12 and `04` L14.
6. The older exploit primitives (register access `0xDA`, `0xE0` overwrite path,
   `0xE5` TLV parser, `security_ao` window, override word, fuse bits) are
   patched or dead, and comparison against 13 older MediaTek BootROM dumps shows
   MT6789 shares basecode with MT6855 (63 % identical bytes), with no weaker
   sibling. The 2026-12-28 all-in-one hardware suite (`brom_all_test.py`, 14
   tests) confirmed the E0/E8/E2 rejection boundaries and pre-SLA write policy
   on silicon; no new BROM SLA bypass lead appeared. `0xDA` and
   `security_ao` persistence across a true warm reset are **closed on
   silicon** (canaries read zero after a full reset; see `05`).
7. The 2026-12-29 re-analysis corrected both captures: `FLASHpre` starts in
   factory-style preloader `0e8d:2000` mode with D7/D5 DA1/D5 and no E2/E3;
   `flash` has no preloader mass-storage stage (`21c4:0cc7` is an unrelated
   card reader), BROM appears directly at 39.3816 s, and DA2 writes only
   `logo_a`. Both captures' `0e8d:2000` descriptors match the exact factory
   preloader descriptor blob (VA `0x25fe00..0x25fe8f`), which production
   preloader lacks. E1/E7 token buffers are read-only; `0x1033e4` is the
   boot-engine SoC ID; `0x106bac==3` skips only selector-5 post-token compare
   (no host write to engine `0xad4` found); `0x1033d4` derivation remains
   unresolved; `0x8cd4` is only a generic fail-closed callback driver.

## Report map

| File | Contents |
|---|---|
| `01-captures-and-flash-flow.md` | Device profile, corrected timelines of both captures (BROM vs factory-style preloader download mode), descriptor proof, mtkclient V6 accuracy, ALL-IN-ONE signature |
| `02-bootrom-structure.md` | MT6789 BootROM image, memory map, SRAM state, dispatch table, handlers, memory policy, eFuses |
| `03-secure-boot-chain.md` | BROM -> preloader -> DA1 -> DA2 chain, SLA/DAA crypto details, production vs factory preloader, what each layer checks |
| `04-findings-and-verdicts.md` | Every flaw lead tested (D6 gate, override word, E5/E0/E8 parsers, security_ao window, 0xFA/LD block), results and verdicts, open items |
| `05-hardware-validation.md` | `brom_d6_test.py` usage, the two hardware runs on the owner's device, the 2026-12-27 `0xE0` forged-policy hardware run (`brom_e0_test.py`), the 2026-12-28 split-package run (`0x700f` upload-cap reject), and the 2026-12-28 all-in-one suite (`brom_all_test.py`, 14 tests + `0xDA` reset caveat) |
| `06-references.md` | Every external source, dump provenance, and the scratch emulation scripts used |
| `07-reinvestigation-addendum.md` | Additive re-investigation (2026-12-22): corrections, the `0xDA` pre-SLA SRAM window lead, and the `brom_da_test.py` hardware test |
| `08-rom-packages-and-efuse-map.md` | Retail production and factory ROM packages (2026-12-27): `efuse.img` format, fuse field map from the production preloader, package vs capture comparison, SLA verdict |
| `09-certificate-and-sla-verification-chain.md` | Compiled certificate/SLA verification chain (updated 2026-12-29): artifact/key-block layout, fused `sbc_pub_key_hash` anchor, `0xE2`/`0xE0`/`0xE3` flows, `0x8f2a` selector table, `0x82c6`/`0x8768`, SLA gate logic, every prior bypass attempt and verdict, emulated split bypass + hardware upload-cap block, pre-SLA SRAM/log-buffer audit, keyrec free-region / subtype-5/7 placement audit / selector-2 closure, ROM-key-slot closure, E2/E5 parser memory-safety audit, and token/engine-state + crypto-wrapper audit (§16) |
| `10-cryptographic-and-mathematical-reference.md` | Self-contained crypto/math reference (2026-12-29): all RSA/SHA-256/PSS/MGF1/bignum encodings and formulas (slot limb math, Montgomery n0', keyrec vs slot formats), K1/K2 and ROM-slot key catalog, every verification flow and gate, error-code map, path→key→pin→primitive→verdict correlation matrix, and the complete "closed leads / do not retry" list for future work |

## Artifact manifest

All files were supplied by the device owner in the chat (uploads) except the
BootROM dump, which came from the public `Zenofex/SoC-BootROMs` repository.

| File | Bytes | SHA-256 |
|---|---:|---|
| `flash.pcapng` (BROM capture, USBPcap) | 4,156,288 | `93cd233467ccc9892032788fb9a16f31ce868a45f01ae17a63bc3a427e2cf59e` |
| `FLASHpre.pcapng` (preloader download-mode/DA2 capture) | 1,033,836 | `930f2973a31dc632c507ca4d7cc76bec8ae25257606ccfcd62487dc5699c50ed` |
| `auth_sv5.auth` | 2,256 | `f75f4387b279e27271cbf9c038837dd73620c75870bcf76bb56c1fc51f1f6c34` |
| `preloader_rock.bin` (production) | 382,664 | `e533d127daffa41e96b38da7bb74e5a816adf5f7275bdc2834efbe82b5d27f58` |
| `preloader_rock.bin` (factory) | 392,904 | `b28232a1fec01ad7f6cb24af8b85caa6dabee27276004c03b37e229e8cf78512` |
| `DA_BR.bin` (vendor V6 DA container) | 763,396 | `9fbe2e9a55ddf0d2c9f325814b174e60e5758ee59f44511da4ede1aa6e8ef3f3` |
| `mt6789.bootrom.bin` (dump, 128 KiB) | 131,072 | `fa847757f9da27baf13567f49419a321bc1ac3280f91833c5cf82c6c8f27b687` |

Extracted from the captures:

| Payload | Bytes | SHA-256 |
|---|---:|---|
| BROM `0xE2` auth blob (2256 B) | 2,256 | `f75f4387...1f6c34` (byte-identical to `auth_sv5.auth`) |
| DA stage 1 (DA1), complete | 0x69C04 (433,156) | `197237b635ff7b780bd85ac3cb71afe9facd6eb77288466ecbef8a5c31e37b99` |
| DA1 body (without trailing 0x100 B DAA signature) | 0x69B04 | `3b7b304efa54966cfca082ffce2ef48b9158224967abae8c32e1b1967704b5ca` |
| DA1 DAA signature (trailing 256 B) | 256 | `e8d53084ae3a2e8356720aead5a19da9a933414f892e0b9d834e872f0d546efc` |
| DA stage 2 (DA2) | 0x50844 (329,796) | `9159361c...` (first 8 hex) |

`DA_BR.bin` structure (verified by searching for the extracted stages): ASCII
tag `MTK_DOWNLOAD_AGENT` at offset 0, DA1 at offset 188 (`0xbc`), DA2 at offset
433,344 (`0x69cc0 = 188 + 433,156`), then a 256-byte trailing signature.

## Evidence levels used in this report

| Tag | Meaning |
|---|---|
| **[CAPTURE]** | Directly parsed from the USB packet capture(s) supplied |
| **[FILE]** | Read from a supplied binary file (hash, strings, bytes) |
| **[STATIC]** | Disassembly of a binary without execution |
| **[EMU]** | Executed in Unicorn against the real `mt6789.bootrom.bin` bytes |
| **[HW]** | Executed on the owner's physical device via `brom_d6_test.py` (and `brom_e0_test.py` for the `0xE0` forged-policy run) |
| **[WEB]** | Public source (see `06-references.md`) |

## Checks run for this report

- `sha256sum` over all seven artifacts (table above).
- Python byte-level checks: `DA_BR.bin` contains both captured DA stages; DA1 body/signature split; production preloader has no `usbdl_*` symbols, factory preloader has `usbdl_verify_da`, `usbdl_flush`, `usbdl_send_da`, `usbdl_jump_da`, `usbdl_vfy_da:disabled`.
- Literal-pool resolution in `mt6789.bootrom.bin` for the `0xD6` handler (`0xfa78 -> 0x102ddc`, `0xfa7e -> 0x102e0e`).
- `python3 -m py_compile brom_d6_test.py brom_e0_test.py` (passes).
- Owner hardware run of `brom_e0_test.py e0 --wait 400`: `pre-upload 0x0000`,
  checksum `0x1ee9`, final `0x700e`, post-`0xD4` `0x1d02` (recorded in `05`).
- Owner hardware runs of `brom_e0_test.py split --wait 400` (twice):
  `pre-upload status: 0x700f`, no upload, post-`0xD4` `0x1d02`; the 3932-byte
  package exceeds the `0xB00` upload cap (recorded in `05`).

## Assumptions and limits

- The BootROM dump is assumed to match the owner's MT6789 unit (same `0x1208`
  hardware code, same V6 behaviour; the `0xD6` gate predicted statically matched
  the device on hardware).
- Emulation results are evidence about the ROM code, not a guarantee about
  silicon-level behaviour (fuse values, bus errors, random source quality).
- The second capture (`FLASHpre.pcapng`) is an earlier session that starts in
  preloader download mode and never enters BROM, so no E3 challenge/signature
  is available from it; BROM challenge freshness was instead tested on hardware
  (6/6 distinct nonces, `04` L16).
- The OS-level verified boot chain beyond DA2 was not part of any capture and
  is described only where public sources confirm the same `sec_boot` logic.

## Addendum (2026-12-22)

A second re-investigation pass is recorded in `07-reinvestigation-addendum.md`.
It does not change the conclusions above; it corrects two details (the MT6855
byte-identity figure is 10.1 % full-file, not 63 %; `0xDA` is present, ungated
pre-SLA and exposes SRAM `0x100004..0x100040`) and adds one new pre-SLA
state-write lead with a hardware test script (`brom_da_test.py`). The HTML
report was regenerated with section 07 appended. A later hardware correction
in `07`/`09` establishes that `0xE0`/`0xE8` is not refused pre-SLA on a fresh
session: `0x65ea()==1` allows the upload, and the forged policy test reached
the verifier (`0x700e`) with SLA still enforced.

## Addendum (2026-12-27)

Retail production and factory engineering ROM packages were analysed in
`08-rom-packages-and-efuse-map.md`. They confirm the DA/auth match the captures,
document the `efuse.img` flash partition and the preloader's fuse-blow field map
(`sbc_en`, `daa_en`, `sla_en`, `Disable_Rom_Cmd`, `sbc_pub_key_hash`, locks),
but provide no BROM SLA bypass.

The same day's hardware run of `brom_e0_test.py e0` (recorded in `05`) tested
the forged MMM policy package. The fresh-session wrapper allowed the upload
(`pre-upload 0x0000`), the real verifier rejected it with `0x700e`, and the
post-attempt `0xD4` probe still returned `0x1d02` (SLA enforced). This corrects
the earlier `0xE0`/`0xE8` gate claim in `07`/`09`: fresh sessions are allowed
through `0x65ea()==1`; the parser and verifier are a confirmed pre-SLA attack
surface, but no hardware-viable BROM SLA bypass exists.

Later on 2026-12-27 the selector-5 subtype-7 verification chain was mapped and
emulated end to end (`research/scripts/bootrom/verification/e0_sigchain_audit.py`).
That produced a verification bypass in emulation via duplicate type-1 TLV
entries (parser disagreement `0x61e6` vs `0x8768`): package
`research/derived/e0_split_policy.bin` (3932 bytes, sha256
`4cfff20a629a09463415c5b20c17aab012c8acc53487431ec15df2d423d567fe`) returns
`r63d4=0x00000000`, `5b54=0`, sentinel `0x66556655` with the genuine fuse hash.
The hardware test (`brom_e0_test.py split`) ran on 2026-12-28 and returned
`pre-upload status: 0x700f` twice: the package is larger than the `0xE0` upload
cap (`0xB00` = 2816 bytes) so it was refused before upload, with post-attempt
`0xD4` still `0x1d02`. No hardware-viable shrink was found (see `05`
"Hardware result 4" and `09` sections 10-11).

## Addendum (2026-12-29)

- Added `10-cryptographic-and-mathematical-reference.md` (self-contained
  crypto/math reference, key catalog, verification flows, closed-lead list)
  and corrected the K1/K2 distinction in `08`/`09`.
- Closed the remaining parser lead: `research/scripts/bootrom/verification/e2_e5_parser_audit.py`
  ran 397 E2 (`0x66e6`) + 425 E5 (`0x7186`) deterministic mutations with
  narrow ranged write hooks (`0x100000..0x103fff`, `0x105bd0..0x105c4b`,
  `0x106bc4..0x106cff`, ROM, eFuse). Baseline exact: E2 `r=0` (10 writes),
  E5 `r=0x705b` (11 writes). Result: zero out-of-baseline writes, zero
  unexpected accepts, zero incomplete runs, `0x5b54()==1` throughout; only
  read-only OOB reads / DoS faults (E2 walker read at `0x102200`; E5 walker
  read at `0x102640`; E5 SHA-256 over declared `total-tail` reading SRAM or
  unmapped `0x110000`). Output:
  `research/outputs/verification/e2_e5_parser_audit_2026-12-29.out`;
  details `09` section 15 and `04` L3/L5/L17. No BROM SLA bypass on silicon.

## Addendum (2026-12-29, capture/preloader re-analysis)

- `FLASHpre.pcapng` (2025-12-21) is earlier than `flash.pcapng` (2026-03-16) and
  starts in `0e8d:2000` factory-style preloader download mode (exact factory
  18+70-byte descriptors), runs handshake/FD/FC/E7/D8/D7/D5 DA1 and XML DA2,
  and writes `pi_img_a`; no E2/E3 on wire. `flash.pcapng` has no preloader
  mass-storage stage; dev4/dev5 are persistent card readers; BROM `0e8d:0003`
  appears directly at 39.3816 s; DA2 writes only `logo_a`; reboot tail dev9
  `0e8d:2000` at 64.8995 s has exact factory descriptors.
- Preloader load base corrected to `0x200f10` (`VA = 0x200f10 + file_offset`),
  entry `0x201000`/`0x201020`; factory descriptor blob VA
  `0x25fe00..0x25fe8f`; runtime assembly `0x23e218`/`0x23e4bc`/`0x23e510`.
  Production preloader lacks descriptors/CDC, so capture preloader provenance
  remains contradictory/open.
- Token/engine audit: E1/E7 are read-only exports (`0xfecc` 0x10 B from
  `0x1033d4`; `0xfeee` 0x20 B from `0x1033e4`); `0x1033e4` is the boot-engine
  SoC ID (`0xdb3e` -> `0xcc04`, fuse `0x80ec()==0`); `0x1033d4` derivation
  unresolved; `0x106bac[0]` comes only from read-only MMIO
  `0x10210000+0xad4`, and status 3 skips only selector-5 `0x63b2` post
  token-compare (no prior check bypassed, no host write/status evidence).
  `0x8cd4` is a generic staged crypto callback driver; `0x9310`/`0x9260` build
  descriptors from `0x15960`. Details `01`, `02` §12, `09` §16, `04` L19.
