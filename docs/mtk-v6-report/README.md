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
5. **BROM SLA bypass: 3932-byte split package blocked by upload cap; superseded by a live-verified `0xB00` self-contained signed package (2026-12-29/30).**
   Earlier emulation found a selector-5 subtype-7 package with duplicate type-1
   TLV entries exploiting a parser disagreement between `0x61e6` (last type-1
   keyrec hashed against the fuse) and `0x8768` (fixed-offset keyrecs verified);
   with the genuine fuse hash it returned `0x63d4=0` and `0x5b54()=0` in
   emulation. That 3932-byte package exceeds the `0xB00` upload cap and was
   rejected pre-upload with `0x700f` on 2026-12-28, with SLA still enforced
   (`0xD4` -> `0x1d02`); that result still holds for the split package.
   However, the public `meowchik69/yunluo-unbrick` project then live-verified a
   different `0xB00` selector-5 subtype-7 crafted self-contained signed package on a
   Redmi Pad `yunluo` (MT6789/MT8781, hwcode `0x1208`): rewriting only the
   uncovered trailing 32-byte token at `0xa40` with the live `0xE7` SOC_ID
   yields `0xE0` final status `0000`, `0xD8` `0xe7 -> 0xe5`, and successful
   `auth_sv5.auth`/`SEND_DA`/`JUMP_DA` in the same session. Local audit
   (`yunluo_tokenpkg_audit.py`) confirms all three PSS signatures, hash pin,
   `0x61bc`/`0x5bc2`/`0x6020` ROM-slot check, and token-match/mismatch
   behavior. The owner's MT6789/`hwcode=0x1208` unit then reproduced the bypass
   on 2026-12-30 with `tokpkg_sub7_final.bin`: `0xE0` pre-upload/upload/final
   status `0000`, checksum `0xab7d`, `0xD8` `0xe7 -> 0xe5` (SLA bit cleared);
   log `research/outputs/hardware/brom_yunluo_owner_test_2026-12-30.log`.
   Same-session `SEND_AUTH`/`SEND_DA`/`JUMP_DA` was confirmed on the owner's
   unit 2026-12-30 via patched penumbra (`05` result 11). See `09` section 18,
   `04` L14/L21, and `05` results 10-11.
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
8. **Preloader CERT2 ASN.1 type confusion (device-confirmed, 2026-12-29):**
   the production-preloader certificate verifier `0x23d9de`/`0x23e48a` checks
   RSA-PSS over the cert2 copy inside a tag-3 `BIT STRING` wrapper, while the
   post-verify policy parser `0x23de9a` skips the wrapper and reads hashes from
   a second appended cert2 copy. This accepts modified `lk`/`bl2_ext`/`aee`
   combo records under the stock signature with `img_auth_required=1`
   (`lk-patched.img` boots). It is a preloader-stage lk-combo integrity bypass;
   it does **not** bypass BROM SLA, expose production-preloader USBDL, or
   establish unsigned ATF/`tee_a` writes. See `09` section 17.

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
| `09-certificate-and-sla-verification-chain.md` | Compiled certificate/SLA verification chain (updated 2026-12-30): artifact/key-block layout, fused `sbc_pub_key_hash` anchor, `0xE2`/`0xE0`/`0xE3` flows, `0x8f2a` selector table, `0x82c6`/`0x8768`, SLA gate logic, every prior bypass attempt and verdict, emulated split bypass + hardware upload-cap block, pre-SLA SRAM/log-buffer audit, keyrec free-region / subtype-5/7 placement audit / selector-2 closure, ROM-key-slot closure, E2/E5 parser memory-safety audit, token/engine-state + crypto-wrapper audit (§16), production-preloader CERT2 ASN.1 type-confusion exploit (§17), and yunluo `0xB00` trailing-token bypass correction (§18) |
| `10-cryptographic-and-mathematical-reference.md` | Self-contained crypto/math reference (2026-12-29): all RSA/SHA-256/PSS/MGF1/bignum encodings and formulas (slot limb math, Montgomery n0', keyrec vs slot formats), K1/K2 and ROM-slot key catalog, every verification flow and gate, error-code map, path→key→pin→primitive→verdict correlation matrix, and the complete "closed leads / do not retry" list for future work |
| `11-spft6-socid-e0-patch.md` | SP Flash Tool v6.2228 source patch (2026-12-31): CLI/XML SoC ID input, validated temporary `0xB00` token-patched cert generation, raw E0 rejection classification (`0x7011` vs `0x700e`/`0x700f`/`0x7014`), MSVC 2022 build fix, exact build commands, and runtime use; built successfully 2026-12-31, no live hardware run yet |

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
| `lk.img` (stock lk combo) | 2,789,616 | `f60f36ede8ae837b2325f34bd2bc8d4f5d4e0fd190c302a5528ae047d96dcdb3` |
| `lk-patched.img` (CERT2 WRAP device artifact) | 2,792,544 | `75da029470270a143129229fe156ce382bab08eeb398a3cbdcb7d90f41eb07a8` |
| `log2.log` (device boot log, `img_auth_required=1` cert verifies) | 6,397,383 | `e623e091b51ce83fafe8c984344122c99313f91a8b4c8c2d20f217f24e6ec1e5` |
| `ex.py` (CERT2 exploit/signing implementation) | 31,493 | `53ee8b34290e7d4a15efbbf26ab7b4beaef4e2654d514344dfa703e9a6f77b6e` |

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

- The BootROM dump was originally assumed to match the owner's MT6789 unit (same `0x1208`
  hardware code, same V6 behaviour; the `0xD6` gate predicted statically matched
  the device on hardware). It is now directly verified for the `0x0..0x20000`
  region: the owner's `peek` readback via penumbra DA2 matched the public dump
  byte-for-byte (`05` result 12).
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
but provide no BROM SLA bypass by themselves (2026-12-27 state; superseded by
the 2026-12-30 yunluo `0xB00` addendum below).

The same day's hardware run of `brom_e0_test.py e0` (recorded in `05`) tested
the forged MMM policy package. The fresh-session wrapper allowed the upload
(`pre-upload 0x0000`), the real verifier rejected it with `0x700e`, and the
post-attempt `0xD4` probe still returned `0x1d02` (SLA enforced). This corrects
the earlier `0xE0`/`0xE8` gate claim in `07`/`09`: fresh sessions are allowed
through `0x65ea()==1`; the parser and verifier are a confirmed pre-SLA attack
surface, but no hardware-viable BROM SLA bypass exists at that point (2026-12-27
state; superseded by the 2026-12-30 yunluo addendum below).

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
  details `09` section 15 and `04` L3/L5/L17. No BROM SLA bypass on silicon at
  that point (2026-12-29 state; superseded by the 2026-12-30 yunluo `0xB00`
  addendum below).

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

## Addendum (2026-12-29, production-preloader CERT2 exploit)

- Production-preloader cert chain (`0x23d9de` cert1, `0x23e48a` cert2) has an
  ASN.1 type confusion: a tag-3 `BIT STRING` wrapper around the signed original
  cert2 plus an appended cert2 copy with forged image/header hashes. PSS
  verification hashes the wrapped original; post-verify `0x23de9a` skips the
  wrapper and extracts policy hashes from the appended copy. Full emulation
  with real SHA-256/RSA-2048/PSS hooks returns 0 for stock and WRAP, with
  policy2 image hash changing from `501263e1...` to `599acc13...` and policy2
  header hash unchanged at `7847f39b...`.
- Device artifact `lk-patched.img` modifies `lk`, `bl2_ext` and `aee` and wraps
  their three cert2 records (the unchanged `lk_main_dtb` cert2 remains stock);
  `log2.log` shows all three verified under `img_auth_required=1` and loaded
  successfully. This is a preloader-stage lk-combo write/verify bypass, not a
  BROM SLA bypass or USBDL exposure; ATF/`tee_a` is separate and not claimed.
  Details `09` §17, `04` L20; artifacts under `research/scripts/preloader/`,
  `research/outputs/preloader/` and `research/inputs/`.

## Addendum (2026-12-30, yunluo `0xB00` trailing-token bypass)

- **Correction:** prior statements in this report that "no hardware-viable BROM
  SLA bypass exists", that selector-5 / the `0xB00` class cannot pass, and that
  the `0x61bc` branch requires an impossible signature under ROM key A0 are
  superseded. The public `meowchik69/yunluo-unbrick` repo (commit `f61bb9f`)
  live-verified a `0xB00` subtype-7 package on a Redmi Pad `yunluo`
  (MT6789/MT8781, `hwcode=0x1208`, stock `OS1.0.9.0.ULYMIXM_14.0`): patch the
  32-byte token at `0xa40` with the live `0xE7` SOC_ID, send `0xE0` length
  `0xB00`, get upload/final status `0000`, `0xD8` `0xe7 -> 0xe5`, then
  `auth_sv5.auth`, `SEND_DA(DA1@0x200000)`, `JUMP_DA`.
- **Mechanism:** package is a crafted self-contained signed skeleton; sig1/2/3
  verify under its embedded keyrecs `K1`/`K2`/`K3` (`0x80`/`0x28c`/`0x5ac`),
  not pinned vendor keys. TLV headers are embedded inside constrained RSA
  moduli, and the overlapping fake keyrec at `0x1c4` embeds the public ROM A0
  key; no vendor private key is needed, and feasibility is demonstrated by
  `yunluo_tokenpkg_regen_proof.py` (fresh constrained K1/K2/K3 + PSS reproduce
  the emulator bypass; output
  `research/outputs/verification/yunluo_tokenpkg_regen_proof_2026-12-31.out`).
  The original yunluo repo omits its builder and private keys (provenance
  undocumented; runtime token patch needs no key). Target mint script
  `yunluo_target_mint.py` pulls read-only target data or takes an offline
  SOC_ID and embeds target ROM slot A0; selector-5 static matrix
  (`selector5_bootrom_matrix.py`) finds subtype-7 candidates only in 6/27 local
  BootROM dumps and both sentinels only in 3/27 (MT6789/6855/6895), with
  MT6789 the only emulator/live-proven target.
  `block4[0x30]=0x81` (bit7 set) selects `0x61bc`; `0x61e6` last type-1 entry
  at `0x1b4` has keyrec at `0x1c4` that matches ROM slot A0 via
  `0x5bc2`/`0x6020` (double-size header + limb-swapped modulus). Fixed verifier
  `0x8768` validates fixed nodes at `0x70..0xa30` with keyrecs at
  `0x80`/`0x28c`/`0x5ac`; sig1 is under `0x80`, **not** ROM A0. The scanner
  records the last type-4 node at `0xa30`, sets `[ctx+0x10]=BLOB+0xa40`, and
  `0x63d4`/`0x63b2` compares `BLOB+0xa40` against live `[0x1033e4]`; fixed
  nodeC token at `0x8fc` is zero. Match gives `r63d4=0`, policy
  `0x103094=0x80000081`, sentinel `0x66556655`, `0x5b54()=0`; mismatch gives
  `0x7011`, `0x5b54()=1`, policy wiped.
- **Retained separate result:** the 3932-byte duplicate-type-1 split package
  still exceeds the `0xB00` upload cap and still returns `0x700f` pre-upload on
  the owner's device (2026-12-28); the `<=0xB00` placement audit result remains
  valid for that split parser-disagreement construction only.
- **Local audit:** `research/scripts/bootrom/verification/yunluo_tokenpkg_audit.py`
  checks both `tokpkg_sub7_final.bin` (version `(1,0x1f)`, primary for
  `EFUSE_10810=1`) and `tokpkg_sub7_ver2.bin` (version `(2,0xdf)`, fallback for
  `EFUSE_10810=0xffffffff`): PSS x3, hash pin, ROM-slot compare, token match vs
  mismatch emulation. Output:
  `research/outputs/verification/yunluo_tokenpkg_audit_2026-12-30.out`.
- **Owner-device result [HW] (2026-12-30):** `brom_yunluo_test.py run
  --execute --wait 120` on the owner's MT6789/`hwcode=0x1208` unit
  (`5ff5affa`, eFuses `0x4e`/`0x1000`/`0x8440`/`1`) sent the patched
  `tokpkg_sub7_final.bin`: pre-upload/final status `0000`, checksum `0xab7d`,
  `D8` `0xe7 -> 0xe5` (SLA bit1 cleared). Log
  `research/outputs/hardware/brom_yunluo_owner_test_2026-12-30.log` (sha256
  `79440e6e...a90a1`); `05` result 10. Same-session `SEND_AUTH`/`SEND_DA`/
  `JUMP_DA` was confirmed on this unit 2026-12-30 via patched penumbra (`05`
  result 11).
- **Caveats:** local `auth_sv5.auth` hash matches yunluo expected
  (`f75f4387...`); local `DA_BR.bin` hash does not match yunluo-required
  `DA_BR.bin` (`98e5851b...159a89`), so only the BROM bypass itself is directly
  reusable here, not yunluo's DA1/DA2 HeapBait chain. `0xE0` is one-shot per
  BROM session.
- **Tribute:** credit for the original discovery and live proof belongs to the
  [`meowchik69/yunluo-unbrick`](https://github.com/meowchik69/yunluo-unbrick)
  author and project (commit `f61bb9f`). This report audited the published
  self-contained signed packages locally and confirmed the guarded test on the owner's
  device.
