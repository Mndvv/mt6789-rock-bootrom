# MediaTek MT6789 V6 SLA security research

A protocol- and firmware-level investigation into how flashing and authentication work on a
MediaTek MT6789 ("v6" XML Download Agent) Android device with BootROM SLA (Serial Link
Authentication) enabled, and whether its BootROM can be bypassed.

Sources analysed: two USB packet captures (`flash.pcapng` = BROM path, `FLASHpre.pcapng` =
preloader-download-mode path), the production and factory preloaders, the vendor DA container
(`DA_BR.bin`), the auth bundle (`auth_sv5.auth`), a public `mt6789.bootrom.bin` dump
(compared against 13 older MediaTek BROM dumps), and the retail production and factory
firmware packages (eFuse map, `efuse.img` partition format, factory preloader).

## Findings

- **Both captures show genuine flash flows, but only `flash.pcapng` enters BROM.**
  `flash.pcapng` shows BROM DAA verifying the signed DA1, BROM SLA issuing a 16-byte challenge
  answered by a real 2048-bit RSA signature, then DA1 verifying DA2. `FLASHpre.pcapng` starts
  in `0e8d:2000` preloader download mode (exact factory descriptors), runs D7/D5 DA1 upload and
  DA2, and has no E2/E3 on the wire. No trace of HeapBait, Carbonara, Kamakiri or other known
  exploits.
- **SLA signs only the 16-byte challenge** (raw PKCS#1 v1.5, e = 65537), not a hash, SoC ID,
  ME ID or operation — the main structural weakness, since a signature is replayable if the
  challenge repeats.
- **One real BootROM logic flaw:** the `0xD6` jump-to-preloader command only enforces SLA if a
  write command was issued earlier in the session (`0xfa60`, checks at `0xfa74`/`0xfabe`).
  Confirmed in Unicorn emulation and on the physical device (`probe`: accepted with no prior
  write; `block`: after a rejected `0xD4` write, returns `0x1d0d`). It is **not** a BROM
  bypass — the only jump target is the already-verified preloader. The same gate shape exists
  in older BROMs (MT6768, MT6855, MT6895).
- **Weaker layers sit below BootROM:** preloader download mode (`0e8d:2000`) has no host
  authentication at all (D7/D5 DA1 accepted after handshake; DA2 reports `DA.SLA=DISABLED`
  and writes partitions without image verification). The production preloader has
  USBDL/descriptors compiled out while the factory preloader keeps them; captured download
  mode uses exact factory descriptors, so preloader provenance is unresolved.
- **BROM SLA bypass found in emulation only (2026-12-27; hardware run 2026-12-28 blocked):**
  a selector-5 subtype-7 policy package with duplicate type-1 TLV entries exploits a parser
  disagreement (`0x61e6` hashes the last type-1 keyrec against the fuse; `0x8768` verifies
  fixed-offset attacker keyrecs), returning `0x63d4 = 0`, the sentinel and `0x5b54() = 0` in
  emulation. The 3932-byte package exceeds the `0xE0` upload cap (`0x101500 - 0x100a00 = 0xB00`,
  2816 bytes) and the device rejected it with `0x700f` before upload; SLA stayed enforced
  (`0xD4` -> `0x1d02`). See `docs/mtk-v6-report/09-certificate-and-sla-verification-chain.md`
  sections 10–12 and `research/scripts/bootrom/verification/e0_sigchain_audit.py`,
  `layout_audit_subtype57.py`, `selector2_path_audit.py`.
- **Older primitives remain closed:** register access `0xDA`, `0xE0` overwrite, `0xE5` TLV
  parser, `security_ao` window, override word and fuse bits are patched or grant nothing
  pre-SLA in emulation; MT6789 shares basecode with MT6855 with no weaker sibling.

## Repository layout

| Path | Contents |
|---|---|
| `reports/mtk-v6-security-report.html` | Full self-contained report (printable to PDF) |
| `docs/mtk-v6-report/` | Markdown source: captures & flash flow, BootROM structure, secure-boot chain, findings & verdicts, hardware validation, references, eFuse map, certificate & SLA verification chain (`09`) |
| `research/` | Complete archive of the investigation: inputs, derived payloads, scripts, emulation outputs, reference dumps (index in `research/README.md`) |
| `brom_d6_test.py` | Raw-BROM hardware probe for the `0xD6` gate (pyusb `0e8d:0003` or `--port COMx`, auto-detect) |
| `brom_da_test.py` | Raw-BROM hardware probe for the `0xDA` pre-SLA SRAM window (needs `brom_d6_test.py` in the same folder) |
| `brom_e0_test.py` | Raw-BROM hardware test for the `0xE0`/`0xE8` MMM policy-package path (legacy forged package, `split` bypass package, status probes) |
| `brom_all_test.py` | All-in-one raw-BROM diagnostic suite (17 tests: policy map, `fuse_map` D1 eFuse dump, `0xD6`, `0xE0`/`0xE8` variants + cap boundary, `0xE2`, `0xE3` nonce sampler, `0xDA` read/persist, `ao_persist`) with `--style rgu|full` |

## `brom_d6_test.py`

Tests the `0xD6` write-seen gate on a real device in BROM mode. Auto-detects the BROM bulk
endpoints (CDC class `0x0A` data interface) or a MediaTek COM port.

```
python brom_d6_test.py probe   # fresh session: send 0xD6 only -> gate passed, jumps to preloader
python brom_d6_test.py block   # send 0xD4 write first, then 0xD6 -> 0x1d0d, SLA enforced
```

Useful flags: `--wait <seconds>`, `--port <COMx>`.

## `brom_e0_test.py`

Tests the pre-SLA `0xE0`/`0xE8` MMM policy-package path by uploading the embedded
forged 2608-byte policy and probing `0xD4` before and after:

```
python brom_e0_test.py e0 --wait 400     # forged package: pre-upload 0x0000, final 0x700e
python brom_e0_test.py split --wait 400  # split type-1 bypass package (fresh BROM session)
python brom_e0_test.py probe             # baseline 0xD4 only, no one-shot consumed
```

On the owner's MT6789 the legacy package was accepted for upload and rejected by the
`0x63d4` verifier (`0x700e`); SLA remained enforced (`0xD4` still `0x1d02`). The `split`
mode sends the 3932-byte split package that passes the chain in emulation, but the device
rejected it before upload with `0x700f` on 2026-12-28 because the `0xE0` wrapper caps
uploads at `0xB00` (2816) bytes (`0x101500 - 0x100a00`); SLA stayed enforced (`0xD4` still
`0x1d02`). Replug the phone before each E0 attempt (`0x102e0f` is one-shot).

## ROM packages addendum (2026-12-27)

See `docs/mtk-v6-report/08-rom-packages-and-efuse-map.md` and
`research/inputs/rom-packages/`.

- Production ROM (`V816.0.7.0.ULUIDXM`) and factory ROM (`FACTORY-ROCK-0817`)
  ship the same `efuse.img` body (512 B, self-hashed, magic + 32-byte key hash +
  config bytes). The 32-byte value is consistent with `sbc_pub_key_hash`, not
  matched to any known key.
- Production preloader contains the full `da_efuse_blow` flow and the fuse field
  map (`sbc_en`, `daa_en`, `sla_en`, `jtag_dis`, `Enable_SW_JTAG_CON`,
  `Disable_Rom_Cmd`, `md1_sbc_en`, `c2k_sbc_en`, `sbc_pub_key_hash`,
  `sec_ctrl_lock`, `sbc_pubk_hash_lock`). It runs only from an already-running
  preloader/DA and only blows fuses; the BROM reads hardware fuses, not the UFS
  `efuse` partition. No BROM SLA bypass.

## Verification chain addendum (2026-12-27, round 4)

See `docs/mtk-v6-report/09-certificate-and-sla-verification-chain.md`: full
documentation of the certificate/SLA verification chain (`0xE2`/`0xE0`/`0xE3`
handlers, `0x8f2a`/`0x82c6`/`0x8768` verifiers, key pinning to the fused
`sbc_pub_key_hash` = `efuse.img[0x1c:0x3c]` = SHA-256 of the stock key block),
a table of every bypass attempt and its verdict, and the corrected re-test of
the `0xE0` policy-package lead (the earlier "SLA-not-required" emulation
result was a harness artifact: wrong `ctx+4` seed and a faked hardware RSA
engine at `0xc168`). The subsequent hardware run (`brom_e0_test.py e0`)
confirmed that a fresh session allows the package upload (`pre-upload 0x0000`)
and the real verifier rejects the forged package with `0x700e`; the
post-attempt `0xD4` probe still returned `0x1d02`. A selector-5 subtype-7
duplicate type-1 TLV package (3932 bytes) bypasses the verification chain in
Unicorn emulation (`0x63d4 = 0`, `0x5b54 = 0`), but the `0xE0` wrapper caps
uploads at `0x101500 - 0x100a00 = 0xB00` and rejects it with `0x700f` before
upload; the device returned `0x700f` with post-`0xD4` still `0x1d02`, and the
footprint analysis found no way to shrink the package or extend the upload into
the ASCII-only `0x101500` log buffer (`09` sections 10–11). Verdict unchanged:
**no BROM SLA bypass on silicon**, with the E0/E8 parser and verifier a
confirmed pre-SLA attack surface.

## Evidence levels

Report claims are tagged `[CAPTURE]` (parsed from USB captures), `[FILE]` (read from a binary),
`[STATIC]` (disassembly), `[EMU]` (Unicorn emulation of the real ROM bytes), `[HW]` (physical
device) and `[WEB]` (public sources, listed in `docs/mtk-v6-report/06-references.md`).

## Open items

- ~~Hardware `0xD4` write probe of `0x1001a080` / `0x1001a098` / `0x1001a0f0`~~ —
  D4 writes accepted, D1 read-back OK; **`security_ao` persistence across
  `--style full` closed** 2026-12-28 (`ao_persist`: canaries cleared both runs;
  `05` result 9).
- ~~eFuse configuration dump~~ — `fuse_map` 2026-12-28 (`05` result 8):
  `0x11c10060=0x4e`, `0x11c10120=0x1000`, `0x11c10130=0x8440`,
  `0x11c10810=1`, `0x11c10090..0xaf` = `d1d93cd4...efc6c691` = SHA-256(auth
  keyblock1) MATCH; `0x801a=0` (fuse-hash path active), `0x80be=1`.
- BROM-vs-ROTPK auth validation. (E3 challenge freshness: sampled 6 fresh
  sessions 2026-12-28 — all distinct, no repeat of the capture; `e3_nonce`
  stays in the suite as a regression check.)
- Factory-preloader acceptance on a locked device.
- ~~`0xE0`/`0xE8` sub-parser fuzzing~~ — emulation campaign 2026-12-28
  (`e0_subparser_fuzz.py`, 527 cases): only the known `size=0` hang at
  `0x121c0`; no OOB writes, no new accepted package (`04` L15, `09` 13).
- Static audit of `0xb2cc` / `0x8658` (the only remaining BROM SLA surface).
- **NEW LEAD (2026-12-28, `04` L18): E0 selector-2 ROM-key-slot path.** With
  `block4+0x40=0x81` (bit7 ROM key + bit0 SLA override) and `root[0x34]` top
  nibble != 0xc, `0x5f42` uses `0x5bc2()` → ROM slot `0x14b80+idx*0x20c`
  (universal MTK ROM key tables, identical in all modern BROM dumps) and
  `0x8f2a` uses software key descriptor `0x157e8` (bignum at `0xa1f4`).
  `state+0x14=0x81` is set before verify; a passing verify leaves `0x5b54()==0`
  (SLA not required → D7/D5 allowed). `0x9328` validate passes on the ROM slot;
  final gate is `memcmp(bignum_out, sha256(main), 0x20)` plus post-check
  `0x5f20` vs E1 token `[0x1033d4]`. Open: reverse `0xa1f4` and find whether the
  ROM slot key has a known/weak private half. Hardware test ready:
  `python brom_all_test.py test e0_sel2_romkey --wait 400`.
- Reframed "DA1 without SLA" audit (2026-12-28, `04` L17): full command map,
  receive/jump sinks (`0xF3CE`/`0xE2EE`), SLA-gate state writers, firmware MMM
  containers, log-ring bounds and the `0xDB`/`0xFA` fuse-disabled backdoors are
  closed — no pre-SLA path uploads/jumps DA1 or clears `0x5b54()`/`0x102ddc`
  except E3 (or a verified E0 policy). E2/DAA now emulable with `f60=0x800a`
  (`0x80ec` forces software hash descriptor `0x15828` instead of hardware
  `0x15944`) so the selector-2/E5/chunk verifier fuzz can proceed in Unicorn.

## Addendum (2026-12-28, warm-reset result)

`python brom_all_test.py test da_persist --style full --wait 400` on the owner's
MT6789: the full RGU sequence restarted the phone (link dropped, fresh
`5ff5affa` handshake, `hwcode=0x1208`), and the `0xDA` window
`0x100004..0x100040` read all zero afterwards. The `0xDA` pre-SLA SRAM window is
same-session only; the earlier "canary persisted across warm reset" was a
live-session reconnect. Log:
`research/outputs/hardware/brom_all_test_da_persist_full_2026-12-28.log`;
docs `05` result 6, `04` L15/L16, `09` §13. New lead `04` L16: E3 challenge
nonce sampling (`brom_all_test.py e3_nonce`). RepairFWKit hashes match the
project inputs (`preloader_rock.bin` production/factory, `auth_sv5.auth`,
`DA_BR.bin`, `efuse.img`); no new BROM SLA material there.

`e3_nonce` ran 6 fresh sessions on 2026-12-28: challenges `acc0eaf2...` ..
`fb3e7572...` all distinct, none equals the captured `0bd45579...`; zero-sig
E3 returned `0x7020` (16-byte challenge compare failed at `0x6980` after `0x8e7e`
accepted the length-valid RSA input; `0x701f` is the RSA-core fail path);
post-`D4` stayed `0x1d02` every run. Log:
`research/outputs/hardware/e3_nonce_samples_2026-12-28.log`; docs `05` result 7,
`04` L16, `09` 13.

`fuse_map` (2 runs, identical) + `ao_persist --style full` (2 runs, identical)
on 2026-12-28 (`05` results 8-9, log
`research/outputs/hardware/fuse_map_ao_persist_2026-12-28.log`):
- eFuse: `0x11c10060=0x4e` (SLA bit3=1; bits 1,2,6; alt-hash bit7=0),
  `0x11c10120=0x1000` (bit2=0), `0x11c10130=0x8440` (bits 6,10,15; bit14=0),
  `0x11c10810=1`, `0x11c10090..0xaf` = `d1d93cd4...efc6c691` = SHA-256(auth
  keyblock1). `0x801a=0` -> fuse-hash path `0x5c2e` active; `0x6fe8` unreachable.
  `0x80be=1` -> `0x120c0=1` already by fuse (L3CF/e1d4 skip path).
- `security_ao` canaries at `0x1001a084`/`0x1001a098` are writable and
  D1-readable in-session but cleared by the full RGU warm reset -> AO
  persistence lead closed; no pre-SLA state write survives into the next boot.

E0/E8 sub-parser campaign (2026-12-28, emulation, 527 cases): only the four
`size=0` hangs at `0x121c0`; no OOB writes into `0x102c6c..`, `0x102dd4..`,
`0x102cf4`, `0x1033d4..`, `0x102d24..`, `0x102c10..` or ROM; no new accepted
package. Script `research/scripts/bootrom/verification/e0_subparser_fuzz.py`,
output `research/outputs/verification/e0_subparser_fuzz_2026-12-28.out`.
Remaining BROM SLA surface: static audit of `0xb2cc` / `0x8658`.

## Limits

The BootROM dump is assumed to match the unit (same `0x1208` hardware code; the `0xD6` static
prediction matched hardware). Emulation is evidence about ROM code, not silicon behaviour.

## Addendum (2026-12-22)

A re-investigation pass was added without changing the conclusions above; details
are in `docs/mtk-v6-report/07-reinvestigation-addendum.md`.

- Corrections: `0xE0`/`0xE8` are not SLA-gated on a fresh session (`0x65ea()==1`
  allows the upload; `0x1d0d` needs `0x80a8()!=0` and `state+0x14` bit 8 set,
  confirmed on hardware); full-file byte identity with MT6855 is 10.1 %, not
  63 %; `0xDA` is present and ungated pre-SLA.
- New lead: `0xDA` (`0xf99a`) is a pre-SLA read/write window over BROM SRAM
  `0x100004..0x100040` (mode bit0 = write, bit1 = window). It reaches the
  16-byte magic at `0x100020` consumed by `0x7a8a` during the next boot's
  scan+verify (eFuse `0x11c10060` bit 11 gates it; `0xe110` preserves the block
  across a warm reset once `"RESV"` is at `0x100000`), and the mask at
  `0x100008` read by `0x11366` when `[0x102dcc] == 0x25252525`. No bypass was
  proven; the hardware test is `brom_da_test.py` (`read`, `write`, `persist`,
  `magic`, `reset`, `check`).
- Artifacts: `research/scripts/bootrom/reinvestigation/` (scripts, index),
  `research/outputs/reinvestigation/` (emulation outputs); `research/MANIFEST.sha256`
  and the HTML report were updated for the added files.
