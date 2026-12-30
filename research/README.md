# Research archive — MT6789 V6 SLA investigation

Everything used or produced during the investigation, organised by purpose. All
files were recovered from the sandbox scratch space (`/tmp`) and the chat uploads
on 2026-12-21; original filenames are kept (two D6 emulation scripts are renamed,
see below). Full narrative and findings: `../reports/mtk-v6-security-report.html`
and `../docs/mtk-v6-report/`.

Integrity: `MANIFEST.sha256` lists SHA-256 for every file in this folder.

## Layout

| Folder | Contents |
|---|---|
| `inputs/` | Owner-supplied originals: `flash.pcapng` (BROM), `FLASHpre.pcapng` (preloader download mode / DA2), `auth_sv5.auth`, `preloader_rock.production.bin`, `preloader_rock.factory.bin`, `DA_BR.bin` |
| `inputs/bootrom/` | `mt6789.bootrom.bin` — public dump actually emulated (`Zenofex/SoC-BootROMs`) |
| `inputs/rom-packages/` | Retail production and factory ROM package extracts (2026-12-27): `efuse.production.img`, `efuse.factory.img`, `pi_img.*.img`, scatter, `misc.*.txt`, `provision.*.xml`, `fw_checklist.bin`, `anti_version.txt`, per-image hash lists. Archive SHA-256s: production 7z `1b133537...1a0c692`, factory RAR `7a704937...f79a12d` |
| `inputs/yunluo-unbrick/` | Public `meowchik69/yunluo-unbrick` commit `f61bb9f` `0xB00` subtype-7 packages (`tokpkg_sub7_final.bin`, `tokpkg_sub7_ver2.bin`) copied byte-for-byte (SHAs in 09 section 18) |
| `derived/` | Payloads extracted from the captures: `cap_auth.bin`, `cap_da1.bin`, `cap_da2.bin`, `mtk_auth_sv5.bin`, `brom_da1_up.bin`, `brom_sla_sig.bin`, `sram_blob.bin`, `da2_extracted.bin`, `da2_full.bin`, `pre_da1*.bin`, `pre_da2*.bin` |
| `scripts/capture/` | pcapng parsers and timeline/extraction tools for both captures |
| `scripts/bootrom/` | BootROM disassembly helpers and Unicorn emulation harnesses |
| `scripts/hardware/` | Early D6 test scripts: `d6_emu_v1.py`, `d6_emu_v3.py` (were `/tmp/brom_d6_test.py`, `/tmp/brom_d6_test3.py`; they are Unicorn emulations, not the hardware tool). The final hardware tool is `../brom_d6_test.py` |
| `scripts/report/` | `make_report.py` — builds the HTML report from the Markdown sources |
| `scripts/bootrom/reinvestigation/` | Re-investigation pass (2026-12-22): `b1..b83`, `audit*`, `fuzz*` scripts; index in its `README.md` |
| `outputs/reinvestigation/` | Emulation outputs of the re-investigation pass (see `07-reinvestigation-addendum.md`) |
| `outputs/` | Logs, disassembly listings and run outputs: `brom_log.txt`, `mt6789_dis.txt`, `dispatch.txt`, `h_*.txt` (handler disassembly), `v*.txt` (vector/dispatcher views), `d*.txt`, `emu_out*.txt`, `*.fresh` / `*.final` (harness output diffs), `factory_strings_check.out`, `pre_timeline.out`, `pre_frames.out`, `pre_extract.out`, `pre_view.out`, `pre_view2.out`, `xml_frames.txt`, `tlv_dis.txt` |
| `reference/bootroms/` | MediaTek BootROM dump set from `Zenofex/SoC-BootROMs` at commit `9c5ef466336252a3cf72634e3b910f206e27e6d5` (mediatek folder + `SHA256SUMS`) |
| `reference/penumbra/` | Penumbra source files consulted: `app.rs`, `pb_usb_backend.rs`, `pb_libusb_backend.rs`, `pb_serial_backend.rs` and module stubs |
| `reference/bypass_payloads/` | `chaosmaster/bypass_payloads` at commit `8754513c5e95c43487ddae1788599a19efcb027b` (older BROM exploit payload reference) |
| `reference/mtkclient/` | Commit recorded only (see its `README.md`; the 88 MB clone is not archived) |
| `reference/python-wheels/` | `pyusb-1.2.1-py3-none-any.whl` — wheel used when preparing the Windows USB path |

## Script roles

### Capture parsers (`scripts/capture/`)

| Script | Purpose |
|---|---|
| `parse_pcap.py` | Parse `flash.pcapng` (USBPcap) into packets |
| `parse_brom.py` | BROM-path frame/command parsing |
| `parse_pre.py` | Parse `FLASHpre.pcapng` |
| `pre_view.py`, `pre_view2.py` | Session gap / control-transfer overview for the preloader capture |
| `pre_timeline.py` | Protocol timeline of the preloader capture (`pre_timeline.out`) |
| `pre_extract.py`, `pre_frames.py` | Extract DA1/DA2 payloads/frames from the preloader capture (`pre_extract.out`, `pre_frames.out`) |
| `xml_frames.py` | Reassemble XML DA commands from the BROM capture (`xml_frames.txt`) |

### BootROM analysis (`scripts/bootrom/`)

| Script | Purpose |
|---|---|
| `odis.py`, `tdis.py`, `dbg_t4.py` | Capstone disassembly helpers with literal-pool resolution |
| `callers.py` | Find call sites of a handler |
| `brom_emu_test.py` | Main Unicorn harness: command dispatch, line coding, register access, SEND_DA and WRITE32 gating |
| `brom_wr_test.py`, `brom_wr_test2.py` | Pre-SLA write / memory-policy checks |
| `brom_e5_test.py`, `brom_e5_flow.py`, `brom_e5_flow2.py`, `brom_e5_oracle.py` | `0xE5` TLV parser reachability and fuzzing |
| `brom_policy_test.py` | Memory-policy window (`0x1001a080..0x1001a110`) |
| `brom_mmm_test.py` | MMM / chunk parsing (`0x61e6`) |
| `brom_ovr_test.py` | SLA override word (`0x103094`) and signature-failure memset |

## Re-running the scripts

The scripts are archived close to how they ran. For the capture parsers
(`scripts/capture/`), `parse_pcap.py` / `parse_pre.py` now resolve the input
files relative to the repo (`research/inputs/`) and use corrected pcapng
timestamp resolution; run with `PYTHONPATH=research/scripts/capture`.
Remaining requirements:

- `PYTHONPATH=/tmp/pydeps` (packages installed there during the research: `unicorn 2.1.4`, `capstone 5.0.9`, `pycryptodomex 3.24.2`; install with `pip install unicorn capstone pycryptodomex pyusb pyserial`)
- For older bootrom/emulation scripts: the MT6789 BootROM dump at `/tmp/broms/repo/mediatek/mt6789.bootrom.bin` — copy `research/reference/bootroms/mt6789.bootrom.bin` there, or edit the `ROM = open(...)` line

`../brom_d6_test.py` (hardware) is self-contained and has no path assumptions; run it from the repo root or copy it to the Windows machine.

## Provenance of third-party trees

| Tree | URL | Commit | Date |
|---|---|---|---|
| `reference/bootroms` | https://github.com/Zenofex/SoC-BootROMs | `9c5ef466336252a3cf72634e3b910f206e27e6d5` | 2026-12-18 |
| `reference/penumbra` | https://github.com/shomykohai/penumbra | files fetched 2026-12-21 | — |
| `reference/bypass_payloads` | https://github.com/chaosmaster/bypass_payloads | `8754513c5e95c43487ddae1788599a19efcb027b` | 2021-08-07 |
| mtkclient (not archived) | https://github.com/bkerler/mtkclient | `f591dcffa90684ea6e6973c373dd06a8a0a5c640` | 2026-11-25 |

## Re-investigation pass (2026-12-22)

Additive: scripts are in `scripts/bootrom/reinvestigation/` (with a `README.md`
index) and their outputs in `outputs/reinvestigation/`. Findings and corrections
are in `../docs/mtk-v6-report/07-reinvestigation-addendum.md`. The hardware tool
is `../brom_da_test.py`. `MANIFEST.sha256` includes the added files.

## ROM packages pass (2026-12-27)

Additive: retail production and factory ROM extracts are in
`inputs/rom-packages/`; findings and the eFuse map are in
`../docs/mtk-v6-report/08-rom-packages-and-efuse-map.md`. The round-3
re-investigation scripts/outputs (`scripts/bootrom/reinvestigation/round3/`,
`outputs/reinvestigation/r3-*.out`) are included in `MANIFEST.sha256`.

## Hardware all-in-one suite pass (2026-12-28)

Raw phone log of `brom_all_test.py suite` (14 tests) plus the standalone
`da_persist` rerun: `outputs/hardware/brom_all_test_suite_2026-12-28.log`.
Full-style warm-reset `da_persist` rerun (reset fired, canary cleared):
`outputs/hardware/brom_all_test_da_persist_full_2026-12-28.log`.
E3 nonce sampling (6 fresh sessions, all distinct):
`outputs/hardware/e3_nonce_samples_2026-12-28.log` (per-run lines in
`../e3_nonces.log` when `e3_nonce` is run).
eFuse dump (`fuse_map`) + `security_ao` persistence (`ao_persist`):
`outputs/hardware/fuse_map_ao_persist_2026-12-28.log`.
Findings and interpretations are in `../docs/mtk-v6-report/05-hardware-validation.md`
("Hardware result 5" and "Hardware result 6") and `09` section 13. The suite
now also includes `e3_nonce` (E3 challenge sampler / captured-signature replay
test; appends samples to `e3_nonces.log` in the repo root).

## Certification and SLA verification pass (2026-12-27, round 4)

Additive: full verification-chain documentation is in
`../docs/mtk-v6-report/09-certificate-and-sla-verification-chain.md`.

| Path | Contents |
|---|---|
| `outputs/verification/disassembly/` | Disassembly listings of the verification chain (`63d4`, `82c6`, `8768`, `8f2a`, `fdee`, `fd62`, `65fc`, `66e6`, `ff84`, `68f0`, `5b54`, `5f42`, `81ee`, `105ac`/`10632`, `10750`, etc.) |
| `scripts/bootrom/verification/legacy/` | Earlier E0 harness scripts (`emu*.py`, `trace11.py`, `build_policy.py`) and fixtures (`policy*.bin`, `stock_block.bin`, `pss_data.bin`, `pss_sig.bin`) |
| `scripts/bootrom/verification/prior-run/` | First E0 attempt: `e0_forge_test.py`, `dis_63d4.txt`, `e0h.txt`, `e0parse.txt`, `policy.out` |
| `scripts/bootrom/verification/e0_reverify.py` | Corrected E0 re-test harness (real crypto context, real vs faked engine cases) |
| `scripts/bootrom/verification/e0_sigchain_audit.py` | Selector-5 subtype-7 verification-chain audit (key families, PSS/fuse/token cases, duplicate type-1 split bypass; `--check-blob`, `--write-split`) |
| `scripts/bootrom/verification/e0_path_audit.py` | Reachable `0xE0`/`0xE8` path audit |
| `scripts/bootrom/verification/layout_audit_subtype57.py` | Subtype-5/7 `<= 0xB00` stock-keyrec placement audit (one geometric fit: `S=0x28c` = fixed keyrec2) |
| `scripts/bootrom/verification/selector2_path_audit.py` | Selector-2 (`block4` `0x250`) path audit (stock keyrec pinned via `wrapper+0xc`; PSS rejected `0x700e`) |
| `derived/e0_split_policy.bin` | 3932-byte split type-1 package (sha256 `4cfff20a629a09463415c5b20c17aab012c8acc53487431ec15df2d423d567fe`), same blob embedded in `brom_e0_test.py split` |
| `scripts/bootrom/verification/e0_subparser_fuzz.py` | 2026-12-28 pre-SLA E0/E8 sub-parser mutation campaign (527 cases, ranged write-watch); output `outputs/verification/e0_subparser_fuzz_2026-12-28.out` |
| `scripts/bootrom/verification/yunluo_tokenpkg_audit.py` | 2026-12-30 yunluo `0xB00` package audit: PSS x3, hash pin, `0x61bc`/`0x5bc2`/`0x6020` ROM-slot compare, token match/mismatch chain emulation |
| `scripts/bootrom/verification/yunluo_tokenpkg_regen_proof.py` | 2026-12-31 constructive proof: fresh constrained RSA-2048 K1/K2/K3 keygen + PSS signing reproduces all checks and emulator bypass without vendor key |

All of the above (except `__pycache__`) are included in `MANIFEST.sha256`.

## Preloader CERT2 analysis pass (2026-12-29)

The production-preloader certificate chain (`0x23d9de` cert1, `0x23e48a`
cert2, `0x23de9a` post-verify parser) was analysed against `lk.img` and the
device-tested `lk-patched.img` (CERT2 `WRAP`). Findings are in
`../docs/mtk-v6-report/09-certificate-and-sla-verification-chain.md` section
17 and `../docs/mtk-v6-report/04-findings-and-verdicts.md` L20.

| Path | Contents |
|---|---|
| `inputs/ex.py` | CERT2 exploit/signing implementation (WRAP builder) |
| `inputs/lk.img` | stock lk combo (`lk`, `bl2_ext`, `aee`, `lk_main_dtb` + 4 cert pairs) |
| `inputs/lk-patched.img` | device-tested combo with wrapped cert2 for `lk`/`bl2_ext`/`aee` |
| `inputs/log2.log` | device boot log showing `img_auth_required=1` cert verifies |
| `scripts/preloader/emu.py` | Unicorn production-preloader harness/memory map |
| `scripts/preloader/trace_d9de.py` | cert1 selector/key extraction trace |
| `scripts/preloader/trace_e48a_real.py` | full stock/WRAP cert1+cert2 emulation with real SHA/RSA/PSS hooks |
| `scripts/preloader/trace_wrap_parser.py` | parser stream-pointer trace proving policy reads second cert2 copy |
| `outputs/preloader/trace_e48a_real.txt` | stock/WRAP `0x23d9de`+`0x23e48a` return codes and policy2 hashes |
| `outputs/preloader/trace_wrap_parser.txt` | WRAP `0x23e93e`/`0x23ea22` offsets and policy fields |
| `outputs/preloader/trace_d9de.txt` | cert1 key lengths/modulus/policy1 trace |
| `outputs/preloader/*.txt` | disassembly/trace listings for the preloader cert and policy functions |

All of the above (except `__pycache__` and the scratch
`inputs/HANDOVER_NOTES.md`) are included in `MANIFEST.sha256`.

## Yunluo `0xB00` trailing-token bypass pass (2026-12-30)

Public lead `meowchik69/yunluo-unbrick` (commit `f61bb9f`) live-verified a
`0xB00` selector-5 subtype-7 package on MT6789/hwcode `0x1208`, superseding the
earlier "no hardware-viable BROM SLA bypass" conclusion (the separate 3932-byte
split-package `0x700f` cap result remains). Findings in
`../docs/mtk-v6-report/09-certificate-and-sla-verification-chain.md` section 18
and `../docs/mtk-v6-report/04-findings-and-verdicts.md` L21.

| Path | Contents |
|---|---|
| `inputs/yunluo-unbrick/tokpkg_sub7_final.bin` | primary `0xB00` package, version `(1,0x1f)`, token at `0xa40` (sha256 `37e19378...4f6ec`) |
| `inputs/yunluo-unbrick/tokpkg_sub7_ver2.bin` | fallback `0xB00` package, version `(2,0xdf)`, token at `0xa40` (sha256 `a7ac155e...be19b`) |
| `scripts/bootrom/verification/yunluo_tokenpkg_audit.py` | offline repo-local audit (hashes/layout/PSS x3/hash pin/ROM-slot/token emulation) |
| `outputs/verification/yunluo_tokenpkg_audit_2026-12-30.out` | audit output, both packages; match/mismatch traces |
| `scripts/bootrom/verification/yunluo_tokenpkg_regen_proof.py` | fresh constrained K1/K2/K3 keygen + PSS signing proof (no vendor key) |
| `outputs/verification/yunluo_tokenpkg_regen_proof_2026-12-31.out` | regen proof output: fresh package `9d7e007e...13c0a6f`, checks true, bypass `r63d4=0` / mismatch `0x7011` |
| `scripts/bootrom/verification/yunluo_target_mint.py` | target mint: offline SOC_ID or read-only `--live` pull (`0xFD`/`0xD8`/`0xD1`/`0xE7`), target ROM slot A0 embed, fresh constrained keys + PSS, audit/emulator checks |
| `outputs/verification/yunluo_target_mint_selftest_2026-12-31.out` | synthetic-SOC_ID MT6789 self-test: fresh package `61048fe8...922b6`, 14 checks true, match `r63d4=0` / mismatch `0x7011` |
| `scripts/bootrom/verification/selector5_bootrom_matrix.py` | static selector-5 feature matrix across local BootROM dumps |
| `outputs/verification/selector5_bootrom_matrix_2026-12-31.out` | 27-image matrix: subtype-7 candidates `6/27`; sentinels `3/27`; selector-5 not universal |
| `outputs/hardware/brom_yunluo_owner_test_2026-12-30.log` | owner-device bypass log: `0xE0` status `0000`, checksum `0xab7d`, `D8` `0xe7 -> 0xe5` (sha256 `79440e6e...a90a1`) |
| `outputs/hardware/penumbra_pgpt_owner_2026-12-30.log` | patched penumbra full chain: bypass, auth, DA1, Carbonara DA2 patch, DA2 XML, 73-partition GPT, `misc` readback (sha256 `b3f0f905...4151de`) |
| `outputs/hardware/penumbra_antumbra_owner_2026-12-30.log` | app detail log for the same patched penumbra run (sha256 `01f4aad2...d15935`) |
| `outputs/hardware/timeoutda1_pcap_summary_2026-12-30.txt` | parse of owner `timeoutda1.pcapng`: correct DA1 init order already sent, 60.009 s post-ACK hang, stale order root-cause correction |
| `outputs/hardware/owner_brom_peek_2026-12-30.txt` | owner `peek 0x0 0x20000` readback summary: byte-identical to public `mt6789.bootrom.bin` (sha256 `fa847757...27b687`) |

Run: `python research/scripts/bootrom/verification/yunluo_tokenpkg_audit.py`.
Run regen proof: `python research/scripts/bootrom/verification/yunluo_tokenpkg_regen_proof.py`.
Run selector-5 BootROM matrix: `python research/scripts/bootrom/verification/selector5_bootrom_matrix.py`.
Run target mint self-test: `python research/scripts/bootrom/verification/yunluo_target_mint.py --soc-id-hex 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff --label mint-selftest-v1 --show-socid --out-pkg <out.bin>`.
Owner-device test completed 2026-12-30 on the owner's MT6789/`hwcode=0x1208`
unit with `tokpkg_sub7_final.bin`: `0xE0` pre-upload/upload/final status `0000`,
checksum `0xab7d`, `D8` `e7 -> e5` (SLA bit cleared). Patched penumbra then
confirmed same-session `SEND_AUTH`/`SEND_DA`/`JUMP_DA`, Carbonara DA2
policy/SBC patch, DA2 XML extensions, 73-partition GPT read, and `misc`
partition readback on the same unit. Each fresh session patches `0xa40` with
live `0xE7` SOC_ID before a single `0xE0` attempt (`0xE0` is one-shot per BROM
session). Local `auth_sv5.auth` hash matches yunluo expected; local
`DA_BR.bin` differs from yunluo-required `98e5851b...159a89`, so do not reuse
yunluo DA1/DA2 HeapBait addresses without that exact DA.

Guarded hardware harness (repo root): `../brom_yunluo_test.py` (`info`,
`read-e7`, `run --execute`; optional `--auth` sends `SEND_AUTH` only after a
confirmed bypass, optional `--da`/`--jump-da` sends the local stock DA1 and
jumps to it; none of these options flashes). See root `README.md` for the
safety/one-shot warning.

## Stock SPFT6 cert-file prep (2026-12-30)

Stock unmodified SP Flash Tool v6 can perform the yunluo `0xE0` bypass itself
through its existing Certification File setting (`<cert-file>`, `-e`/`--cert_file`,
or GUI Security Mode). `spft6_prep_cert.py` (repo root) is offline-only: it
patches `tokpkg_sub7_final.bin` at `0xa40` with the device `0xE7` SoC ID,
checks the E0 checksum, and emits a schema-validated read-only console config.
See root `README.md` and `../docs/mtk-v6-report/09-certificate-and-sla-verification-chain.md`
section 19.

| Path | Contents |
|---|---|
| `inputs/yunluo-unbrick/tokpkg_sub7_final_owner.cert` | owner-device patched cert-file, 2816 B, sha256 `d56ccae4...f2d8c7`, xor16 `0xab7d` |
| `outputs/hardware/spft6_read_misc_owner.xml` | XSD-valid SPFT6 console config: patched cert-file, `auth_sv5.auth`, repair-kit flash XML, `READ-PARTITION misc` |
| `outputs/verification/spft6_prep_cert_2026-12-30.out` | prep script output and owner hash/checksum check |

Not yet hardware-run; first owner test must be fresh-session read-only.

## SPFT6 SoC-ID source patch (2026-12-31)

Additive source-level change to SP Flash Tool v6.2228: accepts the device SoC ID
via CLI/XML, validates and token-patches the `0xB00` template into a temporary
cert before connect, and surfaces raw `0xE0` rejection codes (`0x7011` token
mismatch vs `0x700e`/`0x7014` target-mint needed, `0x700f` size/path). Built
successfully on 2026-12-31 with MSVC 2022 Community x86 plus Qt 5.14.2
`msvc2017` 32-bit after the `Logger.cpp` `operator== const` fix. See
`../docs/mtk-v6-report/11-spft6-socid-e0-patch.md`. No hardware run yet.

| Path | Contents |
|---|---|
| `patches/spft6_socid_e0_2026-12-31.patch` | unified patch for v6.2228 source: `SocIdCertBuilder.{h,cpp}`, `Connection`, `ConnectionArgs`, CLI/XML, XSD, `.pro` (sha256 `72b36107...e130c7`) |
| `patches/spft6_msvc2022_build_fix_2026-12-31.patch` | one-line MSVC 2022 build fix: `LogHandle::operator==` made `const` (sha256 `93f4cdf3...6c1b27`) |
