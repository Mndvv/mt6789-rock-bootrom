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
- **BROM SLA bypass live-verified on same SoC class (2026-12-29) and on the owner's device (2026-12-30); supersedes prior "no silicon bypass" conclusions:**
  the public `meowchik69/yunluo-unbrick` project live-tested a `0xB00` selector-5
  subtype-7 policy package on a Redmi Pad `yunluo` (MT6789/MT8781, `hwcode=0x1208`,
  stock `OS1.0.9.0.ULYMIXM_14.0`) and obtained a clear BROM SLA bypass. The package
  is a crafted self-contained signed skeleton: its PSS sig1/sig2/sig3 verify under
  keyrecs `K1`/`K2`/`K3` carried inside the package (`0x80`/`0x28c`/`0x5ac`), which
  are not pinned to MediaTek keys; the only vendor key embedded is the public ROM
  slot A0 key in the overlapping fake keyrec at `0x1c4`. TLV headers are embedded
  inside constrained RSA moduli (`K1` and `K3` at mod+`0x28`; `K2` starts with the
  limb-swapped ROM A0 modulus tail), so the skeleton can be minted with fresh
  author-generated keys; no vendor private key or leaked vendor source is needed.
  Feasibility is demonstrated by `yunluo_tokenpkg_regen_proof.py`: fresh
  constrained K1/K2/K3 keys plus PSS signatures reproduce all checks and the
  emulator bypass chain (output
  `research/outputs/verification/yunluo_tokenpkg_regen_proof_2026-12-31.out`).
  Selector-5 layout is not universal: a static scan of 27 unique local BootROM
  dumps (`research/scripts/bootrom/verification/selector5_bootrom_matrix.py`,
  output `research/outputs/verification/selector5_bootrom_matrix_2026-12-31.out`)
  finds the subtype-5 selector-5 parser in 14/27, subtype-7 parser+verifier in
  6/27 (MT6789, MT6853, MT6855, MT6877, MT6893, MT6895), and both verification
  sentinels only in 3/27 (MT6789, MT6855, MT6895). Only MT6789 has the local
  emulator/live proof; other candidates need target-specific validation.
  `research/scripts/bootrom/verification/yunluo_target_mint.py` mints a fresh
  target-specific package: it accepts an offline 32-byte SOC_ID or a read-only
  `--live` pull (`0xFD`/`0xD8`/`0xD1`/`0xE7`; no `0xE0` or writes), embeds the
  target BootROM slot A0, generates fresh constrained K1/K2/K3 keys and PSS
  signatures, and runs the audit/emulator checks. Non-MT6789 static candidates
  require `--allow-static-only-target` and are not hardware-verified. The repo
  ships no pre-generated private keys; original yunluo asset provenance remains
  undocumented.
  Runtime bypass only rewrites the uncovered trailing 32-byte token at `0xa40`
  with the live `0xE7` SOC_ID. `block4[0x30]` = `0x81` selects
  the `0x61bc` ROM-slot keyrec branch (`0x6020` compares the overlapping last
  type-1 keyrec at `0x1c4` to ROM slot A0), while fixed verifier `0x8768` checks
  PSS sig1/sig2/sig3 under the fixed keyrecs at `0x80`/`0x28c`/`0x5ac`. Scanner
  `0x61e6` records the last type-4 node at `0xa30` and sets `[ctx+0x10]=BLOB+0xa40`;
  `0x63d4`/`0x63b2` compares that trailing token against `[0x1033e4]` while the
  fixed nodeC token at `0x8fc` is zero. Token match returns `r63d4=0`, sets policy
  `0x103094=0x80000081`, and makes `0x5b54()` return 0. On 2026-12-30 the owner's
  MT6789/`hwcode=0x1208` unit reproduced it with `tokpkg_sub7_final.bin`
  (sha256 `37e19378...4f6ec`): `0xE0` pre-upload/upload/final status `0000` with
  matching checksum `0xab7d`, `0xD8` `0xe7 -> 0xe5` (SLA bit cleared), log
  `research/outputs/hardware/brom_yunluo_owner_test_2026-12-30.log`. The yunluo
  live run additionally recorded `auth_sv5.auth`/`SEND_DA`/`JUMP_DA` success;
  owner same-session auth/DA was confirmed on 2026-12-30 through the patched
  penumbra path: `SEND_AUTH(auth_sv5)` succeeded after token bypass, local
  `DA_BR.bin` DA1 (`0x69c04`) booted at `0x200000`, Carbonara patched DA2
  security policy and SBC, DA2 booted at `0x40000000`, extensions loaded, and
  `pgpt` returned 73 UFS-LUA2 partitions (`05` result 11). Locally verified in
  `yunluo_tokenpkg_audit.py`; patching the token needs no private key, while
  creating the signed skeleton required package-owner keys (not published in repo).
  The separate
  3932-byte duplicate-type-1 split package is still rejected pre-upload on the
  owner's device with `0x700f` because it exceeds the `0xB00` cap (see
  `docs/mtk-v6-report/09-certificate-and-sla-verification-chain.md` sections 10
  and 18, `04` L14/L21, and `05` result 10).

- **Older primitives remain closed:** register access `0xDA`, `0xE0` overwrite, `0xE5` TLV
  parser, `security_ao` window, override word and fuse bits are patched or grant nothing
  pre-SLA in emulation; MT6789 shares basecode with MT6855 with no weaker sibling.
- **Preloader CERT2 ASN.1 type confusion (device-confirmed, 2026-12-29):** the production
  preloader certificate verifier (`0x23d9de`/`0x23e48a`) checks RSA-PSS over cert2 inside a
  tag-3 `BIT STRING` wrapper, while the post-verify parser (`0x23de9a`) skips the wrapper and
  reads hashes from an appended second cert2 copy. A forged WRAP cert2 accepts modified
  `lk`/`bl2_ext`/`aee` lk-combo records under the stock signature with
  `img_auth_required=1`; `lk-patched.img` loads and boots. This is a preloader-stage
  integrity bypass only - it does **not** bypass BROM SLA, expose production-preloader
  USBDL, or establish unsigned ATF/`tee_a` writes. See `docs/mtk-v6-report/09-...md`
  section 17.

## Repository layout

| Path | Contents |
|---|---|
| `reports/mtk-v6-security-report.html` | Full self-contained report (printable to PDF) |
| `docs/mtk-v6-report/` | Markdown source: captures & flash flow, BootROM structure, secure-boot chain, findings & verdicts, hardware validation, references, eFuse map, certificate & SLA verification chain (`09`, including production-preloader CERT2 exploit §17) |
| `research/` | Complete archive of the investigation: inputs, derived payloads, scripts, emulation outputs, reference dumps (index in `research/README.md`) |
| `brom_d6_test.py` | Raw-BROM hardware probe for the `0xD6` gate (pyusb `0e8d:0003` or `--port COMx`, auto-detect) |
| `brom_da_test.py` | Raw-BROM hardware probe for the `0xDA` pre-SLA SRAM window (needs `brom_d6_test.py` in the same folder) |
| `brom_e0_test.py` | Raw-BROM hardware test for the `0xE0`/`0xE8` MMM policy-package path (legacy forged package, `split` bypass package, status probes) |
| `brom_yunluo_test.py` | Guarded hardware test for the live-verified `yunluo-unbrick` `0xB00` trailing-token BROM bypass (`info`/`read-e7`/`run`; `run` needs `--execute`; `0xE0` is one-shot per session) |
| `spft6_prep_cert.py` | Offline prep for stock SP Flash Tool v6: patches the `0xB00` token package at `0xA40` into a device-specific `cert-file`, checks the E0 checksum, and optionally emits a schema-validated read-only `READ-PARTITION` console config |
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

The `0xB00` cap is not a dead end by itself: the public `yunluo-unbrick` lead uses a
`0xB00` crafted self-contained signed selector-5 subtype-7 package whose trailing token at
`0xa40` is patched with the live `0xE7` SOC_ID (see addendum 2026-12-30 and
`research/scripts/bootrom/verification/yunluo_tokenpkg_audit.py`). The 3932-byte
split package above remains rejected with `0x700f`.

## `brom_yunluo_test.py` (guarded BROM SLA bypass test)

Tests the public `yunluo-unbrick` `0xB00` trailing-token bypass on a fresh BROM
session. It is read-only until `run --execute` sends the one-shot `0xE0`
package; it never flashes or writes eFuse.

```
python brom_yunluo_test.py info                              # offline package audit
python brom_yunluo_test.py read-e7 --wait 60                 # D8/eFuses/0xE7 only; no 0xE0
python brom_yunluo_test.py run --execute --wait 60           # patch token@0xa40, send one 0xE0
python brom_yunluo_test.py run --execute --wait 60 --auth research/inputs/auth_sv5.auth
```

`run` reads live `0xE7` SOC_ID, patches the trailing token at `0xa40`, checks
eFuse preconditions (`EFUSE_60` bits 15/17 clear, `EFUSE_130` low 2 bits and bit4
clear), sends one `0xB00` `0xE0` package, then checks final status `0000` and
`0xD8` SLA bit clear. It selects `tokpkg_sub7_final.bin` when
`EFUSE_10810 != 0xffffffff`, else `tokpkg_sub7_ver2.bin`. `--auth` optionally
sends `SEND_AUTH` only after a confirmed bypass to check same-session auth
acceptance. Optional `--da FILE` (with `--auth`) sends the local stock DA1
region from `DA_BR.bin` via `SEND_DA`, and `--jump-da` then sends `JUMP_DA`;
none of these options flashes.

**Safety:** `0xE0` has a one-shot byte (`0x102e0f`) per BROM session. Use a fresh
BROM session; replug the phone before any retry. Do not pass `--execute` until
ready to consume that attempt. The script prints SOC_ID SHA-256 only unless
`--show-socid` is given.

## Stock SP Flash Tool v6 route (`spft6_prep_cert.py`)

**Stock unmodified SPFT6 can do the SLA bypass itself, without patching.** Reverse
engineering of v6.2404 `flash.dll` (with the v6.2228 source tree as a cross-check)
shows the existing Certification File path is the `0xE0` path:

- `flashtool_connect_device` (`0x10041160`) loads the cert file raw (existence
  check only, no cert parsing) and calls BootRom vtable slot `+0x38` =
  `0x10009360` at `0x10041856`, passing auth descriptor and cert descriptor.
- `0x10009360` reads `D8` config via `0x10007210`; if bit 2 (`config>>2 & 1`)
  is set and cert ptr/len are non-empty, it sends `0xE0` via `0x10007450`.
  That helper sends `0xE0`, waits for echo, sends 4-byte big-endian length
  (echo), reads pre-status (`<0x1000`), sends raw cert bytes, reads checksum
  and final status (`<0x1000`); it does not compare the checksum.
- It re-reads `D8`: with `config & 6` and non-empty auth, it sends `0xE2`
  via `0x100077b0`; it re-reads `D8` again and calls the `0xE3` path
  `0x10008840` only if config bit 1 is set.
- An accepted token package clears `D8` bit 1 (`0xe7 -> 0xe5`) while bit 2
  remains set, so stock SPFT6 with cert-file sends `E0`, then `E2`, then
  **skips E3**. `SLA_Challenge.dll` is therefore not used on this path.

`Connection::connect()` always calls `conn_brom()` first (even with
`conn_stage="2nd DA"`). A separate script therefore cannot hand an already
handshook BROM session to stock SPFT6; do not send `0xE0` from a helper and
expect SPFT6 to take over the same session. Instead `spft6_prep_cert.py` is
offline-only: it patches `tokpkg_sub7_final.bin` at `0xA40` with the known
fresh-session `0xE7` SoC ID, validates the layout/hash pin/checksum, and can
emit a schema-validated read-only console config. For the owner device the
result is:

```text
cert-file: research/inputs/yunluo-unbrick/tokpkg_sub7_final_owner.cert
len=2816 sha256=d56ccae421ccacce80801939970950d76fff615ff7c829e83aa8b7efe0f2d8c7 xor16=0xab7d
```

```powershell
python spft6_prep_cert.py `
  --soc-id-hex c62ed214006ae7df1317146206ae12a5bb3e2f641a8f3fb407610b5264a62dd9 `
  --out-cert research/inputs/yunluo-unbrick/tokpkg_sub7_final_owner.cert `
  --config-out research/outputs/hardware/spft6_read_misc_owner.xml `
  --flash-xml "C:\Users\Stark\Downloads\OS1.0.3ULUIDXM-M5_RepairFWKit\images\download_agent\flash.xml" `
  --partition misc `
  --output-file research/outputs/hardware/spft6_read_misc_owner.bin `
  --xsd "C:\Users\Stark\AppData\Local\Temp\opencode\spft6\extracted\SP_Flash_Tool_V6.2404_Win\console_mode.xsd"
```

The generated config (`research/outputs/hardware/spft6_read_misc_owner.xml`,
XSD-valid) uses `conn_stage="2nd DA"`, the patched cert-file, `auth_sv5.auth`,
repair-kit `download_agent/flash.xml` and a single `READ-PARTITION misc` command
(no flash/eFuse write). On a **fresh BROM session**:

```powershell
SPFlashToolV6.exe -i research/outputs/hardware/spft6_read_misc_owner.xml
```

GUI equivalent: `Ctrl+Alt+S` Security Mode, select the patched certification
file and `auth_sv5.auth`, load the repair-kit flash XML, then use **ReadBack**
(not Download). Expected wire proof: `D8 0xe7 -> 0xe5`, `E0` status `0000` with
checksum `0xab7d`, `E2` auth, no `E3` challenge/signature. Static/source
confirmation is complete; live SPFT6 connect/readback and stock DA1/DA2
security-policy behavior after BROM bypass remain to be hardware-tested. Start
read-only; do not run a real flash until a same-content read/write/readback test
passes.

## Patched SPFT6 source route (`research/patches/spft6_socid_e0_2026-12-31.patch`)

The v6.2228 app source is patched to accept a device SoC ID directly and remove
the external offline prep step. Full details and build notes are in
`docs/mtk-v6-report/11-spft6-socid-e0-patch.md`. It compiled successfully on
2026-12-31 with MSVC 2022 Community x86 plus Qt 5.14.2 `msvc2017` 32-bit after
the one-line `Logger.cpp` `operator== const` build fix
(`research/patches/spft6_msvc2022_build_fix_2026-12-31.patch`). Output:
`C:\Users\Stark\Downloads\SP_Flash_Tool_src_6.2228\_build_release\release\SPFlashToolV6.exe`.

- CLI: `--soc-id`/`--soc_id` (64 hex chars) or `--soc-id-file`/`--soc_id_file`
  (32 raw bytes or 64 hex chars); XML: optional `<soc-id>`/`<soc-id-file>` under
  `<connect-args>`, with `Libs/console_mode.xsd` updated.
- Before connect, the app validates the `0xB00` selector-5 subtype-7 template
  (layout, TLV sequence, hash pin `0x7cc`, zero token at `0x8fc`), patches the
  token at `0xa40`, writes a temporary cert, and logs cert/SOC_ID hashes.
- `Connection::conn_brom()` parses `BROM_SCMD_SEND_CERT error. code 0x%X` from
  `flashtool_get_last_error_msg()` and surfaces the raw code plus a fixed
  classification: `0x7011` token mismatch only; `0x700e`/`0x7014` require a
  target-specific minted package/selector; `0x700f` is cert size/path rejection;
  other codes are surfaced unmapped.
- Successful connect continues through normal `flash.dll` `E0`/`E2`/DA flow.
  `flash.dll` is unmodified, so the live SoC ID must be supplied explicitly (pull
  it read-only first with `yunluo_target_mint.py --live`); capture inside SPFT
  would require patching `flash.dll`. No live hardware run yet.

## Penumbra SLA-bypass patch (`penumbra-mt6789-sla.patch`)

`penumbra-mt6789-sla.patch` adds the same yunluo token-package bypass to
[shomykohai/penumbra](https://github.com/shomykohai/penumbra) (`HEAD e4eecb1`).
Apply it to the penumbra source tree with `git apply`. It adds:
- `DeviceBuilder::with_sla_token_pkg()` and `PlProtocol::send_token_pkg()`.
- A global `--sla-token-pkg FILE` / `--token-pkg FILE` CLI flag.
- Pre-`SEND_AUTH` replacement of the 32-byte trailing token with the live `0xE7`
  SOC_ID, verification of upload/final status and checksum, and a `0xD8` check
  that SLA bit 1 cleared. It is gated to `hwcode == 0x1208` and checks the
  yunluo eFuse preconditions before consuming `0xE0`. If the bypass fails it
  stops before `SEND_AUTH`, `SEND_DA`, or `JUMP_DA`.
- A stable-Rust replacement for upstream's two `cfg_select!` uses so it builds
  with Rust 1.93.1.
- Correct DA1 XML init order (`NOTIFY-INIT-HW` before `SET-HOST-INFO`), a 60 s
  timeout around DA1 XML init/progress reports (restoring the previous timeout
  afterwards), and log diagnostics: `antumbra.log` lines carry `[+Nms]`
  timestamps, `da.log` sessions start with a `unix_ms`/PID header and per-line
  `[+Nms]` timestamps, and DA1 `init-hw` wait/ACK/completion are logged at
  debug level.

After the bypass succeeds, normal penumbra DA1/DA2 handling takes over. Safe
read-only partition table check (no flash/eFuse writes):

```
cargo run --release --no-default-features -- \
  --da <repo>/research/inputs/DA_BR.bin \
  --auth <repo>/research/inputs/auth_sv5.auth \
  --sla-token-pkg <repo>/research/inputs/yunluo-unbrick/tokpkg_sub7_final.bin \
  pgpt
```

Live result 2026-12-30 (`hwcode=0x1208`): bypass, `SEND_AUTH`, DA1, Carbonara
DA2 policy/SBC patch, DA2, XML extensions, and 73-partition GPT all worked.
Logs: `research/outputs/hardware/penumbra_pgpt_owner_2026-12-30.log` and
`research/outputs/hardware/penumbra_antumbra_owner_2026-12-30.log` (detail log
also shows a `misc` 0x80000-byte partition readback).
An earlier attempt hung after DA1 `CMD:PROGRESS-REPORT init-hw`. Parsing the
timeout capture (`C:\Users\Stark\Documents\timeoutda1.pcapng`, sha256
`6a037f3780ed0e5302d3574aad0e9b62fee8f194dd063b7e6a3a04d8692264fe`; summary in
`research/outputs/hardware/timeoutda1_pcap_summary_2026-12-30.txt`) shows the
host already used the corrected order (`SET-RUNTIME-PARAMETER`,
`HOST-SUPPORTED-COMMANDS`, `NOTIFY-INIT-HW`, with `log_channel UART` and
`da_log_level DEBUG`) and waited 60.009 s after ACKing `init-hw` before USB IN
cancellation (`0xc0010000`). The earlier "wrong command order" root-cause
claim is stale: the capture postdates the order/timeout fix, and the hang is a
residual intermittent DA1-init stall. Successful `--usb-log` and UART DEBUG
runs also completed, so no single log channel/level is known to trigger it.
Use `--usb-log` for diagnosis and inspect the timestamped tail of `da.log` /
`antumbra.log` on hang. Static unbounded-poll candidates reachable from DA1
`init_hw` include UART TX wait `0x246b0c`, PWRAP status poll `0x2431e8`, the
I2C ACKERR path around `0x2381dc`, and DRAM calibration; localization is open.
Flash writes are not live-tested yet, but Carbonara patched DA2 security policy
(return 0) and SBC (return 0) and DA extensions are loaded; use a same-content
read/write/readback test before real image flashing.

Use a fresh BROM session for every run. `pgpt` enters DA mode, so it sends
`SEND_DA`/`JUMP_DA` only after the token package is accepted and SLA bit 1 is
clear. A hung DA1 may need a power cycle.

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
  `efuse` partition. No BROM SLA bypass (2026-12-27 state; superseded by the
  `yunluo-unbrick` `0xB00` package in the 2026-12-30 addendum below).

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
footprint analysis found no shrink path for that 3932-byte split package (`09`
sections 10-11).

**Update 2026-12-30:** the conclusion "no BROM SLA bypass on silicon" is
superseded by the public `yunluo-unbrick` lead, which live-verified a `0xB00`
selector-5 subtype-7 package on an MT6789/hwcode `0x1208` unit; the owner's
device then reproduced the bypass with `0xE0` final status `0000` and `0xD8`
`0xe7 -> 0xe5` (see `09` section 18, `05` result 10, and
`research/scripts/bootrom/verification/yunluo_tokenpkg_audit.py`). The 3932-byte
split package's `0x700f` result above remains valid for that separate package.
Open items now focus on stock SPFT6 cert-file live readback (prep artifact
ready) and later preloader/DA flashing work.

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

## Tribute to `yunluo-unbrick`

This research owes a special debt to the public
[`meowchik69/yunluo-unbrick`](https://github.com/meowchik69/yunluo-unbrick)
project (commit `f61bb9f`). Its live-verified `0xB00` subtype-7 trailing-token
bypass on a Redmi Pad `yunluo` (MT6789/MT8781, `hwcode=0x1208`) overturned this
repository's earlier conclusion that no hardware-viable BROM SLA bypass existed.
The project published the technique (`docs/TECHNICAL_WRITEUP.md`,
`docs/LIVE_RUN_2026-12-29.md`) and the crafted self-contained signed package material
(`assets/tokpkg_sub7_final.bin`, `assets/tokpkg_sub7_ver2.bin`) that made the
local audit and guarded owner-device test possible. Credit for the original
discovery and live proof belongs to the yunluo-unbrick author and project.

## Limits

The BootROM dump is assumed to match the unit (same `0x1208` hardware code; the `0xD6` static
prediction matched hardware). As of 2026-12-30 this is no longer an assumption for the
128 KiB `0x0..0x20000` region: the owner read it back through DA2 XML extensions
(`peek 0x0 0x20000`) and the result was byte-identical to the public dump
(`research/outputs/hardware/owner_brom_peek_2026-12-30.txt`). Emulation is evidence about ROM
code, not silicon behaviour.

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
