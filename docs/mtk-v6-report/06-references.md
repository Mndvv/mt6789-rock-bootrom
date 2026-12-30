# 06 — References, provenance and tooling

## Supplied artifacts

| File | Provided by | SHA-256 |
|---|---|---|
| `flash.pcapng` | owner (chat upload) | `93cd233467ccc9892032788fb9a16f31ce868a45f01ae17a63bc3a427e2cf59e` |
| `FLASHpre.pcapng` | owner (chat upload) | `930f2973a31dc632c507ca4d7cc76bec8ae25257606ccfcd62487dc5699c50ed` |
| `auth_sv5.auth` | owner (chat upload) | `f75f4387b279e27271cbf9c038837dd73620c75870bcf76bb56c1fc51f1f6c34` |
| `preloader_rock.bin` (production) | owner (chat upload) | `e533d127daffa41e96b38da7bb74e5a816adf5f7275bdc2834efbe82b5d27f58` |
| `preloader_rock.bin` (factory) | owner (chat upload) | `b28232a1fec01ad7f6cb24af8b85caa6dabee27276004c03b37e229e8cf78512` |
| `DA_BR.bin` | owner (chat upload) | `9fbe2e9a55ddf0d2c9f325814b174e60e5758ee59f44511da4ede1aa6e8ef3f3` |

Publicly obtained:

| File | Source | SHA-256 |
|---|---|---|
| `mt6789.bootrom.bin` (128 KiB) | https://github.com/Zenofex/SoC-BootROMs (`mediatek/mt6789.bootrom.bin`) | `fa847757f9da27baf13567f49419a321bc1ac3280f91833c5cf82c6c8f27b687` |
| owner `peek 0x0 0x20000` dump | owner device via patched penumbra DA2 XML | `fa847757f9da27baf13567f49419a321bc1ac3280f91833c5cf82c6c8f27b687` (byte-identical) |
| `mt6853.dat` (comparison) | https://github.com/CoolDUp/MTK-brom-dump/blob/main/mt6853.dat | — |

Comparison baseline: the recursive `mediatek/` folder of `Zenofex/SoC-BootROMs`
(13 older/sibling MTK BootROM dumps, MT6739..MT6895).

## External sources consulted

### MediaTek DA / SLA / V6 protocol

- bkerler/mtkclient repository — https://github.com/bkerler/mtkclient
  (checked at commit `f591dcffa90684ea6e6973c373dd06a8a0a5c640`, 2026-11-25)
  - SLA signing code — https://github.com/bkerler/mtkclient/blob/main/mtkclient/Library/Auth/sla.py
  - BROM/preloader handler (`handle_sla`, target-config bits) — https://github.com/bkerler/mtkclient/blob/main/mtkclient/Library/mtk_preloader.py
  - XML DA library (`mtkclient/xml_lib.py`)
- mtkclient authentication overview — https://deepwiki.com/bkerler/mtkclient/4.2-boot-and-initialization
- mtkclient issues:
  - https://github.com/bkerler/mtkclient/issues/86
  - https://github.com/bkerler/mtkclient/issues/96
  - https://github.com/bkerler/mtkclient/issues/364
  - https://github.com/bkerler/mtkclient/issues/467
  - https://github.com/bkerler/mtkclient/issues/526 (`auth_sv5.auth`)
- R0rt1z2, "Dissecting a Mantis" (Kamakiri) — https://blog.r0rt1z2.com/posts/dissecting-a-mantis/
- R0rt1z2, "Exploiting MediaTek's Download Agent" — https://blog.r0rt1z2.com/posts/exploiting-mediatek-datwo/
- penumbra (shomykohai) documentation:
  - HeapBait write-up — https://github.com/shomykohai/penumbra/blob/main/docs/content/Mediatek/Exploits/Heapbait.md
  - Carbonara write-up — https://github.com/shomykohai/penumbra/blob/main/docs/content/Mediatek/Exploits/Carbonara.md
  - Download Agent overview — https://github.com/shomykohai/penumbra/blob/main/docs/content/Mediatek/Common/DA/Download%20Agent.md
  - USB backend (used for the BROM CDC endpoint discovery in `brom_d6_test.py`) — https://github.com/shomykohai/penumbra/blob/main/core/src/port/backend/usb_backend.rs
- jenshinaebal-creator, MT6789/MT8781V DA1 XML-parser write-up — https://jenshinaebal-creator.github.io/write-ups/mtk-da1.html

### MediaTek secure boot / preloader source references

- LIFECorp kernel/mediatek preloader headers (`cust_sec_ctrl.h`, `sec_usbdl_enabled`) — https://github.com/LIFECorp/mediatek/blob/master/custom/itek72_cwet_kk/preloader/inc/cust_sec_ctrl.h
- unplugged-kernel `sec_boot_lib.h` — https://os.unplugged.com/werunplugged/unplugged-kernel/raw/commit/d30235b04cd3197d935dd42181b0730359fa010c/drivers/misc/mediatek/masp/asfv2/asf_inc/sec_boot_lib.h
- MediaTek `sec_boot_core.c` (Android 3.18 kernel) — https://android.googlesource.com/kernel/mediatek/+/android-mtk-3.18/drivers/misc/mediatek/masp/asfv2/core/sec_boot_core.c

### MT6789 device/FW references

- MT6789 DTS (Gigaset) — https://github.com/techyminati/android_kernel_gigaset_mt6789/blob/android-12.0/arch/arm64/boot/dts/mediatek/mt6789.dts
- MT6789 DTS (ozobot anvil kernel) — https://review.ozobot.com/plugins/gitiles/device/ozobot/anvil-kernel/+/6b94428fe0aae736e06693cda13bd284b88e93ed/arch/arm64/boot/dts/mediatek/mt6789.dts
- ozobot anvil-kernel commit — https://review.ozobot.com/plugins/gitiles/device/ozobot/anvil-kernel/+/7b3bf658671cf682685310ab22646ff9c608fdfd
- edk2-mtk MT6789 SoC package (DeepWiki) — https://deepwiki.com/linux-mediatek/edk2-mtk/3.4-mt6789-soc-package-%28helio-g99%29
- Gist (MTK notes) — https://gist.github.com/TheGammaSqueeze/c00af43c1c1294ad7c09aa287914b5c7

## Tribute to `yunluo-unbrick`

This report owes a special debt to the public
[`meowchik69/yunluo-unbrick`](https://github.com/meowchik69/yunluo-unbrick)
project (commit `f61bb9f`). Its live-verified `0xB00` selector-5 subtype-7
trailing-token BROM SLA bypass on a Redmi Pad `yunluo` (MT6789/MT8781,
`hwcode=0x1208`) superseded the earlier conclusion that no hardware-viable
bypass existed, and its published package material enabled the local audit and
guarded owner-device test (`09` section 18). Credit for the original discovery
and live proof belongs to the yunluo-unbrick author and project; this
repository only audited the mechanism locally and prepared a controlled test
for the owner's device.

## Workspace artifacts

- `brom_d6_test.py` (repository root) — hardware test for the `0xD6` gate; see `05`.
- Research archive in `research/` (index: `research/README.md`, hashes: `research/MANIFEST.sha256`):
  - `research/inputs/` — supplied captures, auth bundle, preloaders, DA container, BootROM dump
  - `research/derived/` — payloads extracted from the captures
  - `research/scripts/capture/` — capture parsers (`parse_pcap.py`, `parse_pre.py`, `pre_timeline.py`, `pre_extract.py`, `pre_frames.py`, `pre_view.py`, `pre_view2.py`, `xml_frames.py`, `parse_brom.py`)
  - `research/scripts/bootrom/` — BootROM tooling (`odis.py`, `tdis.py`, `callers.py`) and Unicorn harnesses (`brom_emu_test.py`, `brom_wr_test.py`, `brom_wr_test2.py`, `brom_e5_test.py`, `brom_e5_flow.py`, `brom_e5_flow2.py`, `brom_e5_oracle.py`, `brom_policy_test.py`, `brom_mmm_test.py`, `brom_ovr_test.py`)
  - `research/scripts/hardware/` — early D6 emulation scripts (`d6_emu_v1.py`, `d6_emu_v3.py`, originally `brom_d6_test.py`, `brom_d6_test3.py`)
  - `research/outputs/` — logs, disassembly and run notes (`emu_out2.txt`, `dispatch.txt`, `h_*.txt`, `mt6789_dis.txt`, …)
  - `research/reference/bootroms/` — comparison dumps from `Zenofex/SoC-BootROMs` (commit `9c5ef466336252a3cf72634e3b910f206e27e6d5`)

## Checks run for this report

- `sha256sum` on all supplied artifacts and the BootROM dump (values above).
- Python byte checks: `DA_BR.bin` contains DA1 at offset 188 and DA2 at offset 433,344; DA1 body/sig split; `usbdl_*` string presence/absence between production and factory preloaders.
- ROM literal-pool resolution for `0xD6` (`0xfa78 -> 0x102ddc`, `0xfa7e -> 0x102e0e`).
- `python3 -m py_compile brom_d6_test.py` — passes (file unchanged by this report).
