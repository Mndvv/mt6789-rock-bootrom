# HANDOVER NOTES — rock-lk-oss (Poco M5 / MT6789 kaiho LK → Native Linux)

> Updated 2026-12-02; initial WRAP bring-up was confirmed 2026-10-16. Kaiho runs as BL33 through early initialization without a panic or boot loop, but Linux does not boot.
>
> **Latest result (§5.20ba):** the no-stage-debug candidate reports pre-HBA `DME_PEER_GET` results `8/8/8`, with values left at `ffffffff`. Linux UFSHCI defines UIC result `8` as `PEER_COMM_FAILURE`. These reads occurred before this attempt's HBA/reset and LINKSTARTUP; they show peer communication failing at that snapshot, but do not by themselves establish whether peer reads should succeed before LINKSTARTUP. The later LINKSTARTUP still fails with UIC error and no completion. The local `HCS` and MTK probe indication are not proof that peer commands work.
>
> §5.19 documents the WRAP bring-up fixes. §5.20 documents UFS/Linux bring-up and the tested candidates. Use the newest entry at the end of this file and `kaiho/docs/PROJECT_STATUS.md` for current status. Do not repeat reset, clock, rail, or DME variants without a source-backed distinction.

---

## 1. Current Objective & Scope

**Device:** Xiaomi Poco M5 (`stone` global / `rock` Indian alias) — MediaTek MT6789 (Helio G99, Cortex-A76/A55, ARMv8-A). Repo root `rock-lk-oss` contains 3 intertwined layers:

* **Stock LK image:** `lk.img` — MediaTek Combo v2 2,789,616 B; byte-identical to `rock-fenrir/bin/stone.bin` (SHA-256 `f60f36ede8ae837b2325f34bd2bc8d4f5d4e0fd190c302a5528ae047d96dcdb3`). Parse it as a container, not as flat code. The `lk` executable payload is 730,552 B at combo offset `0x200` (`lk_lk.bin` is the exact payload), loaded at `0xffff000050F00000`. The `bl2_ext` record starts at `0xB3660` (inner GFH at `0xB3690`); its 1,004,664-B executable payload starts at `0xB3860` and is loaded at `0x62F00000`. `lk_main_dtb` is 195,699 B at `0x278400` (real FDT at `0x2785D0` after GFH padding). See §5.20ad for corrected disassembly addresses and hashes.
* **rock-fenrir injector:** Python injector over `liblk` (`rock-fenrir/injector/{cert_bypass.py,device.py,injector.py,stage.py}`) that patches `bl2_ext`+`lk` when `seccfg unlocked` (hole: `rock-fenrir/README.md:15-22`, `devices.py:66-71` — preloader skips `bl2_ext` verify). Device `stone` (`devices.py:904-985`) = 3 `PayloadStage` (`stage1 0xFFFF000050F25658→050F04A40`, `stage2 08030→0D998`, `stage3 229C8→0D9B4`) + 8 `PatchStage` (`sec_get_vfy_policy 00 00 80 52 c0 03 5f d6`, `force_green_state`+`aux`, `bypass_security_control`, `spoof_sboot/lock/custom_lock`, `dont_relock_seccfg`, `WRAP`). `WRAP = verified_copy + forged_copy` (`cert_bypass.py:18-27`), `OVERRIDE = override+orig` (`:29-34`). `stage.py:42-61` `encode_bl(src,dst)` + `base_addr - ctx.base` bounds vs 730552. Root `patch_img.py:9-41` is **anti-pattern** (raw `0xFF` pad at `0x200` with no cert) — bricks under SBC.
* **kaiho:** Open-source LK fork (`kaiho/`). Goal: **replace closed LK** and boot **headless native Linux (Ubuntu)** — GKI 5.10.257-SuiKernel first (proven boots to PID1 per `mtk_boot_failure_finding_report.md:24`, fails only Android `init exit 127`), then mainline `Image.gz`. **Headless first,** no DSI/GPU/WiFi/modem/camera. Rootfs: reuse `userdata` ext4 image `/data/linux/ubuntu.img` (MVP, no GPT repartition) → later dedicated `linux` partition. EFI/U-Boot (`CONFIG_EFI_LOADER → grubaa64.efi`) is optional payload after headless, still chainloaded.
* **SBC constraint (user-clarified):** SBC enforced by BROM→`preloader_rock.bin` (cannot bypass, never flash `preloader_rock.bin`). Only viable `lk` write is **full combo ≈2.79 MB via `liblk` + `WRAP`** (`BROM → preloader skips bl2_ext when unlocked → patched bl2_ext (mov w0,#0;ret) → any lk`). Hence plan has **(B) chainload via `boot.img v2` as default** (`fastboot flash boot`, no `lk` cert/size risk, DTB embedded via `mkbootimg --dtb` leaving `lk_main_dtb` partition untouched) and **(A) persistent LK combo WRAP as advanced** (`fastboot flash lk rock-kaiho-fenrir.bin`, re-wrap each update). Plan file: `/root/.local/share/kilo/plans/1791913897933-rock-kaiho-efi-uboot-linux-plan.md` (also approved with `MEMBASE 0x50F00000` fix, rock alias, hashes, DTB embed).

**Staged architecture:**
```
Stage 0: stock LK + fenrir WRAP (seccfg unlocked — current)
Stage A: stock LK (fenrir-patched) → headless Ubuntu via boot.img v2 (GKI + dtb-in-boot + userdata image) — no kaiho
Stage B1: kaiho RAM-only via `fastboot boot kaiho-test.img` — prove timer/GIC/EMI/UFS/DTB
Stage B2: B=chainload (kaiho/U-Boot as boot.img v2, fastboot flash boot) [DEFAULT], A=full combo WRAP (fastboot flash lk) [ADVANCED]
Stage C: stock/kaiho LK → U-Boot(CONFIG_EFI_LOADER) → grubaa64.efi → Ubuntu
```
Do not `fastboot flash lk` until Stage A boots and B1 RAM-only passes.

---

## 2. Current State & Progress

### Completed (verified on disk before handover)
* **T0.1 baselined:** Already re-dumped vs repo. Stock hashes generated: `stock/lk.img.sha256 (f60f36...)`, `stock/bl2_ext.sha256 (fe786de2..., corrected executable-payload hash; see §5.20ad)`, `stock/lk_partition.sha256 (032cb95e...)`, new `stock/lk_main_dtb.dtb` extracted correctly (FDT `d00dfeed` at `0x2785D0`, `totalsize 195699`, gap 13 to cert1 `0x2A8250`, written 192K), `stock/lk_main_dtb.sha256 (db4de9...)`, `stock/lk_main_dtb_raw.bin` + `stock/.gitignore` (`*.bin/*.img/*.dtb` ignore, `!*.sha256`). DTB quick scan: `mediatek,mt6789` at `0x41ac`, `11003000` (UART1) 1× at `0x15174`, `10007000` (TOPRGU) 2×, memory `0x40000000` at `0x1afc` with reg `40 00 00 00 00 00 00 40`.
* **T0.3 build-unblock:** `kaiho/target/mt6789-rock_kaiho/rules.mk:8-9` changed `MEMBASE 0x48200200 → 0x50f00000`, `KERNEL_BASE 0xffff000048200200 → 0xffff000050f00000`. This fixes `kaiho/build.log:325-388` failures: `arch/arm64/mmu.c:24 STATIC_ASSERT(((long)KERNEL_BASE>>MMU_KERNEL_SIZE_SHIFT)==-1)` + `arch/arm64/start.S:173/176/227` `shift count 64` (`eor ~0<<...`). Verified `kaiho/build-mt6789-rock_kaiho/config.h` now `MEMBASE 0x50f00000`, `KERNEL_BASE 0xffff000050f00000`, `KERNEL_ASPACE_BASE 0xffff000000000000`. `kaiho/build-mt6789-rock_kaiho/lk.bin` = **90,872 B** (well under `lk` partition 730,552 — no `WITH_LINKER_GC` needed yet). Also fixed `kaiho/build.sh:21` `TOOLCHAIN_URL` bracket wrapping (`[https://...](https://...)` → `https://...`) that broke toolchain re-download.
* **rock alias:** `rock-fenrir/injector/devices.py:986-` added `Device('rock', 'Xiaomi POCO M5 (Indian variant, alias of stone)', …)` cloning entire stone dict (same 3 PayloadStage + 8 PatchStage + WRAP). Syntax verified `ast.parse`, but `liblk` import fails in that env (expected, needs `pip install -r rock-fenrir/requirements.txt` + `PYTHONPATH=rock-fenrir:rock-fenrir/injector`).
* **Packaging scripts:** `scripts/build-kaiho-bootimg.sh` (PRIMARY, `mkbootimg --dtb` path, extracts DTB from `lk.img` via Python if no `--dtb`, `fastboot flash boot` flow) and `scripts/build-kaiho-fenrir.py` (ADVANCED, `liblk.LkImage(stock)→PatchStage→pad 0xFF→WRAP→rock-kaiho-fenrir.bin`, checks `stock/*.sha256`, size≤730552) created and `chmod +x`. `patch_img.py:6-11` now emits `UserWarning` pointing to proper scripts.

### Completed 2026-10-14 16:05 UTC — T2.1 + T2.2 (still RAM-only)
* **T2.1 done:** `kaiho/platform/mediatek/mt6789/rules.mk:21-23` already added `interrupts.c/timer.c/debug.c/mt_gpt.c`, `WITH_DEV_TIMER/INTERRUPT=1`; `common/rules.mk:6` gic dep for `mt6789`; `platform.c:49-84` dummies removed.
* **GIC ARM64 port (this session):**
  * `interrupts.c:8` already `arch/arm64.h` (fixed prior), frame type now correct: `platform_irq/fiq(struct arm64_iframe_short*)` matching `arch/arm64/exceptions.S:116 irq_exception regsave_short→bl platform_irq` (`AARCH64 iframe == short`). See `dev/interrupt/arm_gic/arm_gic_common.h:44-45`.
  * `mt_gic_v3.c` fully ported `#if ARCH_ARM64` branch: `MCR/MRC p15` → `MRS/MSR icc_pmr_el1 / icc_igrpen1_el1 / icc_iar1_el1 / icc_eoir1_el1 / icc_sre_el1 / mpidr_el1` via `arch/arm64.h:ARM64_READ/WRITE_SYSREG`; `mt_gic_icc_msre_write` is `dsb` no-op (non-secure EL1 cannot touch monitor mode — original `CPS #22/#19` trap, but `mt_interrupt_needed_for_secure()==0` so never called in practice). ARMv7 `#else` path preserved. `sync_write.h` → `sync_write64.h` on ARM64.
  * `platform.c:46-59` duplicate `platform_dputc/dgetc` removed (now only `debug.c` provides them).
* **T2.2 done:**
  * `platform.c:85-119` WDT harness removed. Before: `writel 0x22000014 (TOPRGU_BASE) + 0x12090001 (SWSYSRST) + while(1)` to warm-reboot and preserve `0x48081000/0x48090000/0x0011D800` logs. After: `writel 0x22000000` disable, `platform_init_interrupts()+gpt_init()+pmm_add_arena(lk_arena MEMBASE 0x50F00000/SIZE 0x01100000)+dprintf banner`. No infinite loop — LK proceeds to `arch_init()→platform_init()→target_init()→apps_init()` as normal.
  * `platform.c:1-16` gained `mt_gic.h + mt_gpt.h`; added `lk_arena pmm + platform_init_mmu_mappings()` stub (mirrors `mt6735/mt6797` but ARM64).
* **Build after T2.2:** `./build.sh mt6789-rock_kaiho debug` **passes** (14.2 toolchain). `lk.bin 90,952 B` (12.4% of `lk` partition 730,552). Symbols: `platform_irq/fiq`, `mt_irq_get/ack/unmask/set_sens/polarity`, `platform_set_periodic_timer` present. Disasm: `mrs x0, icc_iar1_el1` at `mt_irq_get`, `msr icc_eoir1_el1,x0` at `mt_irq_ack`, `mrs x1,mpidr_el1` affinity. No `MCR p15` remains.
* **T2.3a done 2026-10-14 17:18 UTC (RAM-only stub, no flash — fastboot boot gate intact):**
  * `mt_clock.{h,c}`: PERICFG helper (`0x10003000` `+0x10 PDN0` clear-bit ungate, `mt_pericfg_enable_clock(reg_off,bit)` via `DRV_ClrReg32`), `mt_clock_init()` logs `PDN0=.. PDN1=..`, `mt_msdc_clock_enable(0/1)` broad ungate of PDN0 bits 0..3 to mimic `mt6797` where MSDC lives in low PDN bits — permissive because preloader already ungated. TOPCKGEN `0x10000000` referenced but sequenced later. APXGPT gate stays in `mt_gpt.c` (`PERICFG+0x10 bit13`).
  * `mt_msdc.{h,c}`: RAM-backed BIO stub — `malloc 8192*512=4 MiB` (`msdc_stub_buf`) + `create_membdev("msdc0", buf, 4MiB)` + `partition_publish("msdc0",0)` (byte offset 0) + `bio_dump_devices()` probe. Also `dump_msdc_regs(0/1)` reads `MSDC0/1_CFG 0x11230000/11240000 +0x00 / +0x2c` and logs EMI `0x10203000+0x0` to prove io mapping alive pre-real-SDHCI. Present mask tracks probed ids; real PIO/DMA deferred to T2.3b (`mt_msdc_init` alias).
  * `mt_dtb.{h,c}`: FDT probe stub — `#include <libfdt.h>` (not `lib/fdt.h`), `is_fdt()` checks `d00dfeed` BE + `fdt_check_header()`, `platform_load_device_tree()` probes three KVAs `0xffff000040078000+0x0bc08000` (`base 0x40078000 + dtb_offset`), `0xffff000040000000+0x078000+0x0bc08000`, `0xffff000050f00000-0x20000` for `d00dfeed`; logs `no in-RAM FDT found (expected stub). boot.img v2 --dtb embeds stock/lk_main_dtb.dtb (195699 @0x2785D0)` — correctly sliced (not `0x278400` GFH). `mt_dtb_dump()` helper.
  * `platform.c`: `platform_init()` now calls `mt_clock_init() → mt_msdc_probe_and_register() → platform_load_device_tree() → mt_msdc_dump()` and logs `platform_init: done (T2.3a stub, fastboot boot only, no flash)`. `platform_early_init` unchanged (still `writel 0x22000000`, `platform_init_interrupts()+gpt_init()+pmm_add_arena`).
  * `rules.mk`: added `mt_clock.c/mt_msdc.c/mt_dtb.c` to `MODULE_SRCS` + `MODULE_DEPS lib/bio lib/bcache lib/partition external/lib/fdt` (pulls 10 fdt objects + bcache/bio). No `lib/fs/ext2` yet — stub does not mount fs; fs wiring deferred to T2.3b after real block proves.
  * `scripts/build-kaiho-bootimg.sh`: fixed DTB slice — prefers `stock/lk_main_dtb.dtb` (192K `d00dfeed 195699`) else slices `lk.img[0x2785D0:0x2785D0+195699]` (GFH `0x278400`→`+0x1D0` pad) with `assert d00dfeed`. Verified: `old 0x278400=89168958 !=d00dfeed`, `new 0x2785D0==stock`. Boot.img now `307200 B` (kernel 107392 + dtb 195699 padded to 2048 pages, `dtb at 0x1b000`).
* **Build after T2.3a:** `./build.sh mt6789-rock_kaiho debug` **passes** (14.2 `aarch64-none-elf-`). `lk.bin 107,392 B` (104.9 KiB, 14.7% of 730,552 — still 623 KiB headroom). Symbols: `platform_irq 0xffff000050f02200`, `mt_irq_get 0x08d40/mrs x0,icc_iar1_el1`, `mt_irq_ack 0x08e60/msr icc_eoir1_el1`, `mt_msdc_probe_and_register 0x025a0`, `mt_clock_init 0x02520`, `platform_load_device_tree 0x027a0`, `bio_register_device/publish_subdevice` present. No `MCR p15` in disasm. `mkbootimg` path: `kaiho-boot.img 300 KiB` with `ANDROID!` + `d00dfeed @0x1b000 totalsize 195699`.
* **Not yet started (T2.3b + T1/T3):** Real MSDC SDHCI PIO/DMA for `11230000/11240000/11270000(ufshci)` + TOPCKGEN mux/div sequencing, `PERICFG` de-broad-brushed, IRQ `0x83/0x87` + `mt_irq_unmask`, UFS `0x11270000` (`mediatek,mt8183-ufshci`), real `platform_load_device_tree()` via boot header `dtb_offset` plumb vs raw `lk_main_dtb` partition read through BIO, `lib/fs/ext2+bcache` mount for `/data/linux/ubuntu.img` via `fs_mount`/`bio subdevice` (userdata reuse, no GPT repartition), T1/T3 UX (initrd, migrate helper, CI lint). Keep RAM-only until `fastboot boot kaiho-boot.img` proves EMI/MSDC/clock on device.

---

## 3. Key Technical Findings & File References

### Inspected sources/headers (significance)
* **`kaiho/target/mt6789-rock_kaiho/rules.mk:8-12`:** `MEMBASE`, `KERNEL_BASE`, `MEMSIZE 0x01100000`, `PLATFORM=mediatek`, `SUB_PLATFORM=mt6789`, `MODULE_SRCS $(LOCAL_DIR)/init.c`. The `0x48200200` base was inconsistent with stock `0x50F00000` and caused MMU/start.S asserts — fixed.
* **`kaiho/arch/arm64/rules.mk:40-81`:** `WITH_KERNEL_VM ?=1`, `KERNEL_ASPACE_BASE 0xffff000000000000`, `KERNEL_ASPACE_SIZE 0x0001000000000000`, `KERNEL_BASE` derivation, `ARCH_COMPILEFLAGS -ffixed-x18`, `LINKER -z max-page-size=$(ARM64_PAGE_SIZE)`. `SMP_MAX_CPUS` logic (`WITH_SMP` → 8 else 1).
* **`kaiho/arch/arm64/mp.c`:** `WITH_SMP` guard around `arm64_mp_send_ipi`, `arm64_secondary_entry`, IPI handlers; for this board `WITH_SMP=0` so secondary init is no-ops. `arm64_init_boot_percpu` sets `boot_percpu`.
* **`kaiho/arch/arm64/exceptions.S:112-122`:** `irq_exception` is `regsave_short` (18 regs + elr/spsr) → `bl platform_irq` → `cbz x0 → thread_preempt`. So correct frame is `arm64_iframe_short` (confirmed via `arm_gic_common.h:44-46`).
* **`kaiho/platform/mediatek/mt6789/rules.mk:21-33`:** Was only `platform.c+uart.c` with `WITH_DEV_TIMER/INTERRUPT=0`; now T2.1 → `+interrupts/timer/debug/mt_gpt.c WITH_DEV_TIMER/INTERRUPT=1`, T2.3a → `+mt_clock/mt_msdc/mt_dtb.c` plus `MODULE_DEPS lib/bio lib/bcache lib/partition external/lib/fdt` (10 fdt objects). `WITH_LIB_HEAP/LINKER_GC=1`, `WITH_SMP=0 SMP_MAX_CPUS=1`, `DEBUG=1`, includes `platform/mediatek/common/rules.mk`.
* **`kaiho/platform/mediatek/common/rules.mk:6`:** `gic` only for `mt6797` — root cause of GIC not linking for `mt6789`; fixed.
* **`kaiho/platform/mediatek/common/gic/rules.mk` + `mt_gic_v3.c`:** Was **ARMv7 code** (`MCR p15,0,c4/c12` + `CPS #22/#19` trap). Now dual: `#if ARCH_ARM64` → `ARM64_READ/WRITE_SYSREG(icc_*_el1, mpidr_el1)` + `dsb`, `#else` → legacy ARMv7. Contains `mt_gic_dist_init` (ARE, ROUTE affinity via `mpidr_el1`, IGRPMODR, PRI 0xA0A0A0A0), `mt_gic_cpu_init`, `platform_init_interrupts`, `mt_irq_get/unmask/mask/ack`.
* **`kaiho/platform/mediatek/mt6789/{platform.c,uart.c,timer.c,mt_gpt.c,interrupts.c,debug.c,mt_clock.c,mt_msdc.c,mt_dtb.c}`:** `platform.c` has `lk_arena pmm`, `platform_init_mmu_mappings()` stub, third io map `0x19000000→GIC`, no WDT spin, `platform_dputc/dgetc` deduped to `debug.c`; `platform_early_init` adds `writel 0x22000000`+`platform_init_interrupts/gpt_init/pmm_add_arena`; `platform_init` now T2.3a `mt_clock_init/mt_msdc_probe_and_register/platform_load_device_tree/mt_msdc_dump`. `mt_clock.c:17-60` `PERICFG+0x10 PDN0` clear-bit ungate + `mt_msdc_clock_enable` broad PDN0 bits 0..3. `mt_msdc.c:60-88` `malloc 4MiB + create_membdev msdc0 + partition_publish msdc0,0 + bio_open + dump_msdc_regs(1123/1124) + EMI 0x10203000 probe`. `mt_dtb.c:31-106` `libfdt.h` + `is_fdt d00dfeed BE + fdt_check_header` + probe KVAs `0xffff000040078000+0x0bc08000/…/0xffff000050f00000-0x20000`. `uart.c:96-109` no-reinit hack kept. `timer.c:51-85` `GPT5` one-shot, `TICK_RATE 32768`, `lk_scheduler→timer_irq→mt_irq_ack`. `mt_gpt.c:45-50` `AP_PERI_GLOBALCON_PDN0 (PERICFG+0x10) bit13`, `GPT4 free-run`. `interrupts.c:8/45/55` now `arch/arm64.h` + `arm64_iframe_short`. `debug.c:15-56` `_dputc/dgetc/platform_halt/platform_dputc/dgetc`. Headers `mt_clock.h/mt_msdc.h/mt_dtb.h` in `include/platform/`.
* **`kaiho/platform/mediatek/mt6789/include/platform/{mt_reg_base.h,mt_gpt.h,mt_irq.h,mt_typedefs.h,sync_write64.h}`:** `mt_reg_base.h` defines all MMIO bases: `TOPRGU 0x10007000`, `APXGPT 0x10008000`, `PERICFG 0x10003000`, `EMI 0x10203000`, `GIC_DIST 0x19000000` (`GIC_REDIS 0x19200000`), `MCUCFG 0x10220000`, `AP_UART0-3 0x11002000-5000`, `MSDC0-3 0x11230000-6000`, etc. `mt_gpt.h:14-26` `GPT_IRQEN/STA/ACK`, `GPT4/5_CON/CLK/DAT/COMPARE`, `GPT_CLEAR 2`, `GPT_ENABLE 1`. `mt_irq.h:45` `MT_GPT_IRQ_ID 201`, `GIC_PPI_OFFSET 27`, `INT_POL_CTL0 (MCUCFG+0x620)`. `sync_write64.h:7` `0xffff000000000000ULL` OR + `dsb sy` (used by `mt_gic_v3.c` on ARM64).
* **`rock-fenrir/payload/{common/debug.{h,c},stage1/stage1.c,stage2/stage2.c,stage3/stage3.c}`:** Payload API seen in tabs (not dumped but inferred via `devices.py` pivots). Stage2 registers `oem r0rt1z2` via `fastboot_register`, etc.
* **`finding.md` + `analysis_handoff.md`:** `finding.md:29,71-86` documents Combo v2 layout, GFH `58881688/58891689`, `lk_main_dtb` 195699, `sec_cfg/mi_*` RPMB flow, `mt6789` paths; `analysis_handoff.md` adds cross-device context (now partly stale after rock alias added).
* **`stock/*`, `device-tree/{afterlife-bka2,lineage-23.2}`:** Stock hashes already done; device-tree blobs are Lineage/Afterlife vendor DTs, not kernel DT — for reference only.
* **External MT6789 references:** [picasso09/device_xiaomi_rock (`lineage-23.2`)](https://github.com/picasso09/device_xiaomi_rock/tree/lineage-23.2) has Poco M5/Redmi 11 Prime board configuration; [MiCode/Xiaomi_Kernel_OpenSource (`rock-u-oss`)](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/tree/rock-u-oss) has Xiaomi's MT6789 kernel UFS driver and DTS; [mnnoee/u-boot-mtk-g99 (`mt6789-stable`)](https://github.com/mnnoee/u-boot-mtk-g99/tree/mt6789-stable) is the same-SoC BL33/UFS reference. Findings and limitations are in §5.20ab.
* **`patch_vendor_boot.py`, `patch_img.py`, `offset.py`:** Utility scripts; `patch_vendor_boot.py` is VNDRBOOT helper, not LK path; `offset.py` reads `addr - membase` mapping for debug.

### Register / assembly / hardware quirks
* **ARM64 vs ARMv7 GIC:** `mt_gic_v3.c` was `MCR/MRC p15` + `CPS #22/#19` (ARMv7). Now ported: `#if ARCH_ARM64` uses `ARM64_READ/WRITE_SYSREG(icc_*_el1, mpidr_el1)` — verified `mrs x0, icc_iar1_el1 / msr icc_eoir1_el1,x0 / mrs x1,mpidr_el1` in `lk.elf` disasm. Monitor-mode `CPS` trap removed (non-secure LK cannot trap to EL3). Decision `mt_gic_v3.c` port vs generic `dev/interrupt/arm_gic` resolved: port wins (dist/redis cfg is vendor-specific; generic gic_v3 needs DT + `GICBASE/MAX_INT` not available). Generic `arm_gicv3` kept unused.
* **GFH padding:** `lk.img` partitions are not contiguous FDT — FDT `d00dfeed` is at `0x2785D0` (not `0x278400` header), total 195699, gap 13 to cert1 `0x2A8250`. DTB must be sliced `0x2785D0+[0,195699)` not raw `0x278400`.
* **UART quirk:** `uart.c:96` intentionally skips `DRV_SetReg32(FCR)`, `LCR`, `uart_setbrg` to avoid FIFO loss — keep until clock tree validated.
* **WDT harness:** Was `platform.c:108-114` `writel 0x22000014 + 0x12090001 + while(1)` to warm-reboot and let preloader dump `0x48081000/0x48090000/0x0011D800` logs. **Removed 2026-10-14**: now `writel 0x22000000` disables WDT, LK proceeds normally. To re-enable dump-harness, gate with `#ifdef DEBUG_WDT_HARNESS`.
* **Interrupt signature:** Was `struct arm64_iframe` warning. Fixed to `struct arm64_iframe_short` matching `exceptions.S regsave_short` and `arm_gic_common.h:45 #define iframe arm64_iframe_short`. `arm64_iframe_long` is for sync/fault (`regsave_long`).

### Build flags / macros observed
* `WITH_SMP=0`, `SMP_MAX_CPUS=1` (`mt6789/rules.mk:8`), `ARM_CPU=cortex-a53`, `CPU=generic`, `WITH_KERNEL_VM=1`, `WITH_LINKER_GC=1`, `WITH_LIB_HEAP=1` (`miniheap`), `DEBUG=1` (becomes `DEBUG=2` via `TOOLCHAIN_PREFIX` path), `KERNEL_ASPACE_*`, `MEMSIZE 0x01100000` (17 MB). Post-T2.2 `lk.bin 90,952`; post-T2.3a `107,392 B` (14.7% of 730,552). `TOOLCHAIN_PREFIX=aarch64-none-elf-` (`arch/arm64/toolchain.mk`), `CROSS_COMPILE` set in `build.sh`. `MODULE_SRCS`/`MODULE_DEPS`/`GLOBAL_INCLUDES`/`GLOBAL_DEFINES` pattern per LK engine.

---

## 4. Immediate Next Steps & Blockers

> **NOTE (2026-10-15):** §4 below is the pre-chainload plan. The active work is now the chainload bring-up in **§5**, which is BLOCKED with no device signal. Read §5 first.

### Exact next step (2026-10-14 17:18 UTC — T2.1+T2.2+T2.3a landed)
Build green T2.3a. Next is T2.3b (real block) then T1/T3 UX:

```bash
cd kaiho && ./build.sh mt6789-rock_kaiho debug   # passes, lk.bin 107,392 B (14.7%)
# verify: frame = arm64_iframe_short, GIC sysregs = icc_iar1/eoir1/mpidr_el1, no MCR p15
../scripts/build-kaiho-bootimg.sh                # produces kaiho-boot.img 307200 B, dtb @0x1b000 d00dfeed 195699
# RAM-only gate (no flash): fastboot boot kaiho-boot.img ; watch UART HELLO WORLD + pericfg PDN0/1 + msdc regs + EMI + dtb probe
```

Then iterate:
1. ~~`mt_gic_v3.c` ARM64 port~~ done (`#if ARCH_ARM64` MRS/MSR, `CPS` trap removed).
2. ~~Verify `lk.bin ≤730,552` and `platform_irq` sig~~ done: T2.2 90,952 → T2.3a 107,392 B, `arm64_iframe_short` (NOT long).
3. ~~T2.2 WDT removal~~ done (`writel 0x22000000`, no `while(1)`).
4. ~~T2.3a PERICFG+MSDC/DTB stub~~ done: `mt_clock.c` PDN ungate, `mt_msdc.c` 4MiB msdc0 BIO stub + partition/EMI dump, `mt_dtb.c` libfdt probe, `platform.c:platform_init` wiring, `rules.mk` +fdt/bio/bcache/partition, `build-kaiho-bootimg.sh` 0x2785D0 slice fix.
5. Next **T2.3b**: real MSDC SDHCI (`11230000 eMMC` + `11240000 SD`) PIO/DMA + TOPCKGEN mux/div + `mt_irq_unmask(0x83/0x87)`, UFS `11270000` (`mt8183-ufshci`), plumb `platform_load_device_tree()` from boot header `dtb_offset` (vs raw `lk_main_dtb` partition via BIO), `lib/fs/ext2+bcache` mount `/data/linux/ubuntu.img` via `fs_mount` on `userdata` subdevice (no GPT repartition). Keep `fastboot boot` gate before any `flash`.

### Known blockers / architectural considerations
* **SBC & lk size:** Any `fastboot flash lk` must be full combo WRAP (≈2.79 MB) via `scripts/build-kaiho-fenrir.py`; raw `kaiho.bin` (T2.3a 107,392 — 14.7%, +16.4 KiB vs T2.2) will grow with real MSDC/UFS/TOPCKGEN + ext2/bcache and needs `≤730,552` or `DEBUG=0/WITH_LINKER_GC` trimming. `patch_img.py` is deprecated — CI should reject raw `lk` writes.
* **DTB embedding:** `boot.img v2` embeds DTB (`mkbootimg --dtb stock/lk_main_dtb.dtb` or `--dtb` slice). `scripts/build-kaiho-bootimg.sh` now correctly slices `lk.img[0x2785D0:195699]` (`0x278400` is GFH, `d00dfeed` at `+0x1D0`); verified `old 0x278400=89168958` vs `new/stock d00dfeed`. Boot.img `0x1b000` DTB totalsize 195699 verified. `lk_main_dtb` partition stays untouched (avoids cert2). `dtc` still not installed — Python slice suffices; LK stub `mt_dtb.c` probes KVAs `0xffff000040078000+0x0bc08000` (T2.3b will plumb actual `boot header dtb_offset`).
* **GIC portability:** Resolved 2026-10-14: `mt_gic_v3.c` ported `#if ARCH_ARM64` MRS/MSR; no stub/generic switch needed. Verify `GIC_DIST 0x19000000 / REDIS 0x19200000` match `mt_reg_base.h` at runtime; `mt_irq_get_affinity` now from `mpidr_el1`.
* **SMP vs timer:** `WITH_SMP=0` means `arch/arm64/mp.c` is mostly no-op, `platform.c` has `mp_reschedule` stubs; `timer.c` `lk_scheduler` is safe with single CPU but `MT_GPT_IRQ_ID 201` routing assumes correct `GIC_DIST_ROUTE` affinity.
* **Toolchain quirk:** `kaiho/build.sh:21` URL was bracket-wrapped, now fixed; `make mt6789-rock_kaiho DEBUG=2` from repo root does not set `TOOLCHAIN_PREFIX` — must use `build.sh` or export `TOOLCHAIN_PREFIX=aarch64-none-elf-` + `PATH` to `arm-gnu-toolchain-14.2.rel1/.../bin`.
* **Open decisions:** Deployment `(B) chainload default` vs `(A) WRAP advanced` already resolved (B default per `HANDOVER` plan). Remaining: whether to bundle `stock/bl2_ext.sha256` reference vs strictly require user `mtkclient r` dump — plan says bundle hash.

**Files to open next session (in order):** `kaiho/platform/mediatek/mt6789/platform.c` (`platform_init` now T2.3a `mt_clock/mt_msdc/mt_dtb`), `kaiho/platform/mediatek/mt6789/mt_clock.c`/`mt_msdc.c`/`mt_dtb.c` + `include/platform/mt_{clock,msdc,dtb}.h`, `kaiho/platform/mediatek/mt6789/rules.mk` (verify `MODULE_DEPS lib/bio lib/bcache lib/partition external/lib/fdt`), `kaiho/platform/mediatek/common/gic/mt_gic_v3.c` (ARM64 `icc_iar1/eoir1/mpidr`), `include/platform/mt_reg_base.h` (`MSDC0 11230000 + PERICFG 10003000 + EMI 10203000`), `scripts/build-kaiho-bootimg.sh` (0x2785D0 fix), `kaiho-boot.img` (307200 B). After T2.3a RAM-only probe on device, replace `mt_msdc.c` stub with real SDHCI (TOPCKGEN mux/div + `mt_irq_unmask 0x83/0x87`) and plumb boot-header DTB.

**Do not flash:** `preloader_rock.bin`, `lk.img`, `lk_lk.bin` are backups — `fastboot boot` before `flash`, BROM `mtkclient` ready, never `fastboot flash lk` with raw `kaiho.bin`.

---

## 5. Chainload Investigation 2026-10-15 (CRITICAL — read first)

### 5.1 Context: strict A16 GKI 2.0 blocks the old packaging
The Poco M5 on strict Android 16 refuses a boot image that is not linked to `vendor_boot`. Stock layout (`expdb6`): `boot_a` = `ANDROID!` header_version **4** (`ks=16249618 hsz=1584`), DTB lives in `vendor_boot` (`VNDRBOOT`), AVB `vbmeta` links boot+vendor_boot. So the old `scripts/build-kaiho-bootimg.sh` (`mkbootimg --base 0x40078000 --header_version 2 --pagesize 2048 --dtb_offset 0x0bc08000`) is **wrong** and is rejected. SuiKernel works because AnyKernel3 `dump_boot`/`write_boot` reuses the stock `boot` header/ramdisk/avb footer and swaps only the kernel blob via device-side `magiskboot`.

### 5.2 New packaging: `scripts/build-kaiho-ak3.sh` (the working path)
- Seeds an AnyKernel3 zip from `5.10.257-SuiKernel-Stable-KSUN.zip` (`tools/ak3-core.sh`, `magiskboot`, `busybox`, `META-INF/update-binary`).
- Writes `anykernel.sh` with `BLOCK=boot; IS_SLOT_DEVICE=auto; dump_boot; write_boot` and **no kernel-version check** (kaiho is LK, not Linux 5.10).
- Ships **ONLY `Image.gz`** (gzip of `lk.bin`). `ak3-core.sh:264` takes the first of `zImage … Image … Image.gz …` present, and `:869/:881` do `mv -f Image*` (glob) — shipping both `Image` and `Image.gz` is ambiguous. SuiKernel ships raw `Image`; we ship `Image.gz` so magiskboot need not recompress.
- Also builds `kaiho-boot-preview.img` (host python v4 repack: stock `boot` 4096 header with `kernel_size`@0x08 patched + gzip(lk.bin) padded + remainder, padded to 64 MiB) for the `fastboot flash boot --slot=all` route.
- Flash: `adb sideload kaiho-ak3.zip` (recovery) or `fastboot flash boot kaiho-boot-preview.img --slot=all`. Revert: `fastboot flash boot boot.img --slot=all`.

### 5.3 Stock LK disassembly — the actual chainload contract (from `rock-fenrir/bin/stone.bin`)
`stone.bin` == `lk.img` (sha `f60f36ed…`, 2,789,616 B); LK partition at file `0x200`, base `0xffff000050f00000`. Disassembled with `aarch64-none-elf-objdump -D -b binary -m aarch64 --adjust-vma=0xffff000050f00000` on the sliced `lk` partition. Findings:
- **`boot_linux_fdt` = `0x50f0c720`.** After `bl decompress_kernel` (`0x50f0cbe0`): decompress **dst = `0x40000000`** (`0x50f0cb6c mov x8,#0x40000000` + `movk x8,#0xffff,lsl#48` → `str x8,[sp,#24]`), `dstmax = 0x7c80000`, output via `bl 0x50f0b890`. Confirms `mb_kernel start 0x40000000 sz 0x7c80000` in the log.
- **No Linux `Image` header is parsed for the plain path.** `image_size` (`[kernel+0x10]`) is read only in the appended-DTB branch (`0x50f0c830`, gated on `cmp w8,#0xd7b7ab1e`); `text_offset` (`+0x08`) is **never** read. So the `ARM\x64` header is irrelevant to LK's plain handoff.
- **No `br` to the kernel.** LK hands off via ATF: trampoline `0x50f15cb4` clears `sctlr_el1` bit19 (`0x50f15d40`), writes `tcr_el1` (`0x50f15d4c`), then `blr x25`; the tail `0x50f0d580-0x50f0d5a4` does `x0=0x50f0d5a0` (continuation PC), `x1=0xc2000115` (**MTK_SIP_KERNEL_BOOT_AARCH64**), `x2=x20`, `x3=x21`, `x4=1`, then `smc #0`. ATF sets up the EL/entry from the boot params.
- **No boot-path cache flush.** Only one `dc civac` loop exists (`0x50f0384c`) and it is not called from `0x50f0c7xx-0x50f0dxxx`.
- `boot_linux_from_storage` = `0x50f0d5ac` (only caller `0x50f0da18`); `boot_linux_fdt` called at `0x50f0d75c`.
- `io_task_start` = `0x50f0bd14` (`app/mt_boot/io_task.c`, fmt `0x50f80390`) is a **separate async task** loading SCP/SSPM/MCUPM. The `get_suffix: read_partition_info failed, ret 0xfffffffb` line in every expdb comes from **it**, not `boot_linux_fdt`. `get_suffix` = `0x50f16370`; on read failure it returns the default suffix string, does **not** abort.

### 5.4 Persistent log evidence (all dumps identical at the handoff)
`expdb4/5/6/expdbhh` all end LK logging at:
```
boot_linux_fdt:304: kernel_sz=0x0000b7xx   <- OUR Image.gz (e.g. 0xb878 = 47224)
boot_linux_fdt:501: decompress kernel image...
[PROFILE] ::: decompress_kernel takes 0-1 ms
io_task_start:171: io_task_start fdt=0x0xffff000047c80000, mode=0
read_write_partition_info:158: [LK_AB] read boot_control fail
get_suffix:200: [LK_AB] read_partition_info failed, ret: 0xfffffffb
<no further LK log>
```
`kernel_sz` tracks our payload exactly across runs (`bae0`→47840, `b7e5`→47077, `b878`→47224), so LK **does** load and decompress our image. **`jump to linux kernel` / `booting linux @` never appear in ANY dump, including working SuiKernel-era boots** — that string is UART-only and never lands in the persisted ram_console, so its absence is **not** evidence of a hang. **The expdb cannot distinguish "LK hung" from "LK jumped to us".**

### 5.5 Why breadcrumbs failed
`0x48081000` (ram_console) and `0x0011D800` (SRAM) are re-initialised by preloader/BL31 on **every** boot; `expdb6`'s `0x48081000` holds fresh-boot content (`RUNTIME_LOG`, `BL31: v2.4(release)…`). So any breadcrumb kaiho writes is **wiped by the reboot before the dump**. The SRAM/DRAM breadcrumb channel is unusable for post-reboot forensics.

### 5.6 Framebuffer marker (KAIHO_FB_MARKER, current test)
Because persistence fails, the marker must be **visible before the crash**.
- **Band 1 (magenta `0xFFFF00FF_FFFF00FF`)** — `arch/arm64/start.S` `fb_band1` macro, runs right after `bc_mark`, **before `setup_cpu`** (D-cache off → raw physical stores hit DRAM for live scanout), fills 2 MiB each into **three** candidate scanout buffers: `0xfe06c000` (main fb), `0x13e5e7000` (`system_lk2_dec-logo`), `0x13d7e8000` (raw logo). `dsb sy` after each.
- **Band 2 (cyan `0xFF00FFFF`)** — `platform.c:platform_early_init`, `fb_fill(FB_BAND2_OFF=0x200000, …)`.
- **Band 3 (green `0xFF00FF00`)** — `platform.c:platform_init` end, `fb_fill(FB_BAND3_OFF=0x400000, …)`, then hold ~3 s (GPT4 39e6 ticks) and `TOPRGU SWSYSRST` warm reset.
- `platform.c` maps `0xfe000000` (32 MiB, DEVICE) and `0x13e000000` (32 MiB, DEVICE) in `mmu_initial_mappings`; `fb_fill()` paints **both** surfaces because `expdb6` shows the visible splash is a **decoded logo in `system_lk2_dec-logo` (`0x13e5e7000`)** while the main fb `0xfe06c000` is **black** (`fb dump: 0xff000000 ×4`). So Band 1 originally targeting only `0xfe06c000` was a **false negative** — that is why "no band" was inconclusive.
- Gated by `KAIHO_FB_MARKER` (`target/mt6789-rock_kaiho/rules.mk`, default 1, only in chainload persona).

### 5.7 Timeline of failed chainload attempts (all inconclusive)
| # | Build | Result | Reason inconclusive |
|---|---|---|---|
| 1 | linked `0x50f00000` | logo glitch → power-off | wrong link base (LK loads kernel at `0x40000000`) |
| 2 | linked `0x40080000` | same | base was `0x40000000`, not `+0x8000` |
| 3 | linked `0x40000000` | same | SRAM store bug `0x11d80000` (unmapped MMIO) aborted entry |
| 4 | fixed SRAM addr, image_size, Image.gz-only | same | breadcrumbs wiped by reboot |
| 5 | + KAIHO_FB_MARKER band1 @`0xfe06c000` | no band | main fb is black; splash is dec-logo |
| 6 | band1 hedged to 3 buffers | (pending) | — |

### 5.8 Next decision (do NOT keep blind-flashing)
1. **Timing signal (zero extra work, use the pending flash):** our payload triggers `TOPRGU SWSYSRST` ~3 s after splash; a LK hang would watchdog-reset at ~15-30 s. Splash→reboot ≈3 s ⇒ our code ran; ≈20 s ⇒ LK hung before us.
2. **UART wire (the real unblock):** USB-UART 115200 8N1 on the test pads turns every open question into a one-line answer. Without it we are guessing indefinitely.
3. **WRAP / `fastboot flash lk`** (`scripts/build-kaiho-fenrir.py`, signed ≈2.79 MB combo): runs our LK as the actual BL33, so its own display init/UART work and the "did ATF jump to us" question disappears. Architecturally correct; chainload may simply be incompatible with MTK ATF's kernel-boot path.
4. **Control image:** run the SuiKernel `Image` through `build-kaiho-ak3.sh` to confirm the AK3 v4 repack path (expected to boot — SuiKernel already does).

**Recommendation: do (1) with the pending flash; if still ambiguous, stop chainload iterations and go to (2) or (3).**

### 5.9 Files changed for the chainload work (2026-10-15)
- `kaiho/target/mt6789-rock_kaiho/rules.mk`: `KAIHO_BOOT_CHAINLOAD` persona (`=1` → `MEMBASE 0x40000000`, `KERNEL_BASE 0xffff000040000000`, `MEMBASE_ARENA 0x47000000`; `=0` → original `0x50f00000`), `KAIHO_FB_MARKER`.
- `kaiho/arch/arm64/start.S`: 64-byte `ARM\x64` `image_header` (`image_size 0x200000`), `bc_mark` macro (DRAM→pstore→SRAM order), `fb_band1` macro, `arm64_boot_args` promoted `LOCAL_DATA`→`DATA`.
- `kaiho/platform/mediatek/mt6789/platform.c`: chainload mmu mappings (ram `0x40000000/0x10000000`, fb/declogo DEVICE), `pmm_add_arena` + msdc stub malloc gated off in chainload, `fb_fill`/bands, `bc_summary`, `TOPRGU SWSYSRST`.
- `kaiho/platform/mediatek/mt6789/breadcrumb.{h,c}` (new), `mt_dtb.c` (x0 DTB `phys_to_kva` validate), `mt_clock.c`/`mt_msdc.c` (T2.3a).
- `scripts/build-kaiho-ak3.sh` (new, working packaging), `scripts/build-kaiho-bootimg.sh` (superseded for strict A16 — keep for reference only).
- Build: `lk.bin 111,488 B`; `kaiho-ak3.zip` (`Image.gz` 47,290 B); `kaiho-boot-preview.img` 64 MiB.

### 5.10 Debug artifacts on disk (gitignored, do not commit)
`expdb4`, `expdb5`, `expdb6`, `expdb7` (`/mnt/g/expdb7`), `expdbhh`, `expdb.log`, `hhh.txt` (raw + `strings` dumps), `kaiho-ak3.zip`, `kaiho-boot-preview.img`, `boot.img`, `vendor_boot.img`, `5.10.257-SuiKernel-Stable-KSUN.zip`. Pull fresh with `mtkclient r expdb expdbN` and `strings -n 8 expdbN > hhh.txt`. Partition layout: `MT6789_Android_scatter.xml` (also `/mnt/g/`).

### 5.11 WRAP / `fastboot flash lk` path (2026-10-15) — ACTIVE
Chainload is abandoned (§5.7). The WRAP path runs kaiho as the real BL33 so the "did ATF jump to us" question disappears.

**Mechanism (fenrir / cert_bypass):** `BROM → preloader (stock, fused) → bl2_ext (verified, skipped when seccfg unlocked) → LK`. We patch `bl2_ext`'s `sec_get_vfy_policy` to `mov w0,#0; ret` so bl2_ext no longer enforces policy on LK, and re-sign the modified partitions' cert2 with `CertBypass.WRAP` (`verified_copy + forged_copy`, lkpatcher trick). `stone`/`rock` are supported fenrir devices.

**Build steps (reproducible):**
```bash
# 1. kaiho WRAP persona (raw LK at 0x50f00000, no Image header, no FB marker)
cd kaiho && rm -rf build-mt6789-rock_kaiho
export PATH="$(pwd)/arm-gnu-toolchain-14.2.rel1-x86_64-aarch64-none-elf/bin:$PATH"
export CROSS_COMPILE=aarch64-none-elf- TOOLCHAIN_PREFIX=aarch64-none-elf-
make mt6789-rock_kaiho KAIHO_BOOT_CHAINLOAD=0 DEBUG=1 -j$(nproc)   # lk.bin 111488, _start=0xffff000050f00000
# 2. liblk (pip metadata is broken; install the package dir directly)
git clone --depth 1 https://github.com/R0rt1z2/liblk /tmp/liblk
cp -r /tmp/liblk/liblk /usr/local/lib/python3.10/dist-packages/   # pyasn1>=0.4 present
# 3. build WRAP combo
cd .. && python3 scripts/build-kaiho-fenrir.py --stock lk.img \
  --kaiho kaiho/build-mt6789-rock_kaiho/lk.bin -o rock-kaiho-fenrir.bin
```
`scripts/build-kaiho-fenrir.py` was fixed to insert `rock-fenrir/injector` at `sys.path[0]` and use top-level imports (`from devices import DEVICES`, `from cert_bypass import ...`) — fenrir's modules are not a normal package (`device.py` does `from injector import BootloaderInjector`, which only resolves when the injector dir is `sys.path[0]`, as when `inject.py` is run directly).

**Verified output `rock-kaiho-fenrir.bin` (sha256 `f85b59d7…`, 2,792,544 B ≤ lk_a `0x400000`):**
- `lk` = kaiho `lk.bin` (111488) + `0xFF` pad to 730552. ✓
- `bl2_ext` `sec_get_vfy_policy` patch `00 00 80 52 c0 03 5f d6` = **3 hits** (THE SBC bypass). `spoof_lock_state` 1 hit. ✓
- `force_green_state` / `dont_relock_seccfg` landed in the lk partition (discarded when lk was replaced) — not required for kaiho. ✓
- cert2 re-signed (WRAP) for `lk`/`bl2_ext`/`aee` (`matches_cert2()` now `None` = bypassed state); `lk_main_dtb` untouched (`matches_cert2()` True). ✓
- Note: `build-kaiho-fenrir.py` applies only `PatchStage` (no payload stages); per fenrir README the payload is optional and `sec_get_vfy_policy` is the actual exploit.

**Flash + recovery (ADVANCED path — SBC-gated, requires unlocked seccfg):**
```bash
# BACK UP FIRST (mtkclient, BROM) — never skip:
mtkclient r lk_a stock/lk_a_dump.img ; mtkclient r lk_b stock/lk_b_dump.img
# active slot:
fastboot getvar current-slot        # e.g. a -> flash lk_a
fastboot flash lk_a rock-kaiho-fenrir.bin
fastboot reboot
# REVERT if it does not boot: our stock lk.img IS the revert image
fastboot flash lk_a lk.img ; fastboot reboot
# if fastboot is dead: mtkclient w lk_a stock/lk_a_dump.img  (BROM; never touch preloader)
```
**Observability:** kaiho does not init the display, so with a working WRAP the **POCO splash never appears** (stock LK never runs) — "no splash" is the positive signal; POCO splash ⇒ WRAP failed and stock LK ran. kaiho's own output is UART-only, so a UART wire (115200 8N1) is still the definitive check. The `KAIHO_FB_MARKER` bands are chainload-only (gated off in the WRAP persona) because they assume a pre-initialised fb.

**Do NOT flash `preloader_rock.bin`.** `rock-kaiho-fenrir.bin` is `lk` only.

### 5.12 WRAP flash result (2026-10-15) — kaiho runs, dies early
Flashed `rock-kaiho-fenrir.bin` (sha256 `f85b59d7…`) to `lk_a`. Device behavior: POCO splash → **black screen ~10 s → reboot loop**.

`expdb8`/`hhh.txt` analysis of the latest boot (`PL_BOOT_TIME: 6772`):
- `[TZ_INIT] Jump to BL2_EXT: 0x62F00000` — our patched bl2_ext runs.
- Preloader verified bl2_ext `[SEC] img auth ok` (WRAP cert2 forgery works).
- In the bl2_ext stage all loads show **`img_auth_required = 0`** (SBC bypass active; chainload showed `= 1`).
- `starting app bl2_ext_boot` → `Load 'lk_a' partition to 0xffff000050f00000 (730552 bytes)` — **our kaiho lk is loaded at the right address**.
- BL31/BL32/sspm/mcupm/GZ all load and start; the log ends during GZ app init.
- No `KAIHOMRK` anywhere in expdb8 (SRAM/DRAM breadcrumbs still wiped by the reboot, as before).

Interpretation: the WRAP path is architecturally correct and gets us far past chainload (which never even loaded our kernel). kaiho runs as BL33 but dies **before `platform_early_init` disables the WDT** (a hang there ⇒ WDT ~10 s ⇒ reboot loop). The splash→black transition means the display is still being driven (black, not the frozen logo), so an FB band written by kaiho should be visible.

**Note on lk image format:** stock `lk` partition data and kaiho `lk.bin` both start with raw ARM64 code at offset 0 (stock first insn `bl 0x50f15a44`; kaiho `mrs x26, currentel`). There is **no GFH/mkimg header to prepend** — `mkimg hdr detected (730552)` refers to the partition-level combo header, not the loaded payload. So the entry is reached; the bug is inside kaiho's early init.

**Diagnostic build now on disk:** FB bands enabled for the WRAP persona (`KAIHO_FB_MARKER ?= 1` for both personas):
- `start.S` `arm64_reset` paints **Band 1 magenta** into `0xfe06c000`, `0x13e5e7000`, `0x13d7e8000` (pre-MMU, both personas).
- `platform.c` maps `0xfe000000` + `0x13e000000` DEVICE in the WRAP mmu branch; **Band 2 cyan** in `platform_early_init`, **Band 3 green** at end of `platform_init` (band3 moved out of the `KAIHO_BOOT_CHAINLOAD` gate).
- `rock-kaiho-fenrir.bin` rebuilt (sha256 `20031edf…`, lk.bin 115664 B).

**How to read the bands after flashing:**
- **Magenta appears** ⇒ kaiho's entry ran; fault is between `arm64_reset` and `platform_early_init` (EL drop / MMU setup / `arch_init`).
- **Magenta + cyan** ⇒ reached C with MMU on; fault is in `platform_early_init` (GIC/GPT/WDT/UART).
- **Magenta + cyan + green** ⇒ T2.3a ran end-to-end; the bootloop is later (kernel_init/heap).
- **No band (splash then black)** ⇒ kaiho entry never runs (ATF/EL handoff), or the display is no longer scanning our buffers.

**Open concerns to check if bands don't appear:** (a) ATF may enter BL33 at an EL/state kaiho's `arm64_reset` doesn't expect (stock LK's first insn is a `bl` to `0x50f15a44`, not a plain `mrs currentel`); (b) the PMM arena base `0x50f00000` overlaps kaiho's own image (`_end ≈ 0x50F1C3D0`) — first `malloc` would corrupt code (pre-existing T0.3 config, revisit); (c) display may be torn down before BL33.

### 5.13 expdb9 result + staged FB bands (2026-10-15) — kaiho entry confirmed
Flashed `rock-kaiho-fenrir.bin` (sha256 `20031edf…`) to `lk_a` **only**. Result: **magenta band appears at the top of the screen**, then bootloop. No cyan/green.

- Magenta = `arm64_reset` entry executed (the `fb_band1` pre-MMU stores reached the live scanout buffer `0xfe06c000`). This is the first positive signal in the whole effort.
- No `KAIHOMRK` in expdb9 (DRAM/SRAM breadcrumbs still wiped by the reboot).
- `expdb9` crash data: `LAST PC CORE_0 PC = 0x482153f4, SP = 0x48239fc0` (in BL31-reserved `0x48200000`, likely AEE's own PC, DFD may be corrupted), `panic_header.exp_type = 0x1, wdt_status = 0x6` ⇒ **WDT reset (hang)**, not a synchronous abort. So kaiho either loops or faults into a spin vector.
- Note `esr_el2:8200000d far_el2:200` in the log is from GZ/ATF at t=9.6 s, not kaiho.

**Stock LK vs kaiho entry (disassembly):** stock `0x50f00000` = `bl 0x50f15a44` (that routine does `adrp x9,0x50fe2000; mov sp,x9; stp x0..x3; ...` — stock LK sets up its **stack first**), then `bl 0x50f03748`, then `mrs x9,sctlr_el1` + cache enable, then clears the top page table. kaiho `arm64_reset` instead: `bc_mark` → `fb_band1` → `mrs x26,currentel` → `setup_cpu` (calls `arm64_elX_to_el1`; does not touch the stack) → enable caches → save boot args → MMU → set SP → bss → `arm64_init_boot_percpu` → `bl lk_main`. `arm64_elX_to_el1` uses only x4 and does not touch SP, so a missing SP before it is not the immediate fault.

**New diagnostic build (staged FB bands, `rock-kaiho-fenrir.bin` sha256 `343cd8fa…`, lk.bin 115664 B):** each band fills a 2 MiB region of the main fb at a distinct vertical offset, so the last color on screen names the stage:
| offset | color | stage |
|---|---|---|
| 0x0 | magenta `0xFFFF00FF` | `arm64_reset` entry (pre-MMU) — **confirmed seen** |
| 0x600000 | blue `0xFF0000FF` | past `setup_cpu` (EL drop + caches), pre-MMU |
| 0x800000 | yellow `0xFFFFFF00` | past `arm64_enable_mmu` (running at high VA) |
| 0x200000 | cyan `0xFF00FFFF` | `platform_early_init` |
| 0x400000 | green `0xFF00FF00` | end of `platform_init` (T2.3a done) |

**Reading the result:** magenta only ⇒ crash in `setup_cpu`; +blue ⇒ crash in MMU setup/`arm64_enable_mmu`; +blue+yellow ⇒ crash in bss/`arm64_init_boot_percpu`/`lk_main`/`arch_early_init`; +cyan ⇒ crash in `platform_early_init`; +green ⇒ T2.3a ran, loop is later.

### 5.14 expdb10 result + the EL1-state smoking gun (2026-10-15)
Flashed `rock-kaiho-fenrir.bin` (sha256 `343cd8fa…`) to `lk_a` only. Still **magenta only**. `expdb10` (`hhh.txt` sha `97e4a4cb…`, 7 boots in the ring buffer) last boot tail is the decisive evidence:

```
[NOTICE] (0)[8.635924]watch dog timeout
[NOTICE] (0)[8.636545]mrdump_set_reboot_mode: set reboot mode:4
[NOTICE] (0)[8.637891]ram_console NOT init yet
[NOTICE] (0)[9.638823]cpu(0) pc:<0000000038003188> lr:<0000000038041960> sp:<0000000000000000> pstate=800003c9
[NOTICE] (0)[9.640027]cpu(0) sctlr_el1:30d00800 tcr_el1:0 ttbr0_el1:0 ttbr1_el1:0
[NOTICE] (0)[9.640921]cpu(0) sp_el0=0 sp_el1=0
[NOTICE] (0)[9.641438]cpu(0) esr_el2:8200000d far_el2:200 hcr_el2:80080003
```
- `tcr_el1:0 ttbr0_el1:0 ttbr1_el1:0` + `sctlr_el1:30d00800` (M bit=0) ⇒ **EL1 MMU never enabled** — kaiho never reached `arm64_enable_mmu`.
- `sp_el1=0` ⇒ kaiho never set its stack.
- `esr_el2:8200000d` ⇒ EC `0x20` = **Instruction Abort from a lower EL**, `far_el2:200` (faulting fetch near `0x200`).
- Then GZ loops `data_abort_lower_el_handler` **×3277** ("return exception to ELX") ⇒ EL1 stuck faulting ⇒ hang ⇒ WDT at 8.6 s (matches the ~10 s black screen).

**Interpretation:** kaiho executes (magenta painted) then hangs very early, before `arm64_init_boot_percpu`/`lk_main`. Two candidate causes, previously conflated:
1. **`fb_band1` wrote 3 buffers** — main fb (`0xfe06c000`) then two dec-logo addresses from expdb (`0x13e5e7000`, `0x13d7e8000`). Those are **bl2_ext's runtime allocations** (bl2_ext does the display init and even `mblock_free`s `system_lk2_dec-logo`); they may be invalid when kaiho runs. A fault in fill #2/#3 still leaves magenta on screen (fill #1 done), so "magenta only" was ambiguous between "died in fb_band1 fill #2/#3" and "died in `setup_cpu`".
2. A genuine crash in `setup_cpu`/`arm64_elX_to_el1`.

**New build isolates (1):** `rock-kaiho-fenrir.bin` sha256 `7e79124e…`, lk.bin 115664 B. `fb_band1` now fills **only** `0xfe06c000`; blue band is painted right after `setup_cpu`. Band order now:
| offset | color | stage |
|---|---|---|
| 0x0 | magenta | `arm64_reset` entry (main fb only) |
| 0x600000 | blue | past `setup_cpu` (EL drop + caches) |
| 0x800000 | yellow | past `arm64_enable_mmu` (high VA) |
| 0x200000 | cyan | `platform_early_init` |
| 0x400000 | green | end of `platform_init` |
- **magenta only** ⇒ crash in `setup_cpu` (EL drop / cache enable).
- **magenta+blue** ⇒ the old crash was the dec-logo writes in `fb_band1` (harmless; we never needed those buffers since `0xfe06c000` is the live one).
- +yellow ⇒ crash in bss/`arm64_init_boot_percpu`/`lk_main`.

Also note `expdb10` boot ring confirms the WRAP chain is intact every time: `Jump to BL2_EXT 0x62F00000` ×4, `Load 'lk_a' partition to 0xffff000050f00000 (730552)` ×12, `img_auth_required = 0` throughout. No `KAIHOMRK` in the dump (ram_console `0x48081000` re-init by preloader; `[PL2TFA] ram_console NOT init yet`).

### 5.15 expdb11 result — magenta+blue+yellow, crash PC located (2026-10-15)
Flashed the isolated-band1 build (`7e79124e…`). Screen now shows **magenta (top) + blue + yellow (bottom)** = kaiho is past `setup_cpu` AND past `arm64_enable_mmu` (running at high VA). No cyan ⇒ it dies **between MMU-on and `platform_early_init`**.

`expdb11` (`hhh.txt` sha `e83610a6…`, raw sha `aeebe143…`, 5 boots in ring) last boot:
- `RAM_CONSOLE detect abnormal boot wdt_status:0x5, aee_exp_type:0`
- `[LAST PC] CORE_0 PC = 0xffff000050f033e4, SP = 0xffff000011f01cd0` — **this PC is in kaiho's own `arm64_sync_exception`** (confirmed: kaiho `arm64_sync_exception` = `0x50f03380`, and `0x50f033e4` = `ldr x2,[x0,#256]` inside it; stock LK at that address is different code). So **kaiho took a synchronous exception after MMU-on**, entered its handler, and hung there → WDT.
- `Watchdog`/`wdt`/`exp_type` present but no `watch dog timeout` string (different dump path than expdb10); `[UFS] init OK` and full load sequence intact.

**Window that must contain the fault** (between yellow band and cyan band): bss clear → `arm64_init_boot_percpu` → `bl lk_main` → `kernel_init_early()` → `arch_early_init()` (installs `VBAR_EL1 = arm64_exception_table` via `arm64_early_init_percpu`, then `platform_init_mmu_mappings()`) → `platform_early_init()`. The fact that the PC is in `arm64_sync_exception` means the real vector table **was** installed ⇒ `arch_early_init` ran at least to `arm64_early_init_percpu`; the exception was taken after that (or during the remainder of `arch_early_init`/`platform_init_mmu_mappings`).

**New fine-grained diagnostic build** `rock-kaiho-fenrir.bin` sha256 `a61dc8b0…` (lk.bin 115664 B): `kaiho_fb_band(idx)` exported from `platform.c`, called at:
| idx | offset | color | stage |
|---|---|---|---|
| 0 | 0xa00000 | orange | `lk_main` entry (reached C) |
| 1 | 0xc00000 | purple | after `kernel_init_early()` |
| 2 | 0xe00000 | white | `platform_early_init` entry |
plus the existing magenta(0x0)/blue(0x600000)/yellow(0x800000)/cyan(0x200000)/green(0x400000).

**Reading it:** magenta+blue+yellow+**orange** ⇒ fault is in `kernel_init_early`/`arch_early_init` (before `platform_early_init`); +**purple** ⇒ fault between `kernel_init_early` and `platform_early_init` (i.e. `arch_early_init`/`platform_init_mmu_mappings`); +**white** ⇒ reached `platform_early_init` and fault is in UART/GIC/GPT.

**Likely suspect if orange appears but not white:** `platform_init_mmu_mappings()` (called at end of `arch_early_init`) — it is an empty stub in kaiho, fine. More likely `arm64_early_init_percpu`'s `arch_enable_fiqs()` or the exception itself. The `SP=0xffff000011f01cd0` in the LAST PC block is in the io/device window (`0x10000000..0x1FFFFFFF`), not kaiho's stack (`0x50f1f000..0x50f20000`), so that SP is likely stale/ATF-recorded and should not be over-read.

### 5.16 expdb12 — it's a DATA ABORT (EC 0x24/0x25), decoded (2026-10-15)
Flashed the fine-band build (`a61dc8b0…`). Screen showed magenta+blue+yellow+**orange** (so `lk_main` C entry reached) then a multi-ms glitch, then black → bootloop.

`expdb12` (`hhh.txt` sha `da14402d…`, raw `ff213788…`) LAST PC block:
```
[LAST PC] CORE_0 PC = 0xffff000050f034a4, FP = 0x0, SP = 0xffff000011f01cd0
```
**Decoded:** in this build `arm64_sync_exception = 0x50f03440`; `0x50f034a4` = `arm64_sync_exception+0x64` = `ldr x2,[x0,#256]` (the fault-handler-table lookup). The only way to reach `0x50f03494` is `w20>0x15 && w20<=0x25 && w20>0x23` ⇒ **EC ∈ {0x24,0x25} = DATA ABORT** (0x24 from lower EL / 0x25 same EL). The fault-handler table is empty, so it falls to the "unhandled fault" path (`0x50f03508`) whose `dump_iframe`→`dprintf` needs a console that isn't up → hang → WDT. Same PC offset (`arm64_sync_exception+0x64`) in both the `7e79124e` and `a61dc8b0` builds, so it is a real, reproducible signature (not random DFD corruption).

Note: `[LAST PC]` is **not** a kaiho string (it's written by the external monitor), so the PC/FP/SP are sampled by the SoC, but the PC value is definitively kaiho's.

**Two structural facts that matter:**
- `arm64_enable_mmu` (`start.S:567`) does `msr vbar_el1, xzr` — it **clears VBAR to 0**. The first thing that restores a real vector base is `arm64_early_init_percpu` (`arch.c:34`, `VBAR_EL1 = &arm64_exception_table`), called from `arch_early_init` in `lk_main`. So any exception between MMU-on and `arch_early_init` would vector to address 0. Since the sampled PC is in `arm64_sync_exception`, **the real vector table was installed** ⇒ the data abort happened at/after `arch_early_init`.
- `arm64_set_percpu` uses **x18** (`mov x18,pc`); `arch_curr_cpu_num()` = `((struct arm64_percpu*)x18)->cpu_num` (`arch/arm64/include/arch/arm64/mp.h`). `thread_init_early()` starts with `DEBUG_ASSERT(arch_curr_cpu_num()==0)` which dereferences x18 — a bad x18 gives a data abort.

**New diagnostic build — single "progress colour" (unambiguous).** `kaiho_progress(stage)` (in `platform.c`) paints **the same band, fb+0x0, 2 MiB**, overwriting the previous colour, so the FINAL colour on screen names the last stage reached (no band-order/orientation ambiguity). `rock-kaiho-fenrir.bin` sha256 `559b90c7…`, lk.bin 111568 B.
| colour | stage |
|---|---|
| (magenta) | `arm64_reset` entry only (died before C) |
| red `0xFFFF0000` | `lk_main` entry |
| orange `0xFFFF8000` | after `kernel_init_early()` |
| yellow `0xFFFFFF00` | after `arch_early_init()` |
| green `0xFF00FF00` | `platform_early_init` entry |
| cyan `0xFF00FFFF` | after `uart_init_early()` |
| blue `0xFF0000FF` | after GIC (`platform_init_interrupts`) |
| purple `0xFF8000FF` | after `gpt_init()` |
| white `0xFFFFFFFF` | after `pmm_add_arena()` (end of `platform_early_init`) |

If the final colour is **red** ⇒ data abort inside `kernel_init_early`/`thread_init_early` (x18/percpu or .bss); **orange** ⇒ inside `arch_early_init` (`arm64_early_init_percpu`/`platform_init_mmu_mappings`); **yellow/green** ⇒ inside `platform_early_init` (UART/GIC/GPT).

### 5.17 expdb13 + code investigation (2026-10-15 15:00 UTC) — HANDOFF STATE
Flashed the progress-colour build (`559b90c7…`). Screen: splash → **top band orange**, with the earlier blue/yellow (offsets 0x600000/0x800000) at the bottom, then black → bootloop. **The user is certain the top (progress) band is ORANGE.**

`expdb13` (`hhh.txt` sha `da…`? raw `ff213788` family; nd):
```
[LAST PC] CORE_0 PC = 0xffff000050f03564, FP = 0x0, SP = 0xffff000011f01cd0
```
In build `559b90c7`, `arm64_sync_exception = 0x50f03500`, so `0x50f03564` = `arm64_sync_exception+0x64` = `ldr x2,[x0,#256]` — **same +0x64 offset as expdb11/12**. Reachable only for **EC ∈ {0x24,0x25} = DATA ABORT**. So the signature is stable across 3 builds: kaiho takes a data abort and its empty fault-handler table sends it to the unhandled path → hang → WDT.

**Code investigation done (this is where it stands — the answer is NOT yet found):**
- Colour says the abort is between `kaiho_progress(1)` (orange, after `kernel_init_early`) and `kaiho_progress(2)` (yellow, after `arch_early_init`).
- That window in `top/main.c` is: `lk_primary_cpu_init_level(LK_INIT_LEVEL_EARLIEST, LK_INIT_LEVEL_ARCH_EARLY - 1)` then `arch_early_init()`.
- `lk_init` section holds **2 hooks** (`readelf -x lk_init`, vaddr `0x50f1afd0`): entries `level=0x4fff` (name→`0x50f17268`) and `level=0x3fff` (name→`0x50f17270` = `"vm_preheap"`). **NEXT STEP: confirm `LK_INIT_LEVEL_ARCH_EARLY`'s numeric value** (`top/include/lk/init.h`). If it is `0x1000`, then `ARCH_EARLY-1 = 0xfff` and **neither hook runs** in that call (so the abort is *not* in `lk_init_level`). If `ARCH_EARLY` is smaller/different, the `0x3fff`/`0x4fff` hooks are out of range anyway — but this must be checked, because if any hook runs here it is a prime suspect.
- `arch_early_init` disassembly (build `559b90c7`, `0x50f03320`) is **only system-register writes** — nothing that can data-abort:
  ```
  0x50f03320 adrp x0,0x50f00000; add x0,x0,#0x800; msr vbar_el1,x0; isb   ; VBAR = arm64_exception_table (0x50f00800)
  0x50f03330 mov/movk x0,#0x34d4d91d; msr sctlr_el1,x0; isb              ; FULL SCTLR rewrite (not read-modify-write)
  0x50f03340 msr cpacr_el1, x0(=0)      ; NOTE: stock LK sets cpacr_el1=0x300000 (FP/SIMD ON); kaiho sets 0
  0x50f0334c msr mdscr_el1, x0(=0)
  0x50f03354 msr tpidr_el0, x0(=0) ; 0x50f0335c msr tpidrro_el0,x0
  0x50f03364 msr daifclr, #1
  0x50f03368 b platform_init_mmu_mappings
  ```
  and `platform_init_mmu_mappings` is a bare `ret`. So `arch_early_init` itself cannot fault.
- `-ffixed-x18` **is** in the build flags (`arch/arm64/rules.mk:106`), and x18 is not used as scratch in `thread_init_early` — so the x18/percpu theory is weakened.
- **Stock LK comparison** (disassembled from `lk.img[0x200:]`): entry `0x50f00000` = `bl 0x50f15a44` (sets `sp=0x50fe2000`, saves x0-x3) then `bl 0x50f03748` (EL drop; sets `cpacr_el1=0x300000`, `hcr_el2=0x80000000`, `sp_el1=sp`, `eret`), then **reads** SCTLR and ORs in I/D cache + WXN-clear (does NOT rewrite SCTLR from 0), then clears the top page table. **Difference vs kaiho:** (a) stock preserves SCTLR via read-modify-write; kaiho rewrites from 0. (b) stock enables FP/SIMD (`cpacr_el1=0x300000`); kaiho disables it (`cpacr_el1=0`). Neither obviously explains a *data* abort, but they are the concrete divergences to chase.

**Uncommitted edit on disk (NOT built):** `platform.c` `kaiho_progress()` now has a busy-wait **hold** after each paint (`for (volatile uint64_t d=0; d<60000000ULL; ...)`) so the display definitely latches each colour (the no-hold build paints all stages within microseconds and the panel refresh lags → the visible colour can be stale). **`rock-kaiho-fenrir.bin` on disk is still the OLD no-hold build `559b90c7…`.** If a rebuild is wanted, run the build + fenrir steps in §5.11. Consider lowering the hold count (60e6 iter ≈ 0.2–0.7 s/stage depending on clock; 8 stages before the WDT must stay well under ~8 s).

**Hypotheses still open (pick one to pursue in the next session):**
1. `LK_INIT_LEVEL_ARCH_EARLY` value → whether an lk_init hook runs between the two progress calls, and what `vm_preheap` / the `0x50f17268` hook do.
2. The SCTLR rewrite (`0x34d4d91d`) leaving a RES1/required bit clear on this core → subsequent fault. Compare against the value stock LK ends up with.
3. `cpacr_el1=0` (FP/SIMD off) vs stock's `0x300000` — if any early code touches FP, it traps (EC 0x07, not a data abort, so lower priority).
4. The data abort is actually **earlier** (`thread_init_early`/`kernel_init_early`) and "orange" is a stale display frame — resolved by the hold build.
5. **Least-tried but promising: get the fault's FAR/ESR.** The DFD LAST PC has no FAR. Options: un-empty the fault handler table so the handler prints, or have the handler stash `far_el1`/`esr_el1` somewhere. The `SP=0xffff000011f01cd0` in the LAST PC block is NOT kaiho's stack (`0x50f20000`) — likely monitor-recorded; do not over-read it.

**Repo/artifact state for a clean restart:**
- `kaiho` builds 2 personas via `KAIHO_BOOT_CHAINLOAD` (1=chainload `0x40000000`, 0=WRAP `0x50f00000`); `KAIHO_FB_MARKER` defaults to 1.
- WRAP build cmd: `cd kaiho && rm -rf build-mt6789-rock_kaiho && export PATH="$(pwd)/arm-gnu-toolchain-14.2.rel1-x86_64-aarch64-none-elf/bin:$PATH" CROSS_COMPILE=aarch64-none-elf- TOOLCHAIN_PREFIX=aarch64-none-elf- && make mt6789-rock_kaiho KAIHO_BOOT_CHAINLOAD=0 DEBUG=1 -j$(nproc)`.
- Package cmd: `python3 scripts/build-kaiho-fenrir.py --stock lk.img --kaiho kaiho/build-mt6789-rock_kaiho/lk.bin -o rock-kaiho-fenrir.bin` (needs `liblk` copied into `/usr/local/lib/python3.10/dist-packages/`; see §5.11). The script was fixed to put `rock-fenrir/injector` on `sys.path[0]`.
- Flash: **`fastboot flash lk_a rock-kaiho-fenrir.bin` only** (never boot.img/zip). Revert: `fastboot flash lk_a lk.img`. Backups: `stock/lk_a_dump.img` / `stock/lk_b_dump.img`; also `stock/*.sha256`.
- Chainload artifacts (`kaiho-ak3.zip`, `kaiho-boot-preview.img`) are **abandoned** — keep for reference only.
- Debug dumps live in `/mnt/g/expdb*` and repo-root `expdb*`/`hhh.txt`; pull with `mtkclient r expdb expdbN && strings -n 8 expdbN > hhh.txt`.
- `expdb` is a **circular ring** (5-7 boots); only the LAST boot matters; `fastboot erase expdb` does not reliably clear it (preloader rewrites it).
- `KAIHOMRK` breadcrumbs never survive (preloader re-inits `0x48081000`/`0x11D800`), so those are dead — rely only on the framebuffer and the DFD LAST PC.

### 5.18 Next-session analysis + instrumentation (2026-10-15 22:10 UTC)
Resolved the §5.17 action items and added the fault-data instrumentation. No device flash was performed in this session; a new instrumented combo is built and ready.

**1. `LK_INIT_LEVEL_ARCH_EARLY` confirmed = `0x1000`** (`kaiho/top/include/lk/init.h:24`). The call at `kaiho/top/main.c:70` is `lk_primary_cpu_init_level(LK_INIT_LEVEL_EARLIEST=1, LK_INIT_LEVEL_ARCH_EARLY - 1 = 0xfff)`. `lk_init_level` (`kaiho/top/init.c:31`) only calls hooks with `start_level <= level <= stop_level`. The two `lk_init` hooks are at **`0x3fff`** and **`0x4fff`**, both `> 0xfff`, so **no hook runs in that call** — it is a guaranteed no-op. `vm_preheap`/the `0x50f17268` hook are therefore **not** in the failing window. Hypothesis 1 is closed.

**2. The failing window is a paradox ⇒ orange is very likely a STALE frame.** Between `kaiho_progress(1)` (orange) and `kaiho_progress(2)` (yellow) the only kaiho code is (a) the proven no-op `lk_init_level(1,0xfff)` and (b) `arch_early_init()` = `arm64_early_init_percpu()` (sysreg writes only: VBAR, SCTLR rewrite, CPACR=0, MDSCR=0, TPIDR, `daifclr`) + `platform_init_mmu_mappings()` (bare `ret`). None of these can data-abort. If orange were truthful there is no aborter. Conclusion: **the abort is most likely earlier, inside `kernel_init_early()` → `thread_init_early()`** (`kaiho/kernel/thread.c:779`: `DEBUG_ASSERT(arch_curr_cpu_num()==0)` deref x18, `idle_thread(0)`, `init_thread_struct` `memset`, list/percpu setup), and the orange band is a lagged panel frame from the old no-hold build. This is exactly §5.17 hypothesis 4; the hold + FB stage-slot (below) resolves it definitively.

**3. SCTLR/cpacr divergence (hypothesis 2/3) — decoded, judged low-probability.** kaiho SCTLR `0x34d4d91d` decodes to SET: M,C,SA,SA0,SED,EOS,I,DZE,UCT,nTWE,TSCXT,EIS,SPAN,UCI,nTLSMD,LSMAOE. Stock-ish (`0x30d00800`, expdb10) = EOS,TSCXT,EIS,SPAN,nTLSMD,LSMAOE only. Differences: kaiho sets SA/SA0 (stack-align check) + cache/MMU bits; **neither sets bit 1 (A, alignment-check)**. A stack-align fault would be EC 0x26 (SP alignment), an FP trap EC 0x07 — **neither is the data abort (EC 0x24/0x25)** the LAST PC implies. `cpacr_el1=0` also only yields EC 0x07. So the SCTLR/cpacr divergences do not explain a *data* abort; deprioritised.

**4. DFD `[LAST PC]` re-checked in `hhh.txt` (expdb13):** the valid high-VA value `LASTPC "CPU0 pc=0xFFFF000050F03564"` recurs across every failing boot (lines 12720/13016/13205/15395/15691/15880/17964/18260/18449); the other `LASTPC` values (`0x6ADC…`, `0x6B9C…`) are monitor garbage. `0x50F03564` is definitively inside kaiho's `arm64_sync_exception` dispatch prologue **for the old build** (`559b90c7`, handler `=0x50f03500`, so +0x64), so an exception *was* taken with kaiho's vector table installed — consistent with reaching `arch_early_init`'s VBAR write, and it does **not** by itself prove a data abort (the +0x64 instruction in that build sits in the EC-dispatch/bounds region, not unambiguously the `ldr x2,[x0,#256]` fault-table lookup as §5.16 assumed).

**5. New instrumentation (built & packaged this session):**
- `kaiho/platform/mediatek/mt6789/uart.c`: **`g_uart` now defaults to `UART1` = `AP_UART0_BASE` = `0x11002000`** via a `.data` static initializer (survives bss clear; verified in the ELF, `.data` `50f1b140` = `00 20 00 11`). Previously `g_uart=0` meant `uart_putc()` wrote to physical `0x14` (unmapped → possible latent data abort) and the fault handler could not print. Now `printf` from the handler emits over UART1 with **no `uart_init_early()` needed** (preloader already set the baud). This is the authoritative channel for ESR/FAR/ELR if a UART cable is attached (115200 8N1 on the test pads).
- `kaiho/arch/arm64/exceptions_c.c`: added a `__WEAK void kaiho_fault_report(esr, far, elr)` hook, called at the **top of `arm64_sync_exception`** before the switch, so every sync exception (not just handled ones) reports.
- `kaiho/platform/mediatek/mt6789/platform.c`: strong `kaiho_fault_report()` paints `0xFF000000 | EC` (ESR bits 31:26) into the live fb top band (`fb+0x0`, 2 MiB) with raw stores — a geometry-independent signature. Read it as: **EC 0x24 → `0xFF000024`**, 0x25 → `0xFF000025`, 0x20 → `0xFF000020`, 0x21 → `0xFF000021`. `kaiho_progress(stage)` also writes the numeric stage to `fb+0x1FF000` as `0xA5A50000|stage` (survives colour lag), and the per-stage hold is a short `2e6`-iteration busy-wait (was `60e6`).

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`06a872fa…`**, 2,792,544 B (lk.bin 111,576 B, sha256 `9aaca3b1…`). Verified the combo's `lk` slice at `0x200` is byte-identical to `lk.bin`. In this build `arm64_sync_exception = 0x50f03460` and `kaiho_fault_report = 0x50f021e0` (call at handler `+0x28`, right after `mrs esr_el1`/`mrs far_el1`). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**How to read the next boot:** top band colour `0xFF0000xx` ⇒ sync exception, EC = `0x0xx` (photo/screenshot it). If a UART cable is present, the handler prints `data fault: … FAR 0x…` / `ESR …` — that FAR/ELR is the definitive answer. If the band is a normal progress colour (red/orange/yellow/green…) with **no** `0xFF0000xx`, then no sync exception occurred before that stage and the `0xA5A50000|stage` slot names the exact last stage (orange-quality dispute resolved in favour of the slot value). Also pull `mtkclient r expdb expdb14` after and re-check `LASTPC`.

**Next step (device):** flash `06a872fa…`, read the top-band EC / UART fault print, then pull expdb. With the FAR in hand, the fix is a one-liner (the fault address will name the unmapped/wrong region). Do NOT keep iterating colours beyond this single instrumented build.

### 5.19 expdb14 — **DATA ABORT IS GONE; kaiho now runs to a deliberate `panic()`** (2026-10-15 22:20 UTC) — MAJOR MILESTONE
Flashed the instrumented combo `06a872fa…`. Screen: splash → top band **cycles through the progress colours fast** (orange seen, last = dark-blue/purple) → black → bootloop. The blue/yellow bands at `+0x600000`/`+0x800000` (from `start.S`) are unchanged, as expected.

`expdb14` (`hhh.txt` sha `88091da8…`, raw `dfaa3fe6…`, 134,217,728 B). The EL1 register dump (identical in all 3 WDT boots of the ring — `hhh.txt:250260-250268`, `253066-253074`, `30257-30265`):
```
[8.634]watch dog timeout
cpu(0) pc:<ffff000050f02664> lr:<ffff000050f04554> sp:<ffff000050f1ede0> pstate=600003c5
sctlr_el1:34d4d91d tcr_el1:2b5103510 ttbr0_el1:0 ttbr1_el1:50f1d000
sp_el0=0 sp_el1=ffff000050f1ede0
esr_el2:56000000 far_el2:c4df5682df2cfcc0 hcr_el2:80080003
sctlr_el2:30c51835 tcr_el2:8082351c ttbr0_el2:87e074800 elr_el2:50f00000
```
**Decoded — this is a completely different, far healthier state than expdb10/11/12/13:**
- `pc=ffff000050f02664` = **`platform_halt+0x4`** (`platform_halt` = `0x50f02660`, `debug.c:37` = `arch_disable_ints(); for(;;);`) → kaiho is **spinning in `platform_halt`**, not faulting. WDT fires ~8.6 s later. **This is a deliberate halt, not a crash.**
- `lr=ffff000050f04554` = **`panic+0x74`** (the return address after `bl platform_halt`; `panic` = `0x50f044e0`). So kaiho called **`panic()`**.
- `sp_el1=ffff000050f1ede0` = **kaiho's own stack** (`__stack` = `0x50f1e000`, top `0x50f1f000`) — live and sane.
- `sctlr_el1:34d4d91d` = **exactly kaiho's SCTLR rewrite, M bit (MMU) set**; `tcr_el1:2b5103510` + `ttbr1_el1:50f1d000` = **kaiho's own MMU translation tables active**.
- `esr_el2:56000000` = **EC `0x15` = SVC64** (a *voluntary* SMC/supervisor call into EL2/ATF, ISS 0) — **NOT a fault**. Contrast the OLD `esr_el2:8200000d` = EC `0x20` instruction abort (a real fault).
- `pstate=600003c5`, M[3:0]=0b0101 = **EL1h, DAIF masked** = normal kernel running state.

**Conclusion:** the 3-build-stable `arm64_sync_exception+0x64` **data-abort signature is eliminated**. kaiho now runs entirely at EL1 with its own MMU, stack, and vectors, reaches `platform_early_init` (UART/GIC/GPT up — the fast top-band cycling is the 8 `kaiho_progress` stages painting), and then hits a **soft `panic()`/`DEBUG_ASSERT`** → `platform_halt` → WDT. This is expected LK bring-up behaviour, not a hardware/EL bug. The instrumentation did its job (it confirmed no EC-0x24/0x25 band was painted).

**Where the panic is** (candidates in the post-`platform_early_init` path, `top/main.c:95-115` + `top/init.c`): `heap_init()` (miniheap `DEBUG_ASSERT`s at `lib/heap/miniheap/miniheap.c:106/151/358/363`), `call_constructors()`, or `kernel_init()`. The WRAP arena (`base 0x50f00000`, `size 0x01100000`, `PMM_ARENA_FLAG_KMAP`) **overlaps kaiho's own image (`_start 0x50f00000`) and stack (`__stack 0x50f1e000`, `_end 0x50f20000`)** — the known §5.12 concern (b). `pmm_add_arena`'s own `boot_alloc_mem` allocates the page-array (~69 KB for 4352 pages) at `_end`; the arena then exposes the live image/stack as free pages, so the first heap allocation can hand back live code → assert. **Prime suspect: `heap_init()` with the overlapping arena.**

**The panic message is now capturable:** `panic()` does `printf`/`vprintf` (`0x50f04510`/`0x50f04544`) and `g_uart` now defaults to `UART1` (`0x11002000`, §5.18), so **attaching a UART (115200 8N1 on the test pads) prints the exact assert file/line/message**. That is the one remaining unknown and it is a one-cable fix. In parallel, the arena overlap should be fixed regardless (see below).

**Recommended next step (fix, not more colours):** (1) **attach UART** and capture the panic string; and/or (2) fix the WRAP arena so it does not claim the live image/stack — set `MEMBASE_ARENA` to `_end` (`0x50f20000`) or higher (e.g. `0x50f40000`) with a reduced `MEMSIZE`, so `pmm_add_arena`/heap never hand out the running code. Then re-run the same build/pack/flash. Once heap/constructors/kernel_init pass, kaiho reaches `platform_init()` → `target_init()` → `apps_init()` (T2.3a), which is the real milestone to unlock the RAM-only `fastboot boot`/T2.3b work.

**FIX APPLIED (2026-10-15 22:35 UTC):** `kaiho/target/mt6789-rock_kaiho/rules.mk` WRAP persona arena moved from `MEMBASE_ARENA 0x50f00000 / MEMSIZE 0x01100000` (which overlapped `_start 0x50f00000`, `__stack 0x50f1e000`, `_end 0x50f20000`) to **`MEMBASE_ARENA 0x52000000 / MEMSIZE 0x01000000`** (16 MiB, `0x52000000..0x53000000`, inside the mapped `0x40000000..0x80000000` ram window, fully clear of the image). `platform.c` header comment updated. Built + packaged: **`rock-kaiho-fenrir.bin` sha256 `cd061e1a…`, 2,792,544 B** (lk.bin 111,576 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`. If the panic was the arena/heap overlap, colours now cycle to **white (stage 7)** and kaiho proceeds to `kernel_init`/`platform_init`; if a panic persists, capture the UART string (now printed on UART1) to name the exact assert.

### 5.19b expdb15 — arena fix did NOT clear the panic; on-screen text console added (2026-10-15 22:50 UTC)
Flashed `cd061e1a…`. **Same signature** (`pc=platform_halt+0x4`, `lr=panic+0x74`, `esr_el2:56000000`, `sctlr_el1:34d4d91d`), 3 boots in the ring (`hhh.txt:255059/257865/260489`). So the **arena overlap was not the (only) cause** — the panic is a genuine `panic()`/`assert_fail` elsewhere in the post-`platform_early_init` path and needs its message, which expdb cannot carry.

**User need: draw debug text on screen (like fenrir does for stone).** Answer: **yes, fully doable in kaiho** — we don't reuse stock LK's console, we draw a tiny bitmap font straight into the live scanout buffer, which needs no host tooling and survives the reboot. Implemented this session:
- **New `kaiho/platform/mediatek/mt6789/kaiho_text.c` + `kaiho_text.h`** (added to the platform `MODULE_SRCS`): a public-domain **8×8 font** (ASCII 0x20–0x7f), `kaiho_fb_text(row, fg, bg, s)` renders a string on text row `row` (24 px cells at 3× scale, `KAIHO_TEXT_SCALE`) into `fb_pa 0xfe06c000` (VA `0xffff0000fe06c000`, mapped DEVICE) with a conservative **1080-px row stride** (panel reports "resolution 1080", expdb15) — the top 2 MiB region is proven visible by the progress bands. Each call clears its row first (no stale text).
- **`platform.c`:** `kaiho_status(row, s)` = white-on-black text at rows 4+ (colour band occupies rows 0–3), plus `kaiho_panic_screen(fmt, ap)` / `kaiho_panic_line(s)` that wrap the message into ≤44-char lines across rows 10–17 under a red `-- PANIC --` header. `kaiho_fault_report()` now also prints `SYNC EXC ec=.. ESR=.. FAR=.. ELR=..` as text (rows 10–12) for the sync-fault case.
- **`top/debug.c`:** added `__WEAK kaiho_panic_screen(fmt, ap)` + `kaiho_panic_line(s)` and call them from `panic()`, `assert_fail_msg()` and `assert_fail()` before `platform_halt` — so the **exact panic/assert message (and for asserts the `file:line expression`) is now drawn on screen**.
- **`platform_early_init()`** now prints a numbered status line at each step (`1 platform_early_init enter` … `7 … DONE`), and `platform_init()` prints `P platform_init enter`. The last line on screen names the last step reached.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`0b080ffa…`**, 2,792,544 B (lk.bin 115,672 B, still 15.9% of the 730,552 slot). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**How to read it:** after the reboot the screen shows the last `N <step>` status line reached; if a panic occurred, one or more orange **`-- PANIC --`** lines give the exact reason (e.g. `ASSERT FAILED` text, or the `panic()` message). Photograph the top of the screen. No UART, no expdb needed. This replaces the colour-band guessing entirely for the post-`platform_early_init` window.

**Note on geometry:** the exact height/multi-buffer layout of the 33,107,968-byte fb is still unconfirmed; drawing assumes width 1080 and top-left origin, which the bands prove is visible. If the text does not appear, tune `FB_STRIDE`/`FB_ROW_PX` in `kaiho_text.c` (try 1080 or the panel's 2408*4 with a different base).

### 5.19c expdb16 — text DOES draw (geometry confirmed); it collided with the colour band; fixed (2026-10-15 23:00 UTC)
Flashed `0b080ffa…`. **The screen showed text-like glyphs above/near the cycling band but glitched/distorted** — so the 8×8 font rendering and the fb base/stride are essentially **correct** (1080×4=4320 stride, origin `fb+0` confirmed: blue band `0x600000`→row 1456 and yellow `0x800000`→row 1941 both land on-screen lower than the top band, matching "blue then yellow at the bottom"). 

**Root cause of the distortion:** `kaiho_status`/panic text was drawn at text rows 4-17 (y≈96..408px, bytes ≈0.4-1.8 MB) which is **inside the top 2 MiB region that `kaiho_progress()` re-fills on every stage** (`fb_fill(0x0)` = 2 MiB = rows 0..485). Text and band overwrote each other every stage → glitch.

**Fix:** move all on-screen text **below the 2 MiB band**: `STATUS_ROW_BASE = 21` (y=504px, byte 2,177,280 > 2 MiB), panic lines at rows `STATUS_ROW_BASE+1..+12`, fault-report text at rows 21-23. Rebuilt + repackaged: **`rock-kaiho-fenrir.bin` sha256 `21396780…`, 2,792,544 B** (lk.bin 115,672 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**expdb16 register dump (same class as before, now deeper):** `pc=0x50f02964 = platform_halt+0x4`, `lr=0x50f04a08 = panic+0xa8` (panic grew by our hook call), `sp=0x50f1fdd0` (was `0x50f1ede0` in expdb14 — deeper, consistent with `panic`→`kaiho_panic_screen`→`vsnprintf`→`kaiho_fb_text`), `ttbr1_el1:50f1e000`, `esr_el2:56000000`, `sctlr_el1:34d4d91d`. So yes — kaiho still ends in `panic()`; the new build will finally show *which* panic in readable text.

**Next:** flash `21396780…`; the top shows the colour band, below it a white `N <step>` status line (last step reached) and, on panic, an orange wrapped panic/assert message under a red `-- PANIC --` header. Photograph it — that names the bug with no UART. If glyphs are still sideways/stair-stepping, adjust `FB_ROW_PX` in `kaiho_text.c` to the true stride (likely 1080 → 4320 already correct, but the panel may use a non-zero y-offset).

### 5.19d expdb17 — text moved below band but still distorted ⇒ wrong STRIDE; calibration screen added (2026-10-15 23:12 UTC)
Flashed `21396780…`. Now the red `-- PANIC --` + orange message render **below** the top band (good — the band/text collision is fixed), but **glyphs are still jumbled/distorted**. Same panic (`pc=platform_halt+0x4`, `lr=panic+0xa8`, `sp=0x50f1fdd0`, `esr_el2:56000000`, `sctlr_el1:34d4d91d`). The user also notes it "glitched every time the top band cycles" — i.e. the 2 MiB band still reaches the text ⇒ **the real stride is SMALLER than 4320** (2 MiB / stride > row 21). Distorted *and* band-reachable ⇒ stride wrong.

**Ground truth reasoning:** the fb mblock is `33,107,968 B = 4 × 2^10 × 59 × 137`; **neither 4320 nor 4352 divides it**, so the true stride is not 1080×4-aligned or the size includes padding — can't derive stride from size. Bands prove `fb+0`=top and the geometry is linear, but not the exact px/row. The panel is `nt36672c_tianma_fhdp` (FHD+, 1080×(2400|2408)), DSI **VDO 90 Hz**. Stock LK prints `gd:fb_addr=..., (wxh)=(%dx%d), bpp=%d` but kaiho replaced it so that line is gone from expdb; kernel-side format is a different fb.

**Calibration build (this session):** new `kaiho_fb_calib()` in `kaiho_text.c` draws, at the end of `platform_early_init` so it survives into the panic halt: a solid **300×300 white square** at assumed stride 4320, plus the same test string rendered at **three candidate strides** in distinct colours:
- **red** `RED = STRIDE 4320`
- **green** `GRN = STRIDE 3480`
- **blue** `BLU = STRIDE 2408`
- white `SQUARE BELOW = 4320`

Gated by `KAIHO_FB_CALIB` (default **1**, `target/mt6789-rock_kaiho/rules.mk`).

**How to read it (photograph the screen):** the candidate colour whose string is **clean/undistorted** is the true stride. Also, the white square's on-screen aspect ratio = `4320 / true_stride` (wider-than-tall ⇒ true stride larger; taller-than-wide ⇒ smaller). Set `FB_ROW_PX` in `kaiho_text.c` to the winning candidate (and update `FB_STRIDE = FB_ROW_PX*4`), set `KAIHO_FB_CALIB=0`, rebuild, repackage.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`6fadc711…`**, 2,792,544 B (lk.bin 115,672 B; `kaiho_fb_calib=0x50f03400`). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

### 5.19e — stock-LK fb reverse-engineering + definitive diagnostic build (2026-10-15 23:35 UTC)
User: the `6fadc711` calibration image **did not appear at all**, text still distorted, same panic (`pc=platform_halt+0x4`, `lr=0x50f04ba8`, expdb18). "No calib at all" is the key: `kaiho_fb_calib()` is the **last** thing in `platform_early_init`; if it never drew, kaiho **panics inside `platform_early_init` before its end** (consistent with the earlier "stuck on purple" = stage 6, after `gpt_init`, before the old stage-7 `pmm_add_arena`/end).

**Stock-LK fb investigation (rock-fenrir/bin/stone.bin = lk.img, LK part @0x200, base 0xffff000050f00000):**
- fb geometry format string `gd:fb_addr=0x%08lx, (wxh)=(%dx%d), bpp=%d` at `0x50f91934`; the printer + the "compute size" code is at **`0x50f36a80`**: `ldp w2,w3,[x0,#20]` = **width=@+20, height=@+24**; `w4=(bits+7)>>3` = **bytes/pixel @+16**; `size = width × bytes_per_pixel × height` stored @+8; **`stride = width × bytes_per_pixel` with NO padding** in stock LK's math. bpp is an enum `[x0,#12]` ∈ {0..5}.
- Panel config (`0x50f4a238`, `nt36672c_tianma`): `mov x9,#0x438; movk x9,#0x968,lsl#32; str x9,[x19,#24]` ⇒ **width=1080 (0x438), height=2408 (0x968)** packed into the LCM param struct; the LCM struct is memset to 0x698 bytes. bl2_ext's `disp_init` prints `fb_base:0xfe06c000, fb_va:0xffff000000200000, size:33107968` (this fb_va is bl2's mapping; kaiho maps the same phys at `0xffff0000fe06c000`).
- **Could not extract the runtime bpp** (it's built in bl2_ext at runtime; kernel fb is a different device). The 33,107,968-byte fb mblock factors as `4×2^10×59×137` — divisible by neither 4320 nor 4352, so the mblock is a padded pool, not an integer number of frames; stride can't be derived from it.
- The "band reaches row 21" observation (text glitched *in sync with the band cycling*) still implies **stride < 4161** (2 MiB / stride > 504). Candidates: 4320 (32bpp), **3240 (24bpp/RGB888)**, 2160 (16bpp), 3480.

**New diagnostic build `224d4b12…` (one shot, answers everything):**
1. **`kaiho_progress` now fills only a 256 KiB block** at `fb+0` (was 2 MiB) so it **no longer paints over the on-screen text**; the numeric stage slot moved to `fb+0x3F000` (inside the small block). Added **fine stages** (0..14): 7=after TOPRGU wdt-disable, 8=after `pmm_add_arena`, 9=end of `platform_early_init`, 10=`platform_init` enter, 11=after `mt_clock_init`, 12=after `mt_msdc_probe`, 13=after `load_device_tree`, 14=end of `platform_init`. So even by **colour alone** (which is reliable) we can localise the panic to a single call.
2. **`kaiho_fb_calib()` now draws three solid 200×200 squares** (no font) at the very top: **red=stride 4320, green=3240, blue=2160** (x=0/300/600). Solid blocks are immune to glyph bugs; the **one that appears as a perfect square (not sheared, not vertically squished) is the true stride**. Called both at the start and the end of `platform_early_init`.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`224d4b12…`**, 2,792,544 B (lk.bin 115,672 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**How to read (photograph the screen):** (a) the small **colour block at the very top** names the last stage (see the 0..14 table in `platform.c:kaiho_progress`) — this is the reliable panic localiser; (b) the **three squares**: tell me which colour is the clean square, giving the true stride; (c) if the text below is now readable, it names the panic directly. Report all three.

### 5.19f expdb19 — instrumented build IS running (pc moved), but fb channel unproductive; dual-surface fix (2026-10-15 23:50 UTC)
User: `224d4b12` — still purple at top, blue+yellow at bottom, no squares, text distorted. **But the register dump changed**: `pc=0x50f02bc4 = platform_halt+0x4`, `lr=0x50f04d28 = panic+0xa8` (expdb19 `hhh.txt:251841`), which matches the **new** build's symbol layout (`platform_halt=0x50f02bc0`, `panic=0x50f04c80`), so the new code **is** running (the earlier `0x50f02964`/`0x50f04ba8` were the previous build). The panic class is unchanged: `panic()` → `platform_halt` (still `esr_el2:56000000` SVC, `sctlr_el1:34d4d91d`).

**Stride re-derived (stride IS ~4320):** start.S paints blue at `fb+0x600000` and yellow at `fb+0x800000` and the user consistently sees them at the **bottom** (yellow below blue); for those to be visible on a 2408-row panel, `stride ∈ [3480,4320]` ⇒ **4320 (32bpp) is correct**. Font bitmap verified correct on the host. So the distortion is **not** a font/stride bug.

**Real cause of the invisible text/squares:** §5.6 — the live splash is often scanned from the **`system_lk2_dec-logo` buffer (`0x13e5e7000`)**, not the main fb. The *old* working colour bands wrote **both** surfaces (`fb_fill` wrote `fb+0` AND `dec-logo`); my new `fb_fill_progress`, `kaiho_fb_text` and `kaiho_fb_calib` wrote **only `fb+0`**. So when the display scans the dec-logo buffer, our new writes are invisible — exactly the "nothing changed" symptom.

**Fix (this session):** `kaiho_text.c` now writes **both** surfaces (added `DECLOGO_VA_BASE 0xffff00013e000000` + `DECLOGO_PA_OFF 0x005e7000`, a `fb_bases[2]` array, dual writes in `fb_clear_row`/`fb_draw_char`/`stride_square`); `platform.c:fb_fill_progress` also writes both. Rebuilt + repackaged: **`rock-kaiho-fenrir.bin` sha256 `988d0906…`, 2,792,544 B** (lk.bin 115,672 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**The panic is inside `platform_early_init`, between `kaiho_progress(6)` (purple, after `gpt_init`) and `kaiho_progress(7)` (white):** the only code there is `writel(0x22000000, TOPRGU_BASE)` then `pmm_add_arena`. The fine-grained colours (7=after TOPRGU, 8=after arena) in this build will pin it exactly.

**Honest assessment / recommended pivot:** three flashes produced no on-screen progress, so the fb channel is costing more than it returns. The **best next step is to fix the actual panic by reasoning** now that the window is narrowed to `writel`/`pmm_add_arena`, and/or to get **UART** (the only guaranteed channel; `panic()` prints there since §5.18). If UART is truly impossible, the dual-surface build may finally show the message; if it does not, stop the fb iteration and pursue the panic analytically (inspect `pmm_add_arena`/`boot_alloc_mem`/heap with the new arena, and `TOPRGU` mapping).

### 5.19g — shallow-stack clue + panic-caller colour blocks (2026-10-15 23:55 UTC)
**New, reliable clue from the register dump:** `sp=0x50f1fdc0` with `__stack_end=0x50f20000` ⇒ only **0x240 = 576 bytes** of stack used when `platform_halt` was reached. That is a **shallow call depth**, i.e. the panic did **not** happen deep inside `platform_early_init` (uart→gic→gpt→pmm→...), but **early** — around `kernel_init_early`/`thread_init_early` or `lk_main`'s first `lk_primary_cpu_init_level`. This **contradicts** the "purple band = stage 6" reading, confirming again that the on-screen colour reading is unreliable, and aligns with the very first fine-band result (orange = after `kernel_init_early`) — but we *proved* that window is a no-op + non-faulting sysreg writes, so this is a genuine `panic()` (not a fault) from an explicit `panic(...)` call, not an assert (`lr=panic+0xa8`, not `assert_fail`).

Post-`_end` symbols (this build): `__stack_end 0x50f20000`, `__bss_end 0x50f20750`, `_end 0x50f21000`. Scaffolding note: `vm_init_preheap` (`kernel/vm/vm.c:42-70`) calls `mark_pages_in_use(&_start, _end-_start)` and `mark_pages_in_use(boot_alloc_start, boot_alloc_end-boot_alloc_start)`; the pages come from `pmm_alloc_range` which **does not panic** if outside an arena (`vm.c:51` only panics if `arch_mmu_query` fails, i.e. unmapped VA — `_start.._end` and `boot_alloc` are mapped). So `vm_init` is not the panicker.

**Newest build `b6a203a7…`:** `panic()`/`assert_fail*` now call a new `kaiho_panic_addr(__GET_CALLER())` hook that paints the caller address as **four solid 120×200 colour blocks at y=1000..1200** (well clear of the 256 KiB progress block at rows 0-60 and the panic text at rows 22-33), on both live surfaces. Blocks encode byte0 (red), byte1 (green), byte2 (blue), byte3 (grey) of the caller address — **no font needed**, so they render reliably. Reading them gives the exact caller address of the panic (e.g. `0x50f2xxxx`), which maps to a function via `lk.elf.sym.sorted`.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`b6a203a7…`**, 2,792,544 B (lk.bin 119,768 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**Ask the user:** photograph the middle of the screen (y≈1000/2408 ≈ 41% down) and report the **4 block colours** left→right (and whether text above is readable). That yields the panic caller address directly. If the blocks are absent, the fb surfaces are still wrong and we abandon the fb channel.

### 5.19h expdb20 — **STRIDE SOLVED: it is 4352 (1088 px/row), not 4320** (2026-10-16 00:00 UTC)
User flashed `b6a203a7` (panic-addr blocks + dual-surface). **The blocks DID appear** (in front of the splash logo) — so the dual-surface write fixed visibility. They appeared **sheared "/" (up and to the right)**, which is the definitive stride readout.

**Derivation:** each drawn row advances the memory offset by 4320 B. The display reads memory linearly as `(row = off/(4·W_true), col = (off/4) mod W_true)`. Col change per drawn row = `1080 mod W_true` (`W_true = S_true/4`). A **right-lean "/" requires col to DECREASE by a small amount each drawn row** ⇒ `W_true` slightly **> 1080** ⇒ `1080 mod W_true = 1080` maps to a `-8` step when `W_true = 1088` ⇒ **`S_true = 4352`** (1080 px padded to 1088, the standard 16/64-byte-aligned MTK line length). "Up and to the right" also matches `S_true>4320` (block lands ~8 rows higher). **All prior text/calibration was drawn at 4320 ⇒ sheared/garbled; that was the whole problem.**

Also note the expdb20 register dump deepened: `sp=0x50f20db0` (beyond the boot stack), `pc=0x50f02e84 = platform_halt+0x4`, `lr=0x50f05140 = panic+0xc0` — still a `panic()`, now reached with the fb drawing working.

**Fix applied:** `kaiho_text.c` `FB_ROW_PX = 1088` (⇒ `FB_STRIDE = 4352`); `kaiho_panic_addr` blocks now drawn at 4352; `kaiho_fb_calib` reduced to one sanity rectangle at 4352. Rebuilt + repackaged: **`rock-kaiho-fenrir.bin` sha256 `7de5f0c8…`, 2,792,544 B** (lk.bin 115,672 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**Expected:** with stride 4352 the status lines, the `-- PANIC --` text, and the caller-address colour blocks should now render as a **clean rectangle / readable text**. Report the colour blocks (byte0=R, byte1=G, byte2=B, byte3=grey of the panic caller address) and any readable text — that names the bug. **This should be the last diagnostic iteration.**

### 5.19i expdb21 — **TEXT IS READABLE; the bug is a real DATA ABORT (EC 0x25) → `panic("die")`** (2026-10-16 00:15 UTC)
User flashed `7de5f0c8` (stride 4352). **The on-screen text is now readable** (though mirrored/rotated — see below). Screen showed:
```
SYNC EXC ec=25
-- PANIC --
die
```
**This is the answer we've been chasing for 20 dumps:** the failure is a **synchronous data abort from same EL (EC 0x25)**. `kaiho_fault_report()` (called at the top of `arm64_sync_exception`, `arch/arm64/exceptions_c.c`) painted `ec=25`; the handler's fault table is empty so it fell through to `dump_iframe()` + `panic("die")` (`exceptions_c.c:221`) → `platform_halt` → WDT. This matches the *original* §5.16/§5.17 diagnosis (EC 0x24/0x25) — that was **correct all along**; it only *looked* gone because the fb text was unreadable at stride 4320. Register dump `expdb21`: `pc=0x50f02e84=platform_halt+0x4`, `lr=0x50f05060=panic+..`, `sp=0x50f1fdb0`, `esr_el2:56000000` (that EL2 ESR is the normal SVC, not the abort — the abort's ESR/FAR is in `esr_el1`/`far_el1`, captured only by `kaiho_fault_report`).

**Row-collision bug fixed:** `kaiho_fault_report` drew `ESR/FAR/ELR` at rows 22-23, which the panic screen (`-- PANIC --` row 22, message rows 23-32) **overwrote** — that's why the user saw only `ec=25`, `-- PANIC --`, `die`. Now the fault report writes `ESR/FARlo` at row 34 and `FARhi/ELRlo` at row 35 and `ELRhi/ISS` at row 36, clear of the panic screen.

**Display is mirrored/rotated:** text reads but appears mirrored, and the colour blocks that were drawn lower-left appear upper-left; the rectangle is taller than wide. So the panel likely scans the fb **180°-rotated** relative to our writes (doubled by the x-offset). Cosmetic for now — the text is still legible enough to read hex — but worth flipping if it hampers reading FAR.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`33366408…`**, 2,792,544 B. Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**Ask the user:** report the **`ESR=` / `FARlo=` / `FARhi=` / `ELR` hex** lines (rows 34-36) and/or the 4 colour blocks. The FAR names the exact faulting address — with it we fix the abort directly (the last real unknown).

### 5.19j expdb22 — **ROOT CAUSE FOUND AND FIXED: `bc_sram_checkpoint()` wrote a bare physical address under the MMU** (2026-10-16 00:25 UTC)
User read the rows (mirrored but legible):
```
ESR  = 0x96000044   -> EC 0x25 (data abort, same EL), ISS 0x44 -> DFSC 000100 = translation fault, level 0
FAR  = 0xffff0000_0011d800   -> the faulting address is the BARE PHYSICAL 0x0011D800
ELR  = 0xffff0000_50f03630   -> = bc_sram_checkpoint+0x10 (bc_sram_checkpoint = 0x50f03620)
ISS  = 00044
```
**FAR `0x0011d800` is `BC_SRAM_ADDR`** (`breadcrumb.h:18`), and **ELR is inside `bc_sram_checkpoint()`** (`breadcrumb.c:22`). The WRAP persona maps SRAM phys `0x00100000` at kernel VA `0xffff000000100000` (`platform.c` `mmu_initial_mappings`), **not identity-mapped**. `bc_sram_checkpoint()` was writing the **raw physical** `0x0011D800` → level-0 translation fault → `arm64_sync_exception` (empty fault table) → `dump_iframe`/`panic("die")` → `platform_halt` → WDT. **This is the entire bug that has blocked the WRAP path since §5.12**; it only looked absent because every screen readout was garbled by the 4320-vs-4352 stride error. `bc_sram_checkpoint` is called throughout `platform_early_init`/`platform_init`, so the first call after the MMU is on aborts.

**Fix (`breadcrumb.c`):** added `BC_KVA(pa) = pa + 0xffff000000000000` and route **all** breadcrumb writes through it — `bc_sram_checkpoint()` (SRAM `0x0011D800` at `0xffff00000011d800`) **and** `bc_puts()` (DRAM log `0x48081000`, pstore `0x48090000`, both also bare-physical and would have faulted next). Verified no raw-physical breadcrumb access remains.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`3848271c…`**, 2,792,544 B (lk.bin 115,672 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**Also worth doing (cosmetic, deferred):** the display reads the fb **180°-rotated/mirrored** vs our writes (text legible but mirrored; blocks that were lower-left appear upper-left). Not blocking; a flip can be added to `kaiho_text.c` later.

**Expected next:** with the breadcrumb abort gone, kaiho should progress past `platform_early_init` into `platform_init` (T2.3a clock/msdc/dtb) and the colour band should advance to **dk-blue (14)**/green. Watch for the next distinct failing stage (colour block + status line). This is the real milestone: the WRAP BL33 now reaches C and runs through its early init.

### 5.19k expdb23 — **SECOND bare-physical MMIO abort fixed (`writel` on TOPRGU); orientation self-test added** (2026-10-16 00:47 UTC)
After the breadcrumb fix, the abort moved (as expected — the next bare-physical access):
```
ESR=96000044 (EC 0x25, DFSC L0 translation fault)
FAR=0xffff0000_10007000   -> TOPRGU_BASE (bare physical)
ELR=0xffff0000_50f02734   -> platform_early_init+0x1d4 = the str in writel(0x22000000, TOPRGU_BASE)
```
**Root cause:** LK's generic `writel(v,a)`/`readl` (`top/include/lk/reg.h:95`) write the **bare** address, but the mediatek convention (`READ/WRITE_REGISTER_UINT32` in `mt_typedefs.h:95-111`, and `mt_reg_sync_writel` in `sync_write64.h`) ORs `0xffff000000000000`. `platform.c` used raw `writel()` at the 3 TOPRGU sites (WDT disable + SWSYSRST) → unmapped → abort. GIC/GPT MMIO did **not** fault because they go through `DRV_*`/`mt_reg_sync_*` (offset-correct).

**Fix:** replaced all three `writel(...)` with `DRV_WriteReg32(...)` (offset-correct). Audited: **no bare `writel`/`readl`/`writeb`/`readb` MMIO remains** in `platform/mediatek/` or `arch/arm64/`; all 43 register accesses use the offset-adding macros.

**Orientation (mirror) fix + self-test:** `kaiho_text.c` now routes every pixel through `put_px()` with an orientation transform (bit0 = mirror X, bit1 = mirror Y). `kaiho_fb_set_orient(KAIHO_FB_ORIENT)` is called at the start of `platform_early_init`; `KAIHO_FB_ORIENT` is a new build knob (`target/mt6789-rock_kaiho/rules.mk`, default 0). `kaiho_fb_orient_selftest()` draws four "F"s at row 60 in orientations normal / mirror-X / mirror-Y / 180 — photograph and pick the one that reads as a correct "F", then set `KAIHO_FB_ORIENT` to that value (1/2/3) and rebuild.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`d7db743e…`**, 2,792,544 B (lk.bin 119,768 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

**Ask the user:** (1) did the colour band advance past purple (to white/spring/magenta/dk-purple… = stages 7-14)? (2) which of the four "F"s reads correctly? (3) any new panic message. With the two bare-physical aborts fixed, this build should finally run into `platform_init` (T2.3a).

### 5.19l expdb24 — **BREAKTHROUGH: kaiho runs through `platform_init` with NO panic and NO bootloop** (2026-10-16 10:20 UTC)
Flashed `d7db743e` (breadcrumb VA fix + `writel`→`DRV_WriteReg32` fix + orientation self-test). Result:
- **Screen (decisive):** white text **`P platform_init enter`** (kaiho's `platform_init` status line, stage 10) with **no `-- PANIC --`, no `die`, no `SYNC EXC`**. The top progress band now reaches **pink/magenta (stage 9 = end of `platform_early_init`)** and a **green band appears mid-screen (stage 3 / `platform_init`'s `FB_BAND3_OFF` fill)** — i.e. `platform_init` ran to completion.
- **The device no longer boot-loops.** It sits in the completed-init/idle state (kaiho disables the WDT via TOPRGU, so there is no reset).
- `expdb24` (110 KB — tiny) contains **no `watch dog timeout` and no `is abnormal boot: 1`** anywhere (both counts 0). Its stock-LK strings (`Wait for boot linux`, `mt_boot`) are a ring leftover from a stock-`lk.img` boot; kaiho's own output is UART-only and not persisted (so expdb has no kaiho strings — expected).

**Conclusion — the WRAP bring-up is UNBLOCKED.** The two stacked bare-physical-address data aborts (SRAM breadcrumb `0x0011d800`, then TOPRGU `0x10007000`) were the entire blocker since §5.12; both are fixed. kaiho now runs as BL33: entry → `lk_main` → `kernel_init_early` → `arch_early_init` (MMU/vectors) → `platform_early_init` (UART/GIC/GPT/PMM) → `kernel_init` → `platform_init` (T2.3a clock/MSDC/DTB) with no fault.

**Still cosmetic / minor:**
- Display is **mirrored** (text readable but reversed; four "F" self-test glyphs appear as stray `i`/`f` strokes overlapping the bands). `KAIHO_FB_ORIENT` (default 0) selects the transform; need the user to report which of the four Fs reads correctly, then set it (1/2/3) and rebuild. Not blocking.
- `kaiho_progress` still paints the small top band + the debug rows; can be reduced once bring-up is done.

**NEXT (real work, plan Stage B):** kaiho now completes init but does **nothing at the end** (`apps_init()` runs, `lk_main` returns, `arch_reset` halts). To proceed toward native Linux: implement the actual **boot flow** — load the kernel/DTB from storage (`mt_msdc`/UFS real driver, T2.3b) or chainload, set up the ARM64 Linux boot handoff (x0=DTB, x1..x3=0, drop to EL1/EL2 per ATF), and jump. The RAM-only `fastboot boot`/T2.3b work (§4) is now reachable because the BL33 crash is gone.

### 5.19m — "mirror" was a FONT BIT-ORDER bug, not a display flip (2026-10-16 17:30 UTC)
The user asked to fix the mirrored text. Root cause found: **`fb_draw_char()`/`stride_char()` rendered each glyph with `LSB = leftmost` (`bits >> gx`), but the embedded `font8x8_basic` glyphs are `MSB = leftmost`.** So every glyph came out **horizontally mirrored** (F stem on the right, L mirrored, C gap on the wrong side) — verified by rendering both ways on the host. The display itself is **not** flipped (the top progress band is at screen top and the status text below it, i.e. normal orientation).

**Fix:** changed both renderers to `(bits >> (GLYPH_W - 1 - gx)) & 1`. The `put_px()` orientation transform (`KAIHO_FB_ORIENT`, default 0 = identity) is retained only as a no-op safety for a real display flip if one is ever found.

**Corner-marker confirmation:** `kaiho_fb_orient_selftest()` now draws four solid 180×180 markers at native corners (TL=RED, TR=GREEN, BL=BLUE, BR=WHITE) so the user can confirm no display flip: if screen TL=RED/TR=GREEN/BL=BLUE/BR=WHITE, orientation is normal (0).

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`dbb85cbd…`**, 2,792,544 B (lk.bin 119,768 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

### 5.19n — VERIFIED ON DEVICE: readable, upright text + corner markers correct (2026-10-16 10:40 UTC) — **WRAP bring-up DONE**
User flashed `dbb85cbd` and reports: **"everything, the text and the four squares are in their respected place and perfectly readable!"** So:
- On-screen text renders **upright and legible** (font bit-order fix works).
- The four corner markers land in their correct screen corners (TL=RED, TR=GREEN, BL=BLUE, BR=WHITE) ⇒ display orientation is **normal**, `KAIHO_FB_ORIENT=0` is correct. No display flip.
- Combined with §5.19l (no panic, no WDT, reached `platform_init`), the **WRAP/BL33 bring-up is complete and verified**.

### 5.20 — **T2.3b: real boot flow implemented (storage + load + handoff)** (2026-10-16 20:55 UTC)
Built the actual "boot Linux" path on top of the working WRAP BL33. New sources in `kaiho/platform/mediatek/mt6789/` (+ headers in `include/platform/`): `mt_boot.c` (handoff), `mt_bootimg.c` (Android boot/vendor_boot parser), `mt_gzip.c` (gzip inflate), `mt_ufs.c` (UFSHCI polled read), `mt_linux.c` (orchestration). Gated by a new build knob **`KAIHO_BOOT_LINUX`** (default 0 in `target/mt6789-rock_kaiho/rules.mk`); the delivered combo is built with `=1`.

**Key facts established this session (do not re-derive):**
- **Storage is UFS, not eMMC.** `bl2_ext` string `"%s:disable mmc0 when ufs boot"` + expdb `[UFS] ufs init OK` (SK Hynix HN8T062EHKX039, UFS 2.2, HS-G3 1-lane) confirm the boot device is `ufshci@11270000` (`mediatek,mt8183-ufshci`). `mt_reg_base.h` mislabels `0x11270000` as `USB3_BASE`/`ICUSB_BASE` — it is the UFSHCI on this SoC. MSDC0/eMMC is **not** populated, so an SDHCI driver is useless here.
- **UFS LU2 partition byte offsets** (from `MT6789_Android_scatter.xml`, region `UFS_LU2`, block 4096): `lk_a 0x2d60000`, `boot_a 0x2da0000`, `vendor_boot_a 0x31a0000`, `dtbo_a 0x35a0000`, `lk_b 0x53e0000`, `boot_b 0x5420000`, `userdata 0x308800000`. LU0/LU1 are the 4 MiB UFS boot LUNs.
- **boot_a is an Android boot image v4**: `kernel_size 16538700` and the kernel is **gzip** (`1f8b`, i.e. `Image.gz`); ramdisk is LZ4; `header_version 4`, page 4096. The decompressed arm64 `Image` is **38,670,796 B**, `text_offset=0` ⇒ **entry = 0x40000000**, `image_size=0x24a0000`.
- **DTB is in vendor_boot_a**, not boot_a: `VNDRBOOT` v4, `vendor_ramdisk_size 32913355`, `dtb_size 195763`, `dtb_addr 0x47c80000`. The vendor dtb section is a **dt_table** (magic `0xd7b7ab1e`) with the raw FDT (`d00dfeed`, totalsize 195699) at **+64**; `bootimg_find_fdt()` locates it.
- **Handoff contract (ATF SMC `MTK_SIP_KERNEL_BOOT_AARCH64 = 0xC2000115`)**, recovered from stock LK (`rock-fenrir/bin/stone.bin`): tail at `0x50f0d580` → trampoline `0x50f15cb4` → `smc #0` with **x0=0xC2000115, x1=kernel entry, x2=DTB, x3=0, x4=1**. The `"%s:%d: booting linux @ %p, ramdisk @ %p (%d) dtb @ %p (%d)"` format string at `0x50f80bbf` proves x20=kernel, x21=DTB. kaiho issues the same SMC (no MMU gymnastics needed — ATF controls the EL/entry).

**Implementation notes / caveats:**
- `mt_ufs.c` **reuses** the preloader-initialised controller (no vendor UniPro/M-PHY re-init): probe CAP/VER/HCS/HCE, program `UTRLBA` to kaiho-owned descriptors, `UTRLRSR=1`, a `DME_GET PA_CONNECTEDTXDATALANES` liveness check, then polled SCSI `READ(10)` (UTR DBC = bytes−1, DD=UTP_DEVICE_TO_HOST(2)<<25, command_type=SCSI(0)<<28, interrupt bit24; PRDT base/upper/size). Reads are chunked at 64 blocks (256 KiB)/command. If the controller was left disabled/hibernated by the chain, the read will fail with a reported OCS — that is the main unknown to confirm on device.
- Memory windows used (kaiho maps phys `0x40000000..0x80000000`): compressed-kernel staging `0x49000000`, decompressed `Image` `0x40000000`, FDT `0x47c80000` (MTK default, from vendor_boot `dtb_addr`).
- **Host-verified** (this session, on the real images): `mt_gzip.c` inflates the actual 16.5 MB `Image.gz` → 38,670,796 B with `ARM\x64` magic and `text_offset=0`; `mt_bootimg.c` parses `boot.img` (hver 4, ksize 16538700) and `vendor_boot.img` (hver 4, dtb_size 195699, FDT `d00dfeed`).

**Artifacts (this build):** `kaiho/build-mt6789-rock_kaiho/lk.bin` = **123,864 B** (sha256 `a44f5787…`, 16.9% of the 730,552 slot); `rock-kaiho-fenrir.bin` = 2,792,544 B (sha256 `e68cedcc…`), built with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1`. Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`. Rebuild with `KAIHO_BOOT_LINUX=0` for the pure bring-up console.

**What to look for on device:** after the `platform_init` status, the screen shows `L boot: probing UFS...` → `L UFS ok` → `L boot_a parsed` → `L reading kernel...` → `L inflated ok` → `L DTB ready -> booting`. If it stops, the last `L …` line names the failing stage; the read-failure path also draws `L hdr rd err=… ocs=… is=… rsp=…` (and `mt_ufs_last_ocs/is/rsp` are logged over UART1). On success Linux takes over (kaiho does not return).

### 5.20b — first device test + fix: UPIU header must be big-endian (2026-10-16 21:10 UTC)
Flashed `e68cedcc…`. Screen showed `L UFS ok` then `L boot hdr read failed` (device hung, no bootloop). So **UFS probe + init + the `DME_GET PA_CONNECTEDTXDATALANES` liveness check all succeeded** — the controller/link is alive and reachable — but the polled `READ(10)` failed. expdb25 contained only stock-LK UFS logs (kaiho's output is UART-only, not persisted), so the screen was the only signal.

**Root cause:** the UPIU header dwords (`dword_0..2`) are **big-endian** (`__be32` per the UFS spec / Linux `struct utp_upiu_header` / U-Boot `UPIU_HEADER_DWORD` which wraps `cpu_to_be32`), but `mt_ufs.c` stored them little-endian. The device therefore read the transaction type as `0x00` (invalid) and never completed the command. **Fix:** `UPIU_HEADER_DWORD()` now wraps `__builtin_bswap32()`, and `exp_data_transfer_len` uses `__builtin_bswap32()` too (verified: `rev` in `ufs_read10` disasm).

Also hardened: `mt_ufs_init()` now **stops** the UTRL (`UTRLRSR=0`) before reprogramming `UTRLBA`/`UTRLBAU` (the base is only writable while stopped), clears `UTRLCLR`, then re-runs; and `ufs_read10()` records the response-UPIU transaction code (`mt_ufs_last_rsp()`) alongside OCS/IS for on-screen diagnosis.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`54b2eb92…`**, 2,792,544 B (lk.bin 123,864 B). Flash `fastboot flash lk_a rock-kaiho-fenrir.bin`; revert `fastboot flash lk_a lk.img`.

### 5.20c — second device test: OCS=7 → full host re-init (2026-10-16 21:30 UTC)
Flashed `54b2eb92…`. Screen: `L UFS ok` → `L boot hdr read failed` → `L hdr rd err=-20 ocs=7 is=1 rsp=00`. So the big-endian UPIU fix moved us past the earlier failure, but the READ(10) still fails: the transfer request **completed** (`is=1` = UTP_TRANSFER_REQ_COMPL) with **OCS=7 (FATAL_ERROR)** and **no response UPIU** (`rsp=0`). UIC commands (DME_GET) still worked, so the UniPro **control** path was alive while the **UTP data** path was not.

**Root cause / fix:** reusing the preloader's controller state is not sufficient — the controller must be fully (re)initialised by kaiho the way U-Boot/Linux `ufshcd` do. `mt_ufs.c` was rewritten to run the standard sequence:
1. `ufs_hba_enable()`: stop the controller (HCE=0, wait), MTK vendor quirk `REG_UFS_XOUFS_CTRL (0x140) |= 0x80` (documented workaround for the abnormal ERR_CHK host hang), start (HCE=1), wait for the 1→0→1 completion, enable UIC interrupts.
2. `ufs_link_startup()`: MTK pre-link DME tweaks (`VS_UNIPROPOWNDOWNCONTROL=0`, `PA_LOCAL_TX_LCC_ENABLE=0`, clear `VS_SAVEPOWERCONTROL` deep-stall bit), then `UIC_CMD_DME_LINK_STARTUP` (0x16) with retries and `DEVICE_PRESENT` check. (Deliberately did **not** copy U-Boot's `PA_SCRAMBLING=savepower` line — it looks like a copy-paste bug and would risk killing the link.)
3. `ufs_make_operational()`: enable interrupts, `UTRIACR=0`, program UTRL **and** UTMRL base addresses, wait for `UTRLRDY|UTMRLRDY`, then `UTMRLRSR=1`/`UTRLRSR=1`.
Delays use the GPT4 free-running counter at 13 MHz (`GPT4_1US/1MS_TICK`), the same clock platform.c already relies on. READ chunk reduced to 32 blocks (128 KiB). New on-screen diagnostics: `L UFS init failed stage=<1|2|3>` (1=hba_enable, 2=link_startup, 3=make_operational) via `mt_ufs_init_stage()`.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`95575ce0…`**, 2,792,544 B (lk.bin 123,864 B).

### 5.20d — third device test: hang in the new init → bounded + instrumented (2026-10-16 22:02 UTC)
Flashed `95575ce0…`. The screen stopped at `L boot flow: starting` + `L boot: probing UFS...` — it never reached `L UFS ok`/`L UFS init failed`, i.e. it **hung inside `mt_ufs_probe()` or the new `mt_ufs_init()`** (`kaiho_status` renders immediately via `kaiho_fb_text`, so the last drawn row is the true stop point). Two suspects in that build: the added vendor-register read `REG_UFS_MTK_IP_VER (0x2240)` (a gated domain that can bus-stall) and the `ufs_mdelay`/`ufs_udelay` loops (GPT4 counter only *assumed* to advance).

**Fixes:**
- `mt_ufs_probe()` no longer touches vendor registers — only standard CAP/VER/HCS/HCE (the 256 MiB `io` device mapping at 0x10000000 does cover 0x11272240, so it was not a fault, but a stall is possible; the read is non-essential).
- `ufs_udelay`/`ufs_mdelay` now take an **iteration guard** (100 M) so a non-advancing GPT4 counter can never hang the flow forever.
- Added per-step on-screen markers on **row 2** (`kaiho_fb_text` clears the row first, so the last value names the hanging step): `L ufs: hba_enable (stop)` → `L ufs: xoufs quirk` → `L ufs: hba_enable (start)` → `L ufs: pre-link dme` → `L ufs: link_startup cmd` → `L ufs: make_operational`.
- `mt_ufs_init()` is now **best-effort**: it attempts every step, records the first failing stage, and returns; `mt_linux.c` draws `L UFS init stage=<1|2|3> (continuing)` and still attempts the read, so one flash yields both the init stage and the read result. Read timeout reduced from ~20 s to ~2 s.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`8f3d77ad…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20e — fourth device test: no hang, but HCE reset left HCS unready (2026-10-16 22:12 UTC)
Flashed `8f3d77ad…`. Screen progressed (no hang) through `L ufs: hba_enable (start)` → `L ufs: link_startup cmd` → `L ufs: make_operational` → `L UFS init stage=3 (continuing)`. So **stage 3 = `make_operational` failed: HCS did not report `UTRLRDY|UTMRLRDY`**. i.e. the full HCE 1→0→1 reset *stopped* the controller OK but it did not come back with ready lists — whereas before the reset (first OCS=7 run) the controller was still up enough for `DME_GET`. Steps took seconds each, which also flagged the delay source.

**Root causes / fixes:**
- **Delays were unreliable.** The GPT4 free-run counter is not actually advancing at 13 MHz in this build (each `ufs_mdelay` was hitting its 100 M-iteration guard → seconds per step, and UIC timeouts mis-timed). Delays now use the **ARM generic timer (`CNTPCT_EL0`/`CNTFRQ_EL0`)**, a CPU system counter independent of SoC clock gating (verified `mrs x?, cntpct_el0`/`cntfrq_el0` in the disasm).
- **The HCE reset made things worse.** bl2 already left the controller usable (its UTRL list was live), so `mt_ufs_init()` now tries **Path A first: reuse** — stop both lists (`UTRLRSR=0`, `UTMRLRSR=0`), point `UTRLBA`/`UTMRLBA` at kaiho's descriptors, wait for HCS ready, then run. Only if that fails does it fall back to **Path B (HCE reset + link startup)**. This directly tests the "UTRLBA write was ignored while the list was running" hypothesis with minimal disturbance.
- Read-failure line now also reports HCS: `L hdr err=… ocs=… is=… rsp=… hcs=…`; `mt_ufs_last_hcs()` added.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`34db290e…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20f — fifth device test: lists fixed, transfer still fatal → link was hibernated (2026-10-16 22:24 UTC)
Flashed `34db290e…`. Screen: `L UFS ok` → `L boot hdr read failed` → `L hdr err=-20 ocs=7 is=1 rsp=00 hcs=10f`.

`hcs=0x10f` = DP|UTRLRDY|UTMRLRDY|UCRDY all set → **Path A (reuse lists) now works**: the controller is healthy *and* the UTRL/UTMRL are kaiho's. So the earlier "UTRLBA write ignored while running" theory was right for the list setup. But the transfer still returns **OCS_FATAL_ERROR with `rsp=00` (no response UPIU)** — the command never crossed the link. `is=1` means the request completed (with the error).

**Diagnosis:** the UniPro link is hibernated. bl2 finished its reads, then ATF/LK ran for seconds; with the auto-hibernate idle timer armed, the link entered HIBERN8. UIC/DME commands still work (they proved so via `DME_GET`), so the controller looks ready, but a UTP data transfer gets no response and the host reports FATAL.

**Fix (`ufs_wake_link()`, run after Path A/B succeeds):**
- write 0 to `REG_AHIT` (auto-hibernate idle timer, 0x18) to stop it re-hibernating;
- `DME_SET VS_UNIPROPOWERDOWNCONTROL = 0` (force non-LPM);
- `UIC_CMD_DME_HIBER_EXIT (0x18)` to wake the link;
- `DME_GET PA_ACTIVETXDATALANES (0x1560)` for diagnosis (0 ⇒ still hibernated/never linked).
The read-failure line now reports it: `L hdr err=… ocs=… rsp=… hcs=… d=…` where `d = hiber_exit_rc | (active_lanes << 8)`.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`df725eb9…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20g — sixth device test: link is healthy, so it is the transfer itself (2026-10-16 22:30 UTC)
Flashed `df725eb9…`. Screen: `L UFS ok` → `L boot hdr read failed` → `L hdr err=-20 ocs=7 is=1 rsp=00 hcs=10f d=100`.

`d=0x100` decodes as **hiber_exit rc = 0, `PA_ACTIVETXDATALANES` = 1** → **the link is active with one lane** (HS-G3-1-lane, matching expdb). So the link-wake worked and hibernation is **ruled out**: controller healthy (HCS=10f), link healthy (1 active lane), lists are kaiho's — yet the transfer still returns OCS=7 with `rsp=00`.

**Conclusion:** the fault is in the *transfer itself* (UPIU/PRDT/UTRD handling or a controller quirk), not link state or list setup. Next build adds a decisive split: on read failure it issues a **zero-data SCSI TEST UNIT READY** (no PRDT, no data) and then retries the read once. A TUR result separates a broken *command* path from a broken *data* path:
- `tur ocs=0 rsp=21` ⇒ command path fine, fault is the READ/data path (PRDT, transfer length, LUN).
- `tur ocs=7 rsp=00` ⇒ even a no-data command fatals ⇒ systemic UTRD/UPIU/controller issue.

New screen rows: `L tur ocs=… rsp=…` and `L retry ocs=… rsp=…` / `L retry read OK`.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`7960cb5f…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20h — seventh device test: FOUND IT — UTRD `command_type` must be 1, not 0 (2026-10-16 22:36 UTC)
Flashed `7960cb5f…`. Screen: `L hdr err=-20 ocs=7 rsp=00 hcs=10f d=100` → `L tur ocs=7 rsp=00` → `L retry ocs=7 rsp=00`.

**The zero-data TEST UNIT READY also fatally errored with no response UPIU.** So it is not the READ CDB, LUN, PRDT, data length or link state — *every* UTP transfer is rejected, while UIC/DME commands work. That narrowed it to the UTRD itself.

**Root cause (a real bug):** the UTRD DW0 `command_type` field (bits 28-31 of the little-endian `request_desc_header`) is **`UTP_CMD_TYPE_UFS_STORAGE = 1`**, not 0. I had conflated it with the *UPIU* `command_set_type` (which is `UPIU_COMMAND_SET_TYPE_SCSI = 0`). Evidence:
- Linux `include/ufs/ufshci.h`: `UTP_CMD_TYPE_SCSI = 0x0`, `UTP_CMD_TYPE_UFS_STORAGE = 0x1`; and `ufshcd.c:2729` sets `lrbp->command_type = UTP_CMD_TYPE_UFS_STORAGE` for normal storage requests, then `h->command_type = lrbp->command_type`.
- U-Boot `ufshcd_prepare_req_desc_hdr`: `dword_0 = (data_direction << 25) | (0x1 << 28) | UTP_REQ_DESC_INT_CMD` — i.e. command_type = 1.
Using 0 made the controller reject every transfer with `OCS_FATAL_ERROR` and no response UPIU (consistent across READ and TUR, healthy HCS and active 1-lane link).

**Fix:** both UTRD DW0 sites (READ path and the TUR probe) now use `(1u << 28)`. The UPIU `command_set_type` stays 0 (SCSI) — those are two different fields.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`ae8a716b…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20i — eighth device test: `command_type` fix confirmed; now OCS_PEER_COMM_FAILURE (2026-10-16 22:40 UTC)
Flashed `ae8a716b…`. Screen: `L hdr err=-20 ocs=0 rsp=00 hcs=10f d=100` → `L tur ocs=5 rsp=00` → `L retry ocs=0 rsp=00`.

The UTRD `command_type=1` fix **worked** — the systemic OCS_FATAL_ERROR is gone and the command now reaches the UTP layer. New symptom:
- `tur ocs=5` = **OCS_PEER_COMM_FAILURE** — the UniPro link reports a communication failure with the device during the command.
- `err=-20` in the read comes from the read loop bailing on `is & (UIC_ERROR|UIC_LINK_LOST)`; the `ocs=0` there is a stale value (g_last_ocs is only set after a *successful* wait), not a real success.
So: controller + UIC path fine, but UPIU data transfers fail at the link level — the device side of the UniPro link is stale after the multi-second boot gap.

**Fix attempt:** `mt_ufs_init()` now runs **UniPro link startup first** (MTK pre-link DME tweaks + `UIC_CMD_DME_LINK_STARTUP`, retries, `DEVICE_PRESENT` check), then makes the host operational (programs UTRL/UTMRL, run). **No HCE toggle** (that left HCS not ready, §5.20e). Order matches Linux: link startup → make operational. Auto-hibernate disabled (`REG_AHIT=0`).

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`a301efc3…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20j — ninth device test: link startup did not change PEER_COMM_FAILURE; add link dump (2026-10-16 22:44 UTC)
Flashed `a301efc3…`. Output identical: `hdr … ocs=0 rsp=00 hcs=10f d=100`, `tur ocs=5 rsp=00`. So UniPro link startup (no HCE reset) returned success (`g_init_stage==0`, init reported `L UFS ok`) yet UPIU transfers still get **OCS_PEER_COMM_FAILURE** with no response. Controller and UIC path healthy; the device-side data path is not usable.

Added `mt_ufs_link_dump()` (called on read failure) which draws on rows 6-9:
- `L lnk pwr=… txg=… rxg=…`  (`PA_PWRMODE`, `PA_TXGEAR`, `PA_RXGEAR`)
- `L lnk ctx=… crx=… atx=…`  (connected TX/RX lanes, active TX lanes)
- `L err uecpa=… uecdl=…`     (UIC PA + data-link error codes)
- `L err uecn=… uect=…`       (UIC network + transport error codes)
This is the decisive data for the next step (vendor UniPro/MPHY init vs power-mode/gear re-negotiation).

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`9fc68012…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20k — tenth device test: the link dump shows a GEAR MISMATCH (2026-10-16 22:52 UTC)
Flashed `9fc68012…`. On-screen dump (rows 6-9):
```
L lnk pwr=15 txg=1 rxg=3      <- PA_PWRMODE=0x15, PA_TXGEAR=1, PA_RXGEAR=3
L lnk ctx=2 crx=2 atx=1       <- connected TX/RX lanes = 2, active TX = 1
L err uecpa=80000010 uecdl=80002002   <- 0x80000000 = error; PA bit4, DL bits 1,13
L err uecn=0 uect=0
```
**`txg=1` but `rxg=3` is a TX/RX gear mismatch**, with real UIC PA + Data-Link errors. This is the signature of running `DME_LINK_STARTUP` **without** an HCE reset (§5.20i): the host re-negotiated to gear 1 while the device stayed at gear 3 (bl2's HS-G3 state), so every UPIU gets `PEER_COMM_FAILURE` with no response. Controller+UIC path fine.

Note on cross-checked advice: DMA cache coherency was suggested as the cause, but `mt_ufs.c` already calls `arch_clean_invalidate_cache_range` (= `dc civac`) on the UTRD, the whole UCD (incl. PRDT) and the data buffer before ringing `UTRLDBR`, and again before reading OCS/response — so that is not it. The actionable insight is the **init order**.

**Fix:** `mt_ufs_init()` now runs the **full** sequence with correctly-timed (CNTPCT) delays: `ufs_hba_enable()` (HCE resume 1→0→1 + MTK `XOUFS_CTRL|=0x80`) → `ufs_link_startup()` (pre-link DME + `DME_LINK_STARTUP`) → `ufs_setup_lists()` (program UTRL/UTMRL, run). The earlier full-init failure at `stage=3` (§5.20e) was caused by the broken GPT4 delay loop, now fixed, so HCS `DP|UTRLRDY|UTMRLRDY` should assert after link startup. `REG_AHIT=0` disables auto-hibernate.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`e144569b…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20l — eleventh device test: HCE reset is DESTRUCTIVE; go back to pure reuse (2026-10-16 23:00 UTC)
Flashed `e144569b…` (full HCE reset + link startup + make-operational). Result:
```
L ufs: setup lists                 (last init marker)
L hdr err=-13 ocs=0 rsp=00 hcs=8 d=0    <- ERR_TIMED_OUT; HCS=8 = UCRDY only (no DP/UTRLRDY/UTMRLRDY)
L lnk pwr=55 txg=1 rxg=1           <- gears now MATCH (host forced to gear 1)
L lnk ctx=0 crx=0 atx=1            <- 0 connected TX/RX lanes: link is DOWN
L err uecpa=80000010 uecdl=0       <- DL error cleared
```
So the full re-init **broke the link**: bl2's working HS-G3 link (gear-3, 2 connected lanes, `hcs=10f`) became gear-1 host / gear-3 device with **0 connected lanes** and `HCS=8`. Conclusion: on this path we must **not touch the link at all**. Both of my link operations were harmful — `DME_SET VS_UNIPROPOWERDOWNCONTROL`/`DME_HIBER_EXIT` caused a `txg=1 vs rxg=3` gear mismatch, and HCE reset + `DME_LINK_STARTUP` dropped the link. bl2's link is already gear-matched HS-G3 and just needs the *host-side* transfer list reprogrammed.

**Fix:** `mt_ufs_init()` now tries **pure reuse first** — stop the lists, program `UTRLBA`/`UTMRLBA` to kaiho descriptors, wait HCS ready, run — issuing **no DME/link command whatsoever**. Full re-init is only a fallback if that fails. The link dump (read-only `DME_GET`s) still runs on read failure. Each reboot re-inits the link from scratch via bl2, so every flash attempt starts from the clean HS-G3 state.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`b9574abe…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20m — twelfth device test: the REAL cause is a half-applied power mode (2026-10-16 23:05 UTC)
Flashed `b9574abe…` (pure reuse, no DME/link ops). Result: `hcs=10f` (host fully ready), `d=0`, and the link dump now reflects **bl2's own state**:
```
L lnk pwr=15 txg=1 rxg=3      <- PA_PWRMODE=0x15, PA_TXGEAR=1, PA_RXGEAR=3
L lnk ctx=2 crx=2 atx=1       <- 2 connected lanes each way
L err uecpa=80000010 uecdl=80002002
```
**Decoded:** `PA_PWRMODE = (pwr_rx << 4) | pwr_tx` = `(1 << 4) | 5` → **`pwr_rx = FAST_MODE(1)`, `pwr_tx = SLOWAUTO_MODE(5)`**. So the host comes out of the boot chain in a **half-applied power mode**: RX at HS gear 3 but TX stuck in PWM gear 1 (`txg=1 rxg=3`). DME/UIC (control path) still work; UPIU data transfers get `OCS_PEER_COMM_FAILURE` + PA/DL errors because the TX side is at the wrong gear. Also, `HCS` bits 10:8 = `UPMCRS`; our `hcs=0x10f` has `UPMCRS=1 (PWR_LOCAL)` — a power-mode change left half-done. This is exactly the `TX HS-G3, setting is 3` step stock LK performs (expdb) and kaiho never did.

**Fix:** added `ufs_change_pwr_mode()` — the standard `ufshcd_change_power_mode` to HS-G3, run after the lists are up: set `PA_RXGEAR/PA_TXGEAR = 3`, `PA_ACTIVE{RX,TX}DATALANES = connected lanes`, `PA_{RX,TX}TERMINATION = 1`, `PA_HSSERIES = PA_HS_MODE_B`, then `DME_SET PA_PWRMODE = (FASTAUTO<<4)|FASTAUTO`, waiting for `UPMCRS == PWR_LOCAL`. `IS_UIC_POWER_MODE (bit 4)` added to the UIC completion mask.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`1afd9a27…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20n — thirteenth device test: power-mode change was silently IGNORED (2026-10-16 23:15 UTC)
Flashed `1afd9a27…`. Result: `hcs=10f d=0`, and the dump is **unchanged**: `pwr=15 txg=1 rxg=3 ctx=2 crx=2 atx=1`, with `uecpa=80000011 uecdl=80006802`. So `DME_SET PA_PWRMODE` (and the PA_RXGEAR/TXGEAR/etc. writes) had **no effect** — `PA_PWRMODE` stayed 0x15, TX gear stayed 1. The half-applied power mode persists and UPIU transfers still get PEER_COMM_FAILURE. New puzzle: why is the power-mode change ignored? Likely candidates: the change needs the link in HIBERN8 (or a `DME_RESET`/`DME_POWERON`/`DME_ENABLE` cycle) before `PA_PWRMODE` is writable, or MTK requires the vendor `ufs_mtk_pre_link` DME writes (incl. `PA_SCRAMBLING`) first. A full prompt for external advice was written this session.

### 5.20o — fourteenth build: two suspects in our own UIC code (2026-10-16 23:25 UTC)
Why the power-mode change was ignored — two concrete bugs in `mt_ufs.c`:
1. `uic_send()` did **not clear `IS`** before issuing a UIC command, so a leftover completion bit (e.g. `IS_UIC_POWER_MODE`) made the poll return "success" immediately and the command was **silently ignored** — which would exactly explain `PA_PWRMODE` staying 0x15. Now `uic_send()` writes `REG_IS = 0xffffffff` first.
2. Used `(FASTAUTO<<4)|FASTAUTO`; the HS-G3 value Linux uses is `FAST_MODE` (1) both ways → `PA_PWRMODE = 0x11`. Changed to `(PWR_FAST_MODE<<4)|PWR_FAST_MODE`.
Also record the DME_SET return codes on screen: dump line 6 now ends with `pr=<rc>` where `rc = (gear-set rc << 4) | (PA_PWRMODE rc)`; 0 = both accepted.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`b82a15b1…`**, 2,792,544 B (lk.bin 127,960 B).

### 5.20p — fifteenth test (null) + bl2_ext/expdb investigation → vendor power-mode port (2026-10-16 23:55 UTC)
Flashed `b82a15b1…`. Result **unchanged**: `L lnk pwr=15 txg=1 rxg=3 pr=0`, `ctx=2 crx=2 atx=1`, `uecpa=80000010 uecdl=80002002`, every UTP transfer still `OCS=5 rsp=00`. So the `IS`-clear fix is in place and both DME ops report rc=0, but the link state is byte-identical to §5.20m/§5.20n. The write is **accepted-and-ignored**, not dropped.

**Read-only investigation (no flash) — findings:**
- **`expdb.log` is the decisive evidence.** It contains the full runtime UFS init **three times per boot**: preloader (`ufs_aio_check_lu_cfg`), **bl2_ext** (immediately after `[TZ_INIT] Jump to BL2_EXT: 0x62F00000`), and **LK/BL33** (immediately after `Entered pre-platform_init() stage1 payload!`). All three end at **`info: RX HS-G3, setting is 3` / `info: TX HS-G3, setting is 3` / `info: HS-G3-2, 1 lane` / `ufs init OK`**. The image loaded to `lk_a` and jumped to as `BL2_EXT` has size 1004664 = `/tmp/bl2_ext.bin`, so that block is genuinely bl2_ext's init.
- **This contradicts the §5.20m premise** that `pwr=0x15 txg=1 rxg=3` "is bl2's own state". bl2's intended handoff is HS-G3/HS-G3. The half-applied state is a **degradation after bl2**.
- `bl2_ext.bin`, `rock-fenrir/bin/stone.bin` and `lk.img` all carry the **same** MTK driver strings (`ufs_check_lu_cfg`, `unipro_params`, `ufs_init OK`); only `preloader_rock.bin` differs. So the BL33 stage kaiho replaces does a **full** UFS init (HBA enable + link startup + gear change) from the same post-bl2 point — the §5.20l "don't touch the link at all" conclusion is **not supported**.
- **Vendor `ufshcd_change_power_mode` recovered from bl2_ext** (AArch64, code from ~0x200; `change_power_mode` at `0x220d4`, wrapper `0x22440`): `PA_TXHSADAPTTYPE=PA_ADAPT(3)` → `PA_PWRMODEUSERDATA0=0x1fff`, `USERDATA3=0x1fff`, `USERDATA4=0xffff`, `USERDATA5=0x7fff` → peer/local `PA_MINRXTRAILINGCLOCKS`(0x1543) → `PA_TXTRAILINGCLOCKS`(0x1564) → PA_TXTERMINATION, PA_RXTERMINATION, PA_TXGEAR=3, PA_RXGEAR=3, PA_ACTIVETXDATALANES, PA_ACTIVERXDATALANES, PA_HSSERIES → `DME_SET PA_PWRMODE = 0x11`, wait `IS.UIC_POWER_MODE` (bit 4), then require **`HCS.UPMCRS == 1`** (`(HCS>>8)&7`). Attribute IDs/opcode match kaiho's; the **values already match**. bl2's `ufshcd_link_startup` (`0x22fd4..`) pre-link is: `VS_UNIPROPOWERDOWNCONTROL=0`, `PA_LOCAL_TX_LCC_ENABLE=0`, `VS_SAVEPOWERCONTROL &= ~(1<<6) & ~0x0d`, `PA_SCRAMBLING=0`, `VS_DEBUGCLOCKENABLE |= (1<<5)`, vendor `0xD0B5 = 0x13c`, then `DME_LINKSTARTUP`.
- **Root difference:** kaiho issued only the PA gear writes + `PA_PWRMODE` and omitted the vendor pre-writes (`PA_TXHSADAPTTYPE`, `PA_PWRMODEUSERDATA*`, trailing-clocks) — the concrete "accepted-but-inert" candidate.

**Fix (this build):** `mt_ufs.c` now runs the full vendor `change_power_mode` sequence (all of the above, in bl2's order), a faithful `ufs_pre_link()` (incl. `PA_SCRAMBLING=0`, `VS_DEBUGCLOCKENABLE`, vendor `0xD0B5`), and **captures the UIC command result code** (`UICARG2[7:0]`) so "rejected" is distinguishable from "ignored" (`pr=<gear/pwrmode rc> uic=<UICARG2 rc>` on link-dump row 6). `REG_AHIT=0` + the `XOUFS_CTRL|=0x80` quirk moved ahead of both paths. HCE is **not** toggled (still destructive, §5.20l); pure reuse remains Path A, the full re-init remains Path B.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`c8a458fc…`**, 2,792,544 B (lk.bin 127,960 B). Not yet flashed.

### 5.20q — sixteenth test (null) + the "host-side-only" blind spot; peer-read + wake diagnostics (2026-10-17 00:20 UTC)
Flashed `c8a458fc…` (full vendor `change_power_mode` + faithful `ufs_pre_link`). Result **byte-identical** to §5.20m/n/o/p:
```
L hdr err=-20 ocs=0 rsp=00 hcs=10f d=0
L lnk pwr=15 txg=1 rxg=3 pr=0 uic=0
L lnk ctx=2 crx=2 atx=1
L err uecpa=80000010 uecdl=80002002
```
`uic=0` is the new, decisive datum: **UICARG2[7:0] = 0**, i.e. the UniPro *accepted* the `PA_PWRMODE` DME_SET (result code 0 = success) and yet `pwr`/`txg` did not move. So the vendor pre-writes were **not** the missing piece, and the write is genuinely **accepted-and-inert** — not dropped, not rejected. Note `PA_TXGEAR` also stayed at 1 despite `DME_SET PA_TXGEAR=3`, so *all* local DME_SET writes are inert while DME_GET returns real, link-dependent values (it changed to `pwr=0x55` after the §5.20l HCE reset).

**The blind spot this exposed:** `dme_get()` issues **DME_GET (0x01)**, which reads a **local (host) UniPro** attribute. Every value kaiho has ever dumped — `PA_PWRMODE`, `PA_TXGEAR`, `PA_RXGEAR`, `PA_CONNECTEDTXDATALANES`, `PA_ACTIVETXDATALANES` — is **host-side state**. It says nothing about whether the *device* is reachable. So "host UniPro healthy but every UTP transfer gets no response UPIU" remains ambiguous between "host PA config wrong" and "device/link not actually up".

**Also found: a note inconsistency.** §5.20l blamed `DME_SET VS_UNIPROPOWERDOWNCONTROL` / `DME_HIBER_EXIT` for causing the `txg=1 rxg=3` mismatch, but §5.20m reproduced the *same* `txg=1 rxg=3` with **pure reuse and no DME ops at all**. So hiber-exit did **not** cause it; the state is present as inherited. §5.20f/g's "hibernation ruled out" is also confounded — it ran **before** the `command_type=1` fix (§5.20h), so a correctly-awake link would still have failed with OCS=7 then. Hibernation has therefore **never been validly tested** with the working transfer path.

**Fix/instrumentation (this build):**
1. `mt_ufs_link_dump()` now issues **`DME_PEER_GET` (0x03)** for `PA_PWRMODE`/`PA_TXGEAR`/`PA_RXGEAR` and draws `L peer pwr=… txg=… rxg=… pok=…` (`pok` = bitmask of which peer reads returned rc 0). This is the decisive split: if the peer reads fail or disagree with the host, the **link/device** is the problem, not the host PA config.
2. `ufs_wake_link()` (minimal: one `DME_HIBER_EXIT` + `PA_ACTIVETXDATALANES` read) now runs in Path A **before the read**, so hibernation is tested as a *fix* with the correct transfer path; row 9 shows `L wake d=… pwr=… txg=…`.
3. New rows: `L hcs=… is=… uecpa=…` and `L err uecdl=… uecn=… uect=…`.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`bb986b80…`**, 2,792,544 B (lk.bin 127,960 B). Not yet flashed.

### 5.20r — pre-flash audit rejects bb986b80; observation-only peer diagnostic (2026-10-23 15:30 UTC)
**Do not flash `bb986b80…`.** A pre-flash re-audit found three problems:
1. `uic_send()` captured `UICARG2[7:0]` but still returned 0, so `dme_peer_get()` could report success and make `pok=7` even when the peer returned `INVALID_ATTR`, `PEER_COMM_FAILURE`, `BUSY`, etc.
2. The peer probes ran before `HCS`/`IS`/UIC error registers were saved, so a failing `DME_PEER_GET` could clear or replace the original UTP failure evidence.
3. It issued unconditional `DME_HIBER_EXIT` before the read without proof the inherited link was in HIBERN8; that made the diagnostic state-changing and ambiguous. The peer comparison also needed to be cross-directional (host TX ↔ peer RX, host RX ↔ peer TX), not same-name equality.

**Corrected build:** Path A is now observation-only. It does **not** write `AHIT`, `XOUFS_CTRL`, PA attributes, `PA_PWRMODE`, `DME_LINKSTARTUP`, or `DME_HIBER_EXIT`; it only stops/rebases/restarts kaiho's UTRL/UTMRL, then attempts the existing UTP reads. On failure, `mt_ufs_link_dump()`:
- snapshots `HCS`, the transfer-time `IS`, `UECPA`, `UECDL`, `UECN`, `UECT`, `UECDME`, `UTRLDBR`, and `UTRLRSR` **before any diagnostic UIC command**;
- performs local `DME_GET` of `PA_PWRMODE`/`PA_TXGEAR`/`PA_RXGEAR`, with `lok=` showing the three success bits;
- performs device-side `DME_PEER_GET` of the same attributes, with real UIC result codes propagated into `pok=` and `L peer rc=…`;
- reports `cross=`: bit 1 = host TX gear equals peer RX gear and host RX gear equals peer TX gear; bit 0 = the `PA_PWRMODE` TX/RX nibbles match cross-directionally. `cross=3` means both checks agree.

**Build/package verification:** clean build with `KAIHO_BOOT_CHAINLOAD=0`, `KAIHO_BOOT_LINUX=1`, `DEBUG=1`; the WRAP was packaged twice and compared byte-for-byte; stock hashes and every WRAP patch matched; final image contains peer-get opcode 3 for attributes `0x1571/0x1568/0x1583`; it contains **zero** HIBER_EXIT (`0x18`) command sites. Path A's disassembly branches from successful `ufs_setup_lists()` directly to the success print/return, with no UIC call.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`35a198b154acd8c11363a04778b4d06fe119ac146f1e72ac7dbafa51f3566be0`**, 2,792,544 B (lk.bin sha256 `e980f438697ae09e0617ad7f4edde8d8105cbe101cc3604ad11a8d6d0bb04b29`, 127,960 B). Not yet flashed. Use the project's established target `fastboot flash lk_a rock-kaiho-fenrir.bin` (not the packager's generic `lk` hint).

### 5.20s — seventeenth test: peer UniPro unreachable; link bring-up is the blocker (2026-10-23 15:42 UTC)
Flashed `35a198b1…`. Observation-only result:
```
L hdr err=-20 ocs=0 rsp=00 hcs=10f d=0
L lnk pwr=15 txg=1 rxg=3 lok=7
L lnk ctx=2 crx=2 atx=1
L peer pwr=ffffffff txg=ffffffff rxg=ffffffff
L peer rc=8/8/8 cross=0
L hcs=50f is=4 uecpa=80000010
L err uecdl=80002002 uecn=0 uect=0
L err dme=0 dbr=1 rsr=0
```
This is decisive:
- `lok=7`: all three local host-UniPro reads work.
- all peer reads return **UIC result 8 = `PEER_COMM_FAILURE`**; the device cannot be reached through UniPro at all, independently of UTP descriptor formatting;
- the transfer-time snapshot is `IS=4` (`UIC_ERROR`), `UECPA=0x80000010` (PA generic error), `UECDL=0x80002002` (PA-init + TC replay timeout), `UECDME=0`;
- `HCS=0x50f` means UPMCRS `(HCS>>8)&7 = 5` = **`PWR_FATAL_ERROR`** at failure time (the earlier `hcs=10f` row was the init-time value);
- `UTRLDBR=1`: slot 0 remains outstanding because the peer never responds. `UTRLRSR=0` is expected because kaiho stops the list on the error return.

**Conclusion:** stop investigating UTRD/UPIU/PRDT for now. The fault is below UTP: the device side of the UniPro link is unreachable. The next controlled test is `ufs_pre_link()` + `DME_LINKSTARTUP` **without HCE reset**, followed by list setup and UTP at the startup/default mode; do **not** attempt HS-G3/`PA_PWRMODE` in the same build. This is distinct from §5.20l's destructive test because it avoids HCE 1→0→1 and uses the corrected vendor pre-link sequence/result handling.

**Fix/build:** implemented that exact test. The driver stops the transfer/task lists, runs the vendor pre-link operations in bl2 order (each result recorded), issues `DME_LINKSTARTUP` up to three times with a bounded `HCS.DP` wait, programs kaiho's list bases, then attempts UTP at the startup/default mode. It does **not** touch HCE, issue HIBER_EXIT, write `PA_PWRMODE`, or request HS-G3. Row 13 reports `L init pre=<failure-mask>/<first-rc> link=<rc> hcs=<post-link-hcs>`. Pre-link failure bits 0..9 correspond in order to powerdown-control set, LCC set, savepower get/set (deep-stall), scrambling set, savepower get/set (clock gating), debug-clock get/set, and MTK `0xD0B5=0x13c`.

**Build verification:** clean build with `KAIHO_BOOT_CHAINLOAD=0`, `KAIHO_BOOT_LINUX=1`, `DEBUG=1`; init-function disassembly contains exactly one LINKSTARTUP opcode and **zero** PA_PWRMODE, HS gear, HIBER_EXIT, or HCE-reset paths; unused full-reset/power-mode helpers were garbage-collected. WRAP packaged twice and compared byte-for-byte; all stock hashes, patches, and signatures passed.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`f1ce4dcc6f6d0d1c91cb440880f908357f174415c9c9c8b32d57014fc7cd3595`**, 2,792,544 B (lk.bin sha256 `2eba720c4a523e9c9b06a9842bd13f69e6e676a38c07957ea117478eb450a480`, 127,960 B). Not yet flashed. Use `fastboot flash lk_a rock-kaiho-fenrir.bin`.

### 5.20t — eighteenth test: LINKSTARTUP rejected (UIC result 1); staged UniPro state-machine (2026-10-23 16:01 UTC)
Flashed `f1ce4dcc…`. New row: `L init pre=0/0 link=1 hcs=10f`.

Decoded: **every** vendor pre-link operation succeeded (`pre=0/0`), and `DME_LINKSTARTUP` returned **UIC result 1** on all attempts, leaving `HCS=0x10f` (DP already asserted). Because `uic_send()` now returns the UniPro result code, `link=1` is a real *rejection*, not a kaiho error code. The peer remained unreachable (`peer rc=8/8/8`), and the transfer still ended with `HCS=0x50f` (UPMCRS=5, PWR_FATAL_ERROR), `IS=4`, `UTRLDBR=1`.

Conclusion: LINKSTARTUP alone cannot revive the link; the local UniPro PA/Link layer must be moved through its own state machine first. The HCS is otherwise fully ready and HCE never needed toggling.

**Fix/build:** replaced the single LINKSTARTUP with a staged, cumulative recovery ladder, each step verified by a `DME_PEER_GET` reachability probe of `PA_PWRMODE`/`PA_TXGEAR`/`PA_RXGEAR`:
| stage | command |
|---|---|
| 1 | LINKSTARTUP (0x16) — repeat of last build |
| 2 | RESET (0x14) |
| 3 | POWERON (0x10) |
| 4 | ENABLE (0x12) |
| 5 | LINKSTARTUP (0x16) |

All stages always run (so one flash reports every result), nothing touches HCE/AHIT/XOUFS, and no PA gear/`PA_PWRMODE` write is issued. Row 13 now reports `L sm st=<stage> rc=<last rc> r2=<peer bitmask> hcs=<HCS>`; the final value of `r2` is the peer reachability after the whole ladder (`7` = all three peer reads succeed).

**Build verification:** table bytes in `.rodata` confirmed `{1,0x16},{2,0x14},{3,0x10},{4,0x12},{5,0x16}`; peer probe uses `DME_PEER_GET` with `0x1571/0x1568/0x1583`; zero HIBER_EXIT; WRAP packaged twice byte-identical; all stock hashes/patches/signatures passed.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`bad181b3f566e4f4c49b3e10f55fc0adcf2b9801a1b84bde9bfa2755e5bfb987`**, 2,792,544 B (lk.bin sha256 `2522e9009a4026b3b99a9b1023f10a0ad7ef367eed62ad054b86295df4f054ce`, 127,960 B). Not yet flashed.

### 5.20u — nineteenth test: RESET destroys the inherited link; full UIC ladder cannot recover (2026-10-23 20:18 UTC)
Flashed `bad181b3…`. Result after the RESET→POWERON→ENABLE→LINKSTARTUP ladder:
```
L hdr err=-13 ocs=0 rsp=00 hcs=108 d=0
L lnk pwr=55 txg=1 rxg=1 lok=7
L lnk ctx=0 crx=0 atx=1
L peer rc=10/10/10 cross=0
L hcs=108 is=4 uecpa=80000011
L err uecdl=80004800 uecn=0 uect=0
L err dme=0 dbr=1 rsr=0
L sm st=5 rc=-2 r2=0 hcs=108
```
Decoded: `DME_RESET` reset the host UniPro to POR (`pwr=0x55`, gear 1/1) and dropped all connected lanes (`ctx=crx=0`); POWERON/ENABLE/LINKSTARTUP could not restore the peer. `HCS=0x108` has UCRDY but no `DEVICE_PRESENT`/UTRL/UTMRL ready, peer reads now return result 10 (`DME_FAILURE`), and the final LINKSTARTUP ends in `UIC_ERROR` (`rc=-2`). This closes the UIC reset ladder: **do not issue DME_RESET again**.

The missing layer is now below UIC: MTK clock/M-PHY/refclk initialization. U-Boot's MTK variant does, before HCE/link startup: enable the bulk clocks, `generic_phy_power_on()`, request/ack `REG_UFS_REFCLK_CTRL` (0x144), notify ATF with `MTK_SIP_UFS_CONTROL`/`UFS_MTK_SIP_REF_CLK_NOTIFICATION`, then run HCE/link startup. The smallest safe next step is to recover the mt6789-specific PHY/clock/refclk contract from the stock bl2/device tree before writing it; another UIC-only build is not justified.

### 5.20v — mt6789 lower-layer recovery: ATF/refclk first, no resets (2026-10-23 20:45 UTC)
The stock LK DTB identifies this controller as `mediatek,mt8183-ufshci` at `0x11270000`, with UFS clocks/resets but **no `phys`/`phy-names` property**. Therefore U-Boot's `generic_phy_power_on()` path is a no-op here; the concrete missing device-facing operation is the MTK reference-clock handshake.

Implemented the U-Boot/stock MTK sequence:
1. peer reachability probe (baseline);
2. SMC `0xC2000276` (`MTK_SIP_UFS_CONTROL`), `x1=8` (`REF_CLK_NOTIFICATION`), `x2=1`, `x3=0` (PRE_CHANGE);
3. write `REG_UFS_REFCLK_CTRL` (`UFSHCI+0x144`) `REFCLK_REQUEST=1`, poll `REFCLK_ACK` for 3 ms;
4. repeat the SMC with `x3=1` (POST_CHANGE);
5. peer probe immediately after refclk; only if still unreachable, run the corrected pre-link + LINKSTARTUP (no HCE/DME_RESET/HIBER/PA writes), then peer probe again.

New diagnostic rows:
```
L ref reg=<before>><after> ack=<0|-1>
L ref smc=<pre-ret>/<post-ret> peer=<before>/<after-ref>/<after-link>
L link pre=<mask>/<first-rc> rc=<link-rc> hcs=<HCS>
```
`peer` bitmask `7` means all three device-side PA reads succeed. If `peer` changes from `0/0/0` to `0/7/7`, refclk alone fixes the link; `0/0/7` means LINKSTARTUP was also required.

**Binary/build verification:** clean build with `KAIHO_BOOT_CHAINLOAD=0`, `KAIHO_BOOT_LINUX=1`, `DEBUG=1`; disassembly proves PRE SMC args `x0=0xC2000276,x1=8,x2=1,x3=0`, POST uses `x3=1`, and the ACK poll accesses `UFSHCI+0x144`. Init contains zero DME_RESET, HIBER_EXIT, PA_PWRMODE or HS gear writes. WRAP packaged twice byte-identical; all stock hashes/patches/signatures passed.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`c33c53e997069648a10328b9039cbc74e7224c05c2de3930daecfe2d87f5fdb9`**, 2,792,544 B (lk.bin sha256 `dcee4fb14ce45d2664d5e74ced4475845526c022915827c402958b072f709a06`, 127,960 B). Not yet flashed.

### 5.20w — twentieth test: refclk already on; recover exact MT6789 clock gates (2026-10-23 20:41 UTC)
Flashed `c33c53e9…`. Result:
```
L ref reg=3>3 ack=0
L ref smc=ffffffff/ffffffff peer=0/0/0
L link pre=0/0 rc=1 hcs=10f
```
`REG_UFS_REFCLK_CTRL=3` before and after means REQUEST+ACK were already asserted; refclk is not missing. Both SMCs return `0xffffffff` (function unsupported by this ATF), and peer reachability remains 0 before refclk, after refclk, and after corrected pre-link/LINKSTARTUP. The rest of the failure signature is unchanged. This closes the refclk hypothesis.

Recovered the exact clock tree from Xiaomi `rock-u-oss` and the stock DTB:
- DT UFS clocks: INFRACFG_AO IDs 41/42/43/47/48 = UNIPRO_SYSCLK, UNIPRO_TICK, UFS_SAP_BCLK, UFS, UFS_AES.
- All five gates are IFRAO2 (`base 0x10001000`): CLR `+0xA8`, status `+0xAC`, bits 11/12/13/28/29 = mask `0x30003800`.
- Recursive parents are TOPCKGEN UFS/AES selectors (`base 0x10000000`): `CLK_CFG_12_CLR +0xD8`, bits 31/23 = mask `0x80800000`.

**Fix/build:** read both status registers, write only those two clear masks (enabling clocks is non-destructive), `dsb`, wait 10 us, read back, then probe peer. Only if still unreachable, run corrected pre-link + LINKSTARTUP. No SMC, HCE reset, DME_RESET, HIBER_EXIT, PA_PWRMODE, or HS gear command.

New rows:
```
L clk top=<before>><after>
L clk ifr=<before>><after> ref=<REFCLK_CTRL>
L clk peer=<before>/<after-clocks>/<after-link> link=<rc>
L link pre=<mask>/<first-rc> hcs=<HCS>
```

**Binary/build verification:** clean build; machine code writes `0x80800000` to `0x100000d8` and `0x30003800` to `0x100010a8`; zero DME_RESET/HIBER_EXIT/PA_PWRMODE/HS gear commands. WRAP packaged twice byte-identical; all 14 stock hash/patch/signature checks passed.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`c5a74d4559f81a7434b425df476facd4961cb5bcc16c087920aa674fdb0afcec`**, 2,792,544 B (lk.bin sha256 `ecd89afca83b153ddaf080ce80149402e273974f5f9c659f90f9d53dc0d00728`, 127,960 B). Not yet flashed.

### 5.20x — twenty-first test: all clocks already on; check/enable UFS VCC (2026-10-23 20:57 UTC)
Flashed `c5a74d45…`. Result:
```
L clk top=6060303>6060303
L clk ifr=0>0 ref=3
L clk peer=0/0/0 link=1
L link pre=0/0 hcs=10f
```
All clock dependencies were already enabled: TOPCKGEN UFS/AES gate bits 31/23 were clear in `0x06060303`, all five IFRAO2 UFS gate bits were clear (`status=0`), and REFCLK request+ACK remained 3. Enabling them changes nothing; peer remains unreachable and LINKSTARTUP remains result 1. Clock/refclk hypotheses are closed.

The stock DT resolves `vcc-supply` to `MT6366/MT6358 LDO_VEMC`, which is **not** marked always-on. Xiaomi `rock-u-oss` gives the exact contract:
- enable register `MT6358_LDO_VEMC_CON0 = 0x1b1c`, bit 0;
- status register `MT6358_LDO_VEMC_CON1 = 0x1b2a`, QI bit 15;
- voltage selector is separate (`VEMC_ANA_CON0`), so enable can preserve bl2's selected voltage;
- DT ramp delay = 60 us.

Implemented minimal MT6789 PWRAP SWINF2 access (`base 0x10026000`, CAP_ARB layout): command `+0x880`, write data `+0x884`, read data `+0x894`, valid-clear `+0x8a4`, FSM `+0x8a8`. The driver checks PWRAP init-done, reads CON0/CON1, writes **only** `CON0 | 1` if enable or QI says off, waits 60 us, verifies enable+QI, then probes peer. If peer remains unreachable, corrected pre-link + LINKSTARTUP runs as before.

New rows:
```
L vcc con0=<before>><after> con1=<before>><after>
L vcc init=<pwrap-init> rc=<rc> peer=<before-clk>/<after-clk>/<after-vcc>/<after-link>
L link pre=<mask>/<first-rc> rc=<link-rc> hcs=<HCS>
```

**Binary/build verification:** clean build; PWRAP base/offsets, read commands `0x1b1c/0x1b2a`, conditional write command `(1<<29)|0x1b1c`, and QI test verified in disassembly; zero DME_RESET/HIBER_EXIT/PA_PWRMODE commands. WRAP packaged twice byte-identical; all 14 stock hash/patch/signature checks passed.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`92aa1a16ef38f788ad6eb59c8594769eb042ee0ed34674ae6c6dbcdf1d45da0a`**, 2,792,544 B (lk.bin sha256 `4075e0b246948c9f2c787dfbd8c7bb341a717284f1d951ae8d3f1d4b3f31e71b`, 127,960 B). Not yet flashed.

### 5.20y — read-only VEMC status probe (2026-10-24 13:20 UTC)
**Do not flash the enabling artifact `92aa1a16…`.** Because this is the user's only phone, its raw PMIC-write path is not justified before proving the rail is off.

The replacement keeps only PWRAP **read** transactions for `LDO_VEMC_CON0` (`0x1b1c`) and `LDO_VEMC_CON1` (`0x1b2a`). It sends no PWRAP PMIC write command (no `(1<<29)|address`), does not change the VEMC enable bit, voltage selector, clocks, HCE, UIC, link startup, PA power mode, or gear. It uses the established pure list-reuse transfer path and prints the VEMC state after failure:
```
L vcc con0=<same value> con1=<same value>
L vcc init=<PWRAP_INIT_DONE2> rc=<read rc> peer=0/0/0/0
```
`CON0 bit 0` is VEMC enable; `CON1 bit 15` is the PMIC QI status. Both are read only. `PWRAP_INIT_DONE2 bit 0` confirms the wrapper is initialized.

**Binary/build verification:** clean build and double WRAP package comparison; disassembly has exactly one read command each for `0x1b1c`/`0x1b2a`, **zero** PMIC write command-bit (`0x20000000`), zero DME_RESET/HIBER_EXIT/PA_PWRMODE. All WRAP stock hash/patch/signature checks passed.

**Artifact:** `rock-kaiho-fenrir.bin` sha256 **`26051d72de3a58f7403c68e2336364b8d59ea6aa7bc2113a09597ba22d128bc9`**, 2,792,544 B (lk.bin sha256 `a26e7c0193cb2134fecfd119b73123c0ec4415eb65ac7a2ccf2c18ff1b9ea2d9`, 127,960 B). Not yet flashed.

### 5.20z — twenty-second test: VEMC is already enabled and good (2026-10-24 13:30 UTC)
Flashed the read-only `26051d72…` probe. Result:
```
L vcc con0=1>1 con1=c000>c000
L vcc init=1 rc=0 peer=0/0/0/0
```
This is decisive and non-destructive:
- `PWRAP_INIT_DONE2=1`, `rc=0`: MT6789 PWRAP is initialized and both PMIC reads completed.
- `VEMC_CON0=1`: LDO_VEMC enable bit 0 is already set.
- `VEMC_CON1=0xc000`: QI bit 15 is set (rail is on); the remaining bit is a PMIC status flag, not a voltage selector.
- before/after values are identical because §5.20y sent no PMIC write command.

So **VCC is not the cause**. With VCC, all UFS clock gates, and REFCLK already on, the remaining platform operation is the MTK host reset sequence. The rock-u-oss kernel identifies its exact ordering: assert `hci_rst`, `crypto_rst`, `unipro_rst`; hold ≥100 us; deassert `unipro_rst`, `crypto_rst`, `hci_rst`; then normal HCE/link startup. Stock DT mapping via `ti,syscon-reset` is exact:
- HCI: assert `INFRACFG_AO+0x130` bit 15; deassert `+0x134` bit 15.
- UniPro: assert `+0x140` bit 7; deassert `+0x144` bit 7.
- Crypto: assert `+0x150` bit 21; deassert `+0x154` bit 21.

**Do not write these reset registers yet.** The prior HCE/reset attempt was destructive, and the direct reset contract has no readback/status field (`STATUS_NONE` in DT). First recover the stock BL2/LK surrounding ordering and determine why its later HCE/link startup succeeds while kaiho's did not.

### 5.20aa — stock cold-init sequence recovered; guarded implementation written (2026-11-04)
Read-only disassembly of stock BL2 and stock LK, independently checked against Xiaomi `rock-u-oss`, resolves the missing ordering. Stock BL2/LK do **not** reuse the inherited UniPro link for their own traffic. Their UFS flow performs:

1. stop an active HCE and wait 5 ms;
2. pulse UFS device `RST_n` low for 10 us, release it, then wait 10 ms;
3. enable HCE, wait 1 ms, and poll it with a bounded timeout;
4. enable/observe UIC completion, perform the MTK vendor pre-link DME sequence, and issue `DME_LINKSTARTUP`;
5. require `HCS.DEVICE_PRESENT`;
6. program/start lists and perform NOP/device discovery;
7. only after working device traffic, negotiate and write `PA_PWRMODE`.

Corrected stock reset-branch mapping is in §5.20ad. Pointer provenance and target were resolved statically in §5.20ae: BL2 initializes the pointer to `PERICFG_BASE`, whose `+0x448` bit-3 control is physical `0x10003448`. Static analysis does not prove which branch ran on the phone.

The kernel initial-probe sequence adds the three host-domain resets during HCE PRE, after device reset and before HCE:
```
assert hci, crypto, unipro
delay >=100 us
deassert unipro, crypto, hci
```
It then waits at least 600 us after HCE, runs pre-link/LINKSTARTUP, clears UECPA, programs both list bases, verifies `UCRDY/UTRLRDY/UTMRLRDY`, and starts the lists. HCE retry repeats host reset/HCE but not the one-time device reset. Stock LK/BL2 independently confirm the HCE/pre-link/LINKSTARTUP/list/NOP/power-mode ordering, although they do not directly write the three DT reset registers.

`mt_ufs.c` now contains a **default-off**, fail-closed implementation selected by `KAIHO_UFS_STOCK_INIT=1`. It:
- verifies VEMC enable+QI, parent/infra clocks, and REFCLK request+ack before changing controller state;
- stops both lists and verifies run-stop readback;
- permits the known stuck UTRL doorbell only in cold-init mode, where HCE/host reset destroys the inherited request; list-reuse mode refuses nonzero doorbells;
- calls the legacy device-reset SMC and checks both return values;
- does not write the three DT host-reset controls from BL33; those are separate Linux/kernel reset controls;
- enables HCE, performs vendor pre-link and bounded LINKSTARTUP retries, and requires device-present;
- programs both list bases, verifies all three HCS ready bits and both run-stop readbacks;
- requires all three peer DME reads to succeed before any UTP transfer;
- never writes PA power mode or gears;
- aborts the Linux storage flow on every init error rather than ringing a transfer doorbell.

Additional review fixes preserve fatal IS bits before UIC commands, recognize all Linux `INT_FATAL_ERRORS`, keep `REG_IE=0` for this polled driver, avoid vendor-register reads until clocks are proven open, and provide a complete out-of-line SMCCC compiler boundary. Both `KAIHO_UFS_STOCK_INIT=1` and default `=0` builds complete with the existing project warnings. Final independent review found no remaining material code correctness/safety issue.

**Residual risk at that point / no flash recommendation:** BL2's helper selects its direct register branch if its runtime reset pointer is populated; that pointer's value/presence was then unknown. §5.20ae resolves its static provenance and maps it to `0x10003448`, but this is not a reason to copy the direct-MMIO path into BL33. The host reset registers have no readback. No WRAP combo had yet been packaged, so that implementation was **not recommended for flashing** at that stage.

### 5.20ab — U-Boot comparison and BL33 UFS test candidate (2026-12-02)
Compared the two requested Poco M5/MT6789 repositories and the working X676B U-Boot port against the local stock LK/BL2 binaries:

- **Stock reset path and image mapping corrected in §5.20ad; pointer provenance resolved in §5.20ae.** The previous LK/BL2 addresses were derived from the wrong offsets in the combo container. The LK SMC fallback is at `0xffff000050f32290`; the BL2 SMC fallback is at `0x62f23f20`, but BL2's helper returns `1` and selects a direct register pulse when its pointer is non-null. LK's helper returns `2` and selects its SMC fallback when its pointer is non-null. BL2's initializer populates its pointer with `PERICFG_BASE`; Kaiho should retain the LK SMC path as BL33. Do **not** change the FID to `0x8200040D` just to match U-Boot.
- U-Boot's `MTK_SIP_BL_UFS_CONTROL=0x8200040D` is the SMC32 spelling of the same function number/owner; its X676B driver uses operation 2, pulses x2 low/high, and invokes another pulse in `ufs_mtk_pre_link()` before UIC link startup. U-Boot ignores the SMC return value. The stock LK helper stores returned x0-x3 but the reset path does not gate subsequent HCE/link startup on x0. The earlier diagnostic candidate recorded initial and pre-link returns; the new §5.20ae test intentionally has no pre-link reset call.
- U-Boot's regular non-EL3 path does **not** directly pulse the HCI/crypto/UniPro host-reset registers. It performs the device reset, enables HCE, and retries HCE up to three times with a 500 ms bound; it also repeats the device-reset pulse before link startup. Its X676B README reports UFS SCSI/UMS working. This is strong cross-device evidence, not proof the Poco M5 ATF/storage behaves identically.
- The kernel source's newer UFS SiP service is `MTK_SIP_SMC_CMD(0x276)` (`0xC2000276` on this build) with operation 2; this remains distinct from the legacy stock BL2/LK call and is already known unsupported on this ATF. The U-Boot MT6789 DTS also warns that enabling UFS clock gates from U-Boot wedged probing; leave the already-on gates alone.

**Candidate changes (`kaiho/platform/mediatek/mt6789/mt_ufs.c`, behind `KAIHO_UFS_STOCK_INIT=1` only):**
- Keep the stock-verified `0xC200040D` device reset before HCE and add the U-Boot-style reset pulse immediately before each `DME_LINKSTARTUP`.
- Remove direct HCI/crypto/UniPro reset writes from this BL33 path; retry HCE without touching those reset lines.
- Give each HCE enable attempt up to 500 ms and retry up to three times. Record both SMC return pairs on-screen instead of using an unverified return-value convention as a stop condition.
- Default `KAIHO_UFS_STOCK_INIT=0` remains unchanged. Build the candidate with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 DEBUG=1`.

**Build/package verification:** candidate `rock-kaiho-ufs-uboot-test.bin` is 2,792,544 B, SHA-256 `f645194a9c34b3bcf683fa473b883c812f4def5d7cfd1cb24ca8ab268d5eeb7e`. The LK build succeeded; generated-code inspection confirms SMC x0/x1 and no direct host-reset writes. WRAP packaging passed stock-hash/patch/signature checks and a second package was byte-identical. The default `KAIHO_UFS_STOCK_INIT=0` build was then restored and also succeeded. **Not flashed or device-tested.**

**Assessment:** worth one controlled device test because it changes only UFS protocol steps supported by the same-SoC working BL33 implementation and avoids the unverified direct host-reset writes. This is still experimental: keep a known-good stock recovery image ready; flash only `lk_a`; do not touch the preloader or both slots. If the screen shows the pre-link SMC pair and `link`/`peer` diagnostics, report those verbatim before any further changes.

### 5.20ac — first U-Boot-aligned candidate test and UIC diagnostics (2026-12-02)
The user tested `rock-kaiho-ufs-uboot-test.bin` on-device. Reported screen output:
```text
L boot flow: starting
L boot flow returner (no handoff)
L ufs: link_startup cmd
L UFS init stage=2 err=-20
L init st=2 hcs=8 hce=1
L init is=0 pa=80000010 dl=0
L init pre 0/0 link=-2
L init smc=0/0 host=off
L init clk=6060303/0 ref=3
L init vcc=1/c000 rc=0 peer=0
L pre smc=0/0
```

Interpretation from the current driver:
- `stage=2` is link startup; `err=-20` is the init `ERR_IO`. `HCS=0x8` is only `HCS_UCRDY`; `HCS_DEVICE_PRESENT` is clear, and HCE remained enabled.
- `link=-2` means `uic_send()` saw a fatal status already pending before issuing LINKSTARTUP, or a UIC error/fatal status while waiting. The live `IS=0` line is sampled after the error status was acknowledged; the diagnostic did not display saved `g_last_is` or the UIC result code, so it cannot distinguish those cases.
- `pre=0/0` means no pre-link DME operation failed. Initial and pre-link reset SMC calls both returned `0/0`. These successful return values do not prove the reset electrically reached the device.
- `peer=0` is **not** a new peer-probe failure: init returns immediately when LINKSTARTUP fails, before `ufs_peer_probe()` runs. No UTP command was attempted.
- Therefore the candidate confirmed that the HCE and vendor pre-link sequence can run, but its extra reset/HCE retry behavior did not get this Poco M5 to a present link. Do not repeat that exact candidate unchanged or infer a new PA/gear issue from this output.

**Follow-up diagnostics-only candidate:** `mt_ufs_init_dump()` now prints `L uic p=<phase> is=<saved-IS> rc=<UIC-result>` on row 11. Phase meanings: `1` HCS not UIC-ready; `2` fatal status was already pending; `3` UIC error/fatal status appeared during command wait; `4` command completed (check `rc`); `5` timeout. Phase `0` means no UIC command outcome was recorded. No UFS protocol/reset behavior changed.

**Build/package verification:** `rock-kaiho-ufs-uic-diag-test.bin` is 2,792,544 B, SHA-256 `f305274c8689051b888ee2bdc4d21edce6d59e2fe9b728ac9fc1affb3768636e`. LK build succeeded and WRAP packaging passed stock-hash, patch, and signing checks. The default `KAIHO_UFS_STOCK_INIT=0` build configuration was restored. It was untested at packaging time; the subsequent device result is recorded below.

**On-device diagnostic result:** the user then tested this image and reported the additional line:
```text
L uic p=3 is=4 rc=ff
```
Phase 3 is the in-command wait path after `UICCMD` was issued; `IS=4` is `IS_UIC_ERROR`. `rc=ff` is the driver's sentinel because no UIC command-completion result was received, not a UniPro result code. This rules out the “fatal status already pending” branch for this attempt. `UECPA=0x80000010` with `UECDL=0` is the generic PA/LINERESET indication described in §5.20ae; it does not identify the cause of the failed command. HCS still had no `DEVICE_PRESENT`; the driver still returned before peer probing and UTP.

**Disposition:** this diagnostic candidate has now been tested and did not fix link startup. Earlier §5.20v-w tests already found the refclk requested/acknowledged and UFS clocks on, while the ATF refclk-notification SMC was unsupported. Do not repeat those operations, reflash either candidate unchanged, or add host-reset/PHY writes by guesswork. The next useful step is source-backed recovery analysis of the inherited MT6789 host/PHY state before building another image.

### 5.20ad — corrected stock combo mapping and reset-path evidence

The root `lk.img` was **not the wrong stock image**: it is byte-identical to the Fenrir-tracked `rock-fenrir/bin/stone.bin` (2,789,616 B; SHA-256 `f60f36ede8ae837b2325f34bd2bc8d4f5d4e0fd190c302a5528ae047d96dcdb3`). The mistake was treating container/header offsets as executable offsets.

- `liblk` parses the `lk` executable payload at combo offset `0x200`, size 730,552 B, SHA-256 `032cb95e...`; its runtime base is `0xffff000050f00000`.
- The `bl2_ext` outer record starts at `0xB3660`; its inner GFH begins at `0xB3690`; executable payload starts at `0xB3860`, size 1,004,664 B, SHA-256 `fe786de2ccb56e207b499fe9f8853112b26799482528c1c7f134cabb68700542`. `alip.txt` confirms BL2 is loaded at `0x62F00000`.
- Correct disassembly addresses: LK reset routine at `0xffff000050f32230`, helper `0xffff000050f0364c`, SMC fallback `0xffff000050f32290`; BL2 reset routine at `0x62f23eac`, helper `0x62f05344`, SMC fallback `0x62f23f20`, direct-register path `0x62f23ef8`. The previously recorded LK `0xffff000050f32490` and BL2 `0x62f240f0` were wrong.
- **Observed in static code:** LK's helper returns `2`; with a non-null reset pointer, it selects the legacy SMC `x0=0xC200040D`, `x1=2`, `x2=0` then `1`, with 10-us low pulse and 10-ms delay. BL2's helper returns `1`; with a non-null pointer, BL2 clears then sets bit 3 at pointer offset `0x448`, with a 10-us low pulse and 10-ms delay; its SMC at `0x62f23f20` is not selected for that helper value. BL2 initializer `0x62f22c44` (called from `0x62f25bbc`) builds context `0x63045ea0`, stores UFSHCI VA `0xffff000011270000` at offset `0` and PERICFG VA `0xffff000010003000` at offset `8`. The reset routine loads the latter and writes bit 3 at `PERICFG+0x448`, physical `0x10003448`. This resolves the static pointer provenance and register mapping; static disassembly still does not prove the phone executed the routine.
- The stock LK DTB's `ufshci@11270000` node has `resets = <&... 1>, <&... 2>, <&... 3>` with `reset-names = "hci_rst", "unipro_rst", "crypto_rst"` and no `phys`/`phy-names`. These are the three Linux host reset controls, not evidence that the separate BL2 device-reset pointer targets one of them. Do not conflate these resets with UFS device `RST_n`.
- The old `stock/bl2_ext.sha256` hashed a combo slice starting at `0xB3690`, not the parser-extracted executable payload. It now contains the payload hash above. `scripts/build-kaiho-fenrir.py` now verifies the full combo plus parsed `lk` and `bl2_ext` payload hashes instead of printing success for unchecked sidecars.

**Flash decision at this stage:** no candidate was ready yet. The §5.20ae follow-up now resolves the static pointer mapping and packages a narrowly changed test. It is worth one controlled `lk_a` test because it removes only the extra pre-link reset pulse that distinguished the failed candidate from stock LK. It is not a proven fix; do not use BL2's direct `PERICFG` write in BL33, and do not reflash either older failed image unchanged.

### 5.20ae — BL2 reset-pointer provenance and single-reset candidate

- BL2 initializer `0x62f22c44`, called from `0x62f25bbc`, constructs the UFS context at `0x63045ea0`. It stores UFSHCI VA `0xffff000011270000` at context offset `0` and PERICFG VA `0xffff000010003000` at offset `8`. BL2's direct reset routine loads the second pointer and toggles bit 3 at offset `0x448`, i.e. physical `0x10003448`. This establishes the pointer's static source/target; it does not prove runtime execution.
- The reset pointer is **not** the DT `hci_rst`, `unipro_rst`, or `crypto_rst` host-reset controls. Those remain separate. Stock LK's helper selects the legacy SMC reset path, so Kaiho as BL33 must not copy BL2's direct PERICFG write without new evidence.
- The tested source delta is intentionally small: retain the existing initial stock-LK-style SMC pulse (assert, 10-us delay, deassert, 10-ms wait), keep all current vendor pre-link DME setup, but remove only the second SMC pulse immediately before LINKSTARTUP. The diagnostic now prints `L pre reset=skip (stock LK)`. No host-reset, clock, PHY, or SMC-ID changes were made. `KAIHO_UFS_STOCK_INIT=0` remains the default.
- Candidate built using Arm GNU Toolchain 14.2 and packaged through `scripts/build-kaiho-fenrir.py`, which verified the stock combo/LK/BL2 payload hashes and re-signed the modified WRAP partitions. Artifact: `rock-kaiho-ufs-lk-single-reset-test.bin`, 2,792,544 bytes, SHA-256 `5279188907fb31f66283bd34fdcba9ed1b46907574c6fcbc6301f0204d325314`. The workspace's generated build config was restored to `KAIHO_UFS_STOCK_INIT=0`.
- **Device result (2026-12-02):** tested candidate produced `link=-2`, `HCS=0x8`, `L uic p=3 is=4 rc=ff`, and `L init pa=80000010 dl=0`, with no handoff. `pre 0/0` means all pre-link DME operations succeeded; LINKSTARTUP then raised UIC_ERROR without a completion result. The final `init is=0` is the current status after the error was acknowledged; the saved UIC diagnostic retains `is=4`. Initial SMC returns were `0/0`, but do not prove an electrical reset. Removing the extra pre-link pulse did not change the observed failure. Do **not** reflash this candidate unchanged.
- **UECPA interpretation:** upstream Linux defines `UIC_PHY_ADAPTER_LAYER_ERROR=0x80000000`, `UIC_PHY_ADAPTER_LAYER_GENERIC_ERROR=0x10`, and lane-error bits in the low nibble. Thus `0x80000010` is the generic PA error code, not a lane-bit report. Linux describes this generic event as a LINERESET indication and clears UECPA after successful LINKSTARTUP; this value alone does not prove a PHY fault or explain the failed command. See [ufshci.h](https://github.com/torvalds/linux/blob/693c2e04e3f1d4c59af236e1211b7b8cb165a790/include/ufs/ufshci.h) and [ufshcd.c](https://github.com/torvalds/linux/blob/693c2e04e3f1d4c59af236e1211b7b8cb165a790/drivers/ufs/core/ufshcd.c). The stronger result remains `IS_UIC_ERROR` during the pending command, with no UIC completion and no `DEVICE_PRESENT`.
- **Next step:** no new image is justified yet. Compare the remaining stock LK/BL2 versus Kaiho controller setup and the pre-link-to-LINKSTARTUP state. The stock `alip.txt` log confirms UFS 2.20 reached HS-G3 on one lane and completed init, but does not expose the relevant register state. Treat the current `UECPA` value as ambiguous; do not add host-reset or direct PERICFG writes by guesswork.

---
## Historical state snapshot (superseded by §5.20af–§5.20ba)

The following snapshot predates the later UFS tests. For the current result and
next action, read §5.20ba at the end of this file.

### Verified working
1. **WRAP flash path** (`fastboot flash lk_a rock-kaiho-fenrir.bin`, sha `dbb85cbd…`): SBC bypassed, kaiho loaded at `0x50f00000`, runs as BL33 through the full early init with **no panic/bootloop**.
2. **On-screen debug console**: `kaiho_fb_text()` (8×8 font, 3× scale, stride **4352** = 1088 px/row, dual-surface write to `0xfe06c000` + `0x13e5e7000`), `kaiho_status()`, `kaiho_progress()` stage colours (0-14), `kaiho_panic_screen()` (panic text), `kaiho_panic_addr()` (caller-address colour blocks), `kaiho_fb_orient_selftest()` (corner markers). All readable on device.
3. **Fault reporting**: `kaiho_fault_report()` prints `SYNC EXC ec=.. ESR=.. FAR=.. ELR=..` on screen from `arm64_sync_exception` — this is how the aborts were found.
4. **MMIO convention**: all register access must use the mediatek accessors (`DRV_*`, `mt_reg_sync_*`) which OR `0xffff000000000000`; **never** LK's raw `writel/readl` (bare physical → abort). Audited clean.
5. **Breadcrumb writes** (`breadcrumb.c`) route through the kernel VA (`BC_KVA`).

### Immediate next task — **UFS transfer is the blocker** (T2.3b otherwise written)
**§5.20 (a-o) implemented the whole T2.3b boot flow** (`KAIHO_BOOT_LINUX=1`): UFS `boot_a` → gzip `Image` → decompress to `0x40000000`, vendor_boot dt_table → FDT at `0x47c80000`, then the ATF SMC handoff. The Linux-side code is host-verified (gzip inflates the real 16.5 MB Image.gz → 38,670,796 B; both image parsers parse the real files).

**Where it stops:** the existing/default UFS path reads nothing. Confirmed on device across many builds:
- Local host UIC/DME reads work (`lok=7`), but all three device-side peer reads return UIC result **8 (`PEER_COMM_FAILURE`)**.
- **Every UTP transfer fails** — SCSI `READ(10)` and even a zero-data `TEST UNIT READY` → **`OCS=5` (OCS_PEER_COMM_FAILURE), `rsp=00`** (no response UPIU), `err=-20/-13`.
- Observation-only failure snapshot: local `pwr=0x15 txg=1 rxg=3 ctx=2 crx=2 atx=1`, peer reads all fail, `HCS=0x50f` (`UPMCRS=5`, `PWR_FATAL_ERROR`), `IS=4` (`UIC_ERROR`), `UECPA=80000010`, `UECDL=80002002`, `UTRLDBR=1` (request remains outstanding).
- The local `pwr=0x15 txg=1 rxg=3` state is real host-side state but is **not proven to be the root cause**; all attempts to rewrite it were accepted/inert, while the peer itself is unreachable.
- The latest `rock-kaiho-ufs-uboot-test.bin` test failed earlier, during `DME_LINKSTARTUP` (`stage=2`, `link=-2`, `HCS=0x8`, no device-present). It did not perform the subsequent peer-probe or UTP tests; see §5.20ac.

**Fixed on-device in earlier sessions:** UPIU header endianness; UTRD `command_type` must be `1` (`UTP_CMD_TYPE_UFS_STORAGE`), not 0; stop UTRL before writing `UTRLBA`; delays must use `CNTPCT_EL0` (GPT4 did not advance); `uic_send()` must clear `IS` first (a stale completion bit silently dropped the `PA_PWRMODE` write).

**Latest test:** the §5.20ar/s MTK debug-probe candidates confirm `VS_LINK_UP` before cold init (`0x21100001`) and `VS_LINK_DOWN` immediately after `ufs_hba_enable()` (`0x15500081`), while HCE remains `VS_HCE_BASE`. The latter snapshot precedes pre-link and `DME_LINKSTARTUP`, so the link-loss window is the HCE-stop/device-RST_n/HCE-enable block. It does not isolate which operation within that block is responsible, nor prove peer reachability before the reset. The final row's last hex digit was clipped; `kaiho_fb_text()` displays at most 44 characters, while the old row was 45. The source format has been shortened for future diagnostics.

**Ruled out (do NOT re-try blindly):** the earlier bare HCE 1→0→1 + `DME_LINK_STARTUP` experiment was incomplete and destructive — it omitted the stock device-reset pulse and lost the link (HCS `0x8` means UIC command-ready only; it is not a lane count). Do not repeat it unchanged. The default BL33 list-reuse path does not apply the kernel-derived host resets; the opt-in §5.20af candidate did apply them (`host=done`) but still failed at LINKSTARTUP. Do not reflash it unchanged. `DME_SET VS_UNIPROPOWERDOWNCONTROL=0` / `DME_HIBER_EXIT` change nothing. DMA cache coherency is already handled (`arch_clean_invalidate_cache_range` on UTRD/UCD/PRDT/buffer).

**Do not flash historical artifacts** such as `92aa1a16…`, `bb986b80…`, `bad181b3…`, or the previous `rock-kaiho-fenrir.bin`. Do not reflash `rock-kaiho-ufs-uboot-test.bin`, `rock-kaiho-ufs-uic-diag-test.bin`, `rock-kaiho-ufs-host-reset-init-only-test.bin`, `rock-kaiho-ufs-link-error-diag-test.bin`, or `rock-kaiho-ufs-link-state-diag-test.bin` unchanged; each failed to bring up the link.

**Where the theory stands (§5.20p-s):** the PA/power-mode theory is not supported. §5.20s proves the peer cannot be reached even by DME_PEER_GET, so link bring-up is now the only justified layer to change.

**Next step at that point:** compare stock LK/BL2 setup against Kaiho before changing reset behavior. The follow-up below resolves the exact Linux host-reset mapping and builds a separate init-only test candidate. The single-reset image remains failed and must not be reflashed unchanged. Linux identifies `UECPA=0x80000010` as the generic PA/LINERESET indication, not a proven root cause. Do not copy BL2's direct PERICFG device-reset write or change the SMC ID based on U-Boot's `0x8200040D`.

**Then (after UFS works):** rootfs (`boot_a` ramdisk is LZ4; plan reuses `/data/linux/ubuntu.img` on `userdata` `0x308800000`) and the ATF SMC handoff arg check (kernel/DTB as PA vs VA), then optional EFI/U-Boot (Stage C).

### Candidate flash / rebuild reference (WRAP persona)
```bash
# Previously tested candidate; it failed at LINKSTARTUP. Do not flash unchanged.
cd /home/stark/rock-lk-oss
sha256sum rock-kaiho-ufs-lk-single-reset-test.bin

# If rebuilding, use the project's Arm GNU 14.2 bare-metal toolchain.
cd /home/stark/rock-lk-oss/kaiho
export PATH="$(pwd)/arm-gnu-toolchain-14.2.rel1-x86_64-aarch64-none-elf/bin:$PATH"
export CROSS_COMPILE=aarch64-none-elf- TOOLCHAIN_PREFIX=aarch64-none-elf-
make mt6789-rock_kaiho KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 \
  KAIHO_UFS_STOCK_INIT=1 DEBUG=1 -j$(nproc)
# Package the signed WRAP combo (needs liblk; see §5.11).
cd /home/stark/rock-lk-oss && python3 scripts/build-kaiho-fenrir.py \
  --stock lk.img --kaiho kaiho/build-mt6789-rock_kaiho/lk.bin \
  -o rock-kaiho-ufs-lk-single-reset-test.bin
# Restore the normal build config; this does not change the already-packaged candidate.
cd /home/stark/rock-lk-oss/kaiho
make mt6789-rock_kaiho KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 \
  KAIHO_UFS_STOCK_INIT=0 DEBUG=1 -j$(nproc)
```
Build knobs (`kaiho/target/mt6789-rock_kaiho/rules.mk`): `KAIHO_BOOT_CHAINLOAD=0` (WRAP `0x50f00000`; `=1` is the abandoned chainload `0x40000000`), `KAIHO_FB_MARKER=1`, `KAIHO_FB_CALIB=1` (stride square + corner markers; **set 0 once done**), `KAIHO_FB_ORIENT=0` (correct), `KAIHO_BOOT_LINUX=1` (T2.3b boot flow; `=0` for the pure bring-up console), `KAIHO_UFS_STOCK_INIT=0` by default (`=1` enables experimental BL33 cold init), `KAIHO_UFS_STOCK_PRELINK=1` (stock LK's unguarded default DME setup; set `0` to omit), `KAIHO_UFS_VENDOR_PRELINK=0` (optional additional MTK writes; set `1` to test them), `KAIHO_UFS_RESET_DEVICE_ON_RETRY=0` (set `1` to pulse device RST_n in each HCE retry), `KAIHO_UFS_HOST_RESET_ON_LINK_RETRY=1` (set `0` to omit three-domain host resets during LINKSTARTUP retries), `KAIHO_UFS_HOST_RESET_ON_HBA_ENABLE=1` (set `0` to omit them during initial HCE attempts too), `KAIHO_UFS_MTK_DEBUG_PROBE=0` (set `1` to snapshot the MTK link/HCE debug probe), and `KAIHO_UFS_INIT_ONLY=0` (set `1` to stop before UTP/Linux handoff). The normal configuration was restored to these defaults after building the §5.20at test candidate.

### Constraints (unchanged)
SBC enforced; **never** flash `preloader_rock.bin` or raw `kaiho.bin`; lk flashes must be the signed fenrir WRAP combo only; `WITH_SMP=0`, `DEBUG=1`. Backups: `stock/lk_a_dump.img`, `stock/lk_b_dump.img`, `stock/*.sha256`.

### Key gotchas discovered this session (do not re-debug)
- **FB stride = 4352** (1088 px), not 4320. Font is MSB=leftmost.
- **Never use bare-physical MMIO** under the MMU (`writel/readl` are bare; use `DRV_*`).
- **Breadcrumb/SRAM writes must use `phys | 0xffff000000000000`**.
- The DFD `[LAST PC]`/`esr_el2` in expdb are **not** kaiho's fault info; kaiho's own `kaiho_fault_report` screen text is the reliable source.
- expdb does **not** persist kaiho's UART output; the framebuffer is the durable channel.
- `expdb` is a circular ring; only the last boot matters.

### 5.20af — Kernel host-reset/PHY cross-check and init-only candidate (2026-12-02)

**Stock DT evidence:** parsed `stock/lk_main_dtb.dtb` directly. `/soc/ufshci@11270000` has `reset-names = "hci_rst", "unipro_rst", "crypto_rst"` mapped to reset-controller IDs 1, 2, 3. It has no `phys` or `phy-names` property (the clock list does include `ufs_mp`). The provider at `/syscon@10001000/reset-controller` is `ti,syscon-reset`; its `ti,reset-bits` maps:
- HCI: assert `INFRACFG_AO+0x130` bit 15; deassert `+0x134` bit 15.
- UniPro: assert `+0x140` bit 7; deassert `+0x144` bit 7.
- Crypto: assert `+0x150` bit 21; deassert `+0x154` bit 21.

The reset entries have no status/readback offsets. These controls are distinct from UFS device `RST_n` and BL2's `PERICFG+0x448` device-reset path.

**Kernel-source evidence:** the user's `MiCode/Xiaomi_Kernel_OpenSource` `rock-u-oss` branch implements `ufs_mtk_host_reset()` in `drivers/scsi/ufs/ufs-mediatek.c`: assert HCI, crypto, then UniPro; hold 100–110 us; deassert UniPro, crypto, then HCI. `ufs_mtk_hce_enable_notify(PRE_CHANGE)` calls it before HCE when not in UniPro LPM and configures a 600-us HCE delay. The reset operations are therefore an exact source-backed Linux sequence, not guessed register writes.

The same branch accepts an absent optional PHY binding in `ufs_mtk_bind_mphy()`; `ufs_mtk_mphy_power_on()` returns immediately if `host->mphy` is null. Since the stock UFS node has no `phys`/`phy-names`, a missing generic PHY-provider power-on sequence is not evidenced for this device. This does not exclude stock LK's direct-register timing setup, documented in §5.20aj. Kaiho already verifies the inherited UFS clocks and REFCLK before cold initialization.

**Stock-binary cross-check:** used verified Ghidra 12.1.4/JDK 25 headless analysis on the extracted LK payload `lk_lk.bin` at `0xffff000050f00000` and extracted `bl2_ext` payload at `0x62f00000`; the root `lk.img` was not loaded as flat code. Static LK function `0xffff000050f32218` stops HCE, follows the helper-selected legacy `0xC200040D` device-reset SMC path (assert, 10-us low pulse, release, 10-ms delay), then enables HCE. BL2's UFS initializer at `0x62f22c44` stores `PERICFG=0xffff000010003000`, runs the recovered pre-link sequence, and issues UIC `DME_LINKSTARTUP` (`0x16`). These observations do not prove which branch ran on-device and do not show BL2 directly using the three Linux host-reset controls.

REA 6.7.0's Windows provider rejected raw AArch64 input, so the verified Ghidra headless importer was used instead. No target execution or device interaction occurred during this binary analysis.

**Kaiho change and candidate:** the opt-in `KAIHO_UFS_STOCK_INIT=1` path now applies the DT-mapped host resets in the kernel order after the stock device-reset SMC and before each HCE enable, including HCE retries. It uses `DRV_WriteReg32`, barriers, and a 100-us delay; the screen reports `host=done` when the sequence was issued, not when hardware readback confirmed it. The default list-reuse path is unchanged.

Built `rock-kaiho-ufs-host-reset-init-only-test.bin` with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`, then ran the validated WRAP packager. It is 2,792,544 bytes, SHA-256 `2e8e6a22e10d0fc73c14e92859588f9640c639c4a4f61a6de868f0ec6f293452`. Packaging verified all stock payload hashes, applied the expected WRAP patches, and re-signed the modified partitions. `KAIHO_UFS_STOCK_INIT=0` and `KAIHO_UFS_INIT_ONLY=0` were rebuilt/restored afterward. Its on-device result is recorded in §5.20ag.

**Assessment at build time:** worth one controlled test because it isolated the only source-backed cold-HCE difference found so far. The init-only build stopped after LINKSTARTUP failed; it cannot reach UTP, boot-partition reads, or Linux handoff. The hypothesis and its result are in §5.20ag.

### 5.20ag — Host-reset test result and UIC error-snapshot candidate (2026-12-02)

**On-device result:** user tested `rock-kaiho-ufs-host-reset-init-only-test.bin` and reported:
```text
L boot flow: starting
L boot flow returned (no handoff)
L ufs: link_startup cmd
L UFS init stage=2 err=-20
L init st=2 hcs=8 hce=1
L init is=0 pa=80000010 dl=0
L init pre 0/0 link=-2
L init smc=0/0 host=done
L init clk=6060303/0 ref=3
L init vcc=1/c000 rc=0 peer=0
L pre reset=skip (stock LK)
L uic p=3 is=4 rc=ff
```

`host=done` means Kaiho issued the mapped HCI/crypto/UniPro host-reset writes; the stock DT provides no reset-status readback, so this is not proof the reset reached the hardware. `pre 0/0` means all vendor pre-link DME operations succeeded. `p=3 is=4` means UIC_ERROR appeared after LINKSTARTUP was issued; `rc=ff` is the driver's sentinel because no completion result arrived. The displayed `init is=0` is the live register after the UIC error was acknowledged; the saved UIC diagnostic retains `is=4`. `HCS=0x8` has UIC-command-ready but no `DEVICE_PRESENT`. `peer=0` is not a failed probe: init returned before peer probing. No UTP or Linux handoff occurred.

**Conclusion:** the Linux-derived host-reset sequence did not resolve LINKSTARTUP. It is not justified to retry the same image or add more reset/PHY writes by guesswork; the result also does not prove that the three reset writes were electrically effective. The root cause remains unknown.

**Next diagnostic:** added read-only capture in `uic_send()` at the error point, before clearing `IS`: raw UICCMD/UICARG1-3, HCS, and UECPA/UECDL/UECN/UECT/UECDME. These are raw snapshots; in phase 3, ARG2 is not a UIC completion result. This preserves the failing-command context that the prior screen lost when it acknowledged `IS`. It does not change UIC commands, reset sequencing, or error handling. The candidate still includes the existing experimental reset sequence and remains bounded before UTP and Linux handoff.

Built and WRAP-packaged `rock-kaiho-ufs-link-error-diag-test.bin` with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. Size 2,792,544 bytes; SHA-256 `72c25f2aeeef2977b6555d46c8a4830c47e31f77edd317672537680dc94f7369`. Packaging verified the stock combo, LK and BL2 payload hashes, applied expected patches, and re-signed modified partitions. The normal build configuration was restored to `KAIHO_UFS_STOCK_INIT=0`, `KAIHO_UFS_INIT_ONLY=0`. Its on-device result and the UECPA read-clear effect are recorded in §5.20ah; do not reflash it unchanged.

### 5.20ah — LINKSTARTUP error context and retry-safe diagnostic (2026-12-02)

**On-device result:** user tested `rock-kaiho-ufs-link-error-diag-test.bin` and reported, in addition to the prior init lines:
```text
L init is=0 pa=0 dl=0
L uic p=3 is=4 rc=ff
L UIC cmd=16 arg1=0
L UIC arg2=0 arg3=0
L UIC HCS=8 PA=80000010 DL=0
L UEC N=0 T=0 DME=0
```

`UICCMD=0x16` is `DME_LINKSTARTUP`; zero arguments are the expected command parameters, so a malformed UIC command is not supported by this evidence. Phase 3 / `IS=4` still means the command raised UIC_ERROR without completion; `rc=ff` is not a device result. `HCS=8` still lacks `DEVICE_PRESENT`. The captured UECs show only `UECPA=0x80000010`, with UECDL/UECN/UECT/UECDME all zero.

The `init pa=0` line does not contradict the captured `PA=80000010`: the diagnostic read UECPA first. Upstream Linux explicitly reads UECPA after LINKSTARTUP to clear the expected LINERESET event ([`ufshcd.c`](https://github.com/torvalds/linux/blob/693c2e04e3f1d4c59af236e1211b7b8cb165a790/drivers/ufs/core/ufshcd.c#L5469-L5470)). Thus the generic PA line-reset indication is not, by itself, the link failure. The first diagnostic build performed this clear-on-read snapshot after every failed retry, which could alter subsequent retries; do not reflash it unchanged.

**Retry-safe diagnostic:** moved the UEC register reads until after the final failed LINKSTARTUP attempt. UIC command/argument/HCS snapshots remain at the error point; the UEC display now explicitly labels values captured after retries. This avoids clearing UECPA between attempts while preserving the same UIC/reset sequence. It remains init-only and cannot reach UTP or Linux handoff.

Built and WRAP-packaged `rock-kaiho-ufs-link-state-diag-test.bin`. Size 2,792,544 bytes; SHA-256 `32d64774838f26e3789ae217dbab450691dc690dffc4199ac7554609bce87dc8`. Packaging verified the stock combo, LK and BL2 payload hashes, applied expected patches, and re-signed modified partitions. The default configuration was restored to `KAIHO_UFS_STOCK_INIT=0`, `KAIHO_UFS_INIT_ONLY=0`. This is a **diagnostic candidate, not a fix**.

This candidate was worth one controlled test to verify the final-attempt UEC state without perturbing earlier retries. Its device result is recorded in §5.20ai; do not reflash it unchanged.

### 5.20ai — Retry-safe LINKSTARTUP diagnostic result (2026-12-02)

**On-device result:** user tested `rock-kaiho-ufs-link-state-diag-test.bin` and reported:
```text
L boot flow: starting
L boot flow returned (no handoff)
L ufs: link_startup cmd
L UFS init stage=2 err=-20
L init st=2 hcs=8 hce=1
L init is=0 pa=0 dl=0
L init pre 0/0 link=-2
L init smc=0/0 host=done
L init clk=6060303/0 ref=3
L init vcc=1/c000 rc=0 peer=0
L pre reset=skip (stock LK)
L uic p=3 is=4 rc=ff
L UIC cmd=16 arg1=0
L UIC arg2=0 arg3=0
L UIC HCS=8
L END PA=80000010 DL=0
L END N= T=0 DME=0
```

The actual UIC command remained `DME_LINKSTARTUP` (`0x16`) with all arguments zero. The failure is unchanged after retries: UIC_ERROR during the command, no completion result, and `HCS=0x8` without `DEVICE_PRESENT`. `pre 0/0` shows the vendor pre-link commands returned success; `peer=0` still means no peer probe ran. No UTP or Linux handoff occurred.

`L END PA=80000010` is the final-attempt UECPA snapshot, taken after retries. The later `L init pa=0` is expected because the subsequent UECPA read clears the event; upstream Linux explicitly performs that read after LINKSTARTUP to clear its expected LINERESET indication (§5.20ah). The user clarified that `L END N=0`; the other UEC fields were also zero. Nothing here identifies why LINKSTARTUP failed: the generic PA event may accompany startup, while the decisive unresolved symptom is UIC_ERROR without completion/device presence.

**Disposition:** the retry-safe snapshot did not reveal a new cause, and the host-reset sequence still does not establish a working link. Do not make further reset, PHY, or timing changes by guesswork. The stock-LK comparison and the evidence-backed follow-up candidate are documented in §5.20aj.

### 5.20aj — Stock LK direct-register timing setup before LINKSTARTUP (2026-12-02)

**Stock-LK evidence:** resumed Ghidra analysis of the verified extracted executable `lk_lk.bin` (not the root `lk.img` combo). The initializer `FUN_ffff000050f30fb4` calls `FUN_ffff000050f48eac` at `0xffff000050f3119c` after the HCE helper and before its vendor pre-link DME operations and `UICCMD=0x16`. The call is in the LINKSTARTUP retry loop, so stock LK applies it before each attempt.

The helper reads `0x11fa8030` and `0x11fa8130`, derives timing values from each register's upper calibration bits, then writes those registers and their `+4` neighbors (`0x11fa8034`, `0x11fa8134`). It preserves the first register's upper halfword and replaces the calculated timing fields. The DTB does not name this register block or expose it as a `phys` provider; identifying it specifically as UFS PHY circuitry is an inference from its unconditional placement in stock LK's UFS link path, not a confirmed IP block name.

**Cross-checks:** the stock UFS node still has no `phys`/`phy-names`; the Linux `rock-u-oss` driver returns without `phy_power_on()` when its optional `mphy` is absent. Separately, the user's `mnnoee/u-boot-mtk-g99` `mt6789-stable` driver explicitly excludes `generic_phy_get_by_index()` for MT6789 with the comment `MT6789 doesn't have mphy`, while retaining the reference-clock and reset handling. This rules against blindly adding a generic PHY provider, but does not account for the direct-register helper that stock LK executes. The helper is an independently evidenced stock-vs-Kaiho difference: Kaiho's earlier cold-init path had no accesses to these four addresses.

**Controlled candidate:** added the recovered arithmetic to `ufs_stock_phy_timing()` using the project's `DRV_Reg32`/`DRV_WriteReg32` MMIO accessors and call it on every opt-in cold-init LINKSTARTUP attempt, after HCE and before pre-link DME. The default list-reuse path is unchanged. Register ownership remains inferred, and static analysis cannot prove the writes' runtime effect; this justifies one init-only test, not a claim that the root cause is fixed.

Built and WRAP-packaged `rock-kaiho-ufs-stock-timing-init-only-test.bin` with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. Size 2,792,544 bytes; SHA-256 `324d8bae3c44f031c435c8bfccbaa2f676f932969cb7144a83f4a81d9199ff5d`. The candidate LK payload is 123,864 bytes. Packaging verified the stock combo, LK and BL2 payload hashes, applied the expected WRAP patches, and re-signed the modified partitions. The project was rebuilt afterward with `KAIHO_UFS_STOCK_INIT=0` and `KAIHO_UFS_INIT_ONLY=0`; the generated config confirms both defaults are restored.

**Test result:** user tested this candidate; LINKSTARTUP still fails with `stage=2`, `HCS=8`, UIC phase 3 / `IS=4`, no completion, `pre 0/0`, and final `PA=80000010`, `DL=N=T=DME=0`. The direct-register timing routine did not resolve the failure. The absent `L ufs: stock phy timing` line does not show that it was skipped: both that marker and the later `L ufs: link_startup cmd` use status row 2, so the latter overwrites the former before the final screen dump. The displayed link-command line means execution passed the timing call in the compiled path, but it does not prove the register writes were accepted by hardware. Do not reflash this candidate unchanged.

### 5.20ak — Timing candidate result, conditional stock path, and persistent Ghidra setup (2026-12-02)

**Device result:** the stock timing setup was insufficient to change the failure. The new image still does not reach peer probing, UTP, or Linux handoff. Its UEC snapshot matches previous attempts; `PA=0x80000010` remains the only nonzero UEC field, and `N=0` is confirmed.

**Why the marker is absent:** `kaiho_status(row, ...)` draws to a fixed framebuffer row. The timing marker and `link_startup cmd` both call `kaiho_status(2, ...)`; the second replaces the first. The marker string is present in the tested WRAP image (SHA-256 in §5.20aj), and the code calls the helper immediately before pre-link and LINKSTARTUP. Thus the missing marker is expected screen behavior, not evidence that the helper was bypassed.

**Conditional-path trace:** the stock initializer tests bit 31 of the value loaded from `0xffff000051007f00` (AArch64 `tbz/tbnz` at `0xffff000050f311a0` and `0xffff000050f313e0`). When set, the branch enables a host-context bit and executes the vendor pre-link block, including `D0B5=0x13c` and the D0A6/PA_SCRAMBLING/D0A1 operations; when clear, it skips that entire block. Kaiho had been running the block unconditionally. At this point the value was unknown; the later BSS-range trace and test candidate are recorded in §5.20am.

**Persistent Ghidra environment:** Ghidra 12.2 is at `/mnt/c/ghidra_12.2_PUBLIC`. Temurin JDK 25.0.5.1 is retained at `/home/stark/.local/share/rock-kaiho-re-tools/temurin-25`; the original 134-MiB archive is also retained there (SHA-256 `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0`). The reusable project `KaihoStockLK` is at `/home/stark/kaiho-ufs-ghidra` and contains the correct extracted `lk_lk.bin` imported as `AARCH64:LE:64:v8A` at `0xffff000050f00000`. The persistent analysis script is `/home/stark/.local/share/rock-kaiho-re-tools/scripts/KaihoStockUfsTrace.java`. Keep the project outside dot-prefixed directories because Ghidra rejects such project paths.

Reuse the existing analyzed project and script from WSL with:
```bash
TOOLS=/home/stark/.local/share/rock-kaiho-re-tools
GHIDRA=/mnt/c/ghidra_12.2_PUBLIC
PROJECTS=/home/stark/kaiho-ufs-ghidra
export JAVA_HOME="$TOOLS/temurin-25"
export PATH="$JAVA_HOME/bin:$PATH"
"$GHIDRA/support/analyzeHeadless" "$PROJECTS" KaihoStockLK \
  -process lk_lk.bin -noanalysis \
  -scriptPath "$TOOLS/scripts" -postScript KaihoStockUfsTrace.java \
  -log "$PROJECTS/latest.log" -scriptlog "$PROJECTS/latest-trace.log"
```
For a fresh project, import only the extracted `lk_lk.bin` (never the root combo `lk.img`) with `-import /home/stark/rock-lk-oss/lk_lk.bin -loader BinaryLoader -loader-baseAddr 0xffff000050f00000 -processor AARCH64:LE:64:v8A`. Keep future project files, scripts, and logs in the persistent paths above, not `/tmp`.

### 5.20al — Initial conditional-flag trace (superseded by §5.20am)

**Additional static trace:** the stock UFS initializer's caller is `FUN_ffff000050f33efc`. It obtains the singleton context through `FUN_ffff000050f32860`, which returns `0xffff000051007ec0`; the branch flag at `0xffff000051007f00` is at context offset `0x40`. The caller configures other context fields and then invokes the initializer, but no explicit store to offset `0xf00` is visible in that caller. In the extracted LK payload, the only references identified to `0xffff000051007f00` remain the two conditional reads in the initializer. This does not exclude an indirect write or setup by code outside the extracted payload.

The inspected entry instructions at `0xffff000050f00000` construct translation tables and switch exception levels; the nearby helper ranges inspected cover cache maintenance. They do not establish that the UFS context flag is zeroed. The context address lies beyond the imported `lk_lk.bin` bytes and Ghidra has no memory block for it, so neither its initial value nor stock LK's runtime branch choice is proven. Do not equate an absent direct write reference with a zero value.

**Decision at that point:** the value was not yet known, so a change was not justified. The follow-up BSS trace resolves the startup default below. Kaiho must not read the stock absolute address as a proxy because its own global layout can differ. The persistent Ghidra project and script were reused.

### 5.20am — Zeroed stock-LK flag and no-prelink test candidate (2026-12-02)

**BSS evidence:** stock entry code loads BSS boundaries from literals at `0xffff000050f00328` and `0xffff000050f00330`. Ghidra reads these as `0xffff000050fe2000` and `0xffff000051012898`. Before calling `0xffff000050f04900`, the entry loop stores `XZR` every eight bytes across that range (`str xzr,[x9],#8` at `0xffff000050f002a0`). The conditional flag `0xffff000051007f00` lies inside this range. The extracted payload has only the two identified reads of the flag and no direct write references. This establishes that the flag starts at zero and strongly supports stock LK skipping the vendor pre-link block by default; the static scan cannot exclude an indirect runtime write, but none was found in the traced UFS setup/caller.

**Concrete stock-vs-Kaiho difference:** with the flag clear, `tbz` at `0xffff000050f311a4` branches to `0xffff000050f31200`, bypassing the whole block at `0xffff000050f311a8..0xffff000050f311fc`. Kaiho previously executed that DME block unconditionally. Although BL2's separate startup path also uses vendor pre-link operations, that does not change stock LK's observed default at the LK handoff stage. This is a sufficiently specific and reversible delta for one init-only test; it does not prove that the extra DME writes caused the link failure.

**Candidate:** added `KAIHO_UFS_VENDOR_PRELINK` (default `1`, preserving existing builds). Built [rock-kaiho-ufs-stock-default-no-prelink-init-only-test.bin](/home/stark/rock-lk-oss/rock-kaiho-ufs-stock-default-no-prelink-init-only-test.bin) with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_VENDOR_PRELINK=0 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. It retains the prior host-reset, device-reset, and stock timing setup, but skips only the vendor pre-link DME block; the screen explicitly reports `L init pre=skip link=...`. Size is 2,792,544 bytes; SHA-256 `69901be105bddc66781fa665ceadfa1a113c83af320cbc743e3ef5bd66ae5bdf`. The build succeeded, and WRAP packaging verified the stock combo/LK/BL2 hashes, expected patches, and signatures. The normal WRAP build config was restored to `STOCK_INIT=0`, `VENDOR_PRELINK=1`, `INIT_ONLY=0`.

**Device result:** user tested this candidate; LINKSTARTUP still failed with the same `stage=2`, `HCS=8`, phase 3 / `IS=4`, no completion, and `UECPA=0x80000010` with the remaining UEC fields zero. The screen confirmed `pre=skip`, so removing the vendor DME pre-link block did not resolve the failure. Do not reflash it unchanged.

The reusable Ghidra project remains at `/home/stark/kaiho-ufs-ghidra`; detailed evidence is in `/home/stark/kaiho-ufs-ghidra/KaihoStockLK-bss-boundaries-trace.log` and `/home/stark/kaiho-ufs-ghidra/KaihoStockLK-ufs-full-prelink-trace.log`. The project and retained JDK remain documented in §5.20ak.

### 5.20an — Stock HCE-retry reset ordering and next test candidate (2026-12-02)

**New stock-LK comparison:** the initializer calls `FUN_ffff000050f32218` before its first LINKSTARTUP and again from the failed-link retry path (`bl` at `0xffff000050f31390`, followed by the retry counter branch). That helper performs the legacy device-reset SMC pulse (assert, 10-us delay, release, 10-ms delay) before enabling HCE. Kaiho's tested cold-init path reset the device before its first HCE enable, but its later LINKSTARTUP retries only stopped HCE, delayed, pulsed the three host reset domains, and re-enabled HCE. The earlier U-Boot-style candidate pulsed the device immediately before LINKSTARTUP, after HCE was already enabled; it did not test this stock LK ordering.

**Candidate:** added opt-in `KAIHO_UFS_RESET_DEVICE_ON_RETRY` (default `0`). The new init-only candidate keeps vendor pre-link disabled (the tested stock-default behavior), and on each HCE retry pulses device RST_n after HCE stop and before the existing host resets/HCE enable. It counts and displays retry pulses so the screen can confirm the path ran. Built [rock-kaiho-ufs-stock-no-prelink-retry-device-reset-init-only-test.bin](/home/stark/rock-lk-oss/rock-kaiho-ufs-stock-no-prelink-retry-device-reset-init-only-test.bin) with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_VENDOR_PRELINK=0 KAIHO_UFS_RESET_DEVICE_ON_RETRY=1 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. Size 2,792,544 bytes; SHA-256 `5e3458fdc3e401a72c44e9a214c5a90d77fffd1cc90bf74631ed0ba4aa0ed82e`. The LK build succeeded; WRAP packaging rechecked stock combo/LK/BL2 hashes, expected patches, and signatures. The normal WRAP build config was restored to `STOCK_INIT=0`, `VENDOR_PRELINK=1`, `RESET_DEVICE_ON_RETRY=0`, `INIT_ONLY=0`.

**Assessment:** worth one controlled test because it applies the reset at the same point as stock LK's retry helper and differs from the just-tested no-prelink candidate only by that retry reset (plus visible retry count). It is not a fix. If flashing, use this signed WRAP image on `lk_a` only; never flash raw `lk.bin` or a preloader. It stops before UTP/Linux handoff. Report `L init pre=skip`, the `L init smc=... retry=...` line, UIC phase/result, HCS, and final UEC values.

### 5.20ao — Retry reset pulse ran; isolate host reset on retry (2026-12-02)

**Device result:** user tested the §5.20an candidate (SHA-256 `5e3458fdc3e401a72c44e9a214c5a90d77fffd1cc90bf74631ed0ba4aa0ed82e`). It reported `pre=skip`, `smc=0/0`, `retry=2`, `host=done`, then the same LINKSTARTUP failure: `stage=2`, `HCS=8`, phase 3 / `IS=4`, no completion, `UECPA=0x80000010`, and `N=T=DME=0`. Both link-retry device-reset calls ran and returned zero from the SMC interface, but the result did not change; the return codes do not directly measure the electrical RST_n waveform. The host reset also ran on each retry. Neither device-reset retry nor disabled pre-link is sufficient to fix startup.

**Fresh stock-LK trace:** extended the retained Ghidra script to decompile and disassemble `FUN_ffff000050f32218`; output is in `/home/stark/kaiho-ufs-ghidra/latest-trace.log`. The caller invokes it from the failed-LINKSTARTUP retry path at `0xffff000050f31390`. The helper checks controller state, stops HCE as needed, issues legacy SMC `0xC200040D` / function `2` with reset low then high, delays, and restores controller enable state. The traced helper contains no writes to the three Linux DT host-reset domains (HCI, crypto, UniPro); Kaiho's prior retry candidate pulsed device RST_n and then asserted those extra host resets before HCE enable. This identifies a meaningful remaining difference, though it does not prove that the extra resets cause the failure.

**Next candidate:** added `KAIHO_UFS_HOST_RESET_ON_LINK_RETRY` (default `1`, preserving existing behavior) and a retry-host-reset counter. The new candidate keeps stock-default pre-link skip and device RST_n on retries, but disables only the three-domain host reset on LINKSTARTUP retries. It does not disable the initial host reset during HBA setup. Expected diagnostics include `retry=2 rh=0` (`rh` is the number of host resets during link retries), distinguishing it from the prior `retry=2` result. Built [rock-kaiho-ufs-stock-retry-device-reset-no-host-reset-init-only-test.bin](/home/stark/rock-lk-oss/rock-kaiho-ufs-stock-retry-device-reset-no-host-reset-init-only-test.bin) with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_VENDOR_PRELINK=0 KAIHO_UFS_RESET_DEVICE_ON_RETRY=1 KAIHO_UFS_HOST_RESET_ON_LINK_RETRY=0 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. Size 2,792,544 bytes; SHA-256 `576fe17e36eb598cdf909d46695f6c6c5b1f8cad21badc106b9bfdafd2c0deb3`. Build succeeded; the WRAP packager verified the stock combo/LK/BL2 hashes and expected patches, then applied `CertBypass.WRAP` to create the signed combo. The normal config was rebuilt and verified restored to `STOCK_INIT=0`, `VENDOR_PRELINK=1`, `RESET_DEVICE_ON_RETRY=0`, `HOST_RESET_ON_LINK_RETRY=1`, `INIT_ONLY=0`.

**Assessment:** worth one controlled test as an isolation of the extra host reset on retries, and closer to the traced stock helper. It is not an exact stock-LK port or a claimed fix. If testing, use this signed WRAP image on `lk_a` only; never flash raw `lk.bin` or a preloader. It stops before UTP/Linux handoff. Report `L init smc=... retry=... rh=... host=...`, UIC phase/result, HCS, and final UEC values.

### 5.20ap — Retry-only reset omission result and full host-reset bypass test (2026-12-02)

**Device result:** user tested the §5.20ao candidate (SHA-256 `576fe17e36eb598cdf909d46695f6c6c5b1f8cad21badc106b9bfdafd2c0deb3`). It showed `retry=2 rh=0 host=done`, then the same LINKSTARTUP failure (`link=-2`, `HCS=8`, phase 3 / `IS=4`, no completion, `UECPA=0x80000010`, and `N=T=DME=0`). `rh=0` confirms there were no three-domain resets during the two LINKSTARTUP retries; `host=done` confirms the initial HBA-enable path still did invoke the three-domain reset before the first LINKSTARTUP. So this did not test a no-host-reset startup.

**Evidence ruling out clock/rail toggles:** the latest display still reports `clk=6060303/0 ref=3` and `vcc=1/c000 rc=0`. From the stock clock/reset map (§5.20w-§5.20z), `0x06060303` has the UFS parent-disable bits clear, IFRAO2 status `0` means all five UFS clock gates (including UniPro tick) are enabled, and REFCLK request/ack are both set. VEMC enable and QI are set and the read succeeded. A [community MT6789 DT patch](https://github.com/patrickjquinn/Marathon-Shell/blob/624c222b16bef6d60a57ff82a4b036beabf2b7c6/packaging/packages/linux-zinwa-q25/0101-dt-bindings-ufs-mediatek-ufs-Add-MT6789.patch) independently warns that gating `unipro_tick` can prevent LINKSTARTUP; that is a kernel unused-clock-pass issue, while Kaiho's pre-kernel snapshot shows the tick already enabled. Do not spend another flash on enabling UFS clocks, refclk, or VEMC.

**More discriminating candidate:** in the latest failure, initial host reset remains the main untested difference from stock LK's HCE helper. The stock LK trace of `FUN_ffff000050f32218` shows HCE/device-reset handling without writes to the three Linux DT host-reset domains; Kaiho currently asserts those domains after its initial device-reset pulse. Added `KAIHO_UFS_HOST_RESET_ON_HBA_ENABLE` (default `1`) so the three-domain resets can also be disabled during HBA setup, independently of the link-retry flag. The candidate turns off both host-reset flags, retains stock timing, pre-link skip, device-reset SMC, and init-only stop. Expected final row is `L init smc=0/0 retry=2 rh=0 host=skip`. `host=skip` means no host-domain reset was issued; it does not mean hardware status was read back.

Built [rock-kaiho-ufs-stock-device-reset-no-host-resets-init-only-test.bin](/home/stark/rock-lk-oss/rock-kaiho-ufs-stock-device-reset-no-host-resets-init-only-test.bin) with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_VENDOR_PRELINK=0 KAIHO_UFS_RESET_DEVICE_ON_RETRY=1 KAIHO_UFS_HOST_RESET_ON_LINK_RETRY=0 KAIHO_UFS_HOST_RESET_ON_HBA_ENABLE=0 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. Size 2,792,544 bytes; SHA-256 `5cfd000f29a89fa90c9359c3ca19f09d15d24a1d96f9c6f729766a77caf81543`. Build succeeded; the WRAP packager verified stock hashes and expected patches and applied `CertBypass.WRAP`. The normal build configuration was restored and verified with both host-reset flags set to `1`.

**Assessment:** this is the single reset-path test I recommend before abandoning that hypothesis: it changes whether the extra Linux-derived reset domains run before the first link attempt, rather than merely changing retries. It remains experimental, not a predicted fix; if it fails unchanged, stop spending tests on reset variations and pivot to a different layer. Flash only this signed WRAP to `lk_a`; never raw `lk.bin` or a preloader. It stops before UTP/Linux handoff.

### 5.20aq — No-host-reset result; instrument MTK's internal UFS probe (2026-12-02)

**Device result:** user tested the §5.20ap image and reported `retry=2 rh=0 host=skip`, `clk=6060303/0 ref=3`, `vcc=1/c000 rc=0`, then the same failure: `stage=2`, `HCS=8`, phase 3 / `IS=4`, no completion, `UECPA=0x80000010`, and `N=T=DME=0`. `host=skip` confirms that the three-domain resets were omitted on both initial HCE setup and link retries. This rules out those resets as the sufficient cause; do not make more host-reset variants.

**Clock interpretation from Xiaomi's source:** `TOPCKGEN CLK_CFG_12=0x06060303` has both UFS/AES muxes enabled (power-down bits 31/23 clear). The UFS mux value 6 selects valid parent `msdcpll_d2`; the AES mux value 6 selects `univpll_d6`. IFRAO2 status `0` confirms the five UFS gates including UniPro tick are enabled, REFCLK is `3`, and the VEMC enable/QI checks passed. This agrees with the prior clock/refclk/VCC tests and is not a good target for another write experiment. The mapping is in Xiaomi's [`clk-mt6789.c`](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/rock-u-oss/drivers/clk/mediatek/clk-mt6789.c) and [`mt6789-clk.h`](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/rock-u-oss/include/dt-bindings/clock/mt6789-clk.h).

**Diagnostic instead of another speculative fix:** Xiaomi's [`ufs-mediatek.c`](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/rock-u-oss/drivers/scsi/ufs/ufs-mediatek.c) selects the MTK debug mux and reads `REG_UFS_PROBE` while checking link/HCE state. Added opt-in `KAIHO_UFS_MTK_DEBUG_PROBE` (default `0`): when the already-verified UFS clock gates are on, it temporarily applies the same debug selection, snapshots `REG_UFS_PROBE` before cold init and after LINKSTARTUP failure, then restores the previous debug-selector values. The new diagnostic adds no UIC, PHY, PMIC, reset, or clock writes; the candidate preserves the already-tested device-RST_n retry behavior (`retry=2`) while keeping host resets disabled. `REG_UFS_PROBE[31:28]` is the kernel driver's link-state field and `[4:0]` its HCE/hibernation-state field.

Built [rock-kaiho-ufs-stock-no-host-resets-link-probe-diag-init-only-test.bin](/home/stark/rock-lk-oss/rock-kaiho-ufs-stock-no-host-resets-link-probe-diag-init-only-test.bin) with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_VENDOR_PRELINK=0 KAIHO_UFS_RESET_DEVICE_ON_RETRY=1 KAIHO_UFS_HOST_RESET_ON_LINK_RETRY=0 KAIHO_UFS_HOST_RESET_ON_HBA_ENABLE=0 KAIHO_UFS_MTK_DEBUG_PROBE=1 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. Its expected row was `L UFS v=<hw-version> probe=<before>><after>`. Size 2,792,544 bytes; SHA-256 `61dd03ee8c29489f6d0ca5867f434062f6c2d8e09299b4f1827a49b78f9fd497`. Build succeeded; the WRAP packager verified stock hashes and expected patches and applied `CertBypass.WRAP`. Normal defaults were rebuilt and verified restored.

**Assessment:** this is diagnostic, not a fix. It is the most useful next flash because it adds controller-internal link/HCE state without trying another reset, timing, clock, rail, or DME change. If testing, use this signed WRAP for the LK partition through the usual WRAP procedure; never flash raw `lk.bin` or a preloader. Send the extra `L UFS v=... probe=...` row with the existing UIC/HCS/UEC lines.

### 5.20ar — Probe shows link-UP before cold init, link-DOWN after (2026-12-02)

**On-device result:** user tested the §5.20aq diagnostic (SHA-256 `61dd03ee…`) and reported the unchanged LINKSTARTUP failure plus:
```text
L UFS v=20160706 probe=21100081>15500001
```

**Decode from Xiaomi's [`ufs-mediatek.h`](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/rock-u-oss/drivers/scsi/ufs/ufs-mediatek.h):**
- Hardware version `0x20160706` has major byte `0x16` (`(v >> 16) & 0xff`), so the driver's older-hardware selector `REG_UFS_DEBUG_SEL=0x20` was used; the newer B0-B3 selector path was correctly not used.
- `REG_UFS_PROBE[31:28]` is the MTK link state: `2 = VS_LINK_UP` before init (`0x21100081`), then `1 = VS_LINK_DOWN` after failure (`0x15500001`).
- `REG_UFS_PROBE[4:0]` is the MTK HCE/hibernation FSM: `1 = VS_HCE_BASE` in both samples.

This is the first direct controller-internal evidence that the hardware reports an UP link at `mt_ufs_init()` entry and a DOWN link after Kaiho's cold-init/LINKSTARTUP sequence. It strongly supports the conclusion that this cold-init path loses the inherited link and does not recover it. It does **not** prove that the peer was usable at entry, and the two snapshots do not isolate the transition point: between them Kaiho stops HCE, pulses device RST_n, re-enables HCE, runs vendor pre-link, and retries LINKSTARTUP. This candidate did not issue UIC `DME_RESET`; don't conflate the result with §5.20u's separate DME_RESET ladder.

**Next useful test:** add a third MTK probe snapshot immediately after `ufs_hba_enable()` succeeds and before the pre-link/LINKSTARTUP sequence. If it is already `VS_LINK_DOWN`, the loss is in the HCE/device-reset block; if still UP, it occurs in pre-link/LINKSTARTUP. This changes only debug-mux selection/read/restore, leaves the current functional sequence and init-only stop unchanged, and is worth one diagnostic flash because it separates the remaining causes without another speculative functional write.

Built [rock-kaiho-ufs-stock-no-host-resets-link-probe-hba-snapshot-init-only-test.bin](/home/stark/rock-lk-oss/rock-kaiho-ufs-stock-no-host-resets-link-probe-hba-snapshot-init-only-test.bin) with the same tested functional settings as §5.20aq, adding only the post-HBA probe read. Expected row: `L UFS v=20160706 p=<before>><after-HBA>><after-link>`. Size 2,792,544 bytes; SHA-256 `45366a257018e6c2db4e239f37be1f58ab24b4e1d7f478a6739e367268f960e3`. Build succeeded, stock hashes and WRAP patches were verified, and modified partitions were re-signed. Normal defaults are restored (`STOCK_INIT=0`, `VENDOR_PRELINK=1`, both host resets `1`, retry device reset `0`, debug probe `0`, `INIT_ONLY=0`). The on-device result is recorded in §5.20as.

### 5.20as — HBA checkpoint confirms the inherited link drops before LINKSTARTUP (2026-12-02)

**On-device result:** user tested the §5.20ar candidate and reported:
```text
L UFS v=20160706 p=21100001>15500081>1550000
```
The final field is visibly truncated at the right edge. The status renderer limits strings to 44 characters (`kaiho/platform/mediatek/mt6789/kaiho_text.c`); the old format occupied 45, so the final hex digit is not present in the report. Earlier §5.20aq did capture the post-LINKSTARTUP value as `0x15500001`, but do not claim that final low nibble as directly visible in this test.

The two complete samples are decisive for the transition window:
- Before initialization `0x21100001`: `REG_UFS_PROBE[31:28]=2` (`VS_LINK_UP`), `[4:0]=1` (`VS_HCE_BASE`).
- Immediately after `ufs_hba_enable()` and before vendor pre-link/LINKSTARTUP, `0x15500081`: link field `1` (`VS_LINK_DOWN`), HCE field `1` (`VS_HCE_BASE`). The extra bit 7 is not decoded here.

The link is already reported DOWN before the `UICCMD=0x16` attempt. The host-reset domains were disabled (`host=skip`), so this confirms that `ufs_hba_enable()` returned with the link down after its HCE/device-reset sequence. The samples do not distinguish which sub-step drops it, and do not prove that the peer was usable before HBA enable.

**Important stock-LK comparison:** the existing Ghidra trace shows stock LK also calls the same HCE/device-reset helper from its initial UFS setup (`0xffff000050f31174 -> 0xffff000050f32218`), then continues with post-HBA setup and `DME_LINKSTARTUP`; it calls the helper again on the retry path (`0xffff000050f31390`). Therefore the DOWN state immediately after HBA enable is not itself evidence that Kaiho's reset is incorrect. The failure is that Kaiho's subsequent sequence does not recover the link as stock LK does. Compare the full post-HBA sequence before proposing a reset change. Trace: [`latest-trace.log`](/home/stark/kaiho-ufs-ghidra/latest-trace.log).

**Disposition:** the checkpoint confirms where the link is down, but stock LK also resets it before link startup, so this is not yet a root cause or software fix. No further host-reset ordering variants are justified. Compare Kaiho's complete post-HBA setup with stock LK's before deciding what to change. Shortened the debug row format in `mt_ufs.c` so future output fits the 44-character renderer limit; the debug configuration compiled successfully after this edit, but no new WRAP was packaged.

### 5.20at — Stock-LK default DME sequence was missing from Kaiho's no-prelink path (2026-12-02)

**Stock trace evidence:** the saved disassembly of `FUN_ffff000050f30fb4` shows the initial HCE/device-reset helper call at `0xffff000050f31174`, followed by the branch at `0xffff000050f311a4`. That branch skips an optional pre-link block when the relevant BSS flag's bit 31 is clear; LK's BSS is zeroed before this startup path. The default path then still performs these operations before writing `UICCMD=0x16`:

1. `DME_GET/SET VS_SAVEPOWERCONTROL (0xd0a6)`, clearing bit 6.
2. `DME_SET PA_SCRAMBLING (0x1585)` to zero.
3. `DME_GET/SET VS_SAVEPOWERCONTROL (0xd0a6)`, clearing bits `0x0d`.
4. `DME_GET/SET VS_DEBUGCLOCKENABLE (0xd0a1)`, setting bit 5.

The code after the branch reaches these operations even when the optional block is skipped. Kaiho's previously tested `KAIHO_UFS_VENDOR_PRELINK=0` build compiled out all of its DME pre-link operations, so it did **not** reproduce stock LK's default. The `=1` path used the BL2-derived sequence, which additionally writes `VS_UNIPROPOWERDOWNCONTROL`, `PA_LOCAL_TX_LCC_ENABLE`, and `VS_MTK_PWRMODE_TUNE`; those are not part of the unguarded default sequence. This comparison explains why the prior skip-prelink result was not a decisive stock comparison; it does not prove that the missing operations caused the link failure.

**Code change:** split the exact unguarded sequence into `ufs_stock_pre_link()` under `KAIHO_UFS_STOCK_PRELINK` and retained the BL2-derived extra writes behind `KAIHO_UFS_VENDOR_PRELINK`. The stock path is now enabled by default for cold-init experiments; vendor extras default off. The UFS cold-init path remains opt-in (`KAIHO_UFS_STOCK_INIT=0` by default), and init-only behavior remains unchanged. `L init pre=...` now reports the stock/vendor mode and any DME failures.

**Assessment:** worth one init-only signed-WRAP test: it is the first candidate that matches the actual stock-LK default DME operations rather than either omitting them or adding optional writes. It is not a predicted fix.

**Candidate:** built `rock-kaiho-ufs-stock-default-dme-sequence-init-only-test.bin` with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_STOCK_PRELINK=1 KAIHO_UFS_VENDOR_PRELINK=0 KAIHO_UFS_RESET_DEVICE_ON_RETRY=1 KAIHO_UFS_HOST_RESET_ON_LINK_RETRY=0 KAIHO_UFS_HOST_RESET_ON_HBA_ENABLE=0 KAIHO_UFS_MTK_DEBUG_PROBE=1 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. The LK payload is 123,864 bytes; WRAP is 2,792,544 bytes; SHA-256 `e010e046327eec581e5c60bc01d793c17cf794a4e32ae643b4af97424ff9b4d6`. Build succeeded. Packaging verified stock combo/LK/BL2 hashes, applied expected patches and signatures, and a second package was byte-identical; the embedded LK payload and `0xff` partition padding match the built binary. Restored and rebuilt the normal config (`STOCK_INIT=0`, `STOCK_PRELINK=1`, `VENDOR_PRELINK=0`, device retry reset `0`, both host resets `1`, debug probe `0`, init-only `0`). The device result is recorded in §5.20au.

This signed WRAP stops before UTP/Linux handoff; its device result and interpretation follow.

### 5.20au — Stock-default DME setup runs but does not restore link (2026-12-02)

**Device result:** user tested §5.20at's candidate (SHA-256 `e010e046327eec581e5c60bc01d793c17cf794a4e32ae643b4af97424ff9b4d6`) and reported:

```text
L init st=2 hcs=8 hce=1
L init is=0 pa=0 dl=0
L init pre=s1 v0 f=0 rc=0 link=-2
L init smc=0/0 retry=2 rh=0 host=skip
L init clk=6060303/0 ref=3
L init vcc=1/c000 rc=0 peer=0
L uic p=3 is=4 rc=ff
L UIC cmd=16 arg1=0
L UIC arg2=0 arg3=0
L UIC HCS=8
L END PA=80000010 DL=0
L END N=0 T=0 DME=0
L UFS p=21100001>15500001>15500001
```

`pre=s1 v0 f=0 rc=0` confirms the four stock-default DME operations completed without reported UIC errors. The link probe decodes as UP before initialization (`0x21100001`) and DOWN after HBA and after all LINKSTARTUP retries (`0x15500001` both times). The DME sequence did not restore the link; LINKSTARTUP and UIC_ERROR remain unchanged. `host=skip` confirms the three Linux-derived host resets were not issued. `smc=0/0` reports the SMC interface return values, not the physical reset waveform.

**Interpretation:** the transition is observed by the post-HBA checkpoint, before the stock-default DME sequence, but this is not proof the reset helper is wrong: stock LK also invokes its HCE/device-reset helper before startup. The test removes the missing-DME-sequence hypothesis as a sufficient fix, not all possible contribution from that sequence. It also does not prove that the peer was usable when the pre-init probe reported UP.

**Next investigation:** the helper and post-HBA sequence comparison surfaced one concrete difference worth isolating: Kaiho writes bit 7 of UFSHCI+`0x140` (`XOUFS_CTRL`) before HCE enable; the analyzed stock LK image has no references to that controller register. The new candidate below changes only this write. It remains a hypothesis, not a confirmed cause.

### 5.20av — Isolated stock-vs-Kaiho XOUFS_CTRL difference (2026-12-02)

**Ghidra evidence:** reused the persistent `KaihoStockLK` project at `/home/stark/kaiho-ufs-ghidra` and extended `/home/stark/.local/share/rock-kaiho-re-tools/scripts/KaihoStockUfsTrace.java` to query references to `0xffff000011270140` (`XOUFS_CTRL`) and `0xffff000011270144` (`REFCLK_CTRL`), plus every immediate `#0x140` in the loaded LK image. The reference queries returned no stock-LK code references to either UFSHCI register. The immediate matches were unrelated stack/context offsets; none resolve to the UFSHCI MMIO addresses. Trace output is retained at `/home/stark/kaiho-ufs-ghidra/latest-register-trace.log`.

The same retained trace shows stock LK's first-start order: HCE/device-reset helper (`0xffff000050f32218`), direct PHY timing (`0xffff000050f48eac`), stock-default DME operations, then LINKSTARTUP. Kaiho now reproduces the device-reset SMC, direct timing, and default DME operations. Its extra `REG_UFS_XOUFS_CTRL |= 0x80` in `ufs_hce_enable_once()` is a concrete remaining difference; the prior test showed the link DOWN after HBA, but did not isolate this write.

**Code change:** added `KAIHO_UFS_MTK_XOUFS_CLK_CG` (default `1`, preserving existing behavior). Setting it to `0` omits only the `XOUFS_CTRL` bit-7 read/modify/write and prints `L ufs: xoufs bit7=skip`; reset, timing, DME, probe, and init-only behavior remain unchanged.

**Candidate:** built [rock-kaiho-ufs-stock-no-xoufs-clk-cg-init-only-test.bin](/home/stark/rock-lk-oss/rock-kaiho-ufs-stock-no-xoufs-clk-cg-init-only-test.bin) with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_STOCK_PRELINK=1 KAIHO_UFS_VENDOR_PRELINK=0 KAIHO_UFS_RESET_DEVICE_ON_RETRY=1 KAIHO_UFS_HOST_RESET_ON_LINK_RETRY=0 KAIHO_UFS_HOST_RESET_ON_HBA_ENABLE=0 KAIHO_UFS_MTK_DEBUG_PROBE=1 KAIHO_UFS_MTK_XOUFS_CLK_CG=0 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. The LK payload is 123,864 bytes (SHA-256 `0aa3b5282d47ea6d19c9ccf02c2ca5f38745980d1103301436e9f9f69885e848`); signed WRAP is 2,792,544 bytes (SHA-256 `c96caaf338e822a38a95169cdc36c3e433c57eed907db3af6eb13aff3ad4a4e1`). Packaging verified stock combo/LK/BL2 hashes, all expected patches and signatures, and a second package was byte-identical. The embedded LK payload and `0xff` partition padding match the build. The binary contains the skip status string and not the quirk status string.

**Disposition:** user tested this candidate; the result is in §5.20aw. The write is not a sufficient cause for the link failure. Do not repeat XOUFS variants without new evidence.

**Normal build restored:** `KAIHO_BOOT_CHAINLOAD=0`, `KAIHO_BOOT_LINUX=0`, `KAIHO_UFS_STOCK_INIT=0`, `KAIHO_UFS_STOCK_PRELINK=1`, `KAIHO_UFS_VENDOR_PRELINK=0`, retry device reset `0`, both host resets `1`, debug probe `0`, XOUFS clock override `1`, and init-only `0`.

### 5.20aw — Skipping XOUFS bit 7 does not restore LINKSTARTUP (2026-12-02)

**Device result:** user tested §5.20av's signed candidate
`rock-kaiho-ufs-stock-no-xoufs-clk-cg-init-only-test.bin` (SHA-256
`c96caaf338e822a38a95169cdc36c3e433c57eed907db3af6eb13aff3ad4a4e1`) and
reported:

```text
L boot flow: starting
L boot flow returned (no handoff)
L ufs: link_startup cmd
L UFS init stage=2 err=-20
L init st=2 hcs=8 hce=1
L init is=0 pa=0 dl=0
L init pre=s1 v0 f=0 rc=0 link=-2
L init smc=0/0 retry=2 rh=0 host=skip
L init clk=6060303/0 ref=3
L init vcc=1/c000 rc=0 peer=0
L pre reset=skip (stock LK)
L uic p=3 is=4 rc=ff
L UIC cmd=16 arg1=0
L UIC arg2=0 arg3=0
L UIC HCS=8
L END PA=80000010 DL=0
L END N=0 T=0 DME=0
L UFS p=21100001>15500081>15500081
```

The stock-default DME operations still return success, but LINKSTARTUP still
fails with the same phase-3 UIC_ERROR/no-completion signature. Probe decode
remains UP before init and DOWN immediately after HBA and after LINKSTARTUP:
the `[31:28]` link field changes `2 -> 1`, and `[4:0]` remains HCE state `1`.
Compared with the prior XOUFS-bit-7-enabled candidate, the only probe-value
difference is opaque bit 7 (`0x15500001` versus `0x15500081`); available source
does not decode this bit. Thus removing the XOUFS write changes an observed
probe bit but does not restore the link.

The user did not see the `L ufs: xoufs bit7=skip` marker. This marker is drawn
on the same transient status row later overwritten by `L ufs: link_startup
cmd`; the candidate's exact SHA-256 and compiled flag `0` confirm the tested
binary omitted the write. No conclusion depends on the transient row.

**Conclusion:** the XOUFS bit-7 write is not a sufficient cause of the
LINKSTARTUP failure; do not build or flash another XOUFS variant without new
evidence. The unresolved point is whether the pre-init `VS_LINK_UP` debug
probe corresponds to a reachable device peer. Next useful diagnostic: capture
HCS/HCE and attempt guarded, read-only `DME_PEER_GET` reads before any HBA or
reset changes, then continue with the already-tested init-only path.

### 5.20ax — Guarded pre-HBA peer reachability candidate (2026-12-02)

**Rationale:** the no-XOUFS test still reports `VS_LINK_UP` before cold init,
but no candidate has attempted a device-side peer read in that inherited state.
The debug mux alone does not establish that the UFS device responds. A
pre-HBA `DME_PEER_GET` distinguishes a reachable peer from a stale/internal
link-state indication before the existing HBA/device-reset sequence changes
that state.

**Code change:** added opt-in `KAIHO_UFS_PRE_HBA_PEER_PROBE` (default `0`).
When enabled, it records HCS/HCE/IS and issues peer reads of `PA_PWRMODE`,
`PA_TXGEAR`, and `PA_RXGEAR` only if HCE is enabled and `HCS_UCRDY` is set.
It reports each UIC return code and returned value. The reads do not issue
`DME_PEER_SET` or change PA attributes; after the probe, the prior init-only
HBA/reset/timing/DME/LINKSTARTUP path continues unchanged. If readiness is not
present, it reports `pre-peer skip` and does not issue the commands. A
compile-time guard requires `KAIHO_UFS_STOCK_INIT=1`.

**Candidate:** built
[rock-kaiho-ufs-stock-no-xoufs-pre-hba-peer-probe-init-only-test.bin](/home/stark/rock-lk-oss/rock-kaiho-ufs-stock-no-xoufs-pre-hba-peer-probe-init-only-test.bin)
with `KAIHO_BOOT_CHAINLOAD=0 KAIHO_BOOT_LINUX=1 KAIHO_UFS_STOCK_INIT=1 KAIHO_UFS_STOCK_PRELINK=1 KAIHO_UFS_VENDOR_PRELINK=0 KAIHO_UFS_RESET_DEVICE_ON_RETRY=1 KAIHO_UFS_HOST_RESET_ON_LINK_RETRY=0 KAIHO_UFS_HOST_RESET_ON_HBA_ENABLE=0 KAIHO_UFS_MTK_DEBUG_PROBE=1 KAIHO_UFS_MTK_XOUFS_CLK_CG=0 KAIHO_UFS_PRE_HBA_PEER_PROBE=1 KAIHO_UFS_INIT_ONLY=1 DEBUG=1`. The LK payload is 127,960 bytes (SHA-256 `aa1b486acd5cd4b5a772089b982e0f77bf274cdb3de7b3de1ddf31dc01a19d90`); signed WRAP is 2,792,544 bytes (SHA-256 `d3f783e17c52e5b8e82806b64f55a36a51f6a17d437a9510ff38a10aacf30e52`). Stock combo/LK/BL2 hashes and expected patches/signatures passed; a second package was byte-identical; embedded payload digest and `0xff` partition padding match.

Expected diagnostic rows:
```text
L pre-peer h=<HCS>/<HCE> is=<IS> m=<mask>
L pre-peer rc=<pwr>/<tx>/<rx>
L peer val=<pwr>/<tx>/<rx>
```
For `m`, bit 2 is successful peer `PA_PWRMODE`, bit 1 is `PA_TXGEAR`, and bit
0 is `PA_RXGEAR`; `m=7` means all three reads succeeded. Use these rows with
`L UFS p=...`, the LINKSTARTUP UIC/HCS/UEC rows, and the init status. This
candidate stops before UTP/Linux handoff. It is the next worthwhile diagnostic
flash, not a predicted fix; use only the signed WRAP in the established `lk_a`
procedure, never raw `lk.bin` or a preloader.

**Normal build restored:** `KAIHO_BOOT_CHAINLOAD=0`,
`KAIHO_BOOT_LINUX=0`, `KAIHO_UFS_STOCK_INIT=0`,
`KAIHO_UFS_STOCK_PRELINK=1`, `KAIHO_UFS_VENDOR_PRELINK=0`, retry device reset
`0`, both host resets `1`, debug probe `0`, XOUFS clock override `1`, pre-HBA
peer probe `0`, and init-only `0`.

### 5.20ay — Pre-HBA peer reads fail; hide framebuffer calibration (2026-12-02)

**Device result:** user tested §5.20ax's signed init-only WRAP
`rock-kaiho-ufs-stock-no-xoufs-pre-hba-peer-probe-init-only-test.bin`
(SHA-256
`d3f783e17c52e5b8e82806b64f55a36a51f6a17d437a9510ff38a10aacf30e52`) and
reported:

```text
L UFS p=21100001>15500081>15500081
L pre-peer h=10f/1 is=0 m=0
L UIC cmd=16 arg1=0
L UIC HCS=8
L END PA=80000010 DL=0
L END N=0 T=0 DME=0
```

The readiness gate passed (`HCE=1`, HCS UCRDY set), but the peer-read mask
`m=0` means none of `PA_PWRMODE`, `PA_TXGEAR`, or `PA_RXGEAR` returned
success. HCS `0x10f` includes DEVICE_PRESENT and UIC-ready; this local status
does not prove that the device answers peer DME requests. The LINKSTARTUP
failure remains unchanged. The per-attribute return-code/value rows were
covered by the yellow framebuffer color diagnostic, so the exact UIC results
remain unknown.

**Change:** `KAIHO_FB_CALIB` now defaults to `0`; the framebuffer calibration
and orientation color-test code remains guarded by the existing flag and can
be re-enabled with `KAIHO_FB_CALIB=1`. This keeps the UFS diagnostic rows
visible without deleting the calibration code. Change committed in Kaiho as
`f2f32d5a` (`Disable framebuffer calibration by default`).

**Next diagnostic candidate (built, untested):**
`rock-kaiho-ufs-stock-no-xoufs-pre-hba-peer-probe-no-calib-init-only-test.bin`
(signed WRAP SHA-256
`0c4f21cdcda44b5ac865a75b011f09b91d3b2717f6247066fc46bb7fedcf0cdd`; embedded
LK payload 123,864 bytes, SHA-256
`8fa773d4dd2c624c470b406b06af30c6345e07c37e0ac0b2701ade45a99feb2c`).
It repeats the same pre-HBA read-only probe and cold init with the color tests
disabled so the per-attribute `rc` and `val` lines are legible. It is not a
Linux-boot candidate and still stops before UTP. If testing it, flash only
this signed WRAP using the established procedure, never the raw LK payload.

**Environment handoff:** this session is running in WSL2/Linux, not native
Windows (`5.15.167.4-microsoft-standard-WSL2`). Kaiho working tree:
`/home/stark/rock-lk-oss/kaiho`; stock combo:
`/home/stark/rock-lk-oss/lk.img`; WRAP packager:
`/home/stark/rock-lk-oss/scripts/build-kaiho-fenrir.py`. Use Unix user
`stark` for Git operations/GitHub authentication (`runuser -u stark -- git
-C /home/stark/rock-lk-oss/kaiho ...`); the build tree has root-owned outputs,
so builds may need the current root build environment. Do not change global
Git safe-directory configuration.

Existing reverse-engineering tools and project are retained; do not download
them again:

- Ghidra 12.2: `/mnt/c/ghidra_12.2_PUBLIC`
- Temurin JDK 25: `/home/stark/.local/share/rock-kaiho-re-tools/temurin-25`
- Ghidra project: `/home/stark/kaiho-ufs-ghidra`
- Persistent trace script:
  `/home/stark/.local/share/rock-kaiho-re-tools/scripts/KaihoStockUfsTrace.java`
- Arm GNU Toolchain 14.2:
  `/home/stark/rock-lk-oss/kaiho/arm-gnu-toolchain-14.2.rel1-x86_64-aarch64-none-elf/bin`

The next-action recommendation in this entry was superseded by §5.20az: the
user tested the no-calibration image, but stage-color bands were still enabled.

### 5.20az — Hide stage-color bands while retaining text diagnostics (2026-12-02)

**Device result:** user tested
`rock-kaiho-ufs-stock-no-xoufs-pre-hba-peer-probe-no-calib-init-only-test.bin`
(SHA-256
`0c4f21cdcda44b5ac865a75b011f09b91d3b2717f6247066fc46bb7fedcf0cdd`). The
result remained `DME_LINKSTARTUP` failure with
`L pre-peer h=10f/1 is=0 m=0`; the individual peer `rc` and value rows were
still obscured by yellow/green/blue/magenta bands. This was not the
calibration overlay: `KAIHO_FB_CALIB=0` was in effect, while the independent
stage-band switch remained enabled.

**Root cause and code change:** `KAIHO_FB_MARKER` controls framebuffer mapping
and text/panic diagnostics as well as color-band implementation; setting it
to zero would also hide the useful on-screen text. Added
`KAIHO_FB_STAGE_DEBUG` (default `0`) to gate only the colored pre-MMU/MMU/C
stage bands and stage progress repainting. Keep `KAIHO_FB_MARKER=1` and
`KAIHO_FB_CALIB=0`; setting `KAIHO_FB_STAGE_DEBUG=1` restores the colored
stage diagnostics when deliberately wanted. No framebuffer diagnostic code
was deleted.

**Next candidate (built, untested):**
`rock-kaiho-ufs-stock-no-xoufs-pre-hba-peer-probe-no-stage-debug-init-only-test.bin`
(signed WRAP SHA-256
`8b763d5400049af493466a5dadba8d12b5d0a3ca29a7715b84b19fdacfed3b8b`; LK
payload is 123,864 bytes, SHA-256
`0422ad271421e5a9f5080d5953ba3a2fc339e0a43ab1b600430d25004a3273d8`). It
was built with stage bands/calibration disabled, but framebuffer text
diagnostics retained. Build and WRAP packaging completed successfully against
the verified stock combo. This is a read-only UFS diagnostic, not a Linux-boot
fix; its only purpose is to make the individual peer return codes/values
readable. If testing, use only this signed WRAP, never raw `lk.bin`.

**Next action:** if the user tests this image, capture the three peer `rc` and
value fields along with `L pre-peer`, UFS probe, and LINKSTARTUP status. Use
those exact results to choose the next investigation; do not repeat XOUFS,
reset, clock, rail, or generic retry variants.

This next-action recommendation was completed by §5.20ba; the candidate is
now tested and must not be reflashed unchanged.

### 5.20ba — Pre-HBA peer reads return PEER_COMM_FAILURE (2026-12-02)

**Device result:** user tested
`rock-kaiho-ufs-stock-no-xoufs-pre-hba-peer-probe-no-stage-debug-init-only-test.bin`
(SHA-256
`8b763d5400049af493466a5dadba8d12b5d0a3ca29a7715b84b19fdacfed3b8b`) and
reported:

```text
L UFS p=21100081>15500081>15500081
L pre-peer h=10f/1 is=0 m=0
L pre-peer rc=8/8/8
L peer val=ffffffff/ffffffff/ffffffff
L UIC cmd=16 arg1=0
L UIC HCS=8
L END PA=80000010 DL=0
L END N=0 T=0 DME=0
```

The pre-HBA peer probe's readiness gate passed (`HCE=1`, HCS UIC-ready), but
all three completed `DME_PEER_GET` commands returned UIC result `8`. Linux's
UFSHCI result enum identifies `0x08` as
`UIC_CMD_RESULT_PEER_COMM_FAILURE`
([`ufshci.h`](https://github.com/torvalds/linux/blob/master/include/ufs/ufshci.h)).
This is a peer communication failure, not an invalid-attribute response.
`ffffffff` are the driver's initial sentinel values; `dme_peer_get()` only
replaces them after a zero return code. `m=0` is consistent with all three
failed reads.

**Interpretation:** these reads ran before this attempt's HBA/reset and
`DME_LINKSTARTUP`. Thus peer communication failed at that pre-HBA snapshot,
although HCS reports DEVICE_PRESENT/UIC-ready and the MTK probe's decoded
link-state field says UP (`0x21100081`). This demonstrates that those
controller/probe indications alone do not prove the device answers peer DME
commands. Since this init sequence had not yet issued LINKSTARTUP, the result
does not establish whether pre-HBA peer reads should have succeeded or explain
why the later LINKSTARTUP fails. After the ordinary cold-init path, LINKSTARTUP
still returns `-2` with UIC_ERROR/no completion (`IS=4`, `HCS=8`,
`UECPA=0x80000010`); the test stops before UTP/Linux handoff.

The first MTK probe value changed from the earlier `0x21100001` to
`0x21100081`; only bit 7 differs and its meaning is still unknown. Do not
attribute this change to a working peer link. This result is consistent with
§5.20s's earlier peer-read result `8/8/8` after a failed transfer, but adds the
important timing fact that peer communication was already failing before this
attempt's HBA/reset sequence.

**Next step:** no further flash is justified from this result alone. Compare
the inherited pre-HBA state and stock BL2/LK `DME_LINKSTARTUP` sequence,
including whether peer DME reads are expected to work before a fresh
LINKSTARTUP. Avoid repeating the tested diagnostic, UIC reset ladder, or
generic clock/reset/rail variants without a source-backed discrepancy.
