# 07 - Re-investigation addendum (2026-12-22)

This addendum is **additive**. It does not rewrite `01`-`06`; where a previous
statement is refined or corrected it is listed explicitly in section 1 and the
original file is left as written. Evidence tags are the same as the main report
(`STATIC`, `EMU`, `FILE`, `HW`); no new hardware run was performed in this pass,
only a hardware script was supplied (`brom_da_test.py`, section 6).

Inputs are unchanged: `mt6789.bootrom.bin` (SHA-256
`fa847757f9da27baf13567f49419a321bc1ac3280f91833c5cf82c6c8f27b687`), the 13
reference BootROM dumps, and the Unicorn 2.1.4 / capstone harness pattern from
`research/scripts/bootrom/`. Scratch scripts from this pass are archived under
`research/scripts/bootrom/reinvestigation/` (index in its `README.md`); captured
emulation output is under `research/outputs/reinvestigation/`.

## 1. Clarifications and corrections to earlier sections

| # | Earlier text | Re-check result | Where the earlier text is |
|---|---|---|---|
| 1 | `0xE0`/`0xE8` MMM verify paths "have no SLA check" (parser bugs = DoS at most) | **Correction (2026-12-27 hardware): reachable pre-SLA.** The handlers enter through `0xfd62`; a fresh session returns `0x65ea()==1`, which allows the upload, while `0x1d0d` fires only when `0x80a8()!=0` and `0x65ea()==0`. The parser bugs are therefore reachable from the host pre-SLA. `0x63d4` itself has no selector whitelist (`09`). | `04-findings-and-verdicts.md` L4 |
| 2 | `0x5b54` "returns 1 = SLA required (eFuse bit 3)" was stated as a side note; polarity was ambiguous | Confirmed by disassembly: `0x5b54` calls `0x7fb0` = eFuse `0x11c10060` bit 3; `0x5b54` returns `1` when that bit is **set** and no override applies (i.e. 1 = SLA required, 0 = SLA not required). It also forces 0 when `0x5b12` bit 0 is set or when the `0x102c6c` object flags bit 0x28. | `04` L2/L10 context |
| 3 | `0xDA` "register access is not available/used" and "old primitives ... are patched or grant nothing pre-SLA" | **Refined: `0xDA` is present, reachable pre-SLA, and ungated.** It is not the old arbitrary register access: it exposes a fixed read/write window over BROM SRAM `0x100004..0x100040`. See section 3. | `04` L10, `README.md` bullet 5, `docs/.../README.md` bottom line 5 |
| 4 | "MT6789 vs MT6855: 63 % identical bytes" | **Measured full-file byte identity is 10.1 %** (13,241 of 131,072 bytes at the same offsets). Still the same basecode family (same SRAM flag addresses, dispatcher shape, anti-tamper constants) but the percentage was wrong. | `02-bootrom-structure.md` lines 17/237, `04` L11, `README.md` bullet 5, `docs/.../README.md` |
| 5 | `0xD6` write-seen gate | Re-confirmed unchanged: `0xfa78 -> 0x102ddc` (SLA passed), `0xfa7e -> 0x102e0e` (write seen). `0xDA` writes also set `0x102e0e` (`0xf9d4`). | `04` L1 |

Nothing in the main verdict changes: no SLA bypass and no verified code-execution
primitive was found. Section 3 adds one new pre-SLA state-write lead and its
hardware test.

## 2. Other leads re-checked (no change)

- `0xDF` path: benign; no state change reachable pre-SLA.
- RSA verification core `0x8cd4`: fails closed (no bypass on malformed lengths).
- SLA challenge RNG: seeded from hardware sources (`0x67f6`, `0x2a0`, `0x125b0`)
  - replay resistance depends on that seeding, not on a constant.
- `0xE2` fallback path: double-marker behaviour confirmed; no unsigned pass.
- Base+offset length sweep in the memory policy: clean (no wrap or overlap).
- `0xD1` / line-coding edge cases: hardened (no hidden grant pre-SLA).

## 3. New lead: `0xDA` pre-SLA SRAM window (`0xf99a`)

### 3.1 Handler and wire protocol `[STATIC]` `[EMU]`

`0xDA` sits in the same dispatch group as `0xD4`/`0xD6` and has **no** SLA check,
no write-seen check and no `0xf700` memory-policy call. It reads and writes
directly at a base+offset computed from its arguments.

Wire format (big-endian 4-byte words, all echoed by the ROM; validated by
emulation in `b60.py` and by the protocol selftest against the real ROM bytes in
`b80.py`):

```
host -> 0xDA                      (echoed)
host -> mode   (4 bytes, echoed)  bit0: 1 = write, 0 = read
                                  bit1: 1 = window 1, 0 = window 0
host -> offset (4 bytes, echoed)  relative to window base
host -> length (4 bytes, echoed)
rom  -> status (2 bytes)
        status <= 0xff  -> payload follows
          read : rom -> host `length` bytes, then 2-byte status
          write: host -> rom `length` bytes, then 2-byte status
        status > 0xff   -> error, no payload
```

| mode | direction | base | span |
|---|---|---|---|
| `0x0` | read | `0x100030` | `0x10` (`0x100030..0x100040`) |
| `0x1` | write | `0x100030` | `0x10` |
| `0x2` | read | `0x100004` | `0x2c` (`0x100004..0x100030`) |
| `0x3` | write | `0x100004` | `0x2c` |

Error codes: `0x1d1a` offset >= span, `0x1d1b` length 0 or length > span,
`0x1d1c` offset+length > span. A write sets `0x102e0e` (`0xf9d4`), the same
write-seen byte the `0xD6` gate checks. `0x100000..0x100004` (the `"RESV"` word)
is not reachable.

Emulation evidence: read window 1 returned `0x100004..0x10002c`, read window 0
returned `0x100030..0x100040`, write window 1 placed 16 bytes at `0x100020` and
4 bytes at `0x100008` with read-back identical, and the three error codes were
reproduced for out-of-range offset/length/overflow.

### 3.2 What is in the window `[STATIC]`

| Address | Meaning |
|---|---|
| `0x100000` | `"RESV"` (`0x56534552`) marker; written by boot init, not DA-reachable |
| `0x100004..0x100008` | no other ROM literal reads this word; usable as a canary |
| `0x100008` | mask word read by `0x11366` (chunk type `0x11` auth): required bits `0x42000002` |
| `0x10000c..0x100020` | no other ROM literal references found |
| `0x100020..0x100030` | 16-byte magic consumed by `0x7a8a`: words `0x4624c527, 0xcca83cbd, 0x6c2f2ba2, 0xc0a0ce90` |
| `0x100030..0x100040` | zeroed by boot init `0xe110` on every boot |

Literal-pool scan: the only ROM literals in `0x100004..0x100040` are
`0x100030` (at `0x7c7c`, `0xe1c8`, `0xfa0c`, `0x159a4/0x159a8`).

### 3.3 Boot init `0xe110` and persistence `[STATIC]` `[EMU]`

`0xe110` reads 4 bytes at `0x100000`; if they are not `0x56534552` it clears
`0x100000..0x100030` and writes `"RESV"` there; it then always clears
`0x100030..0x100040`, and calls `0xe1d4` to set the policy table pointer
`0x102d58 = 0x15a28` and count `0x102d5c = 0xa`.

Consequence (verified in emulation, `b45.py`): on any boot after the first,
`"RESV"` is present, so a warm reset does **not** wipe `0x100004..0x100030`.
Pre-SLA DA writes to the magic and mask therefore survive a reset and are seen by
the next BROM boot before the protocol loop.

### 3.4 `0x7a8a` / `0x7af0` magic path `[STATIC]` `[EMU]`

`0x7a8a`:

1. `0x8076()` = eFuse `0x11c10060` bit 11.
2. If bit clear: return 1 immediately, without touching the magic.
3. If bit set: check state byte `[0x102ced]`; if 0, compare `0x100020..0x10002c`
   to the four constants.
   - match: zero the 16 bytes, set `0x102ced = 1`, return 1
   - mismatch: set `0x102ced = 2`, return 0
4. Returns 1 only when state is 1.

Call chain (`0x7af0` runs during scan+verify, before the protocol loop):
`0xe89c` -> `0x11a9e` -> `0x11ac2` -> `0x117bc` -> `0x1198e` -> `0x7c5e`
(thunk: `[[0x14b1c]+0x1c]`; the init block copied to `0x102c00` holds the
pointer table at `0x102cc4`, entry `0x1c` = `0x102ce0` = `0x7af1`) -> `0x7af0`.

`0x7af0` stores `fp = 0x7a8a()`, and with `fp != 0` sets `r8 = 1` (paths at
`0x7bb0`, `0x7bbc`), then calls `0x79a8(r8, r6)`. `0x79a8` sets
`[0x102cec] = 1`, `[0x102cf0] = r6`, and (when `0x80ec()`/`0x5b12()` allow)
calls `0x7734` which ORs bits `0x140` and `0x20` into `0x1000a0d8`; the
alternative arms (`0x778c`, `0x14544`) are ARM-mode routines. The exact
user-visible effect of those config-bit writes is not characterised.

Emulation (`b45.py`, `b51.py`):
- eFuse bit 11 clear, with or without magic -> `0x7a8a` returns 1 and leaves the
  magic untouched.
- eFuse bit 11 set, no magic -> returns 0.
- eFuse bit 11 set, magic present -> returns 1, zeroes the magic, sets
  `0x102ced = 1`; a second call returns 1 from the state byte.

### 3.5 Mask word `0x100008` and `0x11366` `[STATIC]`

`0x11366` (chunk type `0x11` auth) is called from `0x1165c` only when
`0x8100()` (eFuse `0x11c10060` bit 16) is set. Inside:

- `r6 = 0x100008` (the DA-writable mask word).
- If `[0x102dcc] != 0x25252525` the function skips the mask test and returns 0.
- Otherwise: if the parsed chunk has flag bit 0 it requires `0x42000002 & ~[0x10214050] == 0`;
  if flag bit 1 it requires `0x42000002 & ~[0x100008] == 0` (the DA-writable mask word);
  if neither branch matched it returns `0x7072` (`0x8040` for a parse error, `0x7073` on
  token mismatch).
- On a mask match it compares 32 bytes at the chunk against the token at
  `0x1033e4` (the chunk pointer +0x10), i.e. `0x1033e4`/`0x1033d4` area.

`0x102dcc` is the boot-mode word set at boot by `0x11f7c` from
`[0x1000a000] & 0xf` (confirmed by disassembly and by `b68.py`):

| `[0x1000a000] & 0xf` | value written to `0x102dcc` |
|---|---|
| 1 | `0x16161616` |
| 2 | `0x25252525` |
| 3 | `0x46464646` |
| 7 | `0x3a3a3a3a` |
| other | `0x56565656` |

The same `0x25252525` value gates the engineering branches in `0x11366`,
`0x1126c`, `0x1102c`, `0x746c`; `0x1000a000` itself is not host-writable pre-SLA.
So the DA mask write only matters when the device boots in mode 2 and the
relevant eFuse bit is set.

### 3.6 Warm reset via the pre-SLA-writable RGU/WDT block `[STATIC]` `[EMU]`

Policy check in emulation (`b63.py`) with the real policy table:

| 0xD4 write target | result |
|---|---|
| `0x100004`, `0x100008`, `0x100020`, `0x100030` | denied `0x1d02` (only `0xDA` reaches SRAM) |
| `0x10007000` (RGU/WDT), `0x10007014` | allowed (status `0x0001`) |
| `0x1001a080` (`security_ao`) | allowed |
| `0x102ddc` (SLA flag) | denied `0x1d02` |
| `0xD1` read of `0x100008`/`0x100020`/`0x1000a000` | denied `0x1d08` |
| `0xD1` read of `0x10007000`, eFuse `0x11c10060` | allowed (status `0x0000`) |

ROM reset writes to `0x10007000` (`[STATIC]`, `b64.py`):

- `0xbfc8`: `[+4] = 8 | (x<<5)`, `[+8] = 0x1971`, `[+0] = 0x22000005`
- `0xbfa8`: if `r0 != 0`: `[+0x10] = r0|0x66000000`; then `[+0] = (old & ~8) | 0x22000000`; `[+0x14] = 0x1209`
- `0xbff2`: `[+8] = 0x1971`
- `0xbffc`: `[+0xa4] |= 0x66000001`

`brom_da_test.py` uses `[+0] = 0x22000005` then `[+0x14] = 0x1209` (`--style rgu`)
or `[+8] = 0x1971`, `[+0] = 0x22000014`, `[+0x14] = 0x1209` (`--style full`).
The old BROM payload reference (`research/reference/bypass_payloads/generic_reboot.c`)
uses the same writes: `wdt[8/4] = 0x1971; wdt[0/4] = 0x22000014; wdt[0x14/4] = 0x1209`.

## 4. Consolidated verdict for the new lead

- **Confirmed (static + emulation):** `0xDA` is reachable pre-SLA and reads/writes
  SRAM `0x100004..0x100040`; the 16-byte magic at `0x100020` and the mask at
  `0x100008` are in that window; boot init preserves them across a warm reset
  once `"RESV"` is set; the next boot's scan+verify calls `0x7a8a`/`0x7af0`
  before the protocol loop; `0x7a8a` consumes the magic and returns 1 when
  eFuse `0x11c10060` bit 11 is set; the write also sets the `0xD6` write-seen
  flag, which is harmless on its own (it only makes `0xD6` stricter).
- **Not yet shown:** silicon SRAM retention across the reset, the actual eFuse
  bits (`0x11c10060` bits 11 and 16, `0x11c10130` bit 16), the boot mode
  (`[0x1000a000] & 0xf == 2`), and whether the `0x79a8` -> `0x7734` config-bit
  writes have a security-relevant effect.
- **Grading:** a pre-SLA state-write into the block consumed by boot-time
  checks. It is **not** a demonstrated SLA bypass or code-write primitive; it is
  the first lead in the re-investigation that changes persistent state reachable
  by the next boot, so it is the top hardware-test candidate.

## 5. Hardware test: `brom_da_test.py`

New script in the repo root, next to `brom_d6_test.py` (it imports the transport
classes from it). Same transports: pyusb `0e8d:0003` (auto-detect, 20 ms poll) or
MediaTek/VCOM serial with `--port COM7` / `--port /dev/ttyACM0`, `--libusb <dll>`
on Windows. Use a fresh BROM session (power off, hold vol+/vol-, plug USB).

```
python brom_da_test.py read      # dump both DA windows, read-only
python brom_da_test.py write     # write canary 0x100004 + mask 0x100008, read back
python brom_da_test.py write --magic   # also write the 16-byte magic 0x100020
python brom_da_test.py persist   # canary+mask, warm reset, re-read
python brom_da_test.py magic     # canary+mask+magic, warm reset, re-read
python brom_da_test.py reset     # only the warm reset
python brom_da_test.py check     # read only, for after a manual replug
```

Useful flags: `--wait <seconds>` (default 30; how long to wait for BROM after the
reset), `--canary 0xA5A55A5A`, `--mask 0x42000002` (`0` skips the mask write),
`--style rgu|full` (reset write sequence), `--no-wait`.

For `persist` / `magic` / `reset`, keep the BROM key combination held while the
device resets so it re-enters BROM. The script waits for `0e8d:0003` again; if it
does not come back, replug holding the keys and run `check`.

Interpretation of the `magic` run (after warm reset):

| Observation after reset | Conclusion |
|---|---|
| canary intact, magic now zeroes | `0x7a8a` ran and consumed the magic: eFuse bit 11 set, `fp=1`, `0x7af0` path taken (`0x102ced=1`) |
| canary intact, magic still present | `0x7a8a` returned 1 without consuming: eFuse bit 11 clear (or `0x7af0` did not run) |
| canary zeroed | SRAM did not survive the warm reset; inconclusive |
| no BROM after reset | hold keys through reset / replug and run `check` |

Notes:
- Only volatile BROM SRAM is written; nothing touches flash or eFuse. Power off
  (or remove power) to discard.
- `0xDA` writes set `0x102e0e` in the session; `0xD6` after a `0xDA` write will
  return `0x1d0d` (SLA enforced). That is expected.
- `write` / `persist` without `--magic` do not trigger the `0x7a8a` magic path.
  `magic` does; the side effect of the `0x7af0` -> `0x79a8` -> `0x7734` config-bit
  writes is not fully known, so run `magic` only when testing that path.
- Protocol selftest: `research/scripts/bootrom/reinvestigation/b80.py` drives the
  script's exact wire functions against the real ROM bytes under Unicorn and
  checks read, write read-back and the three error codes.
- Emulation outputs: `research/outputs/reinvestigation/`.

## 6. Artifacts added in this pass

- `brom_da_test.py` (repo root) - the hardware tool above.
- `research/scripts/bootrom/reinvestigation/` - all scratch scripts `b01..b82`
  (named `b1.py`..`b82.py`), `audit1..10.py`, `fuzz1..5.py`, `patch.py`, with a
  `README.md` index.
- `research/outputs/reinvestigation/` - saved outputs for the emulation runs.
- `research/scripts/bootrom/reinvestigation/b80.py` - DA protocol selftest.
- This file; additive notes in `README.md`, `docs/mtk-v6-report/README.md`,
  `research/README.md` and entries in `research/MANIFEST.sha256`.

## 7. Correction (2026-12-27, section 09)

The round-4 re-test of the `0xE0` policy-package path is documented in
`09-certificate-and-sla-verification-chain.md` section 7. The earlier emulation
claim that a forged subtype-7 policy package reached SLA-not-required was a
harness artifact: the crypto context at `0x105c3c` was seeded with a wrong
length (`ctx+4` is `0x100`, not a key pointer) and the hardware RSA engine at
`0xc168` was faked, corrupting control flow so the failure `memset` of
`0x103080..0x1030af` never ran. With the real context the handler rejects the
package.

Correction (2026-12-27, hardware): the earlier statement that the
`0xE0`/`0xE8` wrapper is SLA-gated (`0x1d0d`) is wrong. `0xfd62` allows when
`0x80a8()==0`, or when `0x65ea()!=0`; a fresh session returns `0x65ea()==1`,
so the package upload proceeds pre-SLA. `0x1d0d` fires only when
`0x80a8()!=0` and `0x65ea()==0`. The hardware run sent the forged package,
got pre-upload status `0x0000`, then final status `0x700e` from `0x63d4`
(`0x8f2a` verifier failure), and a post-attempt `0xD4` probe still returned
`0x1d02`. At that point no BROM SLA bypass existed for the forged package
(superseded 2026-12-30, see correction below); the E0/E8 parser and verifier are a
confirmed pre-SLA attack surface.

Correction (2026-12-28): an emulation-only duplicate type-1 TLV package did
bypass the E0 verifier in Unicorn (`04` L14, `09` section 10), but it is 3932
bytes and the device rejected it before upload with `0x700f` because the E0
receive window is capped at `0xB00` (2816) bytes. SLA remained enforced
(`0xD4` -> `0x1d02`), and no hardware-viable shrink or staging path was found
(`09` section 11). The 2026-12-28 verdict was no BROM SLA bypass on silicon for
that split construction; this was superseded 2026-12-30 (see correction below).

Hardware status update (2026-12-28, `brom_all_test.py suite`, `05` result 5):
the pre-SLA `0xDA` windows are readable on the phone and all zero after a power
cycle; `security_ao` window writes (`0x1001a080`, `0x1001a098`, `0x1001a0f0`)
return `0x0001` (accepted) pre-SLA, confirming L8's write policy on silicon.
For `da_persist`, the RGU sequence `0x10007000 <- 0x22000005` and
`0x10007014 <- 0x1209` returned `0x0001` both times and the device kept
answering; it did **not** reset (owner confirmed no restart). The first run's
canary was cleared by a manual unplug (power cycle), and the standalone rerun's
canary/mask survived only a link close/reopen of the same live session. Warm
reset persistence of the `0xDA` window is therefore still untested on silicon.
The ROM's own reboot path (`0xbfc8`) also writes `[0x10007008]=0x1971` and
`[0x10007004]`; use `--style full` (now supported by `brom_all_test.py`) or
`brom_da_test.py persist --style full`, and require an observed USB
disconnect/reboot before reading window 1.

Correction (2026-12-30): the "no BROM SLA bypass exists" statements above were
based on the forged-package and 3932-byte split-package results only. They are
superseded by the public `meowchik69/yunluo-unbrick` live run (MT6789/hwcode
`0x1208`, 2026-12-29): a crafted self-contained signed `0xB00` selector-5 subtype-7
package with only its trailing 32-byte token at `0xa40` patched to the live
`0xE7` SOC_ID passes `0xE0` and clears the `0xD8` SLA bit. See `09` section 18
and `04` L21; the 3932-byte split package remains rejected with `0x700f`.
