# 02 — MT6789 BootROM structure and internals

All addresses are addresses inside the 128 KiB BootROM image
(`mt6789.bootrom.bin`, sha256 `fa847757...f27b687`) or the BootROM's SRAM
working area, which is where the ROM code itself accesses them. The image was
mapped flat at `0x0` (Thumb) in a Unicorn harness together with SRAM
`0x100000..` and the `0x10000000` peripheral windows (`/tmp/brom_emu_test.py`).

## 1. Image facts [FILE]

| Item | Value |
|---|---|
| Size | 131,072 bytes (128 KiB) |
| SHA-256 | `fa847757f9da27baf13567f49419a321bc1ac3280f91833c5cf82c6c8f27b687` |
| Provenance | `Zenofex/SoC-BootROMs` repository, `mediatek/mt6789.bootrom.bin` |
| Sibling baseline | `mediatek/` folder of the same repo: MT6739..MT6895 dumps (13 used for diffing) |
| Closest sibling | MT6855: 63 % identical bytes, same SRAM flag addresses and dispatcher |

The ROM is a normal MTK BootROM image: handshake/protocol loop, command
dispatcher, download-agent load/jump, SLA/DAA authentication, memory protection,
and the "LD" (load/download-mode) block. It has no header; the code runs directly
from the mapped base.

## 2. SRAM working set (BootROM variables) [STATIC]/[EMU]

| Address | Meaning |
|---|---|
| `0x102c00` region | 0x224-byte decompressed init block taken from ROM `0x15d5c` |
| `0x102c10` | table entry written by `0x1004(4, 0, total_size, buf)` at `0x64e2` (E0/E8 parse, before the verify result is checked) |
| `0x102c6c..0x102c9c` | authentication session struct: `+4 = 0x102c70` points to the E2-verified TLV id-5 subheader, `+8`/`+c` E2 blob pointer/size, `+10` pin sentinel (`0x5a5a5a5a`/`0xa5a5a5a5`), `+14` E3 challenge slot index, `+18..` four 16-byte challenge slots (set by `0xE2` -> `0x66e6`, see `09`) |
| `0x102c70` | **pointer** to the E2-verified TLV id-5 subheader (not a 16-byte object); its `+0x28` bit 0 is another `0x5b54` override test (stock bytes: clear) |
| `0x102cf4` | verify sentinel: `0x55665566` at entry, `0x66556655` only after a successful verify (`0x82c6`/`0x8768`) |
| `0x102d24..0x102d4c` | five LD magic constants (checked by the `0xFA`/LD block) |
| `0x102dd4` | hardware register read in the `0xD6` handler (literal at `0xfa6a`) |
| `0x102ddc` | **SLA passed** flag (set only after `0x8e7e` verifies the E3 response) |
| `0x102e0e` | **write-seen** one-shot flag; set only by `0xD2/0xD3/0xD4` (`0xf7de`) or a `0xDA` write (`0xf9d4`) |
| `0x102e0f` | `0xE0`/`0xE8` state byte |
| `0x102e10` | `0xE2` state byte |
| `0x102e11` | `0xE3` state byte |
| `0x102e12` | `0xE5` state byte |
| `0x101500..0x101900` | `0x400`-byte BootROM log ring buffer (state at `0x102dbc`; append `0xeb78` clamps at `0x400`, clear `0xed7e`, formatters emit ASCII text); also the upper bound of the `0xE0`/`0xE8` receive buffer `0x100a00..0x101500` (`0xB00` bytes) |
| `0x101900..0x102200` | `0xE2` auth receive buffer, capacity `0x900` (`0x66ce`) |
| `0x102200..0x102640` | `0xE5` receive buffer, capacity `0x440`; wiped with `0x44` on failure |
| `0x102ce4..0x102ce8` | E5 success stores the verified blob pointer/size; failure clears them and bit 1 of `[0x105bd0+8]` |
| `0x100a00..0x101500` | `0xE0`/`0xE8` policy receive buffer, capacity `0xB00` (`0x5f9c` returns `0x700f` for zero or `> 0xB00`); wiped with `0x44` on the verifier failure path |
| `0x103024` | line-coding/state struct; writes land in `0x103030..0x103036` (verified in emulation: 7 bytes changed) |
| `0x103080..0x1030af` | authentication state block (fields in `09`); **every** failure path of `0x63d4` `memset`s it to zero; `0x5b12` ignores it unless `state+0xc != 0` |
| `0x103094` | `state+0x14`: SLA override word (bit 0 -> `0x5b54` returns 0; bit 8 checked by `0x65ea`) |
| `0x102dd8` | status word returned by `0xE8` |
| `0x105c3c` | crypto context `{buf=0x106aac, len=0x100, cb1=0xfbd, cb2=0x1005}` written by boot init `0x5dd4 -> 0x814c` |
| `0x105c4c` | key buffer pointer passed to verify (`keybuf`) |
| `0x106aac` | 256-byte digest/work buffer used by E3 and MMM verify |
| `0x104258` | magic pair written on `0x63d4` success |
| `0x1033d4`, `0x1033e4` | session/soc token buffers. `0x1033d4` (16 B) is read-only exported by `0xE1` (`0xfecc`, sends `0x10` bytes); `0x1033e4` (32 B) is read-only exported by `0xE7` (`0xfeee`, sends `0x20` bytes), populated once at boot by `0xdb3e` via `0xcc04(0x10210000, 0x1033e4)` (hardware-engine SoC ID path; fuse bit15 `0x80ec()==0` on this unit). `0x1033d4` derivation still unresolved. |
| `0x103404..0x1034f8` | another zeroed state block (memset on certain paths) |
| `0x106bc4` | slot descriptor table (64 + 0x94 type-1 slot) |
| `0x11002008` | UART1 enable register (written by `0xDB`/`0xDC`) |

## 3. Boot flow control and dispatcher [STATIC]

- `0x11a9e` (scan+verify wrapper), called unconditionally at `0xe89c`, runs
  **before** the protocol loop at `0x101e8` is entered.
- Slot descriptors at `0x106bc4`: field `[+0xd]` = state, `[+0xe]` = status,
  `[+0x1c]`/`[+0x30]` = load offset/size basis.
  - Scanner `0x10a06` sets state 3 / status 0.
  - Verifier `0x11598` always ends at `0x1179a`, setting state 4 and status =
    result code; failures are `>= 0xff` (e.g. `0x7027`, `0x103d`). Every
    verification error path goes through `0x11760` -> `0x1179a`, no early
    return.
  - Jump helper `0x11ca0` -> `0x11b94`: requires the type-1 slot
    `0x106bc4+0x94` to have `[+0xd] >= 4` and `[+0xe] < 0xff`, then jumps to
    `[desc+0x1c] + [desc+0x30]`.
- Dispatcher jump table for `0xD6..0xDD` at `0x10374`.
- Jump helper to a loaded address: `0xE2EE(0x201000, 1)` (seen in the `0xD6`
  emulation; preloader MMM load base `0x200f10` + main offset `0xf0`; entry
  branch at `0x201004` -> `0x201020`).

### Command handlers located

| Command | Address | Notes |
|---|---|---|
| `0xD2`/`0xD3`/`0xD4` | write path around `0xf7de` | sets `0x102e0e` (write-seen); `0xD4` = write32 |
| `0xD5`/`0xDE` JUMP_DA | `0xfb3c(0)`/`0xfb3c(1)` | checks `[0x102ddc]` (SLA passed) directly, no write flag escape |
| `0xD6` jump to preloader | `0xfa60`, checks at `0xfa74` and `0xfabe` | SLA enforced only if write-seen (see below) |
| `0xD7` SEND_DA | `0xfca0` | checks `[0x102ddc]` |
| `0xD8` GET_TARGET_CONFIG | `0xff10` | bits per table in `01` |
| `0xDB`/`0xDC` UART1_EN | — | writes `0x11002008` |
| `0xE0`/`0xE8` | `0xfd62(0)` / `0xfd62(1)` -> `0x63d4` | MMM policy package parser; wrapper allows a fresh session (`0x65ea()==1`), and returns `0x1d0d` only when `0x80a8()!=0` and `0x65ea()==0` (a verified policy already set `state+0x14` bit 8); parser/verifier are reachable pre-SLA, and `0x63d4` has no selector whitelist (see `09`) |
| `0xE1` | `0xfecc` | sends `0x10` bytes from `0x1033d4` (constant 16-byte token `628f2cf3048180fa2816fbd8002701ae`, identical in both captures) |
| `0xE6` / `0xE7` | `0x10118` / `0xfeee` | `0xE7` sends `0x20` bytes from `0x1033e4` (engine-derived 32-byte SoC ID `c62ed214...a62dd9`); `0xE6` alt-table read -> `0x6f96` |
| `0xE2` SEND_AUTH | `0xfdee` -> `0x66e6` | parses root selector 2, TLV id 5, validates via `0x10716`; pins key block via `0x65fc`; verifies with `0x8f2a`; on success stores the subheader pointer at `[0x102c70]` and blob at `[0x102c74]` (see `09`) |
| `0xE3` SLA | `0xff84` -> `0x6888` / `0x68f0` / `0x8e7e` | requires `0x5b54() != 0`, `[0x102ddc] == 0`, E2-verified `[0x102c70]`, length `0x80`/`0x100`; challenge-response, only the 16-byte challenge is compared (no PKCS#1 padding check); sets `[0x102ddc]=1` only after verify; `0xD5`/`0xDE`/`0xDF`/`0xD7` all check that flag |
| `0xE4` / `0xE5` | `0x1009c` / `0x100ae` | `0xE5` TLV text parser `0x7186` (see `02` section 9) |
| `0xFC` / `0xFD` | `0xfe9a` / `0xfe7c` | session/status helpers (dispatcher entries at `0x10410`/`0x1040a`) |
| `0xE5` | `0x100ae`; parser `0x7186`; TLV scanner `0x10534` | see parser notes below |
| `0xDA` register access | — | absent from both captures |

## 4. The `0xD6` gate (verified byte-for-byte) [STATIC]/[EMU]/[HW]

Disassembly shape at `0xfa60` (simplified, literals verified from the image):

```
0xfa60  handler 0xD6 (jump to preloader)
0xfa68  ldrb r0,[p_hwreg]          ; p_hwreg = 0x102dd4  (literal @0xfa6a)
0xfa74  bl   0x5b54                 ; "is SLA required?"  (E1-style check)
        ldr  r6,[pc,#...]   ; 0xfa78 -> 0x102ddc   (SLA passed flag)
        ldr  r7,[pc,#...]   ; 0xfa7e -> 0x102e0e   (write-seen flag)
        cbz  r0, 0xfa8e             ; SLA not required -> allow
        ldrb r0,[r6]; cbnz r0,0xfa8e ; SLA passed -> allow
        ldrb r0,[r7]; cbz  r0,0xfa8e ; no write seen -> allow
        -> status 0x1d0d             ; deny (this is the gate)
0xfa8e  ldr r0,[pc,#...] -> 0x102c70 ; ... continues with slot/jump checks
0xfabe  second check of the same condition
```

Literal-pool resolution run for this report (`python3` against the dump):

```
0xfa78 r6 -> 0x102ddc
0xfa7e r7 -> 0x102e0e
0xfa8e r0(ptr) -> 0x102c70
0xfa6a r0(hwreg) -> 0x102dd4
```

So the exact rule is:

```
reject 0x1d0d  if  0x5b54() != 0  &&  byte[0x102ddc] == 0  &&  byte[0x102e0e] != 0
```

- `0x5b54()` = "this device requires SLA". It returns `0` if `[0x103094]` bit0
  is set (emulated: eFuse bit3 -> 1; seeded override -> 0).
- `0x102e0e` is set only by `0xD2/0xD3/0xD4` (`0xf7de`) or a `0xDA` write
  (`0xf9d4`).
- Sibling commands `0xD7` (`0xfca0`) and `0xD5`/`0xDE` (`0xfb9a`) check the SLA
  flag `[0x102ddc]` directly with no write-flag escape.

Emulation results [EMU] (Unicorn, real ROM bytes, exit 0):

| Sequence | Result |
|---|---|
| pre-SLA, no write, resolvable boot slot | `0xE2EE(0x201000, 1)` called -> jumps |
| pre-SLA, one write via `0xD4` | status `0x1d0d`, no jump |
| post-SLA (flag set), write seen | jumps |
| no boot slot | status `0x1007` |

Why it is not a BROM bypass: the jump target is descriptor-derived and only
reachable for a slot that scan+verify already turned into state 4 (status 0),
i.e. the already-verified preloader. The earlier stale-stack concern (jump to an
uninitialised `[sp+4]`) is not reachable because every scanned slot moves from
state 3 to state 4 before the protocol loop starts.

## 5. Memory protection (policy) [STATIC]/[EMU]

Functions: `0xe044` (range/permission check, rejects zero-length/wrap),
`0xf700` (enforcement point; confirms host writes pre-SLA are limited to RGU +
`security_ao`), `0xf6d6` (refuses writes inside DA regions), exclusion table
`0x109d8`, deny list `0x19f` (address-range table, shared across
MT6739..MT6895).

Emulation results [EMU]:

| Target | Pre-SLA write result |
|---|---|
| `0x100a00` (SRAM scratch) | `0x1d02` denied |
| eFuse window `0x11c10000` | `0x1d02` |
| DRAM `0x200000` | `0x1d02` |
| `0x1001a110` (past the window) | `0x1d02` |
| RGU `0x10007000` | allowed |
| `security_ao` `0x1001a080` / `0x1001a098` / `0x1001a0f0` | allowed (byte-masked) |

So before SLA, host writes can only reach the RGU/WDT window and the
`security_ao` range `0x1001a080..0x1001a10f`.

## 6. `security_ao` window (`0x1001a080..0x1001a10f`) [STATIC]

| Address | What it is | Effect on security state |
|---|---|---|
| `0x1001a080` | "LD magic" (download entry) | only delays or hangs boot. Hang path: `0xdcd4(0xffff0000)` -> `blx 0x14410` -> self-loop. Needs RAM `0x102d24..0x102d4c` to match five constants; that range is in the `0x19f` deny list, and the `0xde1a` blob zeroes it. no pre-SLA host write reaches it |
| `0x1001a08c`, `0x1001a090` | reboot-reason registers (magic `BRST`, `STOP`, RS counter), handled by `0xe500` | DoS only (reboot/stop) |
| `0x1001a098` | L3CF fuse-override for a cache/memory-map setting (`0x120f6`, `0xe1d4`) | exposes no new address range in restricted mode |
| `0x1001a0f0` | pool size / similar | no security effect |
| `0x1001a110` | first address outside the window | denied (`0x1d02`) |

The four ROM readers of this window only affect delay, timeout and a pool size,
not SLA state.

## 7. eFuses and boot configuration [STATIC]/[EMU]

- eFuse window `0x11c10000` (read via `0xD1` path); emulated read of eFuse bit3
  changes the `0x5b54` override result.
- `0x11c10120` bits 8/9 and `0x11c10260+0x20`: new MT6789 fuse bits feeding
  only boot/hardware init.
- `0x11c10130` bits 1 and 10: feed the `0xf65e` / `0xf622` target-config
  predicates (the `0x40` and `0x20` bits).
- The `0xD8` bit checks call `0x5b22` (SBC), `0x5b54` (SLA), `0x5b7a` (DAA),
  `0x6f5c`/`0x6f30`, `0xf622`, `0xf65e`, `0xf69a`.

## 8. Crypto helpers [STATIC]

| Address | Role |
|---|---|
| `0x8cd4` | generic staged crypto callback driver (not itself a bignum verifier): checks descriptor callback pointers (`+0x14`, `+0x1c`, `+0x20`, optional `+0x24`/`+0x28`, flag byte `+0x2c`), fail-closed `>=0xff`; wrappers `0x8e36`/`0x8e1e`/`0x8e2a`/`0x8e7e` build/copy descriptors and call it |
| `0x9310`/`0x9314` -> `0x9260` | build verify descriptor (+ copy `0x14` bytes from `0x15960` table), call `0x8e1e`/`0x8e2a`; callers `0x5d66`, `0x760e`, `0x7680` (`0x9310`), `0x5db4`, `0x68de` (`0x5cf8`) |
| `0x8e7e` | RSA signature verify core entry (`0x8e7e -> 0x8e36 -> 0x8e1e -> 0x8cd4`); called by E3 and MMM verify paths |
| `0x8f2a` | **MMM certificate/package verification dispatcher** (not a hash routine): builds a 0x4c-byte descriptor and dispatches on root selector `[root+0x1b]` 0..5 to `0x82c6` (selectors 1/2/3) or `0x8768` (selector 5); details in `09` |
| `0x82c6` | PSS/key verify confirmer called by `0x8f2a`; flags bit0 selects key-signature vs hash-only path; success sets `0x102cf4 = 0x66556655` |
| `0x8768` | selector-5 multi-signature verifier (subtypes 2/5/6/7, helper `0x8658`); success sets `0x102cf4 = 0x66556655` |
| `0x81ee` / `0x823c` | hash descriptor selector (`0x15828` SHA-256 or `0x15944`) / digest length (`0x20`) |
| `0x8254` / `0x8258(idx)` | key descriptor selection (`0x157e8`, `0x15800` hardware RSA, `0x15814` software RSA) |
| `0x7fe2` / `0x5c2e` | copy fused `sbc_pub_key_hash` from `0x11c10090..0xaf` / compare hash against it |
| `0x5cb8` / `0x65fc` / `0x5f42` | key-block hash pinning / E2 key-block pinning (fused OTP slots or hash) / policy-package key-source choice |
| `0x157dc`, `0x157e0` | crypto context (`0x105c3c`) and key-buffer (`0x105c4c`) pointers used by MMM verify |
| `0x8e7e`/`0x11598` | E3 response verify and DA/slot verify respectively |
| `0x1004` | table/region registration helper; called by MMM parse at `0x64e2` **before** verify result is checked |

Anti-tamper constants shared with MT6855 include `c5ac53b7...` (per the
cross-dump diff).

## 9. Parser notes (text `0xE5`, binary `0xE0`/`0xE8`) [STATIC]/[EMU]

### `0xE5` (TLV text command)

- Handler `0x100ae` -> parser `0x7186` -> TLV scanner `0x10534`.
- Receive buffer `0x102200..0x102640`, capacity `0x440`; the TLV value length
  is capped at `0x400` per element so the scanner stays inside the buffer.
- The only edge found is a 4-byte out-of-bounds **read** at `0x102640` when a
  top-level TLV has value length 0 with a declared total larger than `0x440`
  (status `0x705b`). No write primitive.
- E5 status: `0x7056`/`5a`/`5b`; host tokens checked.

### `0xE0` / `0xE8` (MMM blob, pre-SLA)
- E0/E8 (`0xfd62` -> `0x63d4`): fresh session allows
  upload (`0x65ea()==1`); `0x1d0d` needs `0x80a8()!=0`
  and `0x65ea()==0`. Parser reachable pre-SLA.
- HW: pre-upload `0x0000`, final `0x700e`, post `0x1d02`.
- Crafted header -> OOB hash read, Data Abort (DoS only).
- Modes 0/4: `0x6017`; 1/2/3/5: hash+RSA, pass needs
  `verify()==0` and `0x102cf4 = 0x66556655`.
- `0x1004` registers chunk before verify result.
- Sub-parsers `0x5c2e`/`0x6fe8`/`0x12168` were fuzzed in the 2026-12-28/29
  campaigns (details below); parser surface closed, no write/new accept.
























### `0xE0` / `0xE8` detailed notes

- Handlers `0xfd62` / `0x63d4`. The wrapper allows a fresh session
  (`0x65ea()==1`); it returns `0x1d0d` only when `0x80a8()!=0` and the
  verified-policy state sets `state+0x14` bit 8 (`0x65ea()==0`). The parser
  trusts declared lengths and is reachable pre-SLA, confirmed on hardware
  (`pre-upload 0x0000`, then verifier status `0x700e`, post-probe `0x1d02`).
- Correction to an earlier claim: `0x101500` is the BootROM log ring buffer and
  the E0 upload limit, not a TLV output pointer from `0x105ac`. The TLV walker
  is bounded by `root.main_len`, so the earlier "crafted header returns a
  chunk pointer at `0x101500` and hashes ~2 GB" path does not exist in this
  ROM. `0xE2` bounds its size with `0x66ce` (`0x900`).
- Older dumps (MT6853, CoolDUp `mt6853.dat`) show the same `E0/E8` failure path
  wiping `0x100a00` with `0x44` -> this is shared basecode, not a V6 regression.
- Verify modes: 0 and 4 return error `0x6017`; modes 1, 2, 3, 5 hash + RSA
  verify against the root key pointers `0x157dc`/`0x157e0`; pass requires
  `verify() == 0` **and** marker `0x102cf4 = 0x66556655`.
- Related offsets: mode-2 offsets at `0x61e6`, `chunk4+0x40`; the verifier is
  `0x11598`/`0x1179a`; the parser registers the chunk with `0x1004(4, 0,
  total_size, buf)` at `0x64e2` before the verify result is checked, so a
  failed unauthenticated parse still writes an entry into the table at
  `0x102c10`.
- Sub-parsers `0x5c2e`, `0x6fe8`, `0x12168` (pre-verify E0/E8) were fuzzed
  in the 2026-12-28/29 campaigns: E0/E8 subtype-7 (527 cases, `04` L15) found
  only the `size=0` hang at `0x121c0`; E2 `0x66e6` and E5 `0x7186`/`0x10534`
  (397 + 425 cases) found no write primitive, no new accepted package and
  `0x5b54()==1` throughout. Only read-only OOB reads/DoS: E2 read at
  `0x102200` (TLV walker `0x10566`), E5 walker read at `0x102640`, and E5
  SHA-256 `0xb5c4` hashing `total-tail` bytes from `0x102200` past the
  `0x440` receive cap (faults at unmapped `0x110000` when `total` is huge).
  Detail: `04` L3/L5 and `09` section 15. Hardware confirmed the E0 path is
  reachable pre-SLA (`pre-upload 0x0000`, verifier `0x700e`, post-probe
  `0x1d02`).

## 10. Older-generation comparison (13 BROM dumps) [FILE]/[EMU]

- MT6789 vs MT6855: 63 % identical bytes; same SRAM flag addresses
  (`0x102ddc` SLA, `0x102e0e` write-seen, `0x102c70` chunk5), same anti-tamper
  constants, same dispatcher shape.
- `0xD6` write-seen gate is old: MT6855 (`0xfb9a`), MT6895 (`0xe258`) and
  MT6768 (`0xc65c`) share the same three-test shape (`sla_required &&
  !sla_flag && write_seen -> 0x1d0d`) on their own SRAM pairs. It dates to at
  least MT6768, so this is not a "v6 regression".
- Memory policy (`0x19f` table) is shared across MT6739..MT6895; no weaker gate
  exists in any sibling.
- The `0xFA`/LD block exists only in MT6789 and MT6855.
- New fuse bits (`0x11c10120` bits 8/9, `0x11c10260+0x20`) feed only
  boot/hardware init.
- Older public exploit primitives (register access `0xDA`, Kamakiri `0xE0`
  path) do not reproduce on the MT6789 ROM bytes.

## 11. Corrections and full verification chain (see `09`)

The certificate/SLA verification chain is documented in full in
`09-certificate-and-sla-verification-chain.md` (artifact layout, key pinning,
`0xE2`/`0xE0`/`0xE3` handlers, `0x8f2a` selector table, `0x82c6`/`0x8768`
confirmers, SLA gate logic, and every bypass attempt with its verdict).
Corrections to earlier sections of this document:

- `0x102c70` is the **pointer** to the E2-verified TLV id-5 subheader (written
  by `0x66e6` to `0x102c6c+4`), not a 16-byte verified object. References to a
  "chunk5 object" at `0x102c70` in sections 07/04 mean that pointer.
- `0x103094` is `state+0x14` inside the `0x103080..0x1030af` state block and
  is only consulted by `0x5b12` when `state+0xc` is non-zero; `0x5b54` also
  returns 0 when the byte at `[[0x102c70]+0x28] & 1` is set.
- `0x8f2a` is the MMM certificate/package verification dispatcher, not a hash
  routine with a ~2 GB length; the header's tail length selects the key/signature
  path (`0x82c6`/`0x8768`), and selector 0/4/>=6 return errors (`0x8008`/`0x6018`).
- `0xE0`/`0xE8`, `0xE2`, `0xE3` enter through `0xfd62(arg)`, `0xfdee`, and
  `0xff84` respectively (all called from the dispatcher at `0x10422`/`0x1047e`/
  `0x10488`).
- **TLV duplicate type-1 split bypass (2026-12-27, [EMU] only; hardware blocked
  by upload cap 2026-12-28):**
  the SEL5 subtype-7 TLV scan `0x12168`/`0x61e6` keeps the last type-1 entry
  and checks its keyrec1 against the eFuse SHA-256 hash (`0x5cb8`), while the
  verifier `0x8768` ignores the TLV table and uses fixed offsets from the
  subtype pointer `P` (`P+4` nodeB, `P+0x530` nodeA, `P+0x880` nodeC). Placing
  attacker nodes at the fixed offsets and a trailing genuine nodeB clone at
  `P+0x9c4` satisfies both in emulation. The package is 3932 bytes (`0xf5c`),
  but the `0xE0` wrapper caps uploads at `0xB00` (2816) and rejects it with
  `0x700f`; see `04` L14 and `09` sections 10-11.

## 12. Token/SoC-ID buffers and selector-5 token skip (2026-12-29) [STATIC][EMU]

- `0xE1` handler `0xfecc` sends `0x10` bytes from `0x1033d4`; `0xE7` handler
  `0xfeee` sends `0x20` bytes from `0x1033e4`. Both are read-only command
  responses; neither has a host write path.
- `0x1033e4` is initialized once at boot by `0xdb3e` (single caller `0xe824`):
  it zeroes `0x106bac`, then checks `0x80ec()` = fuse `0x11c10060` bit15. On
  this unit bit15 = 0, so it calls `0xc778`/`0xc7b6`/`0xc924`/`0xca48` and then
  `0xcc04(0x10210000, 0x1033e4)`, which derives the 32-byte SoC ID through the
  hardware crypto engine (`0xc61a` -> `0xc416` -> `0xc664`, `0x12892` init).
  Captures show the real SoC ID, identical across boots.
- `0x1033d4` is the 16-byte E1 token `628f2cf3048180fa2816fbd8002701ae`; its
  exact derivation is still unresolved (candidate engine wrappers `0x5cf8`/
  `0x9310` using ROM material `0x14a5c..0x14acb`, RAM handles `0x105c3c`/
  `0x105c4c`, fuse flags). E1 only exports it; selector-2 `0x63d4` compares
  `tlv4+0x30` against it (`0x5f20` -> `0x700b` on mismatch), but only after
  the prior PSS/chain checks have passed.
- `0x106bac` is an `0x18`-byte engine state struct; byte `[0]` is written only by
  `0xc7b6`/`0xcdc2` inside `0xdb3e`, from the low byte of the read-only engine
  MMIO register `[0x10210000+0xad4]`. ROM-wide scan finds loads of `0xad4` at
  `0xc7ce`/`0xc816`/`0xc826`/`0xca80`/`0xccc8` and no stores; the value is not
  host-writable in the audited ROM.
- `0xdb38()` returns `*(u32*)0x106bac`; single caller `0x650e` in selector-5
  `0x63d4`. If `[0x106bac] == 3`, `0x63d4` skips the 32-byte compare `0x63b2`
  between the package token and `[0x1033e4]`. Skipping the post-check removes
  nothing before it: all PSS/chain checks still must pass. `0xc7b6` accepts
  engine status 3 only when engine reg `0xa` nibble is `0xc` or `3`; no
  evidence shows the owner's unit reaches status 3 or that a host can force it.
- `0x8cd4` descriptor driver and `0x9310`/`0x9260` wrapper chain are described
  in section 8; neither is a bignum verifier or an independent bypass.
