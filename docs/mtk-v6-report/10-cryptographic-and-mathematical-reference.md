# 10 — Cryptography and mathematics reference (compiled 2026-12-29)

Self-contained reference for the cryptographic primitives, number encodings,
key material, verification math, gates, and closed leads in the MT6789
BootROM. Intended so a future reader can avoid re-deriving or re-testing the
same paths. Addresses are in the 128 KiB BootROM (`mt6789.bootrom.bin`,
sha256 `fa847757...f27b687`) mapped at `0x0`, Thumb; SRAM at `0x100000`,
peripherals at `0x11000000` / `0x11c10000`. Detailed control-flow notes remain
in `09-certificate-and-sla-verification-chain.md`; verdicts in
`04-findings-and-verdicts.md`.

## 1. Conventions and constants

- All multi-byte integers in the BootROM are little-endian unless explicitly
  noted. RSA public values inside key blocks/slots are big-endian byte strings
  or 16-bit limbs (below), not native 32-bit words.
- RSA modulus size used everywhere on this device: **2048 bits** (`0x100`
  bytes, `0x80` 16-bit limbs). Public exponent everywhere: **`e = 0x10001 =
  65537`**.
- SHA-256 output length: **`0x20` = 32 bytes**. PSS salt length in the ROM's
  PSS verifier: **32 bytes**, MGF1 with SHA-256, trailer `0xbc`, `emBits =
  n.bit_length() - 1 = 2047`, `emLen = 256`.
- Smartphone fuse ground truth (`0xD1` hardware reads, 2026-12-28):
  - `0x11c10000 = 0x80000001`
  - `0x11c10060 = 0x0000004e` (bits 1,2,3,6 set; **SLA enable bit 3 = 1**;
    bits 13,14,15,17 = 0; alt-hash bit 7 = 0; bit 18 = 0)
  - `0x11c10120 = 0x00001000` (bit 2 = 0, bit 12 = 1 → `0x800e()==0`,
    `0x810a()==1`)
  - `0x11c10130 = 0x00008440` (bits 6,10,15 set; bit 4 = 0, bit 14 = 0,
    bit 7 = 0)
  - `0x11c10810 = 1`
  - `0x11c10140 = 0xb2f48271`, `0x11c10144 = 0x3e69d77b` (E3 seed mix)
  - `sbc_pub_key_hash` fuse bank `0x11c10090..0x11c100af` =
    `d1d93cd45f2d24d97bf5373c3b5468e953265e94f78ae5e22a2d6550efc6c691`
    = `SHA-256(K1)` (see section 3).
- Result of those fuses on this unit: `0x801a()==0` (fuse-hash table branch
  active; `0x6fe8` alternate table unreachable), `0x8044()==0` (bit 17 clear;
  ROM-key-slot branches allowed), `0x804e()==0` (bit 18 clear), `0x80ca()==0`,
  `0x80ec()==0`, `0x80e2()==0`, `0x810a()==1` (`0xDB`/`0xFA` LD block
  fuse-disabled), `0x7ffa()==[0x11c10130]&3==0` (ROM slot A0 index),
  `0x8004()==bit7([0x11c10130])==0` (ROM slot B0 index).

## 2. Memory structures used by verification

### 2.1 Shared crypto context and work buffers

| Address | Size/content | Role |
|---|---|---|
| `0x105c3c` | `{0x106aac, 0x100, 0xfbd, 0x1005}` | boot-initialised crypto context (`ctx[0]` = work buffer pointer, `ctx[4]` = `0x100` length, `ctx[8]`/`ctx[c]` callbacks) |
| `0x105c4c` | key buffer pointer/work struct | `keybuf` passed to `0x82c6`; `0x9328` builds derived bignum context here (`+0x314` bytes) |
| `0x106aac` | `0x100`-byte work buffer | hash / RSA output target |
| `0x102cf4` | `0x55665566` at entry, `0x66556655` on verify success | sentinel checked by callers |
| `0x103080..0x1030af` | policy state (0x30 bytes) | `+0xc` nonzero after parse; `+0x10` token compare target; `+0x14` SLA override word (bit 0 makes `0x5b54` return 0; bit 8 checked by `0x65ea`); wiped on failure |
| `0x102ddc` | byte | SLA-passed flag, set only by E3 success |
| `0x102e0e` | byte | write-seen (set by `0xD2/D3/D4`/`0xDA`) |
| `0x102e0f`, `0x102e10`, `0x102e11` | one-shot bytes | E0/E8, E2, E3 |
| `0x102c6c..` | E2 session struct | `+4` (`0x102c70`) = verified TLV5 subheader ptr; `+8` blob ptr; `+c` size; `+10` pin sentinel; `+14` E3 slot; `+18..` four 16-byte challenges |
| `0x102c7c` | pin sentinel | `0x5a5a5a5a`/`0xa5a5a5a5` set by `0x65fc`/`0x5c2e` |
| `0x1033d4`, `0x1033e4` | session tokens | `0x1033d4` = constant 16-byte E1 token (`628f2cf3048180fa2816fbd8002701ae` on this unit), exported by `0xE1` (`0xfecc`, 0x10 B); `0x1033e4` = 32-byte boot-engine SoC ID (`c62ed214...a62dd9`), exported by `0xE7` (`0xfeee`, 0x20 B), initialized by `0xdb3e` -> `0xcc04`; selector-5 token-compare source |
| `0x106bac` | `0x18` bytes | engine state struct written only at boot (`0xdb3e`): `[0]` from read-only engine MMIO `0x10210000+0xad4` via `0xc7b6`/`0xcdc2`; `0xdb38()` returns it; value 3 skips selector-5 post-token compare `0x63b2` only |

### 2.2 MMM package header / root / block4

Observed layout of the MMM policy/auth blobs (`auth_sv5.auth` = 2256 B =
`0x8d0`; E0 selector-2 package = 0x38 root + 0x250 block4 + 0x100 tail):

- Root header at blob offset 0, 0x38 bytes:
  - `[+0x1b]` selector byte (2 = E2/selector-2 policy, 5 = selector-5 chain)
  - `[+0x20]` total blob length (u32; auth `0x8d0`, selector-2 demo `0x388`,
    split subtype-7 `0xf5c`)
  - `[+0x24]` bound field (`0x40000` in observed valid packages)
  - `[+0x28]` main length (u32; auth `0x7d0`; selector-2 `0x288` = root +
    block4)
  - `[+0x2c]` tail length (u32; auth `0x100`; selector-2 demo `0x100`; split
    subtype-7 `0xef0`)
  - `[+0x30]` zero/flag word
  - `[+0x34]` key/hash family selector:
    - bits 28-31 `0xc` = use descriptor index tables (`0x8258` key index from
      bits 20-23, `0x8204` hash index from bits 16-19); additional bit 25
      (`0x02000000`) selects the PSS (`0xb2cc`) branch for selector-2.
    - top nibble != `0xc` = legacy/soft descriptor path (`0x8254` key
      descriptor `0x157e8`, hash descriptor from `0x81ee`).
- TLV4 / block4 (id 4): header at blob offset 0x38 in E0/E2 blobs.
  - `MMM\x01` (first dword top byte = 1): `u16[+4] == 0x250`, selector must be
    2; `"SCTL"` at `+8`, `"CERT"` at `+c` (validated by `0x10750`).
    - `+0x30..+0x3f`: 16-byte token; selector-2 post-check `0x5f20` compares
      this with `[0x1033d4]` (E1 token) on success.
    - `+0x40` byte: flags word loaded into `state+0x14` before verification;
      bit 7 = keyblock/ROM-slot flag for `0x5f42`, bit 0 = SLA override.
    - `+0x44..+0x24f`: standard `0x20c` keyrec for the b40-bit7-clear path
      (fuse-hash pinned by `0x5cb8`).
  - `MMM\x02` (top byte = 2): `u16[+4] == 0x34`, selector must be 5.
    - `+0x30` word: bit 7 selects the `0x6176` ROM-slot keyrec compare branch
      (see section 7.4); low value `1` in the 3932-byte split package,
      `0x81` (bit7 set) in the yunluo `0xB00` package.
    - Tail begins at `P = main_len` (subtype-7 demo `0x6c`), with fixed nodes
      at `P+4`, `P+0x530`, `P+0x880` (section 7.2). For selector 5, the scanner
      `0x61e6` sets `[ctx+0x10]` to the last type-4 TLV entry's `+0x10`
      (fixed nodeC token at `P+0x890` for ordinary 4-entry layouts; trailing
      token at `0xa40` in the yunluo `0xB00` layout), and `0x63d4`/`0x63b2`
      compares that 32-byte window with `[0x1033e4]`.

### 2.3 Key block / keyrec format (`0x20c` bytes)

Both K1/K2 and package keyrecs use this standard layout:

| Offset | Size | Meaning |
|---:|---:|---|
| `0x00` | 4 | type word: `3`, `4`, or `0x100` accepted by `0xa4c9`; `5`/`0` rejected |
| `0x04` | 4 | `0x100` (256-byte modulus / limb count) |
| `0x08` | 4 | zero |
| `0x0c` | 4 | exponent encoding (type-dependent): type 3 = `01 00 01 00` (LE `0x10001`), type 4 (and `0x100`) = `00 01 00 01` (BE `0x10001`) |
| `0x10` | `0xfc` | free region ignored by RSA verification (can hold versions/other data) |
| `0x10c` | `0x100` | RSA-2048 modulus, **big-endian**, 256 bytes |
| `0x20c` | — | end |

Verified in emulation: patching free-region bytes (`[0x10..0x10c)`) does not
break verification; patching across `+0x10c` changes the modulus and fails.

K1/K2 facts from `auth_sv5.auth`:

| Block | File offset | SHA-256 | Modulus BE prefix | Role |
|---|---:|---|---|---|
| K1 | `0x1ac` (`subhdr+0x174`) | `d1d93cd45f2d24d97bf5373c3b5468e953265e94f78ae5e22a2d6550efc6c691` | `dfde4dafcc82849965ec75caeedfa895...` | fuse-pinned via `sbc_pub_key_hash`; verifies E2 PSS and E0 stock paths |
| K2 | `0x3b8` (`subhdr+0x380`) | `2e6d0b986083757a90f003e80b2fd52fe4a31f87c97ddb08758bfb034630a09c` | `c07621f19551142d3d5d9dd51405d5d8...` | **different** vendor key; authenticated by K1 PSS over E2 main; verifies E3 raw RSA |

- K1 and K2 are **not** the same key. E2's K1-PSS covers `auth[0:0x7d0]`,
  which includes the whole K2 block at `0x3b8..0x5c4`, so K2 is trusted
  indirectly. E2 PSS under K1 over `auth[0:0x7d0]` with signature
  `auth[0x7d0:0x8d0]` verifies True in Python.
- E3 captured signature `research/derived/brom_sla_sig.bin` (sha256
  `637bde69069b90c1...`) under K2 gives
  `00 01 FF*237 00 || 0bd45579bdb33883ad322ba0ab9df359`, i.e. raw PKCS#1 v1.5
  type-1 padding of the 16-byte challenge (no DigestInfo, no hash).

### 2.4 ROM key slot format (`0x20c` bytes, 6 real slots)

Real slots:

- Table A: `0x14b80` (A0), `0x14d8c` (A1), `0x14f98` (A2), `0x151a4` (A3)
- Table B: `0x153b0` (B0), `0x155bc` (B1)
- (`0x157c8`/`0x159d4` are descriptor/data areas, not slots.)
- Stride is `0x20c`. `0x5bc2()` = `0x14b80 + (0x7ffa())*0x20c` (index =
  `[0x11c10130]&3 = 0` → A0). `0x5bd8()` = `0x153b0 + 0x8004()*0x20c`
  (index bit 7 = 0 → B0).

Slot layout and the exact bignum input math (confirmed by full emulation):

| Offset | Size | Meaning |
|---:|---:|---|
| `0x00` | 4 | exponent limb count = `2` |
| `0x04` | 4 | modulus limb count = `0x80` (128 × 16-bit limbs = 2048 bits) |
| `0x08` | 2 | Montgomery factor `n0' = -N^{-1} mod 2^16` (A0 = `0xa2fd`; check: `N mod 2^16 = 0xf5ab`, `-0xf5ab^{-1} mod 65536 = 0xa2fd`, matches) |
| `0x0a` | 2 | top limb index = `0x7f` (127; matches 0x80 limbs) |
| `0x0c` | 4 | exponent = `0x00010001` |
| `0x10` | `0xfc` | not read by `0x9328`/`0xa1f4` path (observed constant data) |
| `0x10c` | `0x100` | modulus, stored as 128 little-endian 16-bit limbs ordered **most-significant limb first** |

Exact conversion used by the ROM (and confirmed against the real ARM bignum
for 3 independent 0x100-byte tails, output at `0x106aac` matched the full
`0xfe` bytes):

```
from_msb(b) = sum over i=0..len(b)/2-1 of u16_le(b[2i:2i+2]) << (16*(n-1-i))
# for 256-byte modulus/tail, n=128 limbs; first limb is the most significant.
to_msb_bytes(y) = for i=0..127: emit u16_le((y >> (16*(127-i))) & 0xffff)
N = from_msb(slot[0x10c:0x20c])
base = from_msb(tail[0:0x100])
y = pow(base, 0x10001, N)
out_at_0x106aac = to_msb_bytes(y)[2:0x100]   # 0xfe bytes; top 2 bytes skipped
```

Equivalently, `to_msb_bytes(N)[?]` is the standard big-endian modulus byte
string with each 2-byte pair swapped relative to the slot bytes: e.g. A0 slot
bytes start `2f c0 6d cf...`; standard big-endian N starts `c0 2f cf 6d...`.
The conversion was verified by building a standard keyrec from slot A0 for
`0x6020` (see `e0_61bc_block30_audit.py`) and by full 0xfe output equality.

All six real ROM moduli are 2048-bit; pairwise GCD, trial division to 1e6,
and Miller-Rabin (bases through 37) are clean. No private key for any ROM
slot was found in mtkclient `sla_keys.py` (162 ints), web grep, or firmware
scan (2026-12-28).

## 3. Key-selection helpers and descriptors

- `0x81ee()`: hash descriptor selection. Returns `0x15828` (software SHA-256;
  first word `0x20` length, SHA-256 constants starting `0x428a2f98`) if
  `0x80ca()` or `0x80ec()` is set, else `0x15944` (hardware SHA-256 driver
  using engine `0x10210000`, same 32-byte digest). On this unit
  `0x80ca()==0`, `0x80ec()==0` → hardware descriptor `0x15944`.
- `0x8204(idx&3)`: selector-2 hash descriptor when root34 top nibble `0xc`.
  On-unit fuses: idx 0/2/3 → `0x15944`; idx 1 → `0x15828`. (Setting f60 bit15
  in emulation forces `0x15828` everywhere; emulator cannot run hardware SHA.)
- `0x823c()`: digest length = descriptor first word = `0x20` always.
- `0x8254()`: always returns key descriptor `0x157e8` (the 5-word key-type
  table beginning `[0x100, 0x9329, 0x93ed, 0x93f1, 0x93f7]`; callbacks
  `0x9328` key validation/context init, `0x93f6` raw bignum verify via
  `0xa1f4`, `0x93ec` no-op post).
- `0x8258(idx&7)`: key descriptor selection. On this unit's fuses
  (`0x11c10060=0x4e`, bits 13/14/15 = 0):
  - idx 0,1 → `0x157e8` (slot-format raw key family)
  - idx 2,3 → `0x15814` (software RSA family)
  - idx 4..7 → `0x15800` (hardware RSA family, PSS verifier `0xb2cc`)
  - With f60 bit15 set (emulation), idx 4..7 route differently
    (`0x80ec`/`0x80e2`), e.g. idx 4/5→`0x157e8`, idx 6/7→`0x15814`.
  - E2 auth root34 = `0xc2600000`: key idx `(root34>>20)&0xf = 6` →
    `0x15800`; hash idx `(root34>>16)&0xf = 0` → `0x15944`. E3 subhdr word
    `0xc2626000`: nested key idx `(word>>12)&0xf = 6` → `0x15800`.
  - Split package root34 = `0xc2610000`: key idx 6 → `0x15800`, hash idx 1 →
    `0x15828` (software SHA-256, so emulation matches device path).

## 4. Cryptographic primitives

### 4.1 SHA-256

Standard FIPS 180-4 SHA-256. Used for:

- key-block pin: `SHA-256(0x20c-byte block)` compared against the 8 fused
  words at `0x11c10090..0xaf` (K1 hash = `d1d93cd4...efc6c691`).
- PSS message hashing and MGF1.
- MMM main digest: `SHA-256(blob[0:main_len])` (root + block4 / policy main).

### 4.2 RSA-2048 verification core

Hot path primitives:

- `y = pow(int_be(sig), 0x10001, int_be_or_slot_modulus)`, 2048-bit.
- Hardware family (`0x15800`/`0x15814`): engine at `0x10210000` called via
  `0xa624`; input signature/key modulus big-endian; output 256-byte big-endian
  at `0x106aac`/context buffer. Emulation replaces the engine with Python
  `pow` via `0xd804`/`0xd626` hooks.
- Slot/software family (`0x157e8` → `0x9328`/`0x93f6` → `0xa1f4`/`0x9f20`):
  raw ARM bignum square-and-multiply/Montgomery code on 16-bit limbs, field
  `n0'` at slot+8, top index `0x7f`, modulus at slot+0x10c; computes the same
  textbook `pow(base, 65537, N)` with the encoding in section 2.4 (output top
  2 bytes skipped when copied to `0x106aac`). Full 0xfe output verified against
  Python across three tails; no bignum bug/flaw.
- E3 (`0x8e7e` -> `0x8e36` -> `0x8e1e` -> `0x8cd4`): raw RSA verify with key
  descriptor `0x8258(6)` = `0x15800`, key block at `subhdr+0x380` (K2),
  `workbuf=0x106aac`, `keylen=0x100`; fails closed on malformed lengths.
  `0x8cd4` is a generic staged crypto callback driver (descriptor callback
  pointers `+0x14`/`+0x1c`/`+0x20`, optional `+0x24`/`+0x28`, flag `+0x2c`,
  fail-closed `>=0xff`), not itself a bignum verifier. `0x9310`/`0x9314` ->
  `0x9260` build a verify descriptor from table `0x15960` (copies 0x14 bytes)
  and invoke `0x8e1e`/`0x8e2a`; callers `0x5d66`/`0x760e`/`0x7680` (`0x9310`)
  and `0x5db4`/`0x68de` (`0x5cf8`).

### 4.3 RSA-PSS (SHA-256, 32-byte salt)

Verifier `0xb2cc` implements standard EMSA-PSS verification:

```
emBits = n.bit_length() - 1 = 2047
emLen  = ceil(emBits/8) = 256
hLen   = sLen = 32
mHash  = SHA256(M)
M'     = 0x00*8 || mHash || salt
H      = SHA256(M')
DB     = 0x00*(emLen-hLen-sLen-2) || 0x01 || salt
dbMask = MGF1-SHA256(H, emLen-hLen-1)
maskedDB = DB XOR dbMask
maskedDB[0] &= 0x7f            # clear top 8*emLen - emBits = 1 bit
EM     = maskedDB || H || 0xbc
verify: pow(sig, 65537, N) == EM
```

`0xb2cc` also checks lengths/bounds (`0x6000`, `0x6003`, `0x6040`..`0x6043`),
last byte `0xbc`, separator `0x01`, leading zero bytes, top-bit mask, MGF1 and
final hash; success sets `[r4+0x40] = 1`. No shortcut/weak padding mode was
found. The Python helper `pss_sign`/`pss_verify` in
`e0_sigchain_audit.py` matches this algorithm.

`0x82c6` selector-2 signature path uses descriptors:
- root34 top nibble `0xc` + bit25=1 → PSS via `0xb2cc` (standard).
- root34 top nibble `0xc` + bit25=0 → key callbacks + hash compare (for
  `0x15800`/`0x15814` this is PSS/hardware path; for other descriptor
  combinations see 7.1).
- root34 top nibble != `0xc` → `0x157e8` key table (`0x9328`/`0x93f6` raw
  bignum) plus a **32-byte raw prefix compare** in `0x82c6` at `0x850c`
  (see 7.1).

### 4.4 Raw checks (no padding validation)

- **E3 challenge check:** compare 16-byte challenge with RSA output at
  `0x106aac + (subhdr+0x38a ? 2*field - 0x10 : 0xf0)`. Stock
  `subhdr+0x38a = 0` → output bytes `[0xf0:0x100]` (low 16 bytes of
  big-endian 256-byte result). Only this 16-byte comparison is enforced; no
  PKCS#1 v1.5 padding check in ROM. The vendor signature is nevertheless
  standard `00 01 FF...00 || challenge` under K2.
- **Selector-2 `0x157e8` raw prefix check:** `0x82c6` at `0x850c` does
  `memcmp(0x106aac, SHA256(main), 0x20)`, where `main = blob[0:main_len]`
  (`main_len = root[0x20]-root[0x2c]`; selector-2 standard `0x288`). Only the
  first 32 bytes of the 0xfe-byte RSA result are compared; no PSS/PKCS#1
  padding gate. Forging still requires an RSA 65537-th root under ROM key A0
  (or SHA-256 preimage / ~2^128 generic collision) — infeasible.

## 5. Verification flows and gates

### 5.1 SLA gate `0x5b54()` and D-commands

```
r2 = 0x7fb0()                     # fuse 0x11c10060 bit3 = SLA enable (=1)
r3 = 0x5b12()                     # state+0x14 if state+0xc != 0
if (r3 & 1): r2 = 0               # verified policy override bit 0
p = [0x102c70]                    # E2-verified TLV5 subheader
if p != 0 and (byte[p+0x28] & 1): r2 = 0
return r2                          # 1 = SLA required, 0 = not required
```

- `0xD7 SEND_DA` (`0xfca0`) and `0xD5`/`0xDE` JUMP_DA (`0xfb9a`/`0xfbc6`)
  check `[0x102ddc]` (SLA passed) directly; `0xE3` sets it.
- `0xD6` jump preloader checks `[0x102ddc]` only if write-seen
  `[0x102e0e]!=0` (the real logic flaw, but its jump target is the already
  verified preloader, not DA1).
- `0xE0`/`0xE8` success sets `state+0x14` from block4+0x40 and the magic pair
  `0x104258`/`0x10425c`; failure wipes `0x103080..0x1030af` and does not leave
  the override bit. `0xE0`/`0xE8` wrapper: fresh session `0x65ea()==1` allows
  upload; one-shot `0x102e0f`; cap `0xB00` (2816) via `0x5f9c` (`0x700f` if
  len=0 or >0xB00).
- `0xDB`/`0xFA` LD block is fuse-disabled (`0x810a()==1` on this unit).

### 5.2 `0xE2` SEND_AUTH → `0x66e6`

1. One-shot `0x102e10`; size `0x66ce(len)` ≤ `0x900` (buffer `0x101900`).
2. `0x105ac` parse root; selector must be 2 (`0x7066`).
3. TLV id 5 at `auth+0x38` (`subhdr`); `0x10716` checks `subhdr+0x28` bit 0:
   stock `0xc2626000` has bit 0 clear, so early accept.
4. `0x65fc` pins key block at `subhdr+0x174` (= K1): compares against fused
   OTP slots (`0x11b94(8/3)`, `0x11c1c(1/5)`, magic `AADB` at slot+0x2c,
   offsets +8/+8/+0x10/+0x14) and otherwise requires `0x5cb8` SHA-256 hash =
   fused `sbc_pub_key_hash` (sentinel `0xa5a5a5a5`).
5. `0x8f2a` verifies selector-2 auth package with K1. E2 main =
   `auth[0:0x7d0]`, tail = `auth[0x7d0:0x8d0]`; Python verifies
   PSS-SHA256(K1, main) = tail. On success stores
   `[0x102c70]=subhdr`, `[0x102c74]=blob`, `[0x102c78]=size`; does **not** set
   SLA passed (`0x102ddc` remains 0).
6. E2 success is also the only writer of the `0x102c70` pointer; before E2 it
   is zero; failure clears `0x102c70..0x102c78` and wipes the buffer.

### 5.3 `0xE3` SLA challenge-response → `0xff84`

1. Refuses if `0x5b54()==0`, `[0x102ddc]!=0`, `[0x102c70]==0`, or one-shot
   `0x102e11` already set (`0x1d0d`/`0x7017`).
2. Word `[subhdr+0x28]` (stock `0xc2626000`, top nibble `0xc`): requires
   `word & 0x6000 != 0` and `[subhdr+0x384] == 0x100`. Else `0x7044`.
3. `0x6888` builds 16-byte challenge: seed = `SHA256(SRAM 0x103c00..0x106ca0)
   ^ fuse[0x11c10140/44] ^ 3× helper(0x338, reads 0x10008088) ^ 2×
   hw(0x1201a, block 0x1000a000)`; slot `seed & 3`; LCG `0x125b0` + four
   `0x2a0` draws mixed by `0x5cf8` into `0x102c84 + slot*16`.
4. Host uploads 0x100-byte signature; `0x68f0` → `0x8e7e`/`0x8cd4` raw RSA
   under K2 (keyptr `subhdr+0x380`, keydesc `0x8258(6)`=`0x15800`).
5. Compare 16 bytes: stock `subhdr+0x38a = 0` → output `[0xf0:0x100]` equals
   challenge (`0x6980`/`0x69a8`). Success sets `[0x102ddc]=1`; mismatch
   `0x7020`; RSA core fail `0x701f`/`0x7045/46`.
6. Challenge freshness hardware-sampled: 6/6 distinct (none equal capture)
   → replay closed.

### 5.4 `0xE0`/`0xE8` selector-2 (`MMM\x01`, block4 0x250)

- `0x63d4`:
  - parity: `0x105ac` root parse, `0x10632` bounds, `0x105ac(id 4)` + `0x10750`
    (`SCTL`/`CERT`; MMM\x01 requires size 0x250 + selector 2, else MMM\x02
    requires size 0x34 + selector 5; other → `0x7014`).
  - For selector-2/block4 MMM\x01: writes state `{blob,total,root,tlv4}` at
    `0x103080`, `state+0x10 = subhdr+0x30` (token), `state+0x14 =
    subhdr+0x40` (flags byte/word) **before** verification.
  - `0x5f42`: if `0x8044()!=0` and b40 bit7 → error `0x707b`; else if b40
    bit7 → keyptr `0x5bc2()` = ROM slot A0; else keyptr = `subhdr+0x44` after
    `0x5cb8` fuse hash pin (sentinel must match; otherwise `0x706c`).
  - Extra at `0x63d4` 0x647c: if b40 bit7 set and `root[0x34]` bit25 set,
    `0x6020(subhdr+0x44, keyptr)` compares the package keyrec to the ROM slot;
    if equal, keyptr is replaced by `subhdr+0x44` (same modulus, standard
    keyrec form).
  - `0x8f2a` selector-2 branch: keyptr passed as `desc[0]`; descriptor fields:
    - root34 top nibble != `0xc`: key desc `0x8254()`=`0x157e8`; hash desc
      `0x81ee()`; flags bit0 set (signature path); bit25 irrelevant.
    - root34 top nibble `0xc`: key desc `0x8258((root34>>20)&0xf)`; hash desc
      `0x8204((root34>>16)&0xf)`; flags bit0 + bit25 from root34 bit25.
  - `0x82c6`:
    - b40 bit0 override survives only if verification returns 0; failures map
      to `0x700e` and state is wiped.
    - With b40 bit7 clear: if keyptr is standard keyrec K1 (type 3/4) and
      descriptor is hardware/software RSA (`0x15800`/`0x15814`), verifies PSS
      (requires K1 private key to forge).
    - With b40 bit7 set + top nibble !=0xc: keyptr ROM slot A0 and descriptor
      `0x157e8`; `0x9328` validates slot (`[rec+4] in {0x40,0x80}`,
      `u16[+0xa] in {0x3f,0x7f}`, etc.), `0x93f6` → `0xa1f4` computes raw RSA;
      then `0x850c` compares `0x106aac[0:0x20]` with `SHA256(main)`. Dead
      (requires ROM key A0 private key).
    - With top nibble `0xc` + bit25=1: standard PSS via `0xb2cc`; same key
      barrier.
  - Post-check on success: `0x5f20(state+0x10)` compares 16 bytes with
    `[0x1033d4]`; mismatch `0x700b`. For selector 5, `0x63d4` calls `0x63b2`
    with the pointer at `[ctx+0x10]` (set by `0x61e6` to the last type-4
    entry's `+0x10`) and compares 32 bytes with `[0x1033e4]` unless
    `0xdb38()==3`; mismatch `0x7071` (outer `0x63d4` may return `0x7011` on
    full-chain failure).

### 5.5 `0xE0` selector-5 subtype-5/7 (`MMM\x02`, block4 0x34)

- `0x61e6` parses first TLV byte (subtype at `P`): only 5 (`cmp #5`) or 7
  (`cmp #7`) accepted else `0x6035` (mapped to `0x706c` by `0x63d4`). It scans
  TLV entries via `0x12168` and picks the **last** entry of each type:
  type 1 → `r6` (nodeB), type 3 → `r7` (nodeA), type 4 → `r5` (nodeC).
  - `0x6176(r6, block4[0x30])`: nodeB size must be `0x52c`
    (`sub 0x500; sub 0x2c`), version at `+0x428` checked by `0x60a8(1,...)`
    (version 1, second u16 ≤ 0xdf), then:
    - if arg bit7 clear → `0x5cb8(r6+0x10, 0)` fuse SHA-256 pin (normal path);
    - if arg bit7 set: `0x8044()` must be 0 else `0x707b`; `0x5bc2()` gives
      ROM slot A0; `0x6020(r6+0x10, slot)` compares keyrec header `[0]==4`,
      `[4]==0x100`, exponent BE `00010001`, modulus BE = slot modulus; pass if
      match, else `0x706f`.
  - `0x5fea(nodeA, nodeC)`: checks node sizes (subtype 7: A `0x350`, C
    `0x144`; subtype 5: A `0x348`, C `0x13c`) and versions/fields.
- `0x8f2a` selector-5 (min tail lengths: subtype 2 `0x66c`, 5 `0x9b4`,
  6 `0x34c`, 7 `0x9c4`): `P = root[0x20]-root[0x2c]`; fixed offsets
  (subtype 7):
  - nodeB `sb = P+4`: keyrec1 at `sb+0x10`, sig1 region `{sb, 0x42c}`, PSS
    sig1 at `sb+0x42c` (tag 0x43).
  - nodeA `fp = P+0x530`: keyrec2 at `sb+0x21c`, sig2 region `{fp, 0x250}`,
    PSS sig2 at `fp+0x250` (tag 0x44); main-hash pin at `fp+0x230`
    = `SHA256(blob[0:main_len])` (`main_len` = P; standard 0x6c).
  - nodeC = `P+0x880`: keyrec3 at `fp+0x10`, sig3 region `{nodeC, 0x44}`, PSS
    sig3 at `nodeC+0x44` (tag 0x45); fixed nodeC bytes `+0x10..+0x30` are
    zero in the yunluo package. The actual post-verify token compare uses the
    scanner pointer `[ctx+0x10]` (last type-4 entry's `+0x10`) vs
    `[0x1033e4]`, skipped if `0xdb38()==3` (see section 2.2 and 5.5 note).
  - Subtype 5 uses the same offsets with nodeA/nodeC shorter by 8 bytes each.
  - `0x8768` calls `0x8658` for each PSS signature with keyrec1/2/3 and fixed
    regions; standard PSS (`emBits=0x800`, 0x100 sig length); success sets
    sentinel `0x66556655`.
- **Parser disagreement / split package:** `0x61e6` uses the *last* type-1 TLV
  entry (scanner `0x12168`) for the fuse pin, while `0x8768` uses the fixed
  offset `P+4` nodeB for sig1. Splitting them (3 attacker nodes + trailing
  genuine nodeB clone) yields an emulation bypass with the genuine fuse hash,
  but requires `0xf5c` = 3932 bytes > `0xB00` upload cap (`0x700f` before
  upload on hardware 2026-12-28). The trailing clone alone adds `0x52c` bytes;
  geometric audit (`layout_audit_subtype57.py`) found only one stock-keyrec
  placement (S=0x28c = keyrec2) which forces sig2 under the stock key, and
  keyrec free regions cannot host the stock keyrec header/modulus. No
  ≤ 0xB00 placement exists.
- **Parser disagreement / `0xB00` trailing-token bypass (yunluo, 2026-12-29/30):**
  the crafted self-contained signed yunluo package (`tokpkg_sub7_final.bin`, 0xB00 B,
  sha256 `37e19378...4f6ec`) sets `block4[0x30]=0x81` and uses TLV entries
  `0x70(type1,0x144) -> 0x1b4(type1,0x52c) -> 0x6e0(type3,0x350) ->
  0xa30(type4,0x144)`; scanner `0x61e6` records the last type-4 node at
  `0xa30` and sets `[ctx+0x10]=BLOB+0xa40`. Fixed verifier `0x8768` checks
  sig1/sig2/sig3 under fixed keyrecs at `0x80`/`0x28c`/`0x5ac` (main-hash
  pin at `0x7cc`, fixed nodeC token at `0x8fc` zero). `0x63d4`/`0x63b2`
  then compares the uncovered trailing 32-byte token at `0xa40` with live
  `[0x1033e4]` (0xE7 SOC_ID). Patch that token to the live SOC_ID and the
  `0xB00` package passes: `0xE0` status `0000`, `0xD8` `0xe7 -> 0xe5`,
  `r63d4=0`, `0x5b54()=0`, policy `0x103094=0x80000081`, sentinel
  `0x66556655`; mismatch token gives `0x7011`, `5b54=1`, policy wiped.
  Live-verified on same-class hardware (matrix section 7; `09` section 18).
- **`block4[0x30]` bit7 branch (corrected):** `0x6176` with bit7 set
  calls `0x61bc`; `0x5bc2()` returns ROM slot A0 (`0x14b80`) and
  `0x6020(r6+0x10, slot)` compares the overlapping last type-1 node's
  keyrec (yunluo at `0x1c4`: type 4, len 0x100, exponent `00 01 00 01`,
  limb-swapped modulus) with ROM slot A0. This removes the fuse-hash pin
  and 0x52c trailing-node clone (2608 B package fits 0xB00). The earlier
  claim that sig1 is then verified under ROM key A0 was wrong: fixed
  `0x8768` verifies sig1 under the separate fixed keyrec at `0x80`, so a
  crafted self-contained signed package works with only the trailing token patched
  at runtime (no key needed for that patch; its signed skeleton uses embedded
  K1/K2/K3, see `09` section 18 provenance correction). Root34 key idx 0/1
  (`0x157e8`) still expects
  `[keyrec+4]==0x80/0x40` while `0x6020` requires `[4]==0x100`, so that
  descriptor variant gives no format-confusion shortcut.

### 5.6 E5 `0xE5` → `0x100ae`/`0x7186` and boot-time table-B

- `0x100ae` receives to `0x102200` (cap `0x440`), calls `0x7186`; `0x710c`
  parses root (version `[root+0x18] == 0xa`, selector `[root+0x1b] == 2`),
  TLV3 and TLV11. `0x706a` chooses keyptr:
  - `0x800e()` = bit2 of `0x11c10120` = 0 on this unit → branch `0x70be`;
    requires TLV11+0x2c bit0 clear; then sets sentinel `0x5a5a5a5a` and calls
    `0x5c2e(TLV3+8)` = exact SHA-256 fuse pin of the 0x20c key block at
    TLV3+8; on match keyptr = TLV3+8.
  - the ROM-slot branch `0x70ae` (`0x5bc2`) needs `0x800e()==1` (fuse bit2 of
    `0x11c10120`), fuse-disabled here.
  - wrapper mode 3; `0x8f2a` then verifies under the same fused stock key
    (if TLV3+8 == K1). No new bypass.
- Boot-time `0x11a9e` (called at `0xe89c` before protocol loop `0x101e8`)
  scans/verifies slot descriptors; `0x11ac2`→`0x117bc`, `0x11a38` etc.
  `0x6cfe` (called from `0x6d32`/`0x6d9c`) chooses keyptr:
  - `0x804e()` = bit18 of `0x11c10060` = 0 → `0x6d22`: `0x5bd8()` = ROM
    slot B0 (`0x153b0`).
  - else `0x5cb8` fuse pin.
  Table B is boot-only (not host-triggered); same RSA-2048 hardness if ever
  reached.

## 6. Error / status codes relevant to crypto paths

| Code | Where/meaning |
|---|---|
| `0x1d0d` | SLA gate refused (`0x5b54()!=0`, or E2/E3 wrapper state) |
| `0x1d02` | post-attempt `0xD4` probe: write denied pre-SLA |
| `0x700b` | selector-2 post token compare (`0x5f20`) failed |
| `0x700e` | `0x63d4` verify failed (`0x8f2a` returned >=0xff): generic E0 policy verify reject (also forged packages) |
| `0x700f` | E0/E8 wrapper upload cap: len=0 or >`0xB00` (pre-upload) |
| `0x7014` | TLV4 validation failed at `0x63d4` `0x643c` (e.g., selector 1/3 vs `0x10750`, size mismatch) |
| `0x7015` | E2 verify failed (`0x8f2a` >=0xff) |
| `0x7066` | E2 root selector != 2 |
| `0x706c` | `0x63d4` generic fallback from `0x5f42`/`0x61e6`/`0x5cb8` failures |
| `0x706f` | `0x6020` keyrec-vs-ROM-slot compare mismatch (`0x61bc`) |
| `0x7071` | selector-5 post digest compare (`0x63b2`) failed |
| `0x707b` | `0x5f42`/`0x6176` keyblock bit7 with fuse bit17 set |
| `0x8108`/`0x8109` | `0x10716` subheader+0x28 bit0 / subhdr+0x2c..30 bound errors |
| `0x6000` | `0x82c6`/`0x8768` null descriptor/required callback |
| `0x6003` | PSS length/overflow check (`0xb2cc`) |
| `0x6040`..`0x6043` | PSS trailer/separator/top-bit/hash errors (`0xb2cc`) |
| `0x6020`/`0x6021`/`0x601d` | key/desc bounds in `0x82c6`/`0x8768` |
| `0x8e7e`/`0x8cd4` | E3 RSA core; malformed length fails closed (`0x701f`/`0x7044`..`0x7046`) |

## 7. Correlation matrix (path → key → pin → primitive → verdict)

| Path | Trigger/layout | Key source | Pin | Crypto check | Verdict |
|---|---|---|---|---|---|
| E2 SEND_AUTH | cmd `0xE2`; selector 2, TLV5; auth 0x8d0 B | K1 at `subhdr+0x174` | `SHA-256(K1)` == fused `sbc_pub_key_hash` (`0x5cb8`/`0x5c2e`); OTP slots also checked by `0x65fc` | PSS-SHA256(K1) over `auth[0:0x7d0]`; tail `auth[0x7d0:0x8d0]` | Accepts stock auth; stores `0x102c70`; **does not set SLA** |
| E3 SLA | cmd `0xE3`; requires E2 subhdr | K2 at `subhdr+0x380` | K2 lies in K1-PSS-signed E2 main; key desc `0x8258(6)=0x15800` | Raw RSA-2048 under K2; compare 16-byte challenge to output `[0xf0:0x100]` (stock subhdr+0x38a=0); no padding check; capture sig = `00 01 FF*237 00 || challenge` | Fresh challenge 6/6; replay/forge closed; sets `0x102ddc` only on valid vendor sig |
| E0 selector-2 stock | `MMM\x01`, block4 0x250, root sel 2; b40 bit7 clear | K1 at `block4+0x44` | `0x5cb8` SHA-256 fuse pin | PSS/software/hardware via desc; token post-check vs `[0x1033d4]` | Requires K1 private key; forged PSS rejected `0x700e` |
| E0 selector-2 ROM-key | b40 bit7 set; root34 top nibble !=0xc | ROM slot A0 `0x14b80` | none (public ROM key) | `0x157e8` raw bignum RSA-2048 e=65537; compare `0x106aac[0:0x20]` vs `SHA256(blob[0:main_len])` (main_len 0x288); output `to_msb_bytes(y)[2:]` | Dead: needs ROM A0 private key |
| E0 selector-2 PSS variant | root34 top nibble 0xc, bit25=1 | desc `0x8258(idx)` (on-unit idx6=0x15800) | same pin / ROM key | Standard PSS `0xb2cc` (emBits 2047, hLen/sLen 32) | No weaker check; dead |
| E0 selector-5 normal (fuse-pinned) | `MMM\x02` 0x34, root sel 5, subtype 5/7 | fixed keyrec1/2/3 at `P+...`; `0x61e6` last type-1 entry must hash-pin K1 | `0x5cb8` SHA-256 fuse pin on last type-1 keyrec1; `0x5fea` node checks | Three PSS-SHA256 sigs under keyrec1/2/3; main hash pin; token compare via `[ctx+0x10]` | Normal fuse-pinned path; split 3932 B > `0xB00` cap -> `0x700f` [HW]; yunluo bit7 row below is the live bypass |
| E0 selector-5 block4[0x30] bit7 (yunluo `0xB00`) | `MMM\x02`; block4[0x30]=0x81 | overlapping last type-1 keyrec at `0x1c4` compared to ROM slot A0 via `0x5bc2`/`0x6020`; fixed keyrecs `0x80`/`0x28c`/`0x5ac` for PSS | no fuse pin on keyrec check; `0x6020` matches ROM A0; fixed nodeC token `0x8fc` zero | `0x8768` PSS sig1 under `0x80` (not ROM A0), sig2/sig3; main hash pin; `0x63b2` compares trailing token `0xa40` vs `[0x1033e4]` | Crafted self-contained signed skeleton (embedded K1/K2/K3 not vendor-pinned; constrained moduli embed TLV headers/public ROM A0 key); fresh-key generation demonstrated by `yunluo_tokenpkg_regen_proof.py`; runtime token patch needs no key -> `r63d4=0`, `5b54=0`, policy `0x80000081`, sentinel `0x66556655`; live-verified same-class and owner device |
| E5 MMM path | cmd `0xE5` buffer `0x102200` ≤0x440; root ver 10 sel 2; TLV3/TLV11 | TLV3+8 (`0x20c` block) | `0x706a`: `0x800e()==0` forces `0x5c2e` SHA-256 fuse pin; ROM-slot branch fuse-disabled | `0x8f2a` wrapper mode 3; same stock-key verify | No new bypass |
| Boot table-B | boot `0x11a9e`/`0x6d32`/`0x6cfe` | `0x5bd8()`=ROM B0 `0x153b0` | none (indices from fuses; `0x804e=0`) | same RSA-2048 (selector 2 path) | Boot-only, not host; dead |
| E0 selector-1/3 | root sel 1 or 3 | n/a | `0x10750` rejects before key selection | — | `0x7014`; unreachable (hash-only branch closed) |
| Pre-loader/DA layer | below BROM, not SLA | — | — | preloader download mode no auth; DA2 `DA.SLA=DISABLED`; factory preloader USBDL excluded by owner | Outside BROM goal; not a BROM bypass |

## 8. Closed leads / do not retry

1. **E3 replay / RNG prediction:** challenge fresh 6/6 sessions; no repeat.
2. **E3 shorter signature / padding tricks:** length forced to `0x100`
   (`0x7044`/`0x7045`/`0x7046`); RSA core fails closed; 16-byte compare still
   needs RSA-2048 preimage (generic ~2^128 minimum).
3. **E2 key substitution / modulus swap / K2 swap:** K1 pin requires exact
   fused hash; K2 is inside K1-signed main; OTP slot compare also strict.
   `auth[0x60]=1` rejected `0x8108` before PSS.
4. **E0 selector-1 hash-only branch:** unreachable; `0x10750` only allows
   (MMM\x01, 0x250, sel 2) or (MMM\x02, 0x34, sel 5); sel 1/3 → `0x7014`.
5. **E0 split-package (duplicate TLV type-1):** emulated bypass only; 3932 B
   violates `0xB00` cap; no <=0xB00 placement (keyrec free region / subtype 5/7
   placement audit); log ring buffer ASCII-only, no second stock copy; no
   launch of trailing clone outside blob. **Scope:** this split construction
   only; the separate yunluo `0xB00` trailing-token package is live-verified
   (matrix row above; `09` section 18).
6. **E0 selector-2 ROM-key slot (`0x157e8`):** standard textbook RSA-2048
   e=65537 (full 0xfe match); no padding gate but needs ROM A0 private key;
   six ROM moduli clean (gcd/Fermat/small-factor/MR); not in mtkclient/web.
7. **Selector-2 PSS bit25 variant:** standard PSS `0xb2cc`; no weaker check.
8. **Selector-5 block4[0x30] bit7 -> `0x61bc` / `0x5bc2`/`0x6020` (corrected):**
   the earlier claim that sig1 must verify under ROM key A0 was wrong. The
   branch removes the fuse pin and the 0x52c trailing-node requirement (2608 B
   fits `0xB00`); fixed `0x8768` verifies sig1 under the keyrec at `0x80`, not
   the overlapping ROM-A0-matching keyrec at `0x1c4`. The yunluo crafted
   self-contained signed `0xB00` package passes with only trailing token `0xa40`
   patched to `[0x1033e4]`; its embedded K1/K2/K3 are not vendor-pinned and
   TLV headers are embedded inside constrained RSA moduli (`09` section 18
   provenance correction). The `0x157e8` descriptor format conflict only
   affects that variant. Not closed; live-verified same-class and owner device.
9. **Table-B `0x5bd8`:** boot-init only; not host-reachable; same RSA hardness.
10. **E5 `0x7186`/`0x706a`:** on this unit fuse bit2 (`0x800e`) = 0 forces
    fuse-hash pin; ROM-slot branch fuse-disabled; same stock key.
11. **Fuse/OTP writes / policy state:** D4 writes to policy RAM denied
    pre-SLA; state block wiped on any `0x63d4` failure; `0xDA` SRAM window and
    `security_ao` do not persist across warm reset (`--style full`, hardware
    logs); `0xDB`/`0xFA` fuse-disabled (`0x810a=1`); `0x6fe8` alt table
    unreachable (`0x801a=0`).
12. **`0xD6` logic flaw:** skips SLA only when no write attempted this
    session; jump target is preloader only; does not upload/jump DA1.
13. **E0/E8 sub-parser fuzz:** 527 mutations ran through
    `0x63d4/0x61e6/0x12168/0x6176/0x5fea/0x5cb8`; only `entry*-size=0` hang
    at `0x121c0` (DoS), no OOB writes, no new accepted package.
14. **E2/E5/chunk verifier:** `0x11a9e`/`0x117bc`/`0x11598` are boot-flow,
    not host command. 2026-12-29 parser memory-safety audit
    (`e2_e5_parser_audit.py`, 397 E2 + 425 E5 cases): no writes outside
    baseline session/global state, no unexpected accept, `0x5b54()==1`
    throughout. Only read-only OOB/DoS: E2 walker `0x10566` 4-byte read at
    `0x102200` (status `0x8001`); E5 walker 4-byte read at `0x102640` (status
    `0x7057`); E5 SHA-256 `0xb5c4` hashes declared `total-tail` bytes from
    `0x102200` (reads SRAM through `0x1030c0` at `total=0x1000`, faults at
    unmapped `0x110000` for huge `total`). Hash feeds key-pinned verifier; E5
    fuse pin branch is same K1 hash pin. No bypass primitive.
15. **ROM key private-key search:** not in `mtkclient/sla_keys.py` (162 ints),
    web grep, firmware; no shared factors/small factors/MR primes; no leaked
    signature over controllable main (E3 signature is K2 over challenge only;
    E2 auth K1 signature over fixed stock main; changing any byte of main
    breaks it).
16. **Factory preloader / below-BROM:** production preloader has USBDL
    compiled out; factory USBDL path excluded by owner and does not attack BROM
    SLA; DA2 SLA disabled is post-BROM. Both captures show exact factory
    `0e8d:2000` descriptors (18+70 B), so capture preloader provenance is
    unresolved (`01`/`03`/`04` L19).
17. **E1/E7 token buffers and selector-5 token pointer (corrected):** E1/E7
    handlers are read-only exports (`0xfecc` 0x10 B from `0x1033d4`; `0xfeee`
    0x20 B from `0x1033e4`). `0x1033e4` is the boot-engine SoC ID (`0xdb3e` ->
    `0xcc04`, fuse `0x80ec()==0`). `[0x106bac]==3` skips only selector-5
    `0x63b2` post token compare; `0x106bac[0]` comes from read-only MMIO
    `0x10210000+0xad4` (loads only; no ROM store), and no host control/observed
    status 3 exists. The `0x63b2` compare takes the pointer at `[ctx+0x10]`
    (last type-4 entry +0x10), which is the yunluo `0xB00` trailing-token
    bypass. `0x1033d4` exact derivation remains unresolved but it is only
    compared, never used as a key.
18. **Crypto callback wrappers (`0x8cd4`, `0x9310`/`0x9260`):** generic
    descriptor/callback plumbing, fail-closed, not an independent verifier or
    bypass.

## 9. Genuinely untested / residual surface

- **E2/E5 parser fuzz performed 2026-12-29** (`e2_e5_parser_audit.py`, 822
  deterministic cases; `09` section 15, `04` L3/L5): no OOB writes outside
  baseline state, no unexpected accepts, `0x5b54()==1` throughout. Only
  read-only OOB reads / DoS faults (E2 `0x102200` walker read, E5 `0x102640`
  walker read, E5 SHA-256 over declared `total-tail` reaching adjacent SRAM
  or unmapped `0x110000`). These paths end in key-pinned verifiers; no
  state/control-flow corruption primitive found. Exhaustive/formal fuzz and
  hardware fault injection remain untested, but the parser lead is closed.
- Non-BROM layers: production preloader/DA1/DA2, secure boot, RGU/fault
  injection, hardware glitching. Not researched here; factory preloader USBDL
  is out of scope by owner decision.
- Hardware behavior of `0x1033e4` token compare: the public yunluo repo
  live-verified the `0xB00` trailing-token package on same-class hardware
  (`09` section 18); the owner's own unit has not yet run it, so the live
  `0xE7` SOC_ID read + `0xa40` patch + one `0xE0` test is pending.
  `0x106bac==3` selector-5 skip is reachable only if the engine status byte
  is 3; no evidence owner's unit reaches it and no host write to `0xad4`
  exists.
- **`0x1033d4` derivation semantics remain unresolved** (candidate `0x5cf8`/
  `0x9310` engine wrappers with ROM material `0x14a5c..0x14acb`, RAM handles
  `0x105c3c`/`0x105c4c`, fuse flags). It is exported by E1 and compared by
  selector-2 `0x5f20` after verification; no verifier uses it as a key.
- Capture preloader provenance contradiction: production preloader has no
  USBDL/descriptor block, yet `FLASHpre` and `flash` reboot tail enumerate
  `0e8d:2000` with exact factory descriptors; how the phone entered download
  mode and which preloader image was present remain unproven.
- The exact semantic use of slot bytes `+0x10..+0x10c` (not read by
  `0x9328`/`0xa1f4` path; likely precomputed data, not needed for the gate).

## 10. Evidence and artifact index

- BootROM disassembly/emulation: `research/scripts/bootrom/verification/`
  - `e0_reverify.py` (faithful Unicorn harness, real ctx; `force_sha` patch
    loads `0x15828` when emulating hardware SHA/engine).
  - `e0_sigchain_audit.py` (selector-5 subtype-7, PSS helper, split package,
    keyrec free-region tests).
  - `sel2_romkey_audit.py` + `research/outputs/verification/sel2_romkey_audit_2026-12-29.out`
    (full 0xfe standard RSA match, root34/PSS variants, selector gate).
  - `e0_61bc_block30_audit.py` + `.../e0_61bc_block30_audit_2026-12-29.out`
    (`0x61bc` ROM-slot keyrec compare path, 2608-byte package).
  - `e2_e5_parser_audit.py` +
    `.../e2_e5_parser_audit_2026-12-29.out` (E2 `0x66e6` 397 cases + E5
    `0x7186` 425 cases, ranged write watch, OOB read detection).
  - `layout_audit_subtype57.py` (≤0xB00 placement proof),
    `selector2_path_audit.py`, `e0_subparser_fuzz.py` (+ outputs).
  - `yunluo_tokenpkg_audit.py` + `research/outputs/verification/
    yunluo_tokenpkg_audit_2026-12-30.out` (yunluo `0xB00` final/ver2
    packages: PSS x3, hash pin, ROM-slot `0x6020`, token match/mismatch).
  - `yunluo_tokenpkg_regen_proof.py` +
    `research/outputs/verification/yunluo_tokenpkg_regen_proof_2026-12-31.out`
    (fresh constrained K1/K2/K3 keys + PSS reproduce all checks and emulator
    bypass; proves feasibility without vendor private key).
- Inputs: `research/inputs/auth_sv5.auth`,
  `research/inputs/yunluo-unbrick/tokpkg_sub7_final.bin`,
  `research/inputs/yunluo-unbrick/tokpkg_sub7_ver2.bin`,
  `research/inputs/rom-packages/efuse.production.img` (fuse hash at
  `0x1c:0x3c`), `research/inputs/bootrom/mt6789.bootrom.bin`.
  Derived: `research/derived/brom_sla_sig.bin` (E3 signature),
  `research/derived/e0_split_policy.bin` (3932-byte emulation-only split).
- Hardware validation logs: `research/outputs/hardware/` (fuse_map,
  da_persist, e3_nonce, e0_sel2_romkey, brom_all_test suite logs).
- Capture re-analysis outputs: `research/outputs/pre_timeline.out`,
  `pre_frames.out`, `pre_extract.out`, `pre_view.out`, `pre_view2.out`,
  `xml_frames.txt`; preloader VA base/entry `0x200f10`/`0x201000`/`0x201020`;
  factory descriptor blob VA `0x25fe00..0x25fe8f` (see `01`).
- Detailed control-flow: `09` sections 1-18; verdicts/lead history:
  `04` L1-L21. `09` section 17 documents the separate production-preloader
  CERT2 ASN.1 type confusion (WRAP cert2, `lk`/`bl2_ext`/`aee` combo records,
  device-confirmed under `img_auth_required=1`); it is below the BROM and does
  not alter the BROM SLA conclusions here.

**Bottom line for new work:** most pre-SLA BROM paths that could set
`0x5b54()==0` or `[0x102ddc]=1` are closed at key-pinned crypto verifiers
(K1 SHA-256 fuse pin, K2 inside K1-signed E2 main, or public ROM key slots
whose private keys are absent). However, the yunluo `0xB00` selector-5
subtype-7 package bypasses the chain without private keys by placing the
32-byte SOC_ID token at the uncovered trailing type-4 entry (`0xa40`):
`0x61e6` sets `[ctx+0x10]=BLOB+0xa40`, fixed `0x8768` checks the package's
self-contained signed nodes under its embedded keyrecs, `0x61bc`/`0x6020`
matches the overlapping last type-1 keyrec to public ROM slot A0, and `0x63b2`
compares the trailing token to live `[0x1033e4]`. Patch the token with live
`0xE7` SOC_ID before one `0xE0` attempt; live-verified on same-class `yunluo`
and the owner's device. Asset provenance is undocumented; the embedded
K1/K2/K3 chain is not evidence of vendor signing.
The 3932-byte duplicate-type-1 split package remains blocked by the `0xB00`
cap. The preloader CERT2 exploit (`09` section 17) is a separate below-BROM
integrity bypass for the lk combo; it does not itself bypass BROM SLA or
expose production-preloader USBDL.
