# 09 — Certificate verification and SLA chain (compiled knowledge, 2026-12-27)

This section compiles every certificate/authentication finding from the earlier
rounds that until now lived only in scratch scripts and chat notes, corrects
three statements in sections 02/03/04/07, and records the re-test of the
`0xE0` policy-package lead. All addresses are in the 128 KiB BootROM image
(sha256 `fa847757...f27b687`) mapped at `0x0` (Thumb), with SRAM at `0x100000`
and peripherals at `0x11000000`/`0x11c10000`.

**Verdict:** the verification chain is layered, and most parser/key paths are
closed (sections 6-16), **but a BROM SLA bypass exists on the same SoC class
and has now been reproduced on the owner's device (2026-12-30)**:
the public `meowchik69/yunluo-unbrick` project (commit `f61bb9f`, live run
2026-12-29) used a `0xB00` selector-5 subtype-7 crafted self-contained signed package
whose only modification is the uncovered trailing 32-byte token at `0xa40`
(patched with the live `0xE7` SOC_ID). On a Redmi Pad `yunluo`
(MT6789/MT8781, `hwcode=0x1208`) it produced `0xE0` upload/final status `0000`,
`0xD8` `0xe7 -> 0xe5`, then `auth_sv5.auth`/`SEND_DA`/`JUMP_DA` success. On the
owner's MT6789/`hwcode=0x1208` unit the same package gave `0xE0` pre-upload/
upload/final status `0000`, matching checksum `0xab7d`, and `0xD8`
`0xe7 -> 0xe5` (SLA bit cleared; log
`research/outputs/hardware/brom_yunluo_owner_test_2026-12-30.log`, `05`
result 10). See section 18 for the exact `0x61bc`/`0x8768`/`0x63b2` mechanism
and local audit. This supersedes earlier "no hardware-viable BROM SLA bypass",
"selector-5 cannot pass", and "sig1 must be under ROM A0" statements.

The previous "E0 reaches SLA-not-required" result remains an emulation artifact
(wrong context seed plus faked hardware engine; fresh-session upload is allowed,
but forged packages fail and state is wiped). A duplicate type-1 TLV split
package does bypass `0x8f2a` in emulation (section 10) and is 3932 bytes; the
device's `0xE0` wrapper caps uploads at `0xB00` (2816) and rejects that split
package with `0x700f` before upload. That separate cap result remains valid for
the 3932-byte split construction; the `<=0xB00` placement audit (section 12)
only closed that parser-disagreement construction, not the `0xB00` trailing-token
path in section 18.

## 1. Artifacts and the eFuse anchor [FILE][STATIC]

`auth_sv5.auth` (2256 B = `0x8d0`, sha256 `f75f4387...1f6c34`) is the E2 payload
captured on the wire and identical to the retail ROM copy.

| Offset in `auth_sv5.auth` | What it holds |
|---|---|
| `0x000` | root TLV chunk 0 (`MMM\x01`; for E2 the selector byte at `+0x1b` must be `2`) |
| `0x08`..`0xac` | key material / certificate body of the outer package |
| `0x38` | E2 subheader (TLV id 5) start; all `subhdr+...` offsets below are relative to this byte |
| `0x1ac` | **key block 1 (K1)** (`subhdr+0x174`): `0x20c`-byte keyblock, header `03 00 00 00 00 01 00 00 ...`, modulus BE `dfde4daf...`; hash-pinned to the fused `sbc_pub_key_hash`; verifies the E2 PSS (and the E0 stock-key paths) |
| `0x3b8` | **key block 2 (K2)** (`subhdr+0x380`): a **different** `0x20c`-byte vendor keyblock (modulus BE `c07621f1...`, SHA-256 `2e6d0b98...`), authenticated indirectly because it lies inside the K1-PSS-signed E2 main; used for the E3 raw RSA check |
| `0x4c4` | K2's 2048-bit RSA modulus (visible from the wire; matches the E3 capture signature: K2^65537 gives `00 01 FF*237 00 || challenge`) |

Two facts tie this to hardware fuses:

1. `SHA-256(key block 1)` (the full `0x20c`-byte block at `auth_sv5.auth+0x1ac`,
   i.e. `subhdr+0x174`)
   equals
   `d1d93cd45f2d24d97bf5373c3b5468e953265e94f78ae5e22a2d6550efc6c691`,
   which is byte-identical to `efuse.production.img[0x1c:0x3c]` and
   `efuse.factory.img[0x1c:0x3c]`. This resolves the "likely
   `sbc_pub_key_hash`" note in section 08: the 32-byte field **is** the
   anchor for the SLA key block.
2. The ROM reads the anchor from the fuse controller: `0x7fe2(dst)` copies
   eight 32-bit words from `0x11c10090..0x11c100af` (the `sbc_pub_key_hash`
   fuse bank). `0x5c2e` hashes the candidate key block (`0x5bee`) and compares
   the digest against those eight words (`0x7424`, 32 bytes).
3. K1 and K2 are distinct vendor keys. E2 PSS under K1 verifies over
   `auth[0:0x7d0]` (which contains the whole K2 block at `0x3b8..0x5c4`), so
   K2 is authenticated indirectly by K1; the captured E3 signature under K2
   raises to `00 01 FF*237 00 || challenge`. Full reference:
   `10-cryptographic-and-mathematical-reference.md`.

### Fuse bits used by the verification path [STATIC]

| Fuse word | Bit | Used by | Meaning |
|---|---|---|---|
| `0x11c10060` | 3 | `0x7fb0` -> `0x5b54` | SLA enable (1 = SLA required) |
| `0x11c10060` | 7 | `0x801a`/`0x801e` | force alternate key-hash-table check (`0x6fe8`) instead of the fused hash compare |
| `0x11c10060` | 11 | `0x7a8a` | boot-mode magic consumption (section 07) |
| `0x11c10060` | 13 | `0x80ca` (via `0x81ee`) | force the alternate 32-byte hash descriptor (`0x15944`) |
| `0x11c10060` | 14 | `0x8258` | key-descriptor selection for asymmetric key index |
| `0x11c10060` | 15 | `0x81ee` / `0x8258` | same as bit 13 for hash; selects software RSA descriptor (`0x15814`) |
| `0x11c10060` | 17 | `0x8044`/`0x5f42` | reject `subhdr+0x40` bit7 (keyblock flag) with error `0x707b` |
| `0x11c10120` | 2 | `0x801a` | alternative key-hash-table enable (ORed with `0x11c10060` bit7) |
| `0x11c10130` | 4 | `0x80ca` | force alternate hash descriptor (ORed with bit13 of `0x11c10060`) |

The descriptors: `0x81ee` returns the hash descriptor (either `0x15828`,
SHA-256 with the `0x428a2f98` constant, or `0x15944`, an alternate 32-byte
descriptor). `0x823c` returns the digest length (`0x20` for both). The
key-descriptor table is selected by `0x8254` (index 0 -> `0x157e8`) and
`0x8258(idx)` with `idx = arg & 7`:

```
idx 0                      -> 0x157e8 (software helper descriptor)
idx 1..7, idx & 1 == 0     -> 0x8278 path
idx & 1 == 1 and fuse bit14 -> 0x8278 path
idx & 1 == 1 and fuse bit15 -> 0x8278 path
otherwise                  -> 0x15800 (hardware RSA descriptor)
at 0x8278: idx & 2 == 0    -> 0x157e8
           idx & 2 != 0    -> 0x15814 (software RSA descriptor)
```

The stock auth block has `subhdr+0x28 = 0xc2626000`, so the nested key
selector is `(0xc2626000 >> 12) & 0xf = 6`, and the E3 path uses `0x8258(6)`.

## 2. Boot-time crypto context and shared structures [STATIC][EMU]

Boot init `0x5dd4` calls `0x814c(0x105c3c, 0x106aac, 0x100, 0xfbd, 0x1005)`,
which writes the crypto context at `0x105c3c`:

| Field | Value | Role |
|---|---|---|
| `ctx+0` (`0x105c3c`) | `0x106aac` | 0x100-byte work buffer for the digest/decrypted block |
| `ctx+4` (`0x105c40`) | `0x100` | **length**, not a key pointer (this was the wrong seed in the old harness) |
| `ctx+8` (`0x105c44`) | `0xfbd` | callback 1 (hash/verify helper) |
| `ctx+c` (`0x105c48`) | `0x1005` | callback 2 |

Other shared state:

| Address | Contents |
|---|---|
| `0x105c4c` | key buffer pointer (`keybuf`) passed next to the context |
| `0x106aac` | 256-byte work/digest buffer |
| `0x102cf4` | verify sentinel: `0x55665566` at entry, `0x66556655` only after a successful verify |
| `0x102c6c` | authentication session struct (below) |
| `0x103080..0x1030af` | verified-policy state block (below) |
| `0x102ddc` | SLA-passed byte (set only by E3 success) |
| `0x102dd8` | status word returned by `0xE8` |
| `0x102e0e / 0x102e0f / 0x102e10 / 0x102e11` | one-shot bytes: write-seen, E0/E8, E2, E3 |
| `0x102dd4` | hardware register read by `0xD6` |
| `0x104258` | pair magic set on `0x63d4` success |

### `0x102c6c` session struct (written by E2 `0x66e6`)

| Offset | Address | Meaning |
|---|---|---|
| `+0` | `0x102c6c` | session base word |
| `+4` | `0x102c70` | **pointer to the E2-verified TLV id-5 subheader** (not a "chunk5 object") |
| `+8` | `0x102c74` | pointer to the E2 blob (`0x101900`) |
| `+c` | `0x102c78` | E2 blob size |
| `+10` | `0x102c7c` | pin-check sentinel (`0x5a5a5a5a` / `0xa5a5a5a5`), set by `0x65fc`/`0x5c2e` |
| `+14` | `0x102c80` | E3 random slot index (0..3), written by `0x6888` |
| `+18`..`+58` | `0x102c84..` | four 16-byte challenge slots |

### `0x103080..0x1030af` authentication state block

| Offset | Address | Meaning |
|---|---|---|
| `+0` | `0x103080` | package buffer pointer (set to `0x100a00` by `0x61e6`) |
| `+4` | `0x103084` | package size (`0xa30` for the stock policy package) |
| `+8` | `0x103088` | same as `+0` |
| `+c` | `0x10308c` | non-zero after a verified parse; `0x5b12` only reads `+0x14` when this is non-zero |
| `+10` | `0x103090` | 16-byte constant compare target (`0x5f20`) / package field |
| `+14` | `0x103094` | **SLA override word**: bit 0 makes `0x5b54` return 0; bit 8 is checked by `0x65ea` |
| `+28` | `0x1030a8` | mode/state word (`3` makes `0x65da` return 1) |
| `+2c` | `0x1030ac` | extra word (`0x1000001` etc. from the package) |

`0x5b12` returns 0 if `state+0xc == 0`, else `state+0x14`.
`0x61e6` populates this block from an unverified package **before** the
signature check; every failure path in `0x63d4` calls `memset(0x103080, 0, 0x30)`
so nothing survives a failed parse in the real single-threaded command loop.

## 3. The three wire authentication commands

### 3.1 `0xE2` — SEND_AUTH (`0xfdee` -> `0x66e6`)

Wrapper `0xfdee`:

- one-shot byte `[0x102e10]` must be 0 else error `0x1d0c`; set to 1;
- size check `0x66ce(len)`: nonzero and at most `0x102200 - 0x101900 = 0x900`;
- receives the blob into `0x101900`, acknowledges, calls `0x66e6(0x101900)`;
- on failure wipes the buffer with `0x44`.

`0x66e6(blob)`:

1. `0x105ac(blob, 0, &out)` parses root chunk 0; `0x10632(root)` validates
   structural bounds (magic `MMM`, sizes, tail; errors `0x8008/0x8009/0x800a`).
2. Requires `[root+0x1b] == 2` (selector 2) else `0x7066`.
3. `0x105ac(blob, 5, &subhdr)` fetches TLV id 5 (`subhdr` is `auth+0x38`).
   `0x10716(root, subhdr)` checks root/subhdr are non-null and then reads
   `byte[subhdr+0x28]`: if bit 0 is **clear** it returns 0 immediately; if
   bit 0 is set it requires `[subhdr+0x2c]` nonzero and `[subhdr+0x30]` in
   `1..0xa` with `[subhdr+0x2c] <= [subhdr+0x30]` (`0x8108`/`0x8109`). The
   stock auth block (`subhdr+0x28 = 0xc2626000`, bit 0 clear) takes the early
   return.
4. `0x66ce([root+0x20])` size check.
5. `0x8f26` initialises the wrapper; `0x65fc(subhdr, &wrapper.keyptr)` pins the
   key block (section 4); `0x8f2a(ctx, keybuf, wrapper, 0)` runs the MMM
   verifier (section 5).
6. Success requires `[0x102cf4] == 0x66556655`; then stores
   `[0x102c70] = subhdr`, `[0x102c74] = root/base (0x101900)`,
   `[0x102c78] = size`, `[0x100040+0x8de] = 1` (`0x6798`–`0x67ac`).
   On failure clears `0x102c70..0x102c78` and returns the error
   (`0x67b0`–`0x67ec`, `[0x100040+0x8de] = 0xff`).

The stock `auth_sv5.auth` passes all of this with selector 2, subtype 2, and
key block 1 hash-pinned to the fused hash.

### 3.2 `0xE0` / `0xE8` — MMM policy package (`0xfd62` -> `0x63d4`)

Wrapper `0xfd62(arg)` (`arg = 0` for `0xE0`, `1` for `0xE8`):

1. Receives the blob into `0x100a00` (capacity from `0xf330`).
2. Gate: `if (0x80a8() != 0 && 0x65ea() == 0) return 0x1d0d;`; all other
   combinations proceed to the upload.
   - `0x80a8`: reads bit 13 of `0x11c10130` (not `0x11c10060`) and returns
     `bit13 + 1` via signed extraction — 0 when the bit is set, 1 when clear.
   - `0x65ea`: calls `0x5b12` and tests bit 8 (`0x100`) of `state+0x14`;
     returns 0 when bit 8 is set (a verified policy package), else 1.
   - On a fresh session the zeroed policy state makes `0x65ea()==1`, so
     `0xE0`/`0xE8` is **allowed** regardless of `0x80a8`. `0x1d0d` needs an
     existing verified-policy state (`0x65ea()==0`) together with
     `0x80a8()!=0`. The parser and verifier are therefore reachable pre-SLA;
     hardware confirmed `pre-upload 0x0000` on 2026-12-27 (`05`).
3. One-shot byte `[0x102e0f]` must be 0 else `0x1d0c`; set to 1. `0x5f9c(len)`
   enforces the receive cap `0x101500 - 0x100a00 = 0xB00` (2816 bytes) and
   returns `0x700f` for `len == 0` or `len > 0xB00` before ack/upload; after a
   valid ack it calls `0x63d4(0x100a00, 1)`. On failure wipe `0x100a00` with
   `0x44`. `0xE8` returns the status word from `[0x102dd8]`.

`0x63d4(blob, flag)`:

1. `0xee90` firmware/init call and `0x105ac(blob, 0)` root parse, `0x10632`
   structural validation. **No selector whitelist**: `[root+0x1b]` may be any
   value, so `0x8f2a`'s switch (section 5) is reachable with selectors 0..5.
2. Always fetches TLV id 4 (`0x105ac(blob, 4)`) and validates it with
   `0x10750(root, tlv4)` (`MMM\x02` magic, `[subhdr+4] == 0x34`, `"SCTL"` at
   `+8`, `"CERT"` at `+0xc`). The branch is on the TLV-4 subheader's top byte
   `[subhdr] >> 24`:
   - `== 2`: runs `0x61e6(0x103080, 2, 1, 0x24d4d4d)` which parses the policy
     TLV and fills the state block (buffer ptr, size, override word
     `state+0x14`, mode `state+0x28`, extra `state+0x2c`) — **before**
     verification;
   - otherwise: calls `0x5f42(subhdr, &wrapper.keyptr)` to pick the key block
     (section 4).
3. `0x8f26` initialises the wrapper `{root_ptr, flags, keyptr, ...}` at
   `sp+0xc`; `0x8f2a(0x105c3c, 0x105c4c, wrapper, 0)` verifies the package.
   **Return convention check (next-round static sweep):** `0x8f2a`, `0x82c6`
   and `0x8768` keep their result in an error accumulator initialised to
   `0xff` and use codes `0x6000..0x80xx`; success is `0` (with
   `[0x102cf4] == 0x66556655`), so every failure is `>= 0xff`. `0x63d4`'s
   `cmp r4, #0xff; blo` test therefore cannot mistake a verifier failure for
   success (`0x5f20`/`0x63b2` likewise return `>= 0xff` on mismatch).
4. Post-checks on success:
   - selector != 5: `0x5f20(state+0x10)` compares the 16 bytes at `state+0x10`
     against the constant at `0x1033d4`-area; mismatch -> `0x700b`;
   - selector == 5: if `0xdb38() != 3`, `0x63b2(state+0x10)` compares 32 bytes
     against the package's expected digest; mismatch -> `0x7071`.
5. Success epilogue: sets `[0x100040+0x8dc] = 1` (u16), `[0x100040+0x8e0] =
   state+0x2c`, writes the magic pair `r2 = 0x3b6c243c`, `r1 = 0x0f843e0a`
   to `0x104258`/`0x10425c` (or sets `state+0x28` bits 0/1 and bit 2 when the
   E8 flag is set), returns 0. Failure (only when `r5 >= 0xff`): writes
   `0x104258`/`0x10425c` = 0, `[0x100040+0x8dc] = 0xff`, `[0x100040+0x8e0] =
   0`, clears `state+0x28` bit 1 if `0x80a8` allows, and `memset(0x103080, 0,
   0x30)` via `0x1287c`; the verify return value `r4` is always stored at
   `[0x102dd8]` and `r5` (0 on success, error code on failure) is returned.

`0x5b54` ("SLA required?") — the gate that matters for every jump/DA command:

```
r2 = 0x7fb0()                       ; eFuse 0x11c10060 bit 3 (SLA enable)
r3 = 0x5b12()                       ; state+0x14, only if state+0xc != 0
if (r3 & 1) != 0: r2 = 0            ; policy override bit 0
ptr = [0x102c70]                    ; E2-verified subheader pointer
if ptr != 0 and (byte[ptr+0x28] & 1) != 0: r2 = 0
return r2                           ; 1 = SLA required, 0 = not required
```

So the only way to make SLA "not required" without passing E3 is to (a) get a
verified policy package accepted by `0x63d4` (it must pass `0x8f2a` and the
post-hash check) with bit 0 of `state+0x14` set, or (b) get a key pointer into
`0x102c70` pointing at bytes whose `+0x28` bit 0 is set — that pointer is
written only by the E2 handler after verification, and the stock subheader has
`+0x28 = 0xc2626000` (bit 0 clear). Note `0x63d4` wipes `0x103080` on failure.

### 3.3 `0xE3` — SLA challenge-response (`0xff84`)

1. Calls `0x5b54()`; if 0 (SLA not required) -> error `0x1d0d`. If
   `[0x102ddc] != 0` (already passed) -> `0x1d0d`.
2. One-shot `[0x102e11]` must be 0 else `0x1d0c`; set 1.
3. `ptr = [0x102c70]`; if 0 -> `0x7017`. Reads `word = [ptr+0x28]`:
   - if `word >> 28 == 0xc`: requires `word & 0x6000 != 0` else `0x7044`;
     expected length `[ptr+0x384]` must equal `0x100` else `0x7044`;
   - otherwise expected length `[ptr+0x384] * 2` must be `0x80` or `0x100`.
   Stock auth: `word = 0xc2626000`, `[ptr+0x384] = 0x100`.
4. `0x6888` generates the 16-byte challenge: `0x67f6` random word -> slot
   `r0 & 3` at `[0x102c80]`; `0x125b0`, `0x2a0` (four random words) and
   `0x5cf8` build the challenge in slot `0x102c84 + slot*16`. Seed mix
   (2026-12-28): SHA digest of SRAM `0x103c00..0x106ca0` (0x30a0 bytes) ^
   eFuse `0x11c10140/0x11c10144` ^ 3x `*(u32*)0x10008088` (ARM helper `0x338`)
   ^ 2x `0x1201a(0)` (hardware block `0x1000a000`: write 3 to `0x1000a100`,
   poll `0x1000a104` bit15, read `0x1000a120`). Nonce freshness is sampled on
   hardware by `brom_all_test.py e3_nonce` (`04` L16).
5. Sends status 0, the challenge, then receives the host signature. Received
   length must equal the expected length (0x80 -> `0x7045`, 0x100 -> `0x7046`).
6. `0x68f0(sig, len)` builds the verify descriptor `{sig, len,
   workbuf=0x106aac, keylen=0x100, keyptr=subhdr+0x380, keydesc}` and calls
   `0x8e7e -> 0x8e36 -> 0x8e1e -> 0x8cd4` (RSA verify core; key descriptor
   `0x8258(6)` for the stock word; `0x8254` otherwise). Failures return
   `>= 0xff` and fail closed.
7. Challenge compare at `0x6980`: if `[subhdr+0x38a] != 0`, expected 16 bytes
   at `0x106aac + 2*field - 0x10`; else at `0x106aac + 0xf0` (the last 16
   bytes of the 256-byte raw RSA output). `memcmp(challenge, expected, 0x10)`.
   **Only 16 bytes are compared and there is no PKCS#1 v1.5 padding check** —
   the padding is whatever the host signature produces under the vendor
   modulus.
8. On match sets `[0x102ddc] = 1` and returns 0. `0xD5`/`0xDE`/`0xDF`/`0xD7`
   and the `0xD6` gate all read `0x102ddc`.

## 4. Key-block selection and pinning (`0x5cb8`, `0x5f42`, `0x65fc`, `0x6fe8`) [STATIC][EMU]

**`0x5cb8(block, arg)` — hash pinning.** Hashes the `0x20c` block with `0x5bee`
using the descriptor from `0x81ee` and compares the digest with the fused
`sbc_pub_key_hash` words via `0x5c2e` (unless `0x801a` forces the alternate
table branch `0x6fe8`). On match sets the sentinel `[0x102c7c] = 0xa5a5a5a5`.
`0x6fe8` hashes with `0x5bee` and compares against a key-hash table described
by `{count at +0x5e, array ptr at +0x68, active index at +0x10}` (`0x6f30`),
also setting `0xa5a5a5a5`. Both branches require a hash match.

**`0x5f42(subhdr, &keyptr)` — choose key source for `0x63d4`.**

- `0x8044` = fuse bit 17. If set and `[subhdr+0x40]` bit 7 is set -> error
  `0x707b`.
- Else if `[subhdr+0x40]` bit 7 is set -> `keyptr = 0x5bc2()` (fused OTP key
  slot selected by `0x7ffa`/`0x8004` from the fuse word `0x11c10000`).
- Else -> `keyptr = subhdr+0x44` after `0x5cb8(subhdr+0x44, 0)` hash-pin check
  (requires the sentinel match).

**`0x65fc(blob, &keyptr)` — choose key source for E2 (`subhdr+0x174`).**

1. Reads fused OTP key slots via `0x11b94(8)`, `0x11b94(3)`, `0x11c1c(1)`,
   `0x11c1c(5)`; magic check `[slot+0x2c] == 0x42444141` ("AADB").
2. Byte-compares the `0x20c` block against slot `+8` / `+8` / `+0x10` / `+0x14`
   via `0x7424`; any mismatch -> error `0x706e`.
3. If no fuse slots are provisioned: sets `[0x102c7c] = 0x5a5a5a5a`, calls
   `0x5cb8(subhdr+0x174, 0)` and requires `0xa5a5a5a5`.
4. Returns `keyptr = subhdr+0x174`.

This is why the E2 key substitution fails: the block at `subhdr+0x174`
(`auth+0x1ac`) is either in a fused OTP slot or must hash to the fused
`sbc_pub_key_hash`, which the stock `auth_sv5.auth` block does (section 1).

## 5. MMM verifier `0x8f2a` and confirmers `0x82c6` / `0x8768` [STATIC]

`0x8f2a(ctx, keybuf, wrapper, arg)`: builds a `0x4c`-byte descriptor from the
root header `r8` (selector `r7 = [root+0x1b]`, total `[root+0x20]`, tail length
`r6 = [root+0x2c]`, main length `sb = total - r6`, tail pointer
`r4 = r8 + sb`). Fields: `+0x34 root`, `+0x38 main len`, `+0x3c tail ptr`,
`+0x40 tail len`, `+0x48 hash len`, `+0x18` hash descriptor copy, `+4` key
descriptor (`0x8254`, or `0x8258(idx)` from `[root+0x34]` bits 16-19 when the
top nibble is `0xc`). Dispatch (`tbb` at `0x8fdc`, table `0x8fe0`):

| Selector | Target | Tail requirement | Key/verify mode |
|---|---|---|---|
| 0 | `0x8fee` | — | error `0x8008` |
| 1 | `0x8ff6` | `r6 >= 0x20` | copies descriptor from `0x157c8`, flags = 0 (no signature step); goes to `0x82c6` with the PSS/key verifier anyway |
| 2 | `0x9016` | `r6 > 0xff` | descriptor `0x8254`, flags = 1 (signature required); optional `0x8258(idx)` from `[root+0x34]` bits 20-23; bit 25 of `[root+0x34]` sets `0x2000000` flag |
| 3 | `0x906c` | `r6 >= 0x124` | checks wrapper byte bit1 and `[r4] == 1`; path A (wrapper bit0 set): desc `0x8254`, tail `r4+0x24`, len `0x100`, flags 1; path B: desc `0x157c8`, tail `r4+4`, len `0x20`, flags 0 |
| 4 | `0x91de` | — | error `0x6018` |
| 5 | `0x9108` | subtype 2: `0x66c`, 5: `0x9b4`, 6: `0x34c`, 7: `0x9c4` | subtype must be 2/5/6/7 else `0x6035`; key desc from `[root+0x34]` bits 20-23 or `0x8258(6)`; goes to `0x8768` |
| >= 6 | `0x91de` | — | error `0x6018` |

Common tail `0x91c8`: calls `0x743e`; selectors 1/2/3 go to `0x91ea`
(wrapper bit1 sets flag 2; writes `0x102cf4 = 0x55665566`; calls
`0x859a -> 0x82c6(ctx, keybuf, desc, arg)`; success requires return 0 and
`[0x102cf4] == 0x66556655`); selector 5 goes to `0x9226`, which sets
`[sp+4] = 0xff`, calls `0x8768(ctx, keybuf, desc)` and checks
`[0x102cf4] == 0x66556655`.

**`0x82c6(ctx, keybuf, desc, r8)`** (from `/tmp/sla/82c6_full.txt`):

- writes `[0x102cf4] = 0x55665566` at entry (`0x82fe`);
- requires `desc+0x1c`, `+0x20`, `+0x24`, `+0x48` function/length pointers
  non-zero, else error `0x6000`;
- bits of `desc+0x44`: bit 0 set -> signature path (`0x8320`): requires
  `desc[0]` (keyptr) non-zero and `desc+8`/`desc+0xc` non-zero; when `r8==0`
  also `desc+0x14` non-zero; requires `ctx[4] >= desc[0x40]` (length check,
  error `0x6021`), `ctx[0]` non-zero; calls the `desc+0x1c` callback (key
  validation) then `desc+0x24` (verify) then `desc+0x20` (post);
- bit 0 clear -> goes straight to `0x84aa` (`r6 = [desc+0x3c]` tail pointer)
  without needing `desc[0]`/`+8`/`+0xc`; it still requires `desc[0x44]` bit 25
  set (else error `0x6006`), then calls the same PSS-style verifier
  `0xb2cc(sp)` with digest descriptor `desc+0x18`, length `desc[0x48]`, tail
  pointer `r6` and tail length `desc[0x40]`. Success requires
  `[sp+0x40] == 1` and sets `[0x102cf4] = 0x66556655`. This is a
  signature/PSS check, not an unauthenticated hash compare.

**`0x8768(ctx, keybuf, desc)`** (selector 5; `0x859a` and `0x8768_full.txt`):

- sets `[0x102cf4] = 0x55665566`;
- subtype 2 uses `subhdr+0x14` and `subhdr+0x248`;
- **subtype 7 (real layout, confirmed by emulation — see section 10):** from
  the subtype pointer `P` it uses **fixed offsets** and never consults the TLV
  table:
  - `sb = P + 4` (nodeB, `0x52c` bytes): sig1 tag `0x43`, keyrec at
    `sb+0x10` (`0x20c` bytes), region `{sb, 0x42c}`, signature at `sb+0x42c`
    (`0x100` bytes);
  - `fp = P + 0x530` (nodeA, `0x350` bytes): sig2 tag `0x44`, keyrec at
    `sb+0x21c`, region `{fp, 0x250}`, signature at `fp+0x250`;
  - `nodeC = P + 0x880` (nodeC, `0x144` bytes): sig3 tag `0x45`, keyrec at
    `fp+0x10`, region `{nodeC, 0x44}`, signature at `nodeC+0x44`;
  - main hash: `sha256(blob[:0x6c])` compared to the pin at `fp+0x230`
    (32 bytes).
  - After `0x8768` succeeds, `0x63d4` performs the selector-5 post-compare
    `0x63b2` using the token pointer at `[ctx+0x10]` (set by scanner `0x61e6`
    to the last type-4 node's `+0x10`, not necessarily fixed `nodeC+0x10`), vs
    `[0x1033e4]` (32 bytes); skipped when `0xdb38()==3`. See section 18.
- success sets `[0x102cf4] = 0x66556655`.

Key blocks and RSA orientation (all verified through the real ROM code in
Unicorn with a hardware-bignum hook):

- keyrec modulus is **big-endian** at `info+0x10c..+0x20c`; the package
  signature is standard big-endian 256 bytes. `0xa624` reverses both into
  little-endian buffers for the hardware bignum engine at `0x10210000`; the
  engine computes `pow(sig, 65537, n)` and writes the little-endian result;
  after reversal the EM ends in `0xbc` (checked by `0xb2cc`). Standard PSS
  (SHA-256, 32-byte salt, `emBits = n.bit_length()-1`) verifies.
- key family selected by `root[0x34]` top nibble `0xc` and bits 16-19 `idx`:
  idx 0/1 → descriptor `0x157e8` (expects a `0x40`/`0x80`-byte keyrec,
  rejects stock `0x20c`); idx 2/3 → `0x15814` (software RSA modpow);
  idx 4-7 → `0x15800` (hardware engine family). Hash descriptor `0x8204(idx)`:
  idx 1 → `0x15828` (software SHA-256); idx 0/2/3 → `0x15944` (hardware SHA-256
  driver calling `0x10210000`). Keyrec type `0x100`/`4`/`3` accepted by `0xa4c8`;
  type `5`/`0` rejected; exponent is fixed at 65537.

The selector-5 path in `0x63d4` adds the `0x63b2` 32-byte post-compare against
the package digest. It does not externally pin the fixed package keyrecs;
`0x8768` verifies whatever `K1`/`K2`/`K3` the package carries (the optional
`0x5cb8`/`0x6020` scanner checks are separate). Thus a forged policy needs a
valid self-consistent PSS chain under keys it supplies, not necessarily a
vendor-signed chain; section 18 shows the `0x6020` overlap path.

## 6. Previous bypass attempts and outcomes

| Attempt | Idea | Result | Status |
|---|---|---|---|
| A. E2 key substitution | Replace key block 1 with own RSA key so E3 accepts our signature | `0x65fc` requires the `0x20c` block to match a fused OTP slot or the fused `sbc_pub_key_hash` (stock block hash = `efuse[0x1c:0x3c]`); mismatch -> `0x706e` | Closed [STATIC][EMU] |
| B. E2 key block 2 / modulus swap | Point E3 at own modulus via `+0x380` | E2 requires selector 2; the E2 PSS under K1 signs `auth[0:0x7d0]`, which covers the whole `+0x380` K2 block, so swapping K2 (or any byte in `0..0x7d0`) breaks E2 PSS; K2 is authenticated indirectly, not a copy of K1 | Closed [STATIC][FILE] |
| C. E3 length / padding tricks | Send shorter signature (`0x80`) or exploit missing PKCS#1 v1.5 padding check | `[ptr+0x28]>>28 == 0xc` forces length `0x100` and `0x7044` otherwise; RSA verify core `0x8cd4` fails closed on malformed lengths; only the 16-byte challenge is compared, but a valid signature under the vendor modulus is still required | Closed [STATIC][CAPTURE] |
| D. E3 challenge replay | Replay captured 256-byte signature | Requires the same 16-byte random challenge (fresh per session, four RNG slots); hardware sampled 6 fresh sessions 2026-12-28: all distinct, none equals capture (`05` result 7) | Closed by sample evidence [CAPTURE][HW] |
| E. `0x102c70`-adjacent flag override | Make `0x5b54` return 0 via `byte[[0x102c70]+0x28] & 1` | Pointer written only after E2 verification; stock bytes have bit 0 clear; pre-SLA writes to the block are denied (`0x1d02`) and `0x102c70` is never host-writable | Closed [STATIC][EMU] |
| F. `0x103094` override word | Set `state+0x14` bit 0 via unverified parse | Only `0x63d4` sets it, after `0x61e6` parse; failure `memset`s `0x103080..0x1030af`. The `0xE0`/`0xE8` wrapper lets a fresh session upload the package (`0x65ea()==1`); `0x1d0d` requires `0x80a8()!=0` and `state+0x14` bit 8 set. Hardware confirmed upload then verifier `0x700e`, post-probe `0x1d02` | Closed (re-test below) [STATIC][EMU][HW] |
| G. `0xE0` forged policy package ("bypass") | Self-signed subtype-7 policy with stock key block reached "SLA-not-required" in the old harness | **Artifact.** Re-test with real ctx and real engine fails: entry goes `0x63d4` -> `0x61e6` -> `0x8f2a` -> `0x8768`, then the fake engine hook corrupted state and jumped to `0x3fe9c` (`PC=SENT`); `[0x102cf4]` stayed `0x55665566` (unverified). With the real engine the emulation spins in `0xc168` waiting for the hardware RSA ready bit. Hardware `brom_e0_test.py e0` uploaded the forged package (`pre-upload 0x0000`) and got final `0x700e`: `0x8f2a` rejected it, failure state was wiped, and post-`0xD4` was still `0x1d02` | Not a bypass [EMU][HW] |
| H. MMM selector 1 hash-only path | Use `0xE0` selector 1 (flags 0) to skip signature | `0x10750` rejects selectors 1/3 with `0x7014` at `0x63d4` before `0x5f42`/`0x82c6` (section 14) | Closed [STATIC][EMU] |
| I. Fuse/OTP slot magic | `[slot+0x2c] == 0x42444141` check in `0x65fc` | Slots live in fuse controller `0x11c10000` window; host writes denied pre-SLA | Closed [STATIC] |

## 7. Re-test of the `0xE0` path (this round) [EMU] [HW]

Harness: `research/scripts/bootrom/verification/e0_reverify.py`, real ROM
image, real boot context (`{0x106aac, 0x100, 0xfbd, 0x1005}` at `0x105c3c`),
fuse hash `efuse.production.img[0x1c:0x3c]`, `0x11c10060 = 0x0a` (SLA enable),
SLA-key hash forced to the SHA-256 descriptor (`0x81f0` patched to select
`0x15828` because the hardware-hash engine is not emulated), policy blob
`verification/legacy/fixtures/policy.bin` (stock key block + own key).

Three emulation cases were run:

1. **real ctx + faked hardware engine** (`0xc168` hook emulating the old
   `emu10.py`): `0x63d4` entered `0x61e6`, then `0x8f2a`/`0x8768`; the fake
   engine hook returned garbage, control left the ROM to `0x3fe9c` and hit the
   sentinel. `0x102cf4 = 0x55665566` (not verified) but `0x103080+0x14 =
   0x80000001`, and a direct `0x5b54` call returned 0 — purely because
   `0x61e6` had written the state before the verification and the failure
   cleanup never ran (this run returned to the sentinel with `r0 = 0x43`
   instead of reaching `0x659e`; the stale state block read
   `000a1000 300a0000 000a1000 380a1000 fc121000 01000080 ...`).
2. **real ctx + real engine**: execution blocks in `0xc168` polling the
   hardware crypto ready bit (`ldr r2,[r0,#0xe9c]; lsls r2,#0x1c; beq`), so
   the real RSA verdict cannot be produced in Unicorn without a hardware
   engine model.
3. **old wrong ctx seed (`ctx+4 = 0x109000`) + real engine**: same hardware
   wait; confirms the old harness's result depended on the fake engine, not on
   the real code path.

The old harness's `ctx+4` seed was wrong (`0x82c6` treats `ctx[4]` as a length;
real value `0x100`), and the fake engine wrote `0x10210a00/0x10210e9c/0x10210ba0`
directly instead of performing RSA. Both are corrected in
`verification/e0_reverify.py`.

**Hardware result (2026-12-27) [HW]:** the owner ran `brom_e0_test.py e0` with
the embedded 2608-byte forged subtype-7 package (sha256 `641862ce...30c57`).
The baseline `0xD4` probe returned `0x1d02` (SLA required). The `0xE0` upload
_returned pre-upload status `0x0000` — the wrapper accepted the package — then
the upload checksum matched (`0x1ee9`), and the final status was `0x700e`.
The post-attempt `0xD4` probe still returned `0x1d02`. `0x700e` is the
`0x63d4` failure at `0x64ec` after `0x8f2a` returned an error (`>= 0xff`):
parsing passed, the real cryptographic verifier rejected the forged package,
and the failure path cleared the policy state. No SLA bypass; the fresh-session
wrapper is not the barrier (`0x65ea()==1`). The one-shot byte `0x102e0f` is
consumed for that session (`05` has the full transcript). The E0/E8 parser and
pre-verification sub-parsers remain a confirmed pre-SLA attack surface.

## 8. Bypass requirements as understood before 2026-12-30

(Historical pre-yunluo status; item 3 below is superseded by the `0xB00`
trailing-token bypass in section 18. Closed leads in this section remain closed
unless contradicted there.)

1. **E3**: obtain a vendor hub/HSM signature for a fresh 16-byte challenge, or
   find a weakness in the E3 length/state machine - none found; the `0x1d0d`
   pre-checks and the 16-byte compare are the only surfaces.
2. **E2**: a fused OTP slot or a `sbc_pub_key_hash` collision/preimage - both
   are eFuse-enforced; BROM cannot write eFuses pre-SLA.
3. **E0/policy**: make `0x63d4` accept a package with `state+0x14` bit 0 set.
   The hardware run settled the old emulation question: the forged package is
   parsed and reaches the real verifier, which rejects it with `0x700e`.
   Because the fresh-session wrapper allows the upload, the parser and
   pre-verification sub-parsers are reachable pre-SLA. Selector 1/3 and the
   selector-2 ROM-key-slot branch are closed (section 14); the E0/E8
   sub-parsers and the E2/E5 parsers were fuzzed without finding a
   write/control-flow primitive (section 15). **Superseded:** the yunluo
   `0xB00` self-contained signed package in section 18 reaches `0x63d4=0` and
   `0x5b54()=0` via the trailing-token pointer; patching its token needs no
   key, while creating its self-signed skeleton required package-owner keys.
4. **Non-SLA routes**: the `0xDA` SRAM window (section 07) and preloader/DA
   layers (section 03) remain the only places where the chain is weaker than
   BROM; hardware test for persistence is `brom_da_test.py`.

For the old forged-package path, hardware answered the `0xC168` engine question
(`brom_e0_test.py e0` returned `0x700e` on silicon with SLA still enforced,
`0x1d02`). The owner-device test of the `0xB00` yunluo package completed on
2026-12-30 (section 18, `05` result 10); same-session `SEND_AUTH`/`SEND_DA`/
`JUMP_DA` on the owner's unit remains the next hardware check, while
`0xDA`/RGU persistence leads stay closed on silicon.

## 9. Artifacts for this section

- `research/outputs/verification/disassembly/` — all disassembly listings
  used for this section (`63d4`, `82c6`, `8768`, `8f2a`, `fdee`, `fd62`,
  `65fc`, `66e6`, `ff84`, `68f0`, `5b54`, `5f42`, `81ee`, etc.).
- `research/scripts/bootrom/verification/prior-run/` — earlier harnesses
  (`e0_forge_test.py`) and outputs (`policy.out`) from the first E0 attempt.
- `research/scripts/bootrom/verification/legacy/` — `emu*.py`, `trace11.py`,
  `build_policy.py` and fixtures (`policy*.bin`, `stock_block.bin`,
  `pss_data.bin`, `pss_sig.bin`).
- `research/scripts/bootrom/verification/e0_reverify.py` — corrected
  real-context re-test harness.
- `brom_e0_test.py` (repo root) — raw-BROM hardware test for `0xE0`/`0xE8`
  with the embedded forged policy and post-attempt `0xD4` SLA probe; `split`
  mode embeds the split type-1 package from section 10.
- `research/scripts/bootrom/verification/e0_sigchain_audit.py` — Unicorn harness
  for the subtype-7 chain (systematic key-family sweep, PSS/fuse/token cases,
  split-package proof; `--check-blob FILE`, `--write-split FILE`).
- `research/derived/e0_split_policy.bin` — committed 3932-byte split package
  (sha256 `4cfff20a629a09463415c5b20c17aab012c8acc53487431ec15df2d423d567fe`).

## 10. TLV duplicate type-1 split package - emulated bypass blocked by hardware upload cap [EMU][HW]

(This section documents the separate 3932-byte duplicate-type-1 split
construction, which remains blocked by the `0xB00` cap. The live-verified
`0xB00` trailing-token bypass is in section 18.)

**Root cause: parser disagreement between the TLV scanner `0x61e6` and the
verifier `0x8768` for selector-5 subtype-7 packages.**

- `0x12168` scans TLV entries starting at `P+4` (`P = total - tail_len`; `P`
  must be 4-aligned; `0x61e6` separately requires `blob[P]` ∈ {5, 7}). Each
  entry has a 16-byte header: magic `0xe291f358` at `+0`, zero at `+4`, `u16`
  size at `+8`, `type << 16` at `+0xc`. The scan records up to 4 entries,
  walking until the running offset is `>= root.total`; success needs at least
  one entry and does **not** require the offset to land on `total` exactly.
  A fifth magic node before `total` leaves the offset unchanged and loops
  forever (hang, not a bypass).
- In `0x61e6` (subtype 7), a loop over the recorded entries assigns
  `r6` = last type-1 entry, `r7` = last type-3 entry, `r5` = last type-4 entry
  (duplicates overwrite). It then calls `0x6176(r6, block4[0x30])` (nodeB size
  `0x52c` at `+8`, version via `0x60a8(r6+0x428, 1)`, then `0x5cb8(r6+0x10)`
  — the eFuse SHA-256 comparison of keyrec1) and `0x5fea(r7, r5)` (nodeA size
  `0x350`, nodeC size `0x144`).
- `0x8f2a` selector 5 requires subtype tail length ≥ `0x9c4`, copies the key
  descriptor from `0x8258(idx)` and the hash descriptor from `0x8204(hash_idx)`
  when `(root[0x34] >> 28) == 0xc`, then calls `0x8768`.
- `0x8768` **ignores the TLV table** and verifies at the fixed offsets
  `P+4` (nodeB), `P+0x530` (nodeA), `P+0x880` (nodeC) listed in section 5.

**Exploit package** (3932 bytes, `root.total = 0xf5c`, `P = 0x6c`,
`tail_len = 0xef0`, selector 5, `root[0x34] = 0xc2610000`, block4 `MMM\x02`,
size `0x34`, type 4, `SCTL`, `CERT`, `[+0x30]=1`). Four TLV entries tile
exactly (`sum sizes = 0xeec = tail_len - 4`):

1. attacker nodeB at `P+4 = 0x70` (size `0x52c`, type 1): attacker keyrec1 and
   keyrec2, version `(1, 0x1f)` at `+0x428`, attacker sig1 at `+0x42c`;
2. attacker nodeA at `P+0x530 = 0x59c` (size `0x350`, type 3): attacker keyrec3,
   main-hash pin at `+0x230`, attacker sig2 at `+0x250`;
3. attacker nodeC at `P+0x880 = 0x8ec` (size `0x144`, type 4): zero token,
   attacker sig3 at `+0x44`;
4. **trailing genuine nodeB clone at `P+0x9c4 = 0xa30`** (size `0x52c`,
   type 1): keyrec1 = genuine stock `auth_sv5.auth[0x1ac:0x3b8]`, stock
   keyrec2, version `(1, 0x1f)`.

Result: `0x61e6` picks the **last** type-1 entry (entry 4), so `0x5cb8`/`0x5bee`
hashes the genuine stock keyrec against the real eFuse hash; `0x8768` verifies
sig1/sig2/sig3 against the attacker keys at the fixed offsets. The attacker
holds the private keys for the fixed-offset keyrecs, so all three PSS
signatures and the main-hash pin verify, the token compare passes, the sentinel
is set, and `0x5b54()` (SLA required) flips to `0`.

**Emulation proof** (`e0_sigchain_audit.py`, genuine fuse hash
`d1d93cd45f2d24d97bf5373c3b5468e953265e94f78ae5e22a2d6550efc6c691`, no fuse
patch):

| Case | Package | `0x63d4` | `0x5b54` (SLA) | Sentinel | State `0x103080` |
|---|---|---|---|---|---|
| split package | 4 entries incl. trailing genuine nodeB | `0x00000000` | `0x0` | `0x66556655` | retained |
| control: no trailing nodeB | 3 entries, attacker nodeB | `0x706c` | `0x1` | 0 | wiped |

Trace for the split package: `5cb8 <- 61d8 (r0=101440)` = `BLOB+0xa40` =
entry 4's genuine keyrec at `+0x10`; `8658 <- 8bf2` verifies sig1 with the
attacker key; three `b2cc <- 872e` PSS passes; `63b2 <- 651c (r0=1012fc)` token
compare passes. The control fails in `5cb8` (`0x706c`, fuse hash mismatch) on
the attacker keyrec1, showing the two parsers disagree on which node is the
key anchor.

**Hardware result (2026-12-28) [HW]:** `python brom_e0_test.py split --wait 400`
returned `pre-upload status: 0x700f` on two fresh BROM sessions, with no upload
or checksum line and post-attempt `0xD4` still `0x1d02` (SLA enforced). The
wrapper `0xfd62` calls `0x5f9c(len)` before ack/upload: `0x5f9c` computes
`0x101500 - 0x100a00 = 0xB00` (2816) and returns `0x700f` when `len == 0` or
`len > 0xB00` (disassembly `0x5f9c`–`0x5fa8`; `0x5faa` loads `0x700f`). The
split package is `0xf5c` = 3932 bytes, so the device rejects it before `0x63d4`
ever sees it. The emulation bypass of this 3932-byte split construction is
therefore not reachable on hardware; this does not rule out other `<=0xB00`
packages (see section 18 for the live-verified `0xB00` trailing-token package).

**Why the package cannot be shrunk into the `0xB00` upload cap [STATIC]:**

- The fixed verifier offsets and node sizes force the minimum layout
  `P = 0x6c`, attacker nodeB at `P+4` (`0x52c`), nodeA at `P+0x530` (`0x350`),
  nodeC at `P+0x880` (`0x144`), and the trailing genuine nodeB clone at
  `P+0x9c4` (`0x52c`), ending at `0xf5c`. There are no spare bytes in nodes
  A/B/C for the genuine keyrec.
- The trailing clone's keyrec1 is `BLOB+0xa40..BLOB+0xc4c` (`0x20c` bytes).
  Only the first `0xc0` bytes fit before the upload cap at `0x101500`; the
  remaining `0x14c` bytes would have to come from SRAM that the device does not
  receive. That address range is the BootROM log ring buffer
  `0x101500..0x101900` (state at `0x102dbc`; append `0xeb78` clamps to `0x400`,
  clear `0xed7e`, and the formatters write only ASCII text), which cannot hold
  the binary keyrec.
- No second usable copy of the stock keyrec exists in pre-SLA SRAM: E2's
  buffer at `0x101900` holds the auth copy (`auth+0x1ac`) but is preceded by
  zero bytes with no magic TLV node header; E5's buffer at `0x102200` is wiped
  on failure or contains a vendor-signed blob on success. The preloader copy is
  not mapped.
- Consequently no hardware-viable package for **this duplicate-type-1 split
  parser disagreement** was found; the split package remains the 3932-byte
  emulation proof. This does not close the `0xB00` selector-5 surface: the
  section 18 trailing-token package fits `0xB00` and is live-verified.

**Emulation caveats:** the emulator substitutes software SHA-256 for the
hardware driver (`0x15944`), models the RSA engine in Python, and has
`0x1033e4 = 0` (token compare source). The earlier `e0` hardware run proved
the genuine stock keyrec passes the real hardware fuse-hash check on the
device (the legacy 2608-byte package reached `0x700e` only after `5cb8`). The
split package's fuse-hash/token-compare path was never reached on hardware
because the wrapper rejected it at `0x700f`; the owner's live `0x1033e4` value
can be read with `0xE7` before a `0xB00` package test (section 18).

## 11. Pre-SLA SRAM, receive-buffer, and log-buffer audit (2026-12-28) [STATIC]

**Purpose:** after hardware rejected the split package at the upload cap, the
pre-SLA command set was re-swept for any path that could place controlled bytes
over the sensitive SRAM (`0x102c6c..0x102c9c`, `0x102cf4`,
`0x102dd4..0x102e12`, `0x103080`) or supply the missing trailing keyrec.

**Receive/write sites and caps (`bl 0xf3ce` bulk receive):**

| Command | Handler / receive site | Destination | Cap | Result |
|---|---|---|---|---|
| `0xE0`/`0xE8` | `0xfd62` -> `0xfdb0` | `0x100a00` | `0x5f9c`: `0x101500 - 0x100a00 = 0xB00` | zero or `> 0xB00` returns `0x700f` before upload |
| `0xE2` | `0xfdee` -> `0xfe28` | `0x101900` | `0x66ce`: `0x102200 - 0x101900 = 0x900` | non-zero > `0x900` rejected; failure wipes with `0x44` |
| `0xE3` | `0xff84` -> `0x10064` | stack buffer | `0x80`/`0x100` checked | length forced for signature compare |
| `0xE5` | `0x100ae` -> `0x100e8` | `0x102200` | `0x6f7e`: `0x102640 - 0x102200 = 0x440` | failure wipes with `0x44`; success stores verified blob ptr/size at `0x102ce4`/`0x102ce8`, sets `[0x105bd0+8] |= 3` |
| `0xD7` | `0xfca0` -> `0xfce4` | host DA address after policy check | policy-checked | SLA-gated, not a pre-SLA SRAM write |
| `0xDA` | `0xf99a` (`0xf330` word reads) | `0x100004..0x100030` or `0x100030..0x100040` | 3-word burst | sets write-seen `[0x102e0e] = 1` on bit 0; bypasses `0xD4` policy but neither window reaches sensitive SRAM or `0x101500+` |

No pre-SLA receive buffer overlaps the sensitive SRAM ranges listed above. The
only writer of `[0x102c70]` is E2 success `0x66e6`; its three ROM readers are
the `0xD6` gate (`0xfa8e`, `0xfaf6`), `0xD7` (`0xfcf2`), and `0xE3` (`0xffb8`).
For the stock auth block `subhdr+0x28 = 0xc2626000` has bit 0 clear, so the
`0x10716` check returns early and the bit-1 checks in `0x5b54`/`0xD6` do not
open a bypass.

**Log buffer `0x101500..0x101900`:** `0x400`-byte ring buffer with its state at
`0x102dbc` (`append 0xeb78` copies at `[state+4]` and clamps to `0x400`;
`clear 0xed7e` zeroes the buffered bytes; formatters `0xebfa`/`0xebc8` and string
helpers `0xedba`/`0xeddc` emit ASCII text only). It is therefore not a place to
stage the binary stock keyrec needed by the trailing nodeB clone, and the E0
upload cap ends exactly at its start (`0x101500`).

**Closed paths from this audit:**

- E2 chunk5 bit gate (`0x10716`) and signed TLV region: selector-2 auth PSS
  covers `blob[0:main_len]` including TLV5, so `subhdr+0x28` cannot be changed
  without breaking the vendor signature; the only selector-2 MMM blob in the
  inputs is `auth_sv5.auth`.
- E0/E8, E2, E3, E5 and `0xDA` pre-SLA windows: none reaches sensitive SRAM
  or supplies a second stock keyrec.
- Log-buffer staging/footprint extension: ASCII-only and capped by `0xB00`.
- No hardware-viable BROM SLA bypass was found **for the 3932-byte split
  construction** in this pass (later section 18 supersedes the general
  conclusion with a live-verified `0xB00` package).

## 12. Keyrec free region, subtype-5/7 placement cap, and selector-2 closure (2026-12-28) [EMU][STATIC]

**Purpose:** after the split package hit the `0xB00` upload cap, enumerate every
remaining placement of the fused stock keyrec in a `<= 0xB00` package and close
the selector-2 (`block4` size `0x250`) MMM path.

**Keyrec parser free region [EMU].** In `e0_sigchain_audit.build_split_pkg`,
patching the keyrec free region to `0xaa` at `keyrec[0x10:0x30]`,
`keyrec[0x20:0x40]` and `keyrec[0x80:0xa0]` still passes the verification
chain (`r63d4=0x00000000`, `0x5b54=0x0`, sentinel `0x66556655`). Patching
`keyrec[0x100:0x120]` fails because it crosses the modulus at `+0x10c`
(`0x700e`). Thus only keyrec bytes `[+0x10, +0x10c)` are ignored by RSA
verification; the header `[+0x0, +0x10)` and modulus `[+0x10c, +0x20c)` are
not. This allows the node version field to sit in keyrec3 free bytes, but it
does not allow the stock keyrec to be split or relocated.

**Subtype-5/7 `<= 0xB00` placement audit [STATIC].**
`research/scripts/bootrom/verification/layout_audit_subtype57.py` scans every
entry offset `E` in `0x70..0x6d4` with the stock keyrec at `S=E+0x10` in both
subtype layouts (subtype 5 node A `0x348`, node C `0x13c`; subtype 7 node A
`0x350`, node C `0x144`) and checks the whole stock-keyrec window against the
fixed signature/hash/token/keyrec-header bytes and the version window at
`E+0x428`. Both subtypes produce exactly one geometric fit:

```
subtype 5: S=0x28c E=0x27c mods={'K2m': 256} version=['ver1'] v0=0x6a4
subtype 7: S=0x28c E=0x27c mods={'K2m': 256} version=['ver1'] v0=0x6a4
```

- `S=0x28c` is exactly fixed keyrec2 (`B+0x21c`), which verifies sig2 over
  node A (`{fp, 0x250}`). With the stock keyrec in that slot sig2 needs the
  vendor private key.
- `E=0x27c` is not on the TLV walk (`0x70 -> 0x59c -> 0x8e4` for subtype 5,
  `0x8ec` for subtype 7; tail `0xa20`/`0xa30`), and its 16-byte entry header
  would overlap keyrec1 modulus bytes `0x27c..0x28c`.
- The version window at `0x6a4` lies in the keyrec3 free region
  (`0x5bc..0x6b8`), so `01 00 00 00` is accepted; this applies only to the
  already-closed candidate.
- Every other placement collides with fixed signature, hash, token, or keyrec
  header bytes.
- `0x61e6` accepts only subtype 5 (`cmp #5` at `0x6202`) or subtype 7
  (`cmp #7` at `0x6206`), returning `0x6035` otherwise, so subtypes 2 and 6
  are unreachable through `0x63d4`.

No package of `<= 0xB00` bytes using the **stock-keyrec placement / duplicate
type-1 split** construction survives the verifier chain (section 18 later found
a different `0xB00` path via the trailing-token pointer).

**Selector-2 path closure [STATIC][EMU].** `0x10750` checks `SCTL` at
`[r1+8]` and `CERT` at `[r1+0xc]`: if the magic top byte is `2`, length must
be `0x34` and `root[0x1b]==5`; otherwise length must be `0x250` and
`root[0x1b]==2`. `research/scripts/bootrom/verification/selector2_path_audit.py`
builds a 904-byte selector-2 package (`root[0x1b]=2`, block4 `MMM\x01` size
`0x250`, token at `+0x30`, flags `+0x40=1`, stock keyrec at `block4+0x44`,
hash pin at `0x288`). The Unicorn trace shows:

- `0x8f26` initializes the wrapper `{0x100a00, 1, 0, 0}` at `0x63d4 sp+0xc`;
  `0x5f42` writes `0x100a7c` (`block4+0x44`, stock keyrec) into
  `wrapper+0xc`.
- `0x5cb8(0x100a7c)` passes the two fuse-hash compares (`0x5c72`, `0x5c98`).
- `0x8f2a` selector-2 branch (`0x9020`) copies `wrapper+0xc` into `desc[0]`;
  `0x82c6` enters the signature path (`desc+0x44 bit0` set at `0x9038`) with
  hardware hash index 0 and key index 2.
- PSS verification fails at the `0x8516` hash compare: `r63d4=0x700e`,
  `0x5b54=1`, sentinel `0x55665566`, policy wiped.

Selector-2 with a `0x250` block4 therefore pins the stock keyrec through
`wrapper+0xc` and requires a valid PSS signature under that vendor key.

**RSA-A helper note [EMU].** `0x9328` and `0x93f6` key init/exponent helpers
return 0 in the emulator, but PSS in the subtype verifiers fixes
`emBits=0x800` (`0x84e6`/`0x8658`, `lsls #6`) with a 0x100-byte signature and
modulus; no shortcut found.

**Closed paths from this pass:**

- Keyrec free-region bytes cannot host the stock keyrec header/modulus or
  bypass RSA verification.
- No `<= 0xB00` subtype-5/7 stock-keyrec placement avoids the stock-key sig2
  requirement (scope: split/keyrec-placement construction only; see section 18
  for the `0xB00` trailing-token package).
- Selector-2 requires a stock-key PSS signature.
- No hardware-viable BROM SLA bypass for this split construction; the later
  section 18 `0xB00` package is the reachable bypass. Nothing was flashed; the
  split package remains an emulation-only result.

## 13. Hardware confirmation of E0/E8 boundaries (2026-12-28)

`brom_all_test.py suite` ran 14 tests on the phone (`05` "Hardware result 5").
Relevant to this chain:

- `e0_forged`, `e0_sel2` and `e0_cap0b00` (exact 2816-byte package) upload and
  fail at `0x63d4` with `0x700e`; post-attempt `0xD4` stays `0x1d02`.
- `e0_cap0b01` (2817 bytes) and the 3932-byte split package are refused before
  upload with `0x700f`, proving the `0xB00` cap boundary on hardware.
- `e0_sub2`/`e0_sub6` patch the subtype byte at `P` from 7 to 2/6. `0x61e6`
  returns `0x6035` (subtype not in {5,7}), and `0x63d4` maps any `>=0xff` error
  from `0x61e6` to `sl=0x706c` at `0x64b4`; the phone reported `0x706c`, so
  `0x706c` is the generic `0x63d4` fallback for `0x5f42`/`0x61e6`/`0x5cb8`
  failures, not exclusively a fuse-hash mismatch. The subtype gate holds on
  silicon; no new path.
- `e8_forged` fails with `0x700e` and `[0x102dd8]=0x6038`: `0xa6cc` rejects the
  E8 chunk header when `[r4+4] != 0x100` (`dis_a590.txt`). Still no policy write.
- `e2_auth` (stock signature) is accepted, and post-attempt `0xD4` is still
  `0x1d02`: E2 verifies the session auth but does not set SLA-passed.

The pre-SLA `0xDA` SRAM window lead is now **closed on silicon**
(2026-12-28, `brom_all_test.py test da_persist --style full`): the full RGU
sequence (`0x10007008<-0x1971`, `0x10007000<-0x22000014`, `0x10007014<-0x1209`)
restarted the phone (link dropped, fresh `5ff5affa` handshake, `hwcode=0x1208`),
and window 1/0 read zero afterwards (`canary 0`, `mask 0`, `magic 0`). The
window is same-session only; it cannot pre-stage state for the next boot.

Remaining top lead (new 2026-12-28): E3 challenge-nonce sampling across fresh
sessions (`brom_all_test.py e3_nonce`; `04` L16). The challenge generator
`0x6888` seeds from `0x67f6` = hash(SRAM `0x103c00..0x106ca0`) ^ eFuse
`0x11c10140/44` ^ 3x `*(u32*)0x10008088` ^ 2x `0x1201a(0)` (block `0x1000a000`,
reads `0x1000a120`), then `0x125b0` LCG + four `0x2a0` draws + `0x5cf8`. The
captured 256-byte signature (valid under key block 2) replays if any fresh
challenge equals `0bd45579...`; `e3_nonce` checks both the captured value and a
persistent sample log (`e3_nonces.log`), and probes `D4` if it hits.

Sampled 2026-12-28 (`05` result 7, 6 fresh sessions): all six challenges were
distinct and none matched the capture (`acc0eaf2...`, `d78b73bd...`,
`753a0b62...`, `d47de64b...`, `7c9fba74...`, `fb3e7572...`). Zero-signature
control returned `0x7020` — RSA core `0x8e7e` accepted the length-valid input
and the 16-byte compare at `0x6980` failed (`0x701f` would be the RSA-core
failure); post-`D4` stayed `0x1d02` in all runs. Nonce replay is closed by
this evidence.

The `security_ao` persistence question is also **closed on silicon**
(2026-12-28, `05` result 9): D4 writes to `0x1001a084`/`0x1001a098` are
accepted and D1-readable in-session, but both read zero after the `--style
full` warm reset. Combined with the `0xDA` closure, no pre-SLA state write
survives into the next boot on this unit.

eFuse ground truth from `0xD1` (`05` result 8): `0x11c10060=0x4e` (SLA bit3=1;
bits 1/2/6 set; alt-hash bit7=0, bit13/14/15/17=0), `0x11c10120=0x1000`
(bit2=0), `0x11c10130=0x8440` (bits 6/10/15; bit4/14=0 -> `0x80be=1` so
`0x120c0=1` and `0xe1d4` always skips patching; `0x7fce` bit10=1),
`0x11c10810=1` (version floor 1), `0x11c10140=0xb2f48271`,
`0x11c10144=0x3e69d77b`, and `sbc_pub_key_hash` `0x11c10090..0xaf` =
`d1d93cd4...efc6c691` = SHA-256(`auth_sv5.auth[0x1ac:0x3b8]`). `0x801a=0`, so
`0x5cb8` uses `0x5c2e` (fuse hash) and `0x6fe8` is unreachable on this unit.

Remaining BROM surface: the pre-SLA E0/E8 sub-parser fuzz
(`0x12168`/`0x61e6`/`0x5c2e`/`0x6fe8`) and the static audit of `0xb2cc` /
`0x8658`.

Sub-parser fuzz done 2026-12-28 (`04` L15,
`research/scripts/bootrom/verification/e0_subparser_fuzz.py`, 527 cases): the
only anomalies are the four `entry*-size=0` infinite loops at `0x121c0` (known
hang/DoS); no writes outside the expected state/SRAM fields, no crash, no new
accepted package on the genuine fuse hash. The baseline split package stays
the only emulated bypass, unchanged.

E2/DAA emulation note (2026-12-28): the selector-2 path picks hash descriptor
`0x8204(idx)` from `root[0x34]` bits 16-19; stock auth has idx 0 → with
`0x80ca` (bit13 of `0x11c10060` | bit4 of `0x11c10130`) and `0x80ec` (bit15 of
`0x11c10060`) clear, it returns the hardware descriptor `0x15944` that Unicorn
cannot run (E2 on stock auth fails `0x7015` in the emulator). With
`f60=0x800a` (bit15 set → `0x80ec=1`) `0x8204(0)` returns the software SHA-256
descriptor `0x15828`, and `0x66e6` on stock auth returns 0 with
`[0x102c70]=0x101938` and sentinel `0x66556655` (Python check: the auth tail is
a PSS-SHA256 signature under keyblock1 over the whole main `auth[0:0x7d0]`;
`auth[0x60]=1` fails `0x10716` with `0x8108` before PSS).
Full DA1-upload surface audit (all commands, receive/jump sinks, gate writers,
vendor MMM containers in firmware, log-buffer bounds, `0xDB`/`0xFA`
fuse-disabled backdoors) is `04` L17: no pre-SLA path to DA1 or to the SLA gate.

## 14. ROM-key-slot RSA closure and selector-gate checks (2026-12-29) [EMU][STATIC]

**Verdict:** the E0 selector-2 ROM-key-slot path (`04` L18) is a textbook
RSA-2048 verification under the universal MediaTek ROM key A0. No bignum flaw,
weak key, padding shortcut, or parser-confusion route remains; lead closed.

- **Exact math (real ARM bignum `0xa1f4`/`0x9f20`/`0x9644` in Unicorn,
  `sel2_romkey_audit.py`):** slot `0x14b80` modulus `N` = 128 16-bit
  little-endian limbs stored MSB-first from `slot+0x10c`; exponent `0x10001`;
  `y = pow(from_msb(tail), 0x10001, N)`; output copied to `0x106aac` is
  `to_msb_bytes(y)[2:0x100]` (0xfe bytes, top 2 bytes skipped). The emulated
  0xfe output matched the standard formula for three independent tails.
- **Gate:** `0x82c6` compares only `0x106aac[0:0x20]` with
  `SHA-256(blob[0:0x288])` (root+block4 main; the hash captured at `0x850c`
  equals `sha256(main)`), then `0x63d4` post-check `0x5f20` compares the 16-byte
  block4+0x30 token with the E1 constant. No PKCS#1 v1.5/PSS padding check,
  but passing needs either a 65537-th root mod N for a 256-bit-constrained
  prefix or a SHA-256 preimage (generic meet-in-the-middle ~2^128); infeasible.
- **Keys:** all six real ROM slots (A0-A3 at `0x14b80..`, B0-B1 at `0x153b0..`)
  are 2048-bit; pairwise GCD, trial division to 1e6, and Miller-Rabin are
  clean; no private key in mtkclient `sla_keys.py` (162 ints) or web grep.
- **Root[0x34] bit25 variant:** only with top nibble `0xc`; routes `0x82c6` to
  the standard PSS verifier `0xb2cc` using descriptor/hash from
  `0x8258(idx)`/`0x8204(idx)` (emulation: `root34=0xc2000000` trace
  `...>9328>93f6>93ec>84be>b2cc`, final `0x700e`; `0xc0000000` stays at
  `0x850c`). No weaker check.
- **Selector gate:** `0x10750` accepts only (MMM\x01, size `0x250`, root
  selector 2) or (MMM\x02, size `0x34`, root selector 5). Selectors 1/3 return
  `0x7014` at `0x63d4` before `0x5f42`/`0x8f2a` (emulation); this closes the
  selector-1 hash-only branch (previous `09` table H).
- **Table-B `0x5bd8` path:** `0x6d22` is reached from `0x6cfe` when fuse bit18
  (`0x804e` = bit18 of `0x11c10060` = 0 on this unit) is clear; it would pick
  ROM slot B0 (`0x153b0`). The caller chain is the boot init wrapper
  `0x11a9e` (`<- 0xe89c`, runs before the protocol loop at `0x101e8`;
  `0x117bc <- 0x11ac2`), not a host BROM command; even if reached, `0x8f2a`
  selector 2 uses the same plain RSA gate under the public key B0.
- **E5 `0x7186`/`0x706a` path:** E5 handler `0x100ae` calls `0x7186` on the
  `0x102200` buffer (cap `0x440`); `0x710c` parses root version 10, selector 2,
  TLV3 and TLV11. `0x706a` selects the key pointer: `0x800e()` is bit2 of
  `0x11c10120` = 0 on this unit, so only the `0x5c2e(sha256(tlv3+8))`
  fuse-hash pin branch is taken (requires TLV11+0x2c bit0 clear); the
  `0x5bc2` ROM-slot branch at `0x70ae` needs `0x800e()==1` and is
  fuse-disabled. `0x8f2a` then runs under the same fused stock key (wrapper
  mode 3), so no new bypass.
- **`0x61bc` branch:** selector-5 `0x6176` checks keyrec1 against ROM slot A0
  via `0x5bc2`/`0x6020` when `block4[0x30]` bit7 is set (fuse bit17 `0x8044`=0;
  emulation trace `61e6>6176>61b0>61bc>5bc2>6020>8768>8658`, final `0x700e`).
  This removes the eFuse hash pin and the 0x52c trailing-node clone that
  forced the 3932-byte layout: the 2608-byte 3-entry package fits `0xB00`.
  Correction (section 18): the earlier statement that this branch forces sig1
  under ROM A0 was wrong. In the yunluo `0xB00` package the last type-1 entry
  at `0x1b4` (keyrec `0x1c4`) satisfies `0x6020`/ROM A0, while fixed `0x8768`
  verifies sig1 under the separate fixed keyrec at `0x80`; only the trailing
  32-byte token at `0xa40` must equal live `[0x1033e4]`. That package is
  live-verified on same-class hardware. The top-nibble-`0xc` key idx 0/1 format
  conflict notes remain only for that descriptor variant.
- **Artifacts:** `research/scripts/bootrom/verification/sel2_romkey_audit.py`,
  `e0_61bc_block30_audit.py`, `yunluo_tokenpkg_audit.py`; outputs
  `research/outputs/verification/sel2_romkey_audit_2026-12-29.out`,
  `e0_61bc_block30_audit_2026-12-29.out`,
  `yunluo_tokenpkg_audit_2026-12-30.out`.

## 15. E2/E5 parser memory-safety audit (2026-12-29) [EMU][STATIC]

**Verdict:** no write or control-flow corruption primitive in the pre-SLA E2
and E5 parsers. The 2026-12-29 deterministic audit (`e2_e5_parser_audit.py`)
ran 397 E2 cases and 425 E5 cases through the real ROM with the faithful
context (`e0_reverify.new_uc(real_ctx=True, f60=0x800a, fuse_hash=<genuine>,
force_sha=True)`, Python modexp hooks for `0xd804`/`0xd626`, `engine_ok` at
`0xc168`): zero writes outside the baseline state/session fields, zero
unexpected accepts, zero incomplete runs, and `0x5b54()` returned 1 in every
case. Baseline regressions are exact: E2 stock auth returns `0` with the 10
known session/flag writes; E5 K1 package returns `0x705b` with the 11 known
E5/global writes.

- **Watch coverage (narrow ranged write hooks only):** `0x100000..0x103fff`
  (E2/E5 receive buffers, session struct, `0x103080` SLA policy block, E1/E3
  tokens, low BROM flags), `0x104258..0x10425f` (0x63d4 magic pair),
  `0x105bd0..0x105c4b` (E5 globals + crypto ctx `0x105c3c`),
  `0x106bc4..0x106cff` (slot descriptors), ROM `0x0..0x3ffff`, eFuse
  `0x11c10000..0x11c10fff`. RSA/PSS/SHA scratch
  `0x104000..0x105bcf`/`0x105c4c..0x106bc3` is not watched: E2's real PSS
  verify writes there in baseline (1022 writes), and a write hook on Unicorn
  2.1.4's SHA workspace `0x105c74..0x105cc2` perturbs the result (E5 baseline
  `0x705b` -> `0x705a`, E2 `0x0` -> `0x7009`).
- **E2 read-only edges:** crafted `main_len=0xa00` makes TLV walker `0x10566`
  do a 4-byte read at `0x102200` (first byte past the `0x900` buffer); status
  `0x8001`, no write. Root/TLV/subheader/key-block/signature field mutations,
  truncations and random flips all reject cleanly.
- **E5 read-only edges:** (a) chain ending at the `0x440` buffer boundary with
  missing TLV3/TLV11 gives a 4-byte walker read at `0x102640` (status `0x7057`)
  - the earlier length-0 edge returns `0x705b`; (b) SHA-256 core `0xb5c4`
  hashes `total - tail` bytes starting at `0x102200` with declared `total`
  not tied to received length. `total=0x1000` reads through adjacent SRAM to
  `0x1030c0` and still rejects `0x705b`; `total=0x100000`/`0x80000000`
  (and the equivalent header flip at root offset `0x22`) fault at unmapped
  `0x110000` (`pc=0xb5c4`). The SHA result only feeds the key-pinned E5
  verifier, so this is DoS/read-only, not a bypass.
- **Artifacts:** `research/scripts/bootrom/verification/e2_e5_parser_audit.py`,
  output `research/outputs/verification/e2_e5_parser_audit_2026-12-29.out`.

## 16. Token/SoC-ID buffers, selector-5 token skip, and crypto-driver wrappers (2026-12-29) [STATIC][EMU]

**Verdict:** the E1/E7 token buffers themselves are read-only exports, and the
`[0x106bac]==3` skip removes only a post-check after all PSS/chain verification
(engine status byte is not host-writable in the audited ROM). **Correction
(section 18):** the selector-5 post-compare `0x63b2` is not limited to a fixed
nodeC token; it reads the token pointer at `[ctx+0x10]`, which `0x61e6` sets to
the last type-4 node's `+0x10`. That pointer/compare behavior is the basis of
the live-verified yunluo `0xB00` bypass in section 18.

- **E1/E7 handlers:** `0xfecc` (cmd `0xE1`) sends `0x10` bytes from `0x1033d4`;
  `0xfeee` (cmd `0xE7`) sends `0x20` bytes from `0x1033e4`. Both are pure
  responses with no host-write path.
- **`0x1033e4` (32-byte SoC ID):** populated once at boot by `0xdb3e` (single
  caller `0xe824`). `0xdb3e` zeroes `0x106bac`, checks `0x80ec()` = fuse
  `0x11c10060` bit15. On the owner's unit bit15=0, so it runs `0xc778`, fuse/
  register checks (`0xc7b6`), `0xc924`, `0xca48`, then
  `0xcc04(0x10210000, 0x1033e4)`. `0xc61a`/`0xc4f4`/`0xc664` route through
  `0xc416` (`0x82` request, `0x20` output) and the engine; capture value
  `c62ed214006ae7df1317146206ae12a5bb3e2f641a8f3fb407610b5264a62dd9` is real
  and identical across boots. If bit15 were set, `0xdb3e` would only memset
  `0x1033e4` and copy the 16-byte `0x1033d4`; that path is inactive here.
- **`0x1033d4` (16-byte E1 token):** value
  `628f2cf3048180fa2816fbd8002701ae`, identical across boot/capture/hardware.
  Exact derivation remains unresolved; candidate engine wrappers are `0x5cf8`
  and `0x9310` with ROM material `0x14a5c..0x14acb`, RAM handles
  `0x105c3c`/`0x105c4c`, and fuse flags (`0x11c10130` bits 5/2). It is only
  exported by E1 and compared post-verification by selector-2 `0x5f20`; no
  verifier reads it as a key.
- **`0x106bac` engine state:** `0x18`-byte struct, `[0]` written only by
  `0xc7b6`/`0xcdc2` inside `0xdb3e`, from low byte of MMIO
  `[0x10210000+0xad4]`. ROM-wide scan: loads of `0xad4` at
  `0xc7ce`/`0xc816`/`0xc826`/`0xca80`/`0xccc8`, no stores. `0xc7b6`
  validation: status 1 checks engine reg `0xa` bit9; status 3 accepts nibble
  `0xc` or `3`; status 5 requires nibble `3` and bits8/9 clear; other values
  (e.g. 7) return success without extra check. No evidence owner's unit status is
  3 or that a host can force it.
- **Selector-5 token skip:** `0xdb38()` returns `*(u32*)0x106bac`; single caller
  `0x650e` in `0x63d4`. If value `==3`, `0x63d4` skips the 32-byte compare
  `0x63b2` between the package token pointer (`[ctx+0x10]`, set by `0x61e6` to
  the last type-4 node's `+0x10`) and `[0x1033e4]` (`0x7071` on mismatch). Even
  with the skip, all prior PSS signatures (`0x8768`/`0x8658`), key pins, and
  hash checks must pass; skip cannot create a signature. The compare itself is
  avoidable when the token is supplied at the uncovered trailing type-4 node
  (section 18).
- **Crypto wrapper semantics:** `0x8cd4` is a generic staged callback driver
  over a descriptor (checks `+0x14`/`+0x1c`/`+0x20`, optional `+0x24`/`+0x28`,
  flag byte `+0x2c`; returns fail-closed `>=0xff`). Wrappers `0x8e36`, `0x8e1e`,
  `0x8e2a`, `0x8e7e` build/copy descriptors and invoke it. `0x9310`/`0x9314` ->
  `0x9260` build a verify descriptor from table `0x15960` (copies `0x14` bytes)
  and call `0x8e1e`/`0x8e2a`; `0x9310` callers `0x5d66`, `0x760e`, `0x7680`;
  `0x5cf8` callers `0x5db4`, `0x68de`. None is an independent bignum verifier.
- **Artifacts:** ROM disassembly `research/outputs/mt6789_dis.txt`; E2/E5
  parser audit output; hardware logs under `research/outputs/hardware/`.

## 17. Production-preloader CERT2 ASN.1 type confusion (2026-12-29) [STATIC][EMU][HW]

**Verdict:** the production-preloader certificate verifier (`0x23d9de` for
cert1, `0x23e48a` for cert2) verifies a different copy of cert2 than the
post-verification policy parser reads. A `WRAP` cert2 (as built by
`research/inputs/ex.py`) wraps the signed original cert2 inside a top-level
ASN.1 `BIT STRING` (tag `0x03`) and appends a second cert2 copy with forged
image/header hashes. RSA-PSS verification hashes the copy inside the wrapper
and passes with the stock signature; the post-verify parser (`0x23de9a`) skips
the wrapper and extracts hashes from the appended copy. Full flow with real
RSA/PSS hooks returns `0` for both stock and WRAP images; on the device the
forged cert chains are accepted with `img_auth_required=1`, and the patched
combo loads and boots.

**Scope:** this is a **preloader-stage `lk_a` combo integrity bypass** for the
records carried in the lk combo (`lk`, `bl2_ext`, `aee`, and `lk_main_dtb` if
its cert2 is wrapped too). It gives unsigned `lk` and patched `bl2_ext`/`aee`
loads. It does **not** bypass BROM SLA (BROM SLA is addressed separately by the
yunluo `0xB00` package in section 18), does **not** expose production-preloader
USBDL (compiled out), and does **not** establish unsigned ATF/`tee_a` writes
(separate partition/verifier; see below).

### 17.1 Combo layout and exact hash domains [FILE][STATIC]

Stock `research/inputs/lk.img`: 2,789,616 B, SHA-256
`f60f36ede8ae837b2325f34bd2bc8d4f5d4e0fd190c302a5528ae047d96dcdb3`.
Each record has a 0x200-byte MMM header; the two cert records that follow it
(`cert1` size `0x6c5`, `cert2` size `0x3c9`) carry its cert pair. Cert2 DER
starts at `record_cert2_offset + 0x200`; the DER size is the u32 at
`cert2_offset + 4`.

| Combo record | Record offset | Record size (header+body) | cert1 / cert2 offsets | Stock body SHA-256 (matches cert2 `.2.1`) |
|---|---:|---:|---|---|
| `lk` | `0x0` | `0x200 + 0xb25b8` | `0xb27c0` / `0xb3090` | `501263e15f4e06895228f2f9357ff254bd8fa4a8daf43bcf7a27d31174f60cce` |
| `bl2_ext` | `0xb3660` | `0x200 + 0xf5478` | `0x1a8ce0` / `0x1a95b0` | `f433b865f65bc9cd105375459ed08bd38ac571096607b8e98b1594643c1b5ccb` |
| `aee` | `0x1a9b80` | `0x200 + 0xcd7a8` | `0x277530` / `0x277e00` | `b1e47739e92e7a09fc8db3cac41f8afe7e83352b928f168f81462d27990a9615` |
| `lk_main_dtb` | `0x2783d0` | `0x200 + 0x2fc73` | `0x2a8250` / `0x2a8b20` | `c3efa1a08e3b203e...` (`d68ed3d5...` header hash; unchanged) |

Body hash domain is `[record+0x200 : next cert1 offset]` (includes alignment
to the next record). Header hash domain is the first `0x200` bytes of the
partition (`sha256(lk.img[0:0x200]) =
7847f39b4ca135dd2dff6c841503cff3ae188d86bc063b8303d0696c7bdc1117`).

Stock cert2 DER layout (length `0x3c9`, DER-relative offsets):

- `0x0`: root `SEQUENCE` (`0x3c5` content), containing certificate TBS
  `SEQUENCE` at `0x4` (length `0x274`) and outer signature fields.
- Image hash: OID `...02.01` at `0x1e7`, `BIT STRING` at `0x1f0`
  (`03 21 00`), hash bytes at `0x1f3` (`501263e1...` for the stock `lk`
  record).
- Header hash: OID `...02.04` at `0x21f`, `BIT STRING` at `0x228`
  (`03 21 00`), hash bytes at `0x22b` (`7847f39b...`).
- Remaining custom fields `...02.02`, `...02.03`, `...02.06`, `...02.07`,
  `...02.09` are read by `0x23de9a` modes `0xc/6/9/...` into policy2.

### 17.2 `WRAP` exploit construction [FILE][STATIC][EMU]

For a modified record body, `ex.py` builds a cert2 whose DER is:

```
03 82 03 ca 00  <stock cert2 full DER 0x3c9 bytes at DER 0x5>
30 82 03 c5 ... <second cert2 copy at DER 0x3ce; hashes replaced>
```

- Top-level wrapper is `BIT STRING` len `0x3ca` = one unused-bits byte `00`
  plus the complete original cert2 certificate sequence (`0x3c9` bytes). Its
  nested original certificate remains byte-identical to stock, including the
  stock image/header hashes and stock RSA signature.
- The second copy at DER `0x3ce` is a normal cert2 whose `.2.1` image hash at
  DER `0x5c1` is replaced with the modified record body SHA-256, and whose
  `.2.4` header hash at DER `0x5f9` is the unchanged header hash. Total DER
  length `0x797`; the cert2 subheader `+4` size is updated to `0x797`.
- Signing hash input: stock cert2 uses DER offset `0x4` length `0x278`
  (certificate child TLV, SHA-256 `6a5905aa1e07b2f32ceabc37cc4bd468f649e9f370262c40ffa6dde9a344d6fc`);
  WRAP shifts that same byte sequence inside the tag-3 wrapper to DER
  offset `0x9` length `0x278` (memory `0x40000209`), producing the identical
  digest and passing PSS with the stock signature/key.
- Device-tested artifact `research/inputs/lk-patched.img`: 2,792,544 B,
  SHA-256
  `75da029470270a143129229fe156ce382bab08eeb398a3cbdcb7d90f41eb07a8`.
  It modifies `lk` (body hash `599acc13...`), `bl2_ext` (body hash
  `777b1e7c...`) and `aee` (body hash `41fbaca5...`) and wraps the three
  corresponding cert2 records (at `0xb3090`, `0x1a9980`, `0x2785a0`, each
  `0x797`). `lk_main_dtb` is unchanged, so its trailing cert2 at `0x2a9690`
  remains the stock `0x3c9` cert. Header hash stays `7847f39b...`.

### 17.3 Emulation proof with real crypto steps [EMU]

Scripts: `research/scripts/preloader/emu.py`,
`trace_d9de.py`, `trace_e48a_real.py`, `trace_wrap_parser.py`; outputs in
`research/outputs/preloader/`. The emulator maps the production preloader at
base `0x200f10`, maps/stubs MMIO `0x10210000`/`0x11c10000`, stubs hardware-only
helper `0x23ebee` to return 0 (matching stock device acceptance), and
implements `0x23fb22` SHA-256, `0x23fb40` little-endian RSA-2048 modexp
(`e=65537`), and `0x23fb60` PSS-SHA256/MGF1/SHA-256/salt-32 check in Python.
Call convention confirmed: cert1 `0x23d9de(header, 0x200+DER_len, policy1)`;
cert2 `0x23e48a(header, 0x200+DER_len, policy1, policy2)`; `r1` is total
0x200 header + DER length, not an end pointer.

- **Cert1 `0x23d9de` (stock, unchanged WRAP):** returns `0`; policy1 `0x2f955c`
  gets key lengths `0x100`/`0x3`, modulus starts `d1ad50ec0469fbcf...`,
  selector state `[0x2f8334]=0x0`, `[0x25d69c]=0x1`; `0x23e116` PSS check
  returns ok.
- **Cert2 `0x23e48a`, stock:** returns `0`; `fb22` hashes `0x40000204`
  length `0x278` (`6a5905aa...`), `fb60` PSS `True`; policy2 `0x2f99c0`:
  `+0x3c` header hash `7847f39b...`, `+8` image hash `501263e1...`,
  `+0x70..+0x7f` fields all `1`.
- **Cert2 `0x23e48a`, WRAP:** returns `0`; `fb22` hashes `0x40000209`
  length `0x278` (`6a5905aa...`), `fb60` PSS `True`; policy2 `+0x3c` is
  still `7847f39b...`, while `+8` is the forged patched body hash
  `599acc13636123e55fe23e775d241208ee1a3dbae051bb3f49a1be51685cac60`.

### 17.4 Which copy the parser reads [EMU][STATIC]

`0x23de9a` reloads `[0x2f86b4]=[0x2f8428]` and
`[0x2f86b8]=[0x2f842c]` at entry (top-level cert2 DER base and length) on
every post-verify mode call. `0x23e93e` walks the stream:

- On stock, the first child parse starts at `0x40000200` and processes the
  normal cert2 sequence.
- On WRAP, the first walk starts at `0x40000200`, skips the entire tag-3
  `BIT STRING` wrapper, and resumes at `0x400005ce` (DER `0x3ce`, the appended
  second copy).
- In mode `0xa`, `0x23ea22` copies from `0x400007f6` (DER `0x5f6`, the
  `.2.4` `BIT STRING` TLV; hash bytes at `0x5f9`) into policy2 `+0x3c`.
- In mode `0x5`, `0x23ea22` copies from `0x400007be` (DER `0x5be`, the `.2.1`
  `BIT STRING` TLV; hash bytes at `0x5c1`) into policy2 `+8`.
- Modes `6`/`9` populate the remaining policy2 fields from the same second
  copy.

Thus verification reads the original nested copy (stock hashes/signature),
while authorization policy reads the appended copy (forged image hash). This
is an ASN.1 type-confusion / parser disagreement, not a key-recovery or PSS
break.

### 17.5 Device evidence and post-verification scope [HW]

`research/inputs/log2.log` captures repeated boots with the patched combo:

- `307914`-`307929`: partition `lk_a`, image `bl2_ext`, `img_auth_required = 1`,
  `[SEC] cert verify, part = lk_a, img = bl2_ext...ok`, `load ... [SUCCESS]`,
  `[PART] img vfy...[SEC] img auth ok`.
- `61401`-`61416` / `306848`-`306863`: partition `lk_a`, image `aee`,
  `img_auth_required = 1`, cert verify ok, load to `0x50700000` success.
- `307945`-`307973`: `gz`/`unmap2` cert verify/load ok; final boot continues
  through LK and kernel/Trusty stages.
- The earlier claim that an unlocked-seccfg preloader skips `bl2_ext` verify
  is contradicted by these logs: verification runs with `img_auth_required=1`
  and succeeds because the forged cert is accepted.
- After the loader starts, LK prints `img_auth_required = 0` for its own
  loads (`lk_main_dtb` at `308785`, `dtbo` at `308790`, `scp`/`spmfw`/`dpm`
  at `308923`+), so arbitrary unsigned post-LK partitions can be loaded by the
  patched BL33.

Scope boundaries and remaining surfaces:

- **BROM SLA / USBDL:** this exploit does not touch BROM SLA or USBDL (BROM
  SLA bypass is the separate yunluo `0xB00` package in section 18).
  Production preloader still has no USBDL strings/descriptors, and patched LK
  cannot add preloader code; factory-preloader paths remain excluded by owner
  decision.
- **ATF/`tee_a`:** log `308581`-`308597` shows a separate `atf` image in
  `tee_a` (196,992 B, loaded to BL31-reserved `0xffff000048200000`) passing
  `atf cert chain vfy pass`. It is not a record in the `lk_a` combo and its
  verifier was not emulated here; unsigned ATF/`tee_a` writes are **not**
  claimed from this exploit.
- **Remaining work:** whether the later loader `cert chain vfy pass` verifier
  shares the same ASN.1 CERT2 parser flaw; LK fastboot/storage write gates
  after arbitrary BL33; hardware glitching/fault injection. The CERT2 exploit
  itself is device-verified and does not itself close the BROM SLA question;
  the separate `yunluo-unbrick` `0xB00` package in section 18 addresses BROM
  SLA.

Artifacts: `research/scripts/preloader/` (`emu.py`, `trace_d9de.py`,
`trace_e48a_real.py`, `trace_wrap_parser.py`), `research/outputs/preloader/`
(`trace_e48a_real.txt`, `trace_wrap_parser.txt`, `trace_d9de.txt`), and
`research/inputs/` (`ex.py`, `lk.img`, `lk-patched.img`, `log2.log`).

## 18. Yunluo `0xB00` trailing-token BROM SLA bypass (2026-12-29/30) [EMU][WEB][HW]

**Verdict:** the earlier "no hardware-viable BROM SLA bypass" and "selector-5 /
`0xB00` cannot pass" conclusions are **superseded**. Public
`https://github.com/meowchik69/yunluo-unbrick` (commit `f61bb9f`) reports a live
BROM SLA bypass on a Redmi Pad `yunluo` (MT6789/MT8781, `hwcode=0x1208`, stock
`OS1.0.9.0.ULYMIXM_14.0`); local emulation reproduces the mechanism. The 3932-byte
duplicate-type-1 split package result in section 10 remains valid separately
(it still exceeds `0xB00` and is rejected `0x700f`).

**Package layout** (`research/inputs/yunluo-unbrick/`):

- `tokpkg_sub7_final.bin`: 2816 B (`0xB00`), SHA-256
  `37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec`;
  version fields `u16(1,0x1f)` at `0x5dc`; primary when
  `EFUSE 0x11c10810 == 1`.
- `tokpkg_sub7_ver2.bin`: 2816 B, SHA-256
  `a7ac155ed70b9ffcca30b67463460b01e62cd608b685273dd3e3f1d05fbee19b`;
  version fields `u16(2,0xdf)`; fallback when `EFUSE 0x11c10810 == 0xffffffff`.
- Both: root total/file length `0xB00`, tail length `0xa94` -> `P = 0x6c`;
  subtype `7` at `0x6c`; `block4[0x30]` at file offset `0x68` = `0x81` (bit7
  set); TLV walk `0x70(type1,size0x144) -> 0x1b4(type1,size0x52c) ->
  0x6e0(type3,size0x350) -> 0xa30(type4,size0x144)`; trailing 32-byte token at
  `0xa40` (`00112233...eeff` twice in `final`; all-zero placeholder in `ver2`).

**Package provenance correction (2026-12-31) [FILE][STATIC]:** earlier
"genuine stock-signed" wording in this repository was an overclaim. The binary
contains a cryptographically valid PSS chain, but the chain is self-contained:
sig1 verifies under keyrec `K1` at `0x80`, sig2 under `K2` at `0x28c`, sig3
under `K3` at `0x5ac`, all carried in the same package. `K1`/`K2`/`K3` do not
match any local vendor artifact (BootROM, `auth_sv5.auth`, or other inputs);
the only vendor key present is the public ROM slot A0 key embedded in the
overlapping fake keyrec at `0x1c4` for the `0x6020` comparison. The layout
embeds TLV headers inside the RSA moduli: `K1` modulus (`0x18c..0x28c`)
contains the `0x1b4` TLV header at mod+`0x28` and the fake keyrec header
bytes at mod+`0x38`..`+0x48` (`0x1c4`); `K3` modulus (`0x6b8..0x7b8`)
contains the `0x6e0` TLV header at mod+`0x28`; `K2` modulus (`0x398..0x498`)
starts with the limb-swapped ROM A0 modulus tail (0x38 bytes), while the
remaining limb-swapped ROM A0 modulus bytes fill the overlapping fake
keyrec's modulus prefix in `K2`'s free header area (`0x2d0..0x398`). Those
fixed substrings are only modulus bits. **Constructive feasibility proof
(2026-12-31) [EMU]:** `research/scripts/bootrom/verification/yunluo_tokenpkg_regen_proof.py`
generates three fresh constrained RSA-2048
keys from the public template and signs the fixed nodes with them. For each
fixed byte window, choose the free high bytes and target interval
`[N0, N0 + 2^L)` where `L` is the number of free low bits (`1472` for `K1`,
`1600` for `K2`/`K3`). Pick a 1024-bit prime `p` near `sqrt(N0)`; a valid
prime `q` lies in `ceil(N0/p) .. floor((N0+2^L-1)/p)`, an interval about
`2^(L-1024)` wide (`2^448` or `2^576`), so scanning odd candidates finds one
in hundreds of trials. `N=p*q` automatically keeps the fixed bytes; then
`d=65537^-1 mod lcm(p-1,q-1)`. The generated package sha256
`9d7e007e...13c0a6f` has fresh keyrec hashes, passes all PSS/hash-pin/
ROM-slot/overlap checks, and in Unicorn gives matching-token bypass
`r63d4=0`, `r5b54=0`, policy `0x80000081`, sentinel `0x66556655`; mismatched
token still returns `0x7011`. Output:
`research/outputs/verification/yunluo_tokenpkg_regen_proof_2026-12-31.out`.
This proves creation feasibility with no vendor private key. Both `final` and
`ver2` use the same `K1`/`K2`/`K3`; their signed node content differs only in
the version pair (with matching renewed signatures), plus the unsigned token
placeholder. The yunluo repo ships only the signed assets; it has no builder,
constrained-keygen, private-key, or provenance statement. Whether the original
author used this method or had vendor/leaked keys remains unknown; signed bytes
alone cannot distinguish the two. **No vendor private signing key or leaked
vendor source is required for this construction.** "No private keys needed"
applies to runtime token patching, not to creating the signed skeleton.

**Target minting and selector-5 BootROM coverage (2026-12-31) [STATIC][EMU]:**
`research/scripts/bootrom/verification/yunluo_target_mint.py` implements the
target-specific mint. Input is either an offline 32-byte `0xE7` SOC_ID
(`--soc-id-hex` / `--soc-id-file`) or a read-only live pull (`--live`: only
`0xFD` GET_HW_CODE, `0xD8` target_config, `0xD1` eFuse reads, and `0xE7`
SOC_ID; no `0xE0`/`0xE2`/`0xE3`/`0xD4`/`0xD7`/`0xD5` and no writes). It
checks the target BootROM's static selector-5 subtype-7 signatures, extracts
slot A0 from the target key table, writes the limb-swapped ROM modulus into the
overlapping fake keyrec (`0x2d0..0x398` fill plus K2 modulus prefix
`0x398..0x3d0`), generates fresh constrained K1/K2/K3 keys and PSS signatures,
patches the unsigned token at `0xa40`, and validates with the audit checks.
Only the known MT6789 image (`sha256 fa847757...27b687`) runs the MT6789
Unicorn match/mismatch proof; other static candidates require
`--allow-static-only-target` and get offline crypto/ROM-slot checks only.
Self-test output
`research/outputs/verification/yunluo_target_mint_selftest_2026-12-31.out`
(synthetic SOC_ID `001122...eeff`, label `mint-selftest-v1`) gives package
sha256 `61048fe8ad21df866c5f9cc1853ae6e671573022cce7e23b74f2f9245f5922b6`,
xor16 `0xaa40`, all 14 boolean checks true, match `r63d4=0`/`r5b54=0`/
`policy094=0x80000081`, mismatch `0x7011`/`r5b54=1`/policy wiped. A separate
alternate-slot test with a modified slot byte and MT6855 static candidate also
passed offline slot/PSS checks (no emulator proof).

Static matrix
`research/scripts/bootrom/verification/selector5_bootrom_matrix.py` (output
`research/outputs/verification/selector5_bootrom_matrix_2026-12-31.out`) scans
27 unique local BootROM dumps. Counts: `MMM` magic 27/27; selector-5 subtype-5
parser 14/27; selector-5 subtype-7 parser 6/27; subtype-7 verifier dispatch
6/27; block4 bit7 ROM-keyrec branch 13/27; `0x707b` fuse gate 7/27; both
sentinels `0x66556655`/`0x55665566` 3/27. The six subtype-7 candidates are
MT6789, MT6853, MT6855, MT6877, MT6893, MT6895; only MT6789, MT6855, MT6895
carry both sentinels. Older MT65xx/MT81xx and several MT67xx/MT68xx dumps lack
the selector-5 parser entirely; MT6768 has the subtype-5 parser, bit7 branch,
and `0x707b` gate but no subtype-7 parser/verifier; MT8186 has only the
subtype-5 parser among scanned markers. These are address-independent byte
motifs, not proof of live exploitability: absence rules out the exact yunluo
layout, while presence still needs target-specific slot/eFuse/version checks.
Only MT6789 currently has emulator and live hardware confirmation.

**Exact mechanism [EMU][STATIC]:**

1. `0x61e6` scans the TLV entries, keeps the last entry of each type: last
   type-1 at `0x1b4`, last type-3 at `0x6e0`, last type-4 at `0xa30`; for the
   last type-4 it stores context pointer `[ctx+0x10] = BLOB+0xa40` (from node
   offset `+0x10`; write sites `0x6340`/`0x6272`).
2. `0x6176(r6, block4[0x30]=0x81)`: size `0x52c`, version via `0x60a8`; bit7
   set selects `0x61bc`. `0x61bc` calls `0x5bc2()` to get ROM slot A0
   (`0x14b80`), then `0x6020(r0=0x100bc4=BLOB+0x1c4, r1=0x14b80, r2=0x1f)`:
   compares the overlapping last type-1 node's keyrec at `0x1c4` (header type
   `4` = `2*slot_type`, length `0x100` = `2*slot_len`, exponent `00 01 00 01`,
   modulus limb-swapped relative to raw ROM A0) to slot A0. No `0x5cb8`
   fuse-hash pin is called on this branch.
3. `0x8768` verifies fixed nodes independent of the TLV table: nodeB
   `0x70..0x59c` with sig1 `0x49c..0x59c` under fixed keyrec at `0x80`; nodeA
   `0x59c..0x8ec` with sig2 `0x7ec..0x8ec` under keyrec at `0x28c`; nodeC
   `0x8ec..0xa30` with sig3 `0x930..0xa30` under keyrec at `0x5ac`. Main hash
   pin at `0x7cc..0x7ec` equals `SHA-256(package[:0x6c])`; fixed nodeC token at
   `0x8fc..0x91c` is all zero. All three PSS-SHA256 signatures verify under
   these fixed keyrecs (**sig1 is under keyrec at `0x80`, not ROM A0**; prior
   section 14 claim corrected).
4. `0x63d4` post-check calls `0x63b2` with `[ctx+0x10] = BLOB+0xa40`, so the
   32-byte trailing token is compared with live `[0x1033e4]` (the 32-byte
   engine SoC ID exported by `0xE7`). The fixed zero token at `0x8fc` is never
   the compared value for this package layout.
5. On token match: `r63d4 = 0`, `0x5b54() = 0`, sentinel `0x102cf4 = 0x66556655`,
   policy `0x103094 = 0x80000081` (bit0 set), state retained. On mismatch:
   `r63d4 = 0x7011`, `0x5b54() = 1`, policy wiped to zero.
6. Emulator trace with owner eFuse values (`0xf60=0x4e`, `0x11c10120=0x1000`,
   `0x11c10130=0x8440`, `0x11c10810=1`):
   `61e6 -> 6176 -> 61b0 -> 61bc -> 5bc2 -> 6020 -> 8768 -> 8658 x3 -> 63b2`
   with `6020(r0=0x100bc4,r1=0x14b80,r2=0x1f)` and
   `63b2(r0=0x101440=BLOB+0xa40)`; no `5cb8` call.

**Live evidence [WEB]:** on Redmi Pad `yunluo`, patch token `0xa40` with live
`0xE7` SOC_ID, send one `0xE0` package of length `0xB00`: upload/final status
`0000`; `0xD8` target config `0xe7 -> 0xe5` (SLA bit cleared); same session
`auth_sv5.auth` status 0, `SEND_DA(DA1@0x200000,len=0x610c0,siglen=0x100)`
final 0, `JUMP_DA` status 0. The `0xE0` one-shot is consumed per BROM session;
replug before retry.

**Owner-device confirmation [HW] (2026-12-30):** `brom_yunluo_test.py run
--execute --wait 120` on the owner's MT6789/`hwcode=0x1208` unit (`handshake
5ff5affa`): eFuses `0x11c10060=0x4e`, `0x11c10120=0x1000`, `0x11c10130=0x8440`,
`0x11c10810=1`; `tokpkg_sub7_final.bin` (sha256 `37e19378...4f6ec`) patched at
`0xa40` with live `0xE7` SOC_ID (sha256 `9181c24f...45d3`, patched blob sha256
`d56ccae4...f2d8c7`, xor16 `0xab7d`); `0xE0` pre-upload `0000`, checksum
`0xab7d` (expected `0xab7d`), final status `0000`; `target_config` `0xe7 -> 0xe5`
(SLA bit1 cleared), D8 status `0000`. Log:
`research/outputs/hardware/brom_yunluo_owner_test_2026-12-30.log` (sha256
`79440e6e...a90a1`); `05` result 10. Same-session `SEND_AUTH`/`SEND_DA`/
`JUMP_DA` on this unit was then confirmed 2026-12-30 via patched penumbra:
SLA bypass, `SEND_AUTH(auth_sv5)`, DA1/DA2, Carbonara policy/SBC patch, DA
extensions, and 73-partition UFS GPT (`05` result 11).

**Local audit:** `research/scripts/bootrom/verification/yunluo_tokenpkg_audit.py`
verifies both packages' hashes, headers/TLV layout, PSS sig1/sig2/sig3, main
hash pin, ROM-slot keyrec format/limb swap, fixed nodeC zero token, and runs
the Unicorn chain for matching/mismatching token (output
`research/outputs/verification/yunluo_tokenpkg_audit_2026-12-30.out`). It
asserts match trace `6020`/`63b2` pointers and absence of `5cb8`, and mismatch
`0x7011` with policy wipe.

**Reuse limits / caveats:** local `auth_sv5.auth` SHA-256
`f75f4387b279e27271cbf9c838837dd73620c75870bcf76bb56c1fc51f1f6c34` matches
yunluo's expected artifact; local `DA_BR.bin` SHA-256
`9fbe2e9a...e8ef3f3` differs from yunluo-required `DA_BR.bin`
`98e5851bce5271c1fab4be5ab40bc04e98d00dd2aa311eb78ef2d4a70e159a89`, so do not
reuse yunluo's DA1/DA2 HeapBait chain without the exact stock `DA_BR.bin`. The
BROM bypass itself is independent of the DA. Owner's device has matching eFuse
values (`0x11c10060=0x4e`, `0x11c10120=0x1000`, `0x11c10130=0x8440`,
`0x11c10810=1`), so `tokpkg_sub7_final.bin` is the primary candidate; the
owner-device test confirmed the bypass on 2026-12-30 (`05` result 10). Read
live `0xE7` SOC_ID and patch `0xa40` immediately before one `0xE0` attempt on
each fresh session. Same-session `SEND_AUTH`/`SEND_DA`/`JUMP_DA` on this unit
was confirmed 2026-12-30 via patched penumbra (`05` result 11).

**Owner-device harness:** repo-root `brom_yunluo_test.py` implements this
guarded flow (`info` offline audit; `read-e7` reads hwcode/D8/eFuses/SOC_ID
without consuming `0xE0`; `run --execute` patches `0xa40` with live SOC_ID,
checks eFuse preconditions, sends one `0xB00` `0xE0`, and verifies status/D8
SLA clear). Optional post-bypass flags: `--auth FILE` sends `SEND_AUTH`;
`--da FILE --jump-da` sends the local `DA_BR.bin` DA1 via `SEND_DA` and jumps
it. No option flashes or writes eFuse. Use a fresh BROM session per attempt.

## 19. Stock SPFT6 `cert-file` bypass route (2026-12-30) [STATIC][SRC]

**Question:** can unmodified SP Flash Tool v6 perform only the SLA bypass and
then take over for USB flashing, without patching SPFT?

**Answer:** yes. Stock SPFT6's existing Certification File path already sends
`0xE0` and, because the accepted yunluo package clears `D8` bit 1, then sends
`0xE2` and skips `0xE3`; no SPFT modification is required.

**Evidence:**

- v6.2228 source (`Conn/Connection.cpp`, `Conn/ConnectionArgs.cpp`,
  `ConsoleMode/CommandLineArguments.cpp`, `ConsoleMode/GeneralSetting.cpp`,
  `UI/Src/MainWindow.cpp`, `UI/Src/DLCertWidget.cpp`) shows `-e`/`--cert_file`,
  config XML `<cert-file>`, and GUI Security Mode all set the same cert-file
  string. CLI validation only checks file existence. `Connection::connect()`
  always calls `conn_brom()` first, then `conn_da()` only when
  `conn_stage > BROM_STAGE`.
- v6.2404 `flash.dll`: `flashtool_connect_device` (`0x10041160`) loads the cert
  file raw and calls BootROM vtable slot `+0x38` (`0x10009360`) at
  `0x10041856`. `0x10009360` reads `D8` via `0x10007210`; if bit 2 is set and
  cert ptr/len non-empty, sends `0xE0` via `0x10007450`; re-reads `D8`; sends
  `0xE2` via `0x100077b0` when `config & 6` and auth non-empty; re-reads `D8`;
  calls `0xE3` `0x10008840` only when config bit 1 is set.
- `0x10007450` framing matches the yunluo token upload: `0xE0` + echo,
  4-byte big-endian length + echo, 2-byte pre-status `<0x1000`, raw cert bytes,
  2-byte checksum + 2-byte final status `<0x1000`; checksum is not compared.
- Owner fresh-session run showed `D8 0xe7 -> 0xe5` after `0xE0` (`05` result
  10), so bit 1 is cleared while bit 2 stays set; stock SPFT6 therefore sends
  E0, sends E2, and does not call E3. `SLA_Challenge.dll` is bypassed.

**Hand-off constraint:** a separate script cannot pre-bypass the BROM session
and hand it to stock SPFT6, because stock SPFT6 always starts with its own
`conn_brom()` handshake. The correct workflow is offline cert preparation for a
fresh session.

**Prepared artifacts (offline, no hardware run):**

- `spft6_prep_cert.py`: validates the `0xB00` selector-5 subtype-7 package
  layout/hash pin, patches token `0xA40`, checks LE-16 E0 checksum, and emits a
  schema-validated read-only SPFT6 console config.
- `research/inputs/yunluo-unbrick/tokpkg_sub7_final_owner.cert`: 2816 B, sha256
  `d56ccae421ccacce80801939970950d76fff615ff7c829e83aa8b7efe0f2d8c7`, xor16
  `0xab7d`, from owner SoC ID `c62ed214...62dd9` (sha256 `9181c24f...45d3`).
- `research/outputs/hardware/spft6_read_misc_owner.xml`: validated against
  v6.2404 `console_mode.xsd`; `conn_stage="2nd DA"`, patched cert-file,
  `auth_sv5.auth`, repair-kit `download_agent/flash.xml`, one `READ-PARTITION
  misc` command writing `spft6_read_misc_owner.bin`.

**Owner test (fresh BROM session, read-only):**

```powershell
SPFlashToolV6.exe -i C:\Users\Stark\Documents\brom_research\research\outputs\hardware\spft6_read_misc_owner.xml
```

GUI equivalent: `Ctrl+Alt+S` Security Mode, pick the patched cert file and
`auth_sv5.auth`, load the repair-kit flash XML, then ReadBack (not Download).
Expected: `D8 0xe7 -> 0xe5`, E0 status `0000`/checksum `0xab7d`, E2 auth, no
E3, DA2 connected, `misc` readback completes. **Not yet hardware-run.** Stock
DA1/DA2 security-policy behavior after BROM bypass and real flash writes are
still unverified; start read-only and use a same-content read/write/readback
test before flashing anything.
