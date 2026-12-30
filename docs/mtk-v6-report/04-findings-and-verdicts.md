# 04 — Flaw leads, experiments and verdicts

Every lead pursued against the MT6789 BootROM and the capture flow is listed
here with what was done and the outcome. Method tags are the same as in
`README.md` (CAPTURE / FILE / STATIC / EMU / HW / WEB).

## Verdict summary

- **BROM SLA bypass: live-verified on same SoC class (2026-12-29) and on the owner's device (2026-12-30), superseding earlier closures.**
  The public `meowchik69/yunluo-unbrick` repo (commit `f61bb9f`) live-tested a
  `0xB00` selector-5 subtype-7 crafted self-contained signed package on a Redmi Pad
  `yunluo` (MT6789/MT8781, `hwcode=0x1208`, stock `OS1.0.9.0.ULYMIXM_14.0`):
  patching only the uncovered trailing 32-byte token at `0xa40` with the live
  `0xE7` SOC_ID gave `0xE0` upload/final status `0000`, `0xD8` `0xe7 -> 0xe5`,
  and then `auth_sv5.auth`/`SEND_DA`/`JUMP_DA` success in the same session.
  On 2026-12-30 the owner's MT6789/`hwcode=0x1208` unit reproduced the bypass
  with `tokpkg_sub7_final.bin`: `0xE0` pre-upload/final status `0000` with
  matching checksum `0xab7d`, `0xD8` `0xe7 -> 0xe5` (log
  `research/outputs/hardware/brom_yunluo_owner_test_2026-12-30.log`; `05`
  result 10). Same-session `SEND_AUTH`/`SEND_DA`/`JUMP_DA` was then confirmed
  on the owner's unit 2026-12-30 via patched penumbra (`05` result 11).
  Package provenance caveat: sig1/sig2/sig3 verify under embedded keyrecs
  `K1`/`K2`/`K3` (`0x80`/`0x28c`/`0x5ac`), not vendor-pinned keys; TLV headers
  are embedded in constrained RSA moduli and only the public ROM A0 key matches
  vendor ROM, so the skeleton can be minted with package-owner keys. The
  yunluo repo omits its builder/private keys and does not document provenance;
  feasibility of fresh constrained keys is demonstrated by
  `yunluo_tokenpkg_regen_proof.py` (fresh K1/K2/K3 + PSS pass all checks and
  the emulator bypass; output
  `research/outputs/verification/yunluo_tokenpkg_regen_proof_2026-12-31.out`).
  Runtime token patching needs no key. See `09` section 18.
  `block4[0x30]=0x81` selects `0x61bc`; `0x6020` compares the overlapping last
  type-1 keyrec at `0x1c4` to ROM slot A0, while fixed verifier `0x8768` checks
  PSS sig1/sig2/sig3 under fixed keyrecs `0x80`/`0x28c`/`0x5ac` (sig1 is not
  under ROM A0). Scanner `0x61e6` records last type-4 node at `0xa30` and sets
  `[ctx+0x10]=BLOB+0xa40`; `0x63d4`/`0x63b2` compares that trailing token with
  `[0x1033e4]` (fixed nodeC token at `0x8fc` is zero). Local audit:
  `yunluo_tokenpkg_audit.py` (match -> `r63d4=0`, `5b54=0`, policy
  `0x103094=0x80000081`, sentinel `0x66556655`; mismatch -> `0x7011`,
  `5b54=1`, policy wiped). See L21, `05` result 10, and `09` section 18.
- **Separate 3932-byte split package remains emulation-only/blocked by cap:**
  a selector-5 subtype-7 package with duplicate type-1 TLV entries exploits a
  parser disagreement between `0x61e6` (last type-1 entry checked against fuse
  hash) and `0x8768` (fixed-offset keyrecs used for PSS). With the genuine
  fuse hash it returns `0x63d4=0`, sets the sentinel, and `0x5b54()` returns 0
  in emulation. That package is 3932 bytes (`0xf5c`); the `0xE0` wrapper caps
  uploads at `0xB00` (2816) and the 2026-12-28 hardware run returned `0x700f`
  twice with SLA still enforced (`0xD4` -> `0x1d02`). The `<=0xB00` placement
  audit remains valid for that split construction only. See L14 and `09`
  sections 10-12.
- **One real logic flaw exists in the BROM**: the `0xD6` gate skips SLA when no
  write was attempted in the session (`0xfa60`, checks at `0xfa74` / `0xfabe`).
  Confirmed in emulation and on the physical device. It is not a BROM bypass
  because the jump target is the already-verified preloader.
- **The chain breaks below the BootROM, not at it**: preloader download mode has
  no host authentication (it only authenticates the DA image); the DA2 in both
  captures has `DA.SLA=DISABLED` and does not require image signatures. A
  factory-style preloader (`0e8d:2000` exact factory descriptors) is present in
  the captures, but the production preloader has USBDL/descriptors compiled
  out; how the phone entered that mode (or which preloader image was actually
  in flash) remains unresolved.
- **The SLA signature is structurally weak**: it certifies only a 16-byte
  challenge, with no device/operation binding, so its freshness equals the
  device's RNG freshness.
- **Preloader CERT2 ASN.1 type confusion (device-confirmed, 2026-12-29):**
  `0x23d9de`/`0x23e48a` verify a wrapped original cert2 while `0x23de9a`
  extracts policy hashes from an appended copy; a forged WRAP cert2 accepts
  modified `lk`/`bl2_ext`/`aee` lk-combo records under the stock signature
  (`img_auth_required=1`). This is below the BROM and does not bypass SLA,
  expose production-preloader USBDL, or cover ATF/`tee_a`; see L20 and `09`
  section 17.

## Leads tested

### L1. `0xD6` SLA gate requires a prior write — REAL FLAW, NOT A BYPASS

- **Where:** ROM `0xfa60` (handler), checks at `0xfa74` and `0xfabe`.
- **Logic:** `reject 0x1d0d if 0x5b54()!=0 && byte[0x102ddc]==0 &&
  byte[0x102e0e]!=0`. Literal pool confirmed: `0xfa78 -> 0x102ddc`,
  `0xfa7e -> 0x102e0e`. `0x102e0e` is set only by `0xD2/0xD3/0xD4` (`0xf7de`)
  or a `0xDA` write (`0xf9d4`).
- **Sibling commands are correct:** `0xD7` (`0xfca0`) and `0xD5`/`0xDE`
  (`0xfb9a`) check `[0x102ddc]` directly.
- **Emulation [EMU]:** no-write fresh session -> jumps (`0xE2EE(0x201000, 1)`);
  one denied `0xD4` write -> `0x1d0d`; post-SLA + write -> jumps; no slot ->
  `0x1007`.
- **Hardware [HW]:** on the owner's phone — fresh session `0xD6` -> `0x0000,
  0x0000`, device left BROM into preloader; `0xD4` to `0x100a00` (denied
  `0x1d02`, still sets write-seen) then `0xD6` -> `0x0000, 0x1d0d`. See `05`.
- **Why not a bypass:** the jump goes through `0x11ca0 -> 0x11b94`, which
  requires a slot already at state 4 (< 0xff status). Scan+verify (`0x11a9e` at
  `0xe89c`) runs before the protocol loop, so at command time every slot is
  either verified or failed. The target is always the verified preloader; no
  attacker-chosen address is reachable. The earlier stale-stack concern (jump
  to uninitialised `[sp+4]`) is not reachable.
- **Historical:** same three-test shape exists in MT6855 (`0xfb9a`), MT6895
  (`0xe258`) and MT6768 (`0xc65c`) — old basecode, not a V6 regression.

### L2. SLA "override" word `0x103094` — CANNOT PERSIST UNSIGNED

- `0x5b54()` (SLA required) returns `0` if `[0x103094]` (`state+0x14`) bit 0
  is set (only when `state+0xc != 0`), or if `[[0x102c70]+0x28] & 1` is set.
- The word is copied from host MMM data (`chunk4+0x40`, or the `0x61e6` mode-2
  offsets) **before** the signature is verified.
- Every failure path `memset`s `0x103080..0x1030af`, wiping it.
- Re-test in `09`: the earlier "E0 policy package reaches SLA-not-required"
  emulation result was a harness artifact (wrong `ctx+4` seed and a faked
  hardware RSA engine at `0xc168`); with the real context the handler fails.
  A fresh BROM session is **not** refused by the `0xE0`/`0xE8` wrapper: `0x65ea()`
  returns 1 and the upload proceeds (hardware-confirmed; see `05`). The gate
  returns `0x1d0d` only when `0x80a8()!=0` and `0x65ea()==0`.
- **Emulation [EMU]:** eFuse bit3 -> `0x5b54` returns 1; seeded override ->
  returns 0; seeded override + bad header -> return `0x7012`, both words 0.
- **Verdict:** not exploitable: the override cannot survive an unsigned or
  failed parse. A valid signed MMM would already be authorized.

### L3. `0xE2`/`0xE3` bounds and ordering — CLEAN

- `0xE3` requires the E2-verified subheader pointer `[0x102c70]` (stock word
  `+0x28 = 0xc2626000` forces length `0x100`), length `0x80` or `0x100`,
  buffer `0x100` - no overflow. Only the 16-byte challenge is compared (no
  PKCS#1 v1.5 padding check), but the RSA verify core still needs a valid
  signature under the vendor modulus (`09`).
- `[0x102ddc]` is set only after `0x8e7e` (RSA verify) succeeds.
- `0xD5`/`0xDE`/`0xDF`/`0xD7` all check `[0x102ddc]`.
- **2026-12-29 E2 parser audit (`e2_e5_parser_audit.py`, 397 cases):** no
  write outside the baseline session fields, no unexpected accept, `0x5b54()`
  stayed 1 in every case. Only finding: crafted `main_len=0xa00` gives a
  4-byte OOB read at `0x102200` from the TLV walker `0x10566` (status
  `0x8001`). Read-only, no state corruption.

### L4. MMM verify path (`0xE0`/`0xE8`) - PARSER/VERIFIER DISAGREEMENT; split package blocked by cap (L14), but `0xB00` trailing-token bypass live-verified (L21)

Earlier verdict was "parser bugs = DoS at most"; the 2026-12-27 chain audit
superseded that with a verification bypass in emulation via duplicate type-1
TLV entries (L14, `09` section 10). The 2026-12-28 hardware run showed the
3932-byte split package is rejected pre-upload with `0x700f` because the
wrapper caps uploads at `0xB00` bytes. That cap result still holds for the split
package, but the later yunluo `0xB00` crafted self-contained signed package bypasses the
chain without private keys by abusing the trailing-token pointer (L21, `09`
section 18). The notes below are still accurate for the legacy single-node
forged package.

- `0x63d4` itself has no SLA check, and the wire wrapper `0xfd62` also lets a
  fresh session through: `0x65ea()==1` allows the upload, so the parser and
  verifier are reachable pre-SLA (hardware-confirmed, `05`). The wrapper
  returns `0x1d0d` only when `0x80a8()!=0` and `0x65ea()==0` (`09`).
- Trusted declared lengths; a crafted header is accepted by `0x10632` (no
  selector whitelist). Correction: the earlier claim that `0x105ac` returns a
  chunk pointer at `0x101500` was an address-confusion error (`0x101500` is
  the log ring buffer and the E0 upload limit, not a TLV output); the TLV
  walker is bounded by `root.main_len`, so there is no 2 GB hash from
  `0x101500` (see `09` section 11).
- `0x8f2a` is the MMM verification dispatcher; selector 0/4/>=6 return errors
  (`0x8008`/`0x6018`); selectors 1/2/3 run `0x82c6` and selector 5 runs
  `0x8768`, all requiring a PSS/RSA signature with a key from `0x5f42` (hash
  pinned or fused OTP slot); pass requires `verify()==0` and marker
  `0x102cf4 == 0x66556655`.
- Side finding: `0x1004(4, 0, total_size, buf)` at `0x64e2` is called before
  the verify result is checked, so a failed unauthenticated parse still writes
  an entry into the table at `0x102c10` (no further effect found).
- Shared behaviour: older MT6853 dump has the same E0/E8 failure path wiping
  `0x100a00` with `0x44`.

### L5. `0xE5` TLV text parser - NO WRITE PRIMITIVE

- Handler `0x100ae` -> parser `0x7186` -> TLV scanner `0x10534`.
- Receive buffer `0x102200..0x102640` (0x440); per-element value length cap
  `0x400`.
- **2026-12-29 deterministic audit (`e2_e5_parser_audit.py`, 425 cases):** no
  write outside the baseline E5 global/session fields, no unexpected accept,
  `0x5b54()` stayed 1. Two read-only edge patterns:
  1. 4-byte OOB **read** at `0x102640` by the TLV walker `0x10566` when a
     crafted chain ends exactly at the buffer boundary with a mutated TLV id
     (status `0x7057`); the known length-0 edge returns `0x705b`.
  2. The SHA-256 core `0xb5c4` hashes `total - tail` bytes from `0x102200`
     without tying declared `total` to the `0x440` receive cap. `total=0x1000`
     reads adjacent SRAM through `0x1030c0` (status `0x705b`); `total=0x100000`
     / `0x80000000` fault at unmapped `0x110000` (`pc=0xb5c4`).
  Both are read-only: the hash feeds the key-pinned E5 verifier and the walker
  only rejects. No write or control-flow corruption primitive.

### L6. Info leaks via `0xE1`/`0xE6`/`0xE7`/`0xE5` — NO SECURITY EFFECT

- `0xE1`/`0xE7`/`0xE6` return session tokens (`0x1033d4`/`0x1033e4`, RC_INIT),
  which are the identifiers already disclosed before SLA in the capture.
- `0xE5` compares host values against those tokens (fuse-gated). No root key
  disclosure, no policy change.

### L7. Memory policy edge cases — HOLD

- `0xe044` rejects zero-length / wrap-around spans.
- `0xf6d6` refuses writes inside DA regions.
- `0x109d8` table is exclusion-only.
- Pre-SLA host writes are accepted only in RGU `0x10007000` and `security_ao`
  `0x1001a080..0x1001a10f` (byte-masked); everything else returns `0x1d02`
  (emulated: `0x100a00`, `0x11c10000`, `0x200000`, `0x1001a110` all denied;
  `0x1001a080`/`0x1001a098`/`0x1001a0f0` allowed).

### L8. `security_ao` window (`0x1001a080..0x1001a10f`) — READ-WRITABLE PRE-SLA, NO ESCALATION [EMU][HW]

- Hardware confirmation (2026-12-28, `brom_all_test.py info`): `0xD4` write32
  to `0x1001a080`, `0x1001a098` and `0x1001a0f0` returned `0x0001` (accepted)
  pre-SLA, while `0x1001a07c`, `0x100a00`, `0x102ddc` and `0x102e0e` returned
  `0x1d02` (`0x102e0e` `0x1d01`). Value read-back was not performed.
- `0x1001a080` LD magic: only delays or hangs boot (`0xdcd4(0xffff0000)` ->
  `blx 0x14410` self-loop). Needs RAM `0x102d24..0x102d4c` to match five
  constants; that range is in the `0x19f` deny list and is zeroed by the
  `0xde1a` blob; no pre-SLA host write reaches it.
- `0x1001a098` L3CF: fuse override for a cache/memory-map setting (`0x120f6`,
  `0xe1d4`); exposes no new range in restricted mode.
- `0x1001a08c`/`0x1001a090` reboot reason (`BRST`, `STOP`, RS counter, `0xe500`)
  -> DoS only.
- `0x1001a0f0` pool size etc. — no security effect.
- Four ROM readers of the window affect only delay, timeout and pool size.

### L9. `0xFA` / LD block — HANG ONLY, NOT REACHABLE

- Present only in MT6789/MT6855.
- Needs RAM `0x102d24..0x102d4c` equal to five constants; then hangs
  (`0xdcd4(0xffff0000)` -> `blx 0x14410`). Denied range, not host-writable
  pre-SLA.

### L10. Dispatcher sweep — NO UNGATED COMMAND

- `0xD5`/`0xDE`, `0xD7`, `0xE3` all check SLA. `0xD6` checks the write-seen
  byte (L1). `0xDA` register access is not available/used.
- Jump table for `0xD6..0xDD` at `0x10374`.

### L11. Cross-generation comparison (13 BROM dumps) — NO WEAKER SIBLING

- MT6789 vs MT6855: 63 % identical bytes; same SRAM flag addresses, same
  anti-tamper constants (`c5ac53b7...`), same dispatcher.
- `0x19f` memory-policy table shared across MT6739..MT6895.
- `0xF65E`/`0xF622` values on the device (eFuse bits 1/10 of `0x11c10130` and
  the `0x102c70` object) remain unread by hardware (open item).

### L12. What the captures themselves show about the layers below

- BROM: DAA (auth blob `f75f4387...`) + SLA challenge of 16 bytes, raw e=65537
  PKCS#1 v1.5 signature over only the challenge. No hash, no device binding —
  replay resistance equals RNG quality.
- DA2: `DA.SLA=DISABLED`; `CMD:SECURITY-SET-ALLINONE-SIGNATURE` advertised but
  never sent; `logo-verified.bin` / `logo.sig` NOT-EXISTS and the write proceeds.
- Preloader capture: starts in `0e8d:2000` factory-style preloader download mode
  (exact factory 18+70-byte descriptors); runs handshake, FD/FC/E7/D8, D7/D5
  DA1 upload and XML BOOT-TO to DA2; no E2 DAA/E3 SLA on the wire; `pi_img_a`
  written without any `.sig` (checks `pi_img.sig`/`pi_img-verified.img` return
  NOT-EXISTS).
- Public V6 DA1 research (jenshinaebal-creator MT6789/MT8781V write-up) shows
  the DA1 XML parser is a heap-overflow surface that can feed a fake DA2 hash
  into the verifier; no such pattern is in either capture.

### L13. Preloader layer

- Production build (on the phone): USBDL removed; no USB/CDC descriptor block;
  `0xD6` jump lands in it; normal boot proceeds to OS. MMM load base `0x200f10`,
  entry VA `0x201000`/`0x201020`.
- Factory build: USBDL strings present (`usbdl_verify_da`, `usbdl_send_da`,
  `usbdl_jump_da`, `usbdl_flush`, `usbdl_vfy_da:disabled`), config `0x11`
  (ATTR_SUSBDL_ENABLE), descriptor blob at VA `0x25fe00..0x25fe8f`. Runtime
  descriptor init `0x23e218`/`0x23e4bc`/`0x23e510` produces exactly the captured
  18+70-byte descriptors. `usbdl_verify_da` exists; owner reports enforcement is
  absent in the engineering build. Untested on hardware whether the locked
  device accepts a factory preloader or unsigned DA in that mode.
- Provenance: `FLASHpre` and the `flash` tail both enumerate `0e8d:2000` with
  those exact factory descriptors; `flash` wrote only `logo_a`, so the captured
  tail stage is not explained by the production preloader binary. Open.

### L14. Selector-5 subtype-7 TLV duplicate type-1 split - EMULATION BYPASS, THIS SPLIT PACKAGE STILL BLOCKED BY UPLOAD CAP; superseded by L21 `0xB00` token package [EMU][HW]

- **Where:** TLV scan `0x12168` → `0x61e6` subtype-7 handler vs verifier
  `0x8768` (called by `0x8f2a` selector 5), reached pre-SLA through `0xE0`
  (`0xfd62(0)` → `0x63d4`).
- **Root cause:** `0x61e6` loops over the recorded TLV entries and keeps the
  **last** entry of each type: the last type-1 entry is passed to `0x6176` →
  `0x5cb8` for the eFuse SHA-256 hash check of keyrec1. `0x8768` ignores the
  TLV table and verifies at fixed offsets from the subtype pointer `P`:
  nodeB `P+4`, nodeA `P+0x530`, nodeC `P+0x880`. A package that puts the
  attacker nodeB at `P+4` and a **trailing genuine nodeB clone** at `P+0x9c4`
  satisfies both: `0x5cb8` hashes the genuine stock key block (matching the
  fuse), while `0x8768` verifies sig1/sig2/sig3 against the attacker keyrecs at
  the fixed offsets with attacker PSS signatures.
- **Emulation [EMU]:** `e0_sigchain_audit.py` with the genuine fuse hash
  (`d1d93cd4...6c691`, no fuse patch): split package (`0xf5c` = 3932 bytes,
  sha256 `4cfff20a...d567fe`) → `r63d4=0x00000000`, `5b54=0x0`,
  sentinel `0x66556655`, state retained; control without trailing node →
  `r63d4=0x706c` (fuse hash mismatch), `5b54=0x1`, state wiped.
- **Hardware [HW]:** `python brom_e0_test.py split --wait 400` on two fresh
  BROM sessions returned `pre-upload status: 0x700f`, no upload, and
  post-attempt `0xD4` status `0x1d02` (SLA still enforced). `0x5f9c` rejects
  the 3932-byte blob because the `0xE0` receive window is
  `0x100a00..0x101500` (`0xB00` = 2816 bytes); the wrapper refuses `len > 0xB00`
  before receiving data.
- **Footprint [STATIC]:** the minimum split layout ends at `0xf5c`; the trailing
  genuine nodeB's keyrec1 (`BLOB+0xa40..0xc4c`) needs `0x20c` bytes, but only
  `0xc0` fit below `0x101500`; the remaining `0x14c` would have to come from
  the BootROM log ring buffer `0x101500..0x101900` (ASCII-only) and no
  alternative stock-keyrec copy is mapped in pre-SLA SRAM. See `09` sections
  10–11.
- **Verdict:** verifier-logic bypass proven in emulation for this specific
  3932-byte duplicate-type-1 split package; **not reachable on the owner's
  hardware** because the package exceeds the `0xB00` upload cap. This does
  **not** close the selector-5 `0xB00` surface: see L21 for the separate
  crafted self-contained signed `0xB00` package live-verified on same-class hardware
  via the trailing-token pointer bug.

### L15. All-in-one hardware suite (`brom_all_test.py suite`, 2026-12-28) — NO NEW BYPASS LEAD

- 14/14 tests matched the expected allow/deny model on the phone; full log in
  `research/outputs/hardware/brom_all_test_suite_2026-12-28.log`, table in `05`
  "Hardware result 5".
- Confirmed on silicon: pre-SLA write policy (`security_ao` allowed, policy RAM
  and `0x102e0e` denied), `0xD6` fresh/blocked behaviour, the exact `0xB00` E0
  upload cap (`0xB00` uploads then fails `0x700e`; `0xB01` and the 3932-byte
  split package fail pre-upload with `0x700f`), E0 subtype 2/6 rejection
  (`0x706c`, mapped from `0x61e6`'s `0x6035`), E8 rejection (`0x700e`,
  `[0x102dd8]=0x6038`), E2 stock auth acceptance without satisfying SLA, and
  pre-SLA `0xDA` window visibility.
- `0xDA` persistence across a true warm reset is **closed on silicon** (2026-12-28
  hardware result 6): with `--style full` the phone did reset (link dropped,
  fresh handshake, `hwcode=0x1208`), and the whole `0x100004..0x100040` window
  read zero afterwards. The `0xDA` window is same-session only.
- `security_ao` persistence across the same full warm reset is **closed on
  silicon** (2026-12-28 hardware result 9): D4 writes to `0x1001a084` and
  `0x1001a098` are accepted and D1-readable in-session, but both read zero in
  the fresh session after `--style full`.
- eFuse ground truth read via `0xD1` (2026-12-28 hardware result 8):
  `0x11c10060=0x4e` (SLA bit3=1, bits 1/2/6 set, alt-hash bit7=0),
  `0x11c10120=0x1000` (bit2=0), `0x11c10130=0x8440` (bits 6/10/15 set,
  bit14=0 -> L3CF skip active by fuse), `0x11c10810=1`, and
  `sbc_pub_key_hash` = SHA-256(keyblock1) `d1d93cd4...efc6c691` (match). The
  fuse-hash path `0x5c2e` is the active pin; `0x6fe8` is unreachable (0x801a=0).
- No E0/E8/E2/E3 hardware result in that 2026-12-28 suite reopened a BROM SLA
  bypass lead (historical; the later same-class yunluo `0xB00` package in L21
  does bypass the chain).
- **E0/E8 sub-parser mutation campaign (2026-12-28, [EMU]):**
  `research/scripts/bootrom/verification/e0_subparser_fuzz.py` ran 527
  mutations of the selector-5/subtype-7 packages (legacy fixture, 3932-byte
  split package, 0xB00 truncation, targeted header/TLV-entry/subtype/length
  edits, 300 random byte flips) through `0x63d4 -> 0x61e6 -> 0x12168 ->
  0x6176/0x5fea -> 0x5cb8` with the faithful harness and ranged write-watch
  over `0x102c6c..`, `0x102cf4`, `0x102dd4..0x102e14`, `0x1033d4..`,
  `0x102d24..`, `0x102c10..` and ROM. Result: only anomalies are the four
  `entry*-size=0` infinite-loop hangs (`0x121c0`, known DoS), no out-of-bounds
  writes, no crash outside the hang, no new accepted package; the only
  accepted/fuse-matching result remains the baseline split package (an
  unused-byte flip at `0xa36` leaves it accepted, nothing else). Output:
  `research/outputs/verification/e0_subparser_fuzz_2026-12-28.out`.
  Note: a full-range `UC_HOOK_MEM_WRITE` perturbs Unicorn 2.1.4 (baseline
  split returns `0x706c`); the campaign uses per-range hooks.
  Open item 3 is closed for these sub-parsers; no memory-safety bug was found.

### L17. Reframed audit: "upload DA1 without passing SLA" — closed on the pre-SLA BROM surface (2026-12-28)

Follow-up to the reframing: any route that loads/executes DA1 (or sets the
`0xD7`/`0xD5` gate) was enumerated instead of only the SLA handler.

- **Full BROM command map (dispatcher `0x102a6`, tbb tables `0x1037e`/`0x10398`):**
  `0xD0/0xD1` read16/32 (`0xf8e0`), `0xA2`/`0xD2`/`0xD3`/`0xD4` write
  (`0xf7de`/`0xf8e0`, policy-checked), `0xD5`/`0xDE` JUMP_DA (`0xfb3c(0/1)`),
  `0xD6` jump preloader (`0xfa60`), `0xD7` SEND_DA (`0xfc64`), `0xD8` config
  (`0xff10`), `0xDA` SRAM window (`0xf99a`), `0xDB` UART magic (`0x10158`),
  `0xDC` UART1 init (`0x10172`), `0xDD`/`0xDF` read `[0x102dc0]` (`0x101c0`),
  `0xE0`/`0xE8` policy (`0xfd62`), `0xE1`/`0xE7` tokens (`0xfecc`/`0xfeee`),
  `0xE2` auth (`0xfdee`), `0xE3` SLA (`0xff84`), `0xE4` = `0x703a`,
  `0xE5` text TLV (`0x100ae`), `0xE6` alt-table read (`0x10118` -> `0x6f96`),
  `0xFA` LD path (`0xdc40` -> `0xdcd4` -> hang), `0xFC`/`0xFD` chip info,
  `0xFF` send byte 5 + loop.
- **Host-data receive sites** (`bl 0xf3ce`): only `0xDA` (window), `0xD7`
  (gated), `0xE0`/`0xE8` (`0x100a00`, ≤0xB00), `0xE2` (`0x101900`, ≤0x900),
  `0xE3` (stack, ≤0x100), `0xE5` (`0x102200`, ≤0x440). **Jump sites**
  (`bl 0xe2ee`): boot flow `0xe9ae`, `0xD6` `0xfad4`, `0xD5` `0xfbc6` only.
  No hidden upload/jump handler.
- **Gate state writers:** `0x5b54()` is nonzero unless `[0x103094]` bit0 with
  `[0x10308c]!=0` (policy state, only filled by `0x61e6` pre-verify and
  wiped by every `0x63d4` failure) or `byte[[0x102c70]+0x28]&1` (stock 0;
  pointer written only after E2 PSS success, cleared on failure). `0x102ddc`
  is written only by E3 success (`0x5e1e` clears it at protocol-loop init).
- **No vendor-signed alternative MMM blob to replay through `0xE0`/`0xE2`:**
  firmware scan (preloader prod/factory, DA, lk, tee, boot, vendor_boot, pi,
  md1img, vbmeta) finds only three FILE_INFO MMM containers: `auth_sv5.auth`
  (selector 2, TLV id 5), the preloader itself (selector 5, subtype 2,
  main_len 0xf0, tail_len 0x66c; main TLVs ids 1/7/2/8 — no TLV id 4 and no
  block4 `0x250`; keyrec1 at `P+0x14` = stock keyblock1, hash `d1d93cd4...`
  = fused `sbc_pub_key_hash`; version (1,1); body hash-pinned by `fp+0x1c`),
  and `md1img` (selector 5 at `0x600`). None can enter the selector-2 E0
  override path (needs selector 2 + TLV id 4 magic `MMM\x01` size `0x250`)
  or E2 (selector 2 + TLV5 + key1 PSS over main).
- **Stock auth PSS verified in Python:** tail `auth[0x7d0:0x8d0]` is a
  PSS-SHA256 signature under keyblock1 modulus over `auth[0:0x7d0]` (whole
  main) → all E2-read fields (`subhdr+0x28`, `+0x384`, `+0x38a`) are pinned;
  `auth[0x60]=1` (subhdr+0x28 bit0) is rejected `0x8108` at `0x10716` before
  the PSS even runs.
- **Log ring buffer cannot overflow into the E2 buffer:** `0xeb78` clamps
  `[0x102db8?]` writes to `0x400` (`0x101500..0x101900`), `0xed7e` clears;
  no host-controlled length reaches past `0x101900`.
- **`0xDB` UART magic / `0xFA` LD path are fuse-disabled on this unit:**
  `0x810a()` (bit12 of `0x11c10120`, =1 in `fuse_map`) skips the LD-magic
  constants checks in the protocol loop (`0x1025a`), boot flow (`0xe8e2`,
  `0xe576`, `0xea9e`, `0x3aea`, `0x79ae..0x7cf8`) and `0xf4be`; the
  `"UART"`/`"1_EN"` magic written by `0xDB` is only read by boot-time
  `0xe5aa`/`0x3ca8` (and `0xf4be` behind `0x810a`). LD constants at
  `0x102d24..` are zero in the decompressed init block.
- **E2 emulation now works** (needed for selector-2/E5/chunk audits): with
  `f60=0x800a` (bit15 → `0x80ec=1`, software hash descriptor `0x15828`),
  `0x66e6` on stock auth returns 0 and sets `[0x102c70]=0x101938`,
  sentinel `0x66556655`; previously `0x7015` because `0x8204(0)` returned
  hardware descriptor `0x15944` (`auth` root34 bits16-19=0).
- **Verdict:** no pre-SLA BROM path uploads/jumps DA1 or clears the SLA gate
  without passing E3 (or a verified E0 policy). E2/E5 parser memory-safety
  audit closed 2026-12-29 (`e2_e5_parser_audit.py`: 397 E2 + 425 E5 cases,
  no write/control-flow primitive, only OOB reads/DoS faults). Remaining work
  is below the BROM (production preloader: no USBDL), factory preloader paths
  excluded by owner, preloader capture provenance unresolved, and hardware
  fault injection.

### L18. NEW LEAD (2026-12-28, [STATIC][EMU]): E0 selector-2 "ROM key slot" path (`block4+0x40=0x81` + `0x157e8`)

An unresearched branch of the E0 selector-2 path can set `state+0x14` bit 0
(= `0x5b54()==0`, SLA not required) **before** verification. If the verifier
can be satisfied, `0xD7 SEND_DA` and `0xD5 JUMP_DA` run without E3.

- **Trigger:** selector-2 package (`root[0x1b]=2`, TLV id 4 `MMM\x01`
  size `0x250`), `block4+0x40 = 0x81` (bit7 keyblock flag + bit0 override),
  `root[0x34]` top nibble != `0xc` (and bit25 clear: `0x00000000`).
- **0x5f42 bit7 branch:** `0x8044` (fuse bit17) = 0 → keyptr = `0x5bc2()` =
  `0x14b80 + ([0x11c10130] & 3) * 0x20c`; on this unit `[0x11c10130]=0x8440`
  → index 0 → **ROM slot 0 at `0x14b80`** (emulation default index 0 too).
  `0x5bd8()` (`0x153b0 + bit7(0x11c10130)*0x20c`, bit7=0 → `0x153b0`) is the
  second table; both are byte-identical in all modern MTK BROMs
  (mt6739/6761/6765/6768/6771/6781/*6789*/6853/6855/6877/6893/6895) — a
  universal MTK ROM key set (8 × 0x20c-byte records).
- **Descriptor `0x157e8`:** with top nibble != `0xc`, `0x8f2a` selector-2
  uses `0x8254` = `0x157e8` (software key/bignum family, not the hardware
  RSA `0x15800/0x15814`). `0x82c6` calls `0x9328` (validate): ROM slot has
  `[4]=0x80` limbs, top index `u16[+0xa]=0x7f`, modulus at `+0x10c`
  (2048-bit), exp at `+0xc` (`0x10001`), type 2 → **passes**.
  Then `0x93f6` → `0xa1f4` (ARM bignum, input = tail `0x100` bytes,
  output copied to `0x106aac`), `0x93ec` (returns 0).
- **Final gate:** `0x82c6` (`root34` bit25 clear) does
  `memcmp(0x106aac, sha256(main), 0x20)` at `0x850c`; then `0x63d4` post-check
  `0x5f20(tlv4+0x30)` compares 16 bytes with `[0x1033d4]` (the E1 16-byte
  token, available pre-SLA via command `0xE1`).
- **Emulation (`sel2_romkey_audit.py`, `f60=0x800a`):**
  `b40=0x81` → trace `5f42>5bc2>8f2a>859a>82c6>9328>93f6>93ec`, then
  `0x700e`; `b40=0x80` (no override) same trace; `b40=0x1`/`0x0` → `0x706c`
  (hash-pin path, as before). No crashes/writes outside the state block.
- **Why this is a lead:** `state+0x14 = 0x81` is written before verify and is
  NOT wiped on a *successful* verify; success needs the tail such that the
  ROM bignum output prefix equals `sha256(main)`.
- **Open (researched only in emulation):** exact transform of `0xa1f4`
  (`0x9f20`/`0xa124`) — simple `pow(tail, 0x10001, N)` did not match under
  obvious limb/endian orders, so either the software bignum has a quirk/flaw
  or a different limb encoding; the ROM slot private key is not in mtkclient
  `sla_keys.py` (162 ints checked) nor found by grep.app, and no weak factor
  was found (gcd/Fermat). Next: reverse `0xa1f4` fully, and if it is a plain
  RSA verify, look for the ROM slot private key or a bignum flaw. Hardware
  probe ready: craft the `b40=0x81`/`root34=0` selector-2 package with
  `tlv4+0x30` = E1 token and expect verifier error `0x700e` (vs `0x706c`)
  to confirm the ROM-slot path is reached on silicon; post-D4 stays
  `0x1d02` until a valid tail is supplied.
  Artifacts: `research/scripts/bootrom/verification/sel2_romkey_audit.py`,
  `research/outputs/verification/sel2_romkey_audit_2026-12-28.out`.
  Hardware test added: `python brom_all_test.py test e0_sel2_romkey --wait 400`
  (fetches the E1 16-byte token, sends the `b40=0x81`/`root34=0` selector-2
  package with `tlv4+0x30 = token` and zero tail; `PASS` if final `0x700e`
  proves the ROM-slot branch on silicon, `LEAD` if accepted, `INFO` otherwise).
  **Hardware result 2026-12-28 (two fresh sessions):** both runs:
  E1 token `628f2cf3048180fa2816fbd8002701ae` (constant across boots, identical
  to the capture); baseline D4 `0x1d02`; package 904 bytes `sha256=42e39623...`;
  pre-upload `0x0000`, checksum `0x55ab` OK, **final `0x700e`**, post-D4
  `0x1d02`. So the ROM-slot branch (`0x5f42`→`0x5bc2`→ROM slot, descriptor
  `0x157e8`, bignum `0xa1f4`) is **reached and rejects on silicon** — the only
  missing piece is a tail accepted by the bignum gate.
- **Bignum gate notes (2026-12-28 emulation):** `0x9f20` is a pure big-int
  square-and-multiply modexp (no hash calls; base = tail `0x80` limbs,
  exponent = 2 limbs at `slot+0xc` = `0x00010001`, modulus = `0x80` limbs at
  `slot+0x10c`). Patching modulus/exponent in the emulator changes the output
  (inputs confirmed). However the output copied to `0x106aac` is only
  `0x7f` limbs (254 bytes) from `0x105e8e` (a 2-byte prefix `46 03` at
  `0x105e8c` is skipped) and the map `tail -> out` is NOT multiplicative mod N
  (even with a constant factor) and not equal to `pow(tail,0x10001,N)` under
  byte/limb permutations; patching exponent to 1 does not yield `base mod N`.
  So the bignum/verify has a non-obvious twist (likely limb-count/offset
  handling: 0x7f vs 0x80 limbs) — needs full reversal of `0x9f20`/`0x9644`/
  `0x9d28`/`0x98a8` before knowing whether it is a plain RSA verify (private
  key needed) or has a flaw. No phone test pending until a candidate tail is
  produced.
- **Closed 2026-12-29 [EMU][STATIC] (09 section 14):** the real ARM bignum
  (`0xa1f4`/`0x9f20`) is a textbook RSA-2048 verify: emulated `0x106aac[0:0xfe]`
  equals `to_msb_bytes(pow(from_msb(tail), 0x10001, N))[2:]` byte-for-byte for
  three tails (slot modulus at `0x14b80+0x10c`, 128 LE 16-bit limbs MSB-first).
  `0x82c6` only compares `0x106aac[0:0x20]` against `SHA-256(blob[0:0x288])`
  (`0x850c`), then `0x5f20` checks the 16-byte E1 token; there is no padding
  gate, but passing still needs an RSA 65537-th root under the universal ROM
  key A0 (all six real ROM slots 2048-bit, pairwise GCD/small-factor/MR clean,
  no private key in mtkclient/web) or a SHA-256 preimage. Root34 top-nibble
  `0xc` + bit25=1 only routes to the standard PSS verifier `0xb2cc`
  (`0x84be>b2cc`); selectors 1/3 are rejected at `0x10750` with `0x7014`.
  The related selector-5 `0x61bc` branch (`block4[0x30]` bit7 →
  `0x5bc2`/`0x6020` ROM-slot keyrec compare) removes the fuse pin and the
  0x52c trailing-node cap (2608-byte package fits `0xB00`) but then verifies
  sig1 under the same ROM key A0 (`0x8768>0x8658`, `0x700e`). Lead closed;
  no hardware test needed. Artifacts:
  `research/scripts/bootrom/verification/sel2_romkey_audit.py`,
  `e0_61bc_block30_audit.py` and their `2026-12-29.out` files.

### L16. E3 challenge-nonce sampling / replay — SAMPLED (6/6 fresh, no repeat)

- **Why:** SLA signs only the 16-byte challenge (`09` section 3.3, `04` L12).
  The single capture gives challenge `0bd45579bdb33883ad322ba0ab9df359` and a
  256-byte signature that verifies under key block 2 (auth `subhdr+0x380`,
  modulus at `auth+0x4c4`): `pow(sig,65537,n)` ends in the captured 16 bytes
  (re-checked 2026-12-28). If the challenge ever repeats, the captured
  signature replays and SLA passes.
- **Static seed structure:** `0xE3` -> `0xff84` -> `0x6888` builds the challenge
  as: `0x67f6` derives a 32-bit seed by XORing the digest of SRAM
  `0x103c00..0x106ca0` (0x30a0 bytes, hash descriptor from `0x81ee`), two eFuse
  words at `0x11c10140`/`0x11c10144`, three reads of the ARM helper `0x338`
  (`*(u32*)0x10008088`), and two calls to `0x1201a(0)` (hardware block
  `0x1000a000`: write 3 to `0x1000a100`, poll `0x1000a104` bit15, read
  `0x1000a120`); the seed selects the slot (`seed & 3` -> `0x102c80`) and seeds
  the LCG `0x125b0`; four `0x2a0` additive-PRNG draws are mixed by `0x5cf8`
  into the 16-byte challenge at `0x102c84 + slot*16`.
- **Hardware [HW] 2026-12-28 (`e3_nonce`, 6 fresh sessions):** challenges
  `acc0eaf2...`, `d78b73bd...`, `753a0b62...`, `d47de64b...`, `7c9fba74...`,
  `fb3e7572...` — all distinct, none equal to the capture (`05` result 7).
  Zero-signature control returned `0x7020` (challenge compare fail at `0x6980`
  after `0x8e7e` accepted the length-valid input; RSA-core fail would be
  `0x701f`), post-`D4` still `0x1d02` in all runs.
- **Verdict:** nonce replay closed by evidence (6/6 fresh nonces); RNG looks
  fresh on this unit. Lead retired; `e3_nonce` remains in the suite as a
  regression check.

### L19. Capture/preloader re-analysis + token/engine audit (2026-12-29) — corrections, no new bypass

- **Capture corrections [CAPTURE]:** `FLASHpre.pcapng` is the earlier capture
  (2025-12-21) and starts in `0e8d:2000` preloader download mode at t=0; it runs
  handshake, FD/FC/E7/D8, D7/D5 DA1, XML BOOT-TO DA2 and writes `pi_img_a`.
  There are no E2/E3 bytes. `flash.pcapng` (2026-03-16) has no preloader mass
  storage; dev4 (`0bda:0129`) and dev5 (`21c4:0cc7`) are persistent card readers.
  BROM dev8 `0e8d:0003` appears directly at 39.3816 s. After `REBOOT`, dev9
  `0e8d:2000` appears at 64.8995 s with the exact factory 18+70-byte
  descriptors. `WRITE-PARTITIONS` packet sequence proves only `logo_a` was
  written.
- **Factory descriptor proof [FILE][CAPTURE]:** dev9 and `FLASHpre` dev52/dev53
  descriptors match factory blob bytes at VA `0x25fe00..0x25fe8f` (base
  `0x200f10`, file `0x5eef0..0x5ef7f`); the 70-byte config is runtime
  concatenation of 10 non-contiguous blob fragments. Runtime assembly init
  `0x23e218`, HS switch `0x23e4bc`, registration `0x23e510 -> 0x23dcfc`.
  Production preloader has no descriptor/CDC block; capture provenance remains
  contradictory and open.
- **Preloader entry/base [STATIC]:** MMM load base `0x200f10` (not `0x200000`);
  main offset `0xf0` -> VA `0x201000`; Thumb branch at `0x201004` ->
  `0x201020`. D6 emulation now uses `0x201000`.
- **E1/E7 handlers [STATIC]:** `0xfecc` sends `0x10` bytes from `0x1033d4`;
  `0xfeee` sends `0x20` bytes from `0x1033e4`. Read-only.
- **`0x1033e4`/`0x1033d4`/engine state [STATIC]:** `0x1033e4` is populated at
  boot by `0xdb3e` (caller `0xe824`) via `0xcc04(0x10210000, 0x1033e4)` (engine
  SoC ID; fuse `0x80ec()==0`). `0x106bac[0]` comes only from read-only engine
  register `0x10210000+0xad4` (`0xc7b6`/`0xcdc2`); no ROM store to `0xad4`.
  `0xdb38` returns that status; single caller `0x650e`; value 3 skips only the
  selector-5 `0x63b2` token post-compare, all prior PSS/chain checks remain.
  No host control or observed status 3. `0x1033d4` derivation still unresolved.
- **`0x8cd4`/`0x9310` [STATIC]:** `0x8cd4` is a generic staged crypto callback
  driver (descriptor pointers/flags, fail-closed), not a verifier; `0x9310`/
  `0x9314` -> `0x9260` build a descriptor and invoke it (`0x15960` table).
- **No new BROM bypass.**

### L20. Production-preloader CERT2 ASN.1 type confusion (2026-12-29) - WRAP cert chain bypass, not BROM

- **Where [STATIC][EMU]:** production preloader cert verifier `0x23d9de`
  (cert1) / `0x23e48a` (cert2); post-verify policy parser `0x23de9a` /
  `0x23e93e` / `0x23ea22`; crypto helpers `0x23fb22` SHA-256, `0x23fb40`
  RSA-2048 little-endian modexp, `0x23fb60` PSS-SHA256.
- **Mechanism:** a `WRAP` cert2 (DER `0x797`) is a top-level tag-3 `BIT STRING`
  containing the stock signed cert2 (`0x3c9` bytes) followed by a second cert2
  copy at DER `0x3ce` with forged image hash (DER `0x5c1`) while keeping the
  header hash (DER `0x5f9`). `0x23e116` hashes the wrapped original (WRAP
  `0x40000209`, length `0x278`; same digest `6a5905aa...` as stock) and PSS
  passes. `0x23de9a` resets stream pointers from `[0x2f8428]`/`[0x2f842c]`
  every call; the parser skips the whole tag-3 wrapper (`0x40000200` ->
  `0x400005ce`) and extracts policy2 `+0x3c` from the second copy `.2.4`
  (`0x400007f6` -> hash at `0x5f9`) and `+8` from `.2.1` (`0x400007be` ->
  hash at `0x5c1`).
- **Emulation proof:** full `0x23d9de` + `0x23e48a` with real crypto hooks
  returns `0` on stock and WRAP; policy1 key `0x100`/`3`,
  modulus `d1ad50ec...`, policy2 header hash `7847f39b...` unchanged, image
  hash changes `501263e1...` -> `599acc13...`.
- **Device proof:** `lk-patched.img` (modifies `lk`, `bl2_ext`, `aee`; wraps
  their three cert2 records; `lk_main_dtb` unchanged) boots; `log2.log`
  `307914`-`307929`, `61401`-`61416` show `img_auth_required = 1`,
  `cert verify ... bl2_ext/aee ... ok`, load success. This contradicts the
  earlier unlocked-seccfg skip claim. LK later prints `img_auth_required = 0`
  for its own loads (`308785`+).
- **Scope / verdict:** preloader-stage lk-combo integrity bypass (unsigned
  `lk`, `bl2_ext`, `aee`), **not** a BROM SLA bypass; production preloader still
  has USBDL compiled out, and ATF/`tee_a` (separate 196,992 B partition, log
  `308581`-`308597`) is not covered. Later loader `cert chain vfy pass`
  verifier and LK fastboot/storage write gates remain to audit. Details
  `09` section 17.

### L21. Selector-5 subtype-7 `0xB00` trailing-token bypass (`yunluo-unbrick`, 2026-12-29) [EMU][WEB]

- **Source:** public `https://github.com/meowchik69/yunluo-unbrick` (commit
  `f61bb9f`), live-run evidence 2026-12-29 on Redmi Pad `yunluo`
  (MT6789/MT8781, `hwcode=0x1208`, stock `OS1.0.9.0.ULYMIXM_14.0`).
- **Package:** `tokpkg_sub7_final.bin` / `tokpkg_sub7_ver2.bin`, both 2816 B
  (`0xB00`), sha256 `37e19378...4f6ec` and `a7ac155e...be19b`; copies in
  `research/inputs/yunluo-unbrick/`. Root selector 5, subtype 7 at `P=0x6c`,
  `block4[0x30]=0x81`, TLV entries `0x70(type1,0x144)`,
  `0x1b4(type1,0x52c)`, `0x6e0(type3,0x350)`, `0xa30(type4,0x144)`; trailing
  32-byte token at `0xa40` (initially `00112233...eeff` twice).
- **Mechanism:** crafted self-contained signed skeleton; its embedded keyrecs
  `K1`/`K2`/`K3` are not vendor-pinned (constrained moduli embed TLV headers and
  public ROM A0 key material), so the skeleton can be minted with package-owner
  keys; runtime token patch needs no key. Feasibility is demonstrated by
  `yunluo_tokenpkg_regen_proof.py`: fresh constrained K1/K2/K3 keys + PSS pass
  all checks and the emulator bypass (output
  `research/outputs/verification/yunluo_tokenpkg_regen_proof_2026-12-31.out`).
  `yunluo_target_mint.py` adds target-specific minting (offline SOC_ID or
  read-only `--live` pull of `0xFD`/`0xD8`/`0xD1`/`0xE7`, target ROM slot A0
  embed, fresh keys/PSS, audit/emulator checks; self-test
  `research/outputs/verification/yunluo_target_mint_selftest_2026-12-31.out`).
  Selector-5 is not universal: static scan of 27 local BootROM dumps
  (`selector5_bootrom_matrix.py`) finds subtype-7 parser/verifier candidates
  in 6/27 (MT6789/6853/6855/6877/6893/6895) and both sentinels in 3/27
  (MT6789/6855/6895); only MT6789 has local emulator/live proof.
  Bit7 of
  `block4[0x30]` takes `0x61bc` so `0x5bc2`/`0x6020` compares the overlapping
  last type-1 keyrec at `0x1c4` against ROM slot A0 (double-size header,
  limb-swapped modulus) with no fuse-hash pin. Fixed verifier `0x8768` checks
  PSS sig1/sig2/sig3 over fixed nodes `0x70..0xa30` with keyrecs at
  `0x80`/`0x28c`/`0x5ac` (sig1 under `0x80`, not ROM A0), main hash pin at
  `0x7cc`, fixed nodeC token at `0x8fc` zero. Scanner `0x61e6` records the last
  type-4 node at `0xa30` and stores `[ctx+0x10]=BLOB+0xa40`; `0x63d4`/`0x63b2`
  compares `BLOB+0xa40` with `[0x1033e4]` (live `0xE7` SOC_ID).
- **Local emulation:** `yunluo_tokenpkg_audit.py` (output
  `research/outputs/verification/yunluo_tokenpkg_audit_2026-12-30.out`): all
  PSS checks, hash pin, ROM-slot compare true for both packages; with
  `EFUSE_10810=1` final package (version `(1,0x1f)`) matching token gives
  `r63d4=0`, `5b54=0`, sentinel `0x66556655`, policy `0x103094=0x80000081`,
  trace `61e6->6176->61b0->61bc->5bc2->6020->8768->8658 x3->63b2` with
  `63b2(r0=BLOB+0xa40)`; wrong token gives `0x7011`, `5b54=1`, policy wiped.
  Ver2 package has version `(2,0xdf)` and is the fallback when
  `EFUSE_10810==0xffffffff`.
- **Live evidence [WEB]:** patch `0xa40` with live `0xE7` SOC_ID, send one
  `0xE0` len `0xB00`; upload/final status `0000`; `0xD8` `0xe7 -> 0xe5`;
  same session `auth_sv5.auth` + `SEND_DA(DA1@0x200000,len 0x610c0,siglen 0x100)`
  + `JUMP_DA` succeeded.
- **Reuse limits:** local `auth_sv5.auth` hash matches yunluo expected
  (`f75f4387...`); local `DA_BR.bin` hash `9fbe2e9a...` differs from yunluo
  expected `98e5851b...`, so only the BROM bypass is directly reusable here;
  do not reuse yunluo's DA1/DA2 HeapBait chain without the exact stock
  `DA_BR.bin`.
- **Status:** local emulation/audit complete; owner-device hardware test
  completed 2026-12-30 with `brom_yunluo_test.py` (`run --execute --wait 120`):
  hwcode `0x1208`, handshake `5ff5affa`, eFuses `0x4e`/`0x1000`/`0x8440`/`1`,
  `tokpkg_sub7_final.bin` patched with live `0xE7` SOC_ID (sha256
  `9181c24f...45d3`), `0xE0` pre-upload/upload/final status `0000` with matching
  checksum `0xab7d`, `0xD8` `0xe7 -> 0xe5` (SLA bit cleared). Log:
  `research/outputs/hardware/brom_yunluo_owner_test_2026-12-30.log`
  (sha256 `79440e6e...a90a1`); `05` result 10. This confirms the bypass on the
  owner's device; same-session `SEND_AUTH`/`SEND_DA`/`JUMP_DA`, DA1/DA2,
  Carbonara policy/SBC patch, DA extensions, and 73-partition GPT were then
  confirmed on 2026-12-30 via patched penumbra (`05` result 11). This supersedes
  the earlier "no hardware-viable BROM SLA bypass" / "selector-5 cannot pass"
  conclusions; the separate 3932-byte split package cap result (L14) remains.

## Open items (not verified)

### L22. Stock SPFT6 `cert-file` path performs the same yunluo `0xE0` bypass (2026-12-30) [STATIC][SRC]

- **Verdict:** unmodified SP Flash Tool v6 can perform the BROM SLA bypass
  itself; no SPFT patch or external pre-bypass script is required.
- **Source/disassembly path:** v6.2404 `flash.dll` `flashtool_connect_device`
  (`0x10041160`) loads the cert file raw and calls BootROM vtable slot `+0x38`
  (`0x10009360`) at `0x10041856`, passing auth and cert descriptors. The
  v6.2228 source tree confirms `-e`/`--cert_file`, XML `<cert-file>`, and GUI
  Security Mode all populate the same cert-file setting; CLI validation checks
  only file existence.
- **Wire flow in `0x10009360`:** reads `D8` via `0x10007210`; if bit 2 is set
  and cert is non-empty, sends `0xE0` via `0x10007450` (E0/echo, big-endian
  length/echo, pre-status `<0x1000`, raw cert bytes, checksum + final status
  `<0x1000`, checksum not compared); re-reads `D8` and sends `0xE2` via
  `0x100077b0` when `config & 6` and auth is non-empty; re-reads `D8` and
  invokes `0xE3` `0x10008840` only when bit 1 is set. Accepted token package
  clears bit 1 (`0xe7 -> 0xe5`), so E3 is skipped.
- **Hand-off limit:** `Connection::connect()` always calls `conn_brom()` first,
  including `conn_stage="2nd DA"`. There is no stock attach path to an already
  handshook BROM session, so a separate bypass script cannot safely hand off to
  SPFT6 on the same session. Use offline cert prep (`spft6_prep_cert.py`) and
  let stock SPFT6 connect on a fresh BROM session.
- **Owner cert:** patch `tokpkg_sub7_final.bin` at `0xA40` with owner SoC ID
  `c62ed214...62dd9` (sha256 `9181c24f...45d3`) gives 2816 B sha256
  `d56ccae4...f2d8c7`, xor16 `0xab7d`; artifact
  `research/inputs/yunluo-unbrick/tokpkg_sub7_final_owner.cert`.
  `spft6_prep_cert.py` validates package layout/hash pin and optionally emits
  XSD-valid read-only console config
  `research/outputs/hardware/spft6_read_misc_owner.xml` (`READ-PARTITION misc`).
- **Status:** static/source confirmation complete; live SPFT6 connect/readback
  and stock DA1/DA2 policy behavior after BROM bypass are not yet hardware
  tested. First test must be fresh-session read-only; expected wire proof is
  `D8 0xe7 -> 0xe5`, `E0 0000` checksum `0xab7d`, `E2` auth, no `E3`.

## Open items (not verified)

1. Hardware write test: `0xD4` write32 to `0x1001a080` / `0x1001a098` /
   `0x1001a0f0` accepted pre-SLA (`0x0001`); D1 read-back works; **persistence
   across `--style full` closed** (2026-12-28 result 9: AO canaries cleared).
2. Actual `0xf65e`/`0xf622` values (eFuse bits 1/10 of `0x11c10130`, object at
   `0x102c70`). Fuse words now read via `0xD1` (result 8):
   `0x11c10130=0x8440` (bits 6,10,15; bit10 `0x7fce`=1), `0x11c10120=0x1000`,
   `0x11c10060=0x4e`, `0x11c10810=1`; the D8-time object at `0x102c70` is 0
   before E2, so bits 5/6/7 come from the `0x7fce`/OTP branch.
3. ~~Fuzz the E0/E8 sub-parsers `0x5c2e`, `0x6fe8`, `0x12168`, and the `0x61e6`
   mode-2 offsets.~~ — 2026-12-28 campaign (527 cases, L15): no OOB writes, only
   the known `size=0` hang at `0x121c0`; no new accepted package.
4. Whether BROM validates `auth_sv5.auth` against a fused ROTPK. (E3 challenge
   freshness sampled 2026-12-28: 6/6 distinct, no replay — see L16.)
5. Whether the locked V6 device accepts the older factory preloader, and the
   memory safety of the factory AT+/CDC ACM paths. Factory-preloader paths are
   excluded by owner decision; capture provenance contradiction remains open.
6. ~~Exact `0xD6..0xDD` jump-table audit after the step limit~~ — **closed**:
   dispatcher/TBB byte audit complete (`0xD0..0xFF` map in L17).
7. What enters preloader download mode on a locked device. `FLASHpre` proves a
   working factory-style `0e8d:2000` path exists (handshake + D7/D5 + DA1), and
   `flash` tail shows the same descriptors after `REBOOT`, but neither explains
   how a production-preloader phone enters it; descriptor identity contradicts
   the production preloader binary. Open.
8. Device `0x1033e4` token-compare source value: resolved as the 32-byte
   boot-engine SoC ID (`0xdb3e` -> `0xcc04`, `0x106bac` engine status from
   read-only MMIO). Selector-5 skip of the `0x63b2` compare requires
   `[0x106bac]==3`; no host control or observed status 3. The split package's
   `0x7011` path is untested on silicon because the 3932-byte package exceeds
   the `0xB00` upload cap (`0x700f`); the separate `0xB00` yunluo package (L21)
   reaches the trailing-token compare and was confirmed on the owner's device
   on 2026-12-30 (`05` result 10).
9. ~~Whether the `0xDA` SRAM window persists across a real warm reset~~ -
   **closed 2026-12-28**: `da_persist --style full` fired the reset and the
   canary/mask/magic read zero afterwards (`05` result 6).
10. ~~Memory-safety fuzz of E2 (0x66e6) and E5 (0x7186/0x10534) parsers~~ -
    **closed 2026-12-29**: `e2_e5_parser_audit.py` 397 E2 + 425 E5 cases
    (`research/outputs/verification/e2_e5_parser_audit_2026-12-29.out`): no
    writes outside baseline state, no new accepted package, `0x5b54()==1`
    throughout; only read-only OOB reads and DoS faults (details L3/L5).
    Residual: exhaustive/formal fuzz and hardware glitching not tested.
