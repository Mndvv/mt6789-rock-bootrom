# 05 — Hardware validation (`brom_d6_test.py`, `brom_e0_test.py`, `brom_all_test.py`)

`brom_d6_test.py` (repository root, 699 lines) tests the `0xD6` gate from
`04` on a physical MT6789 device directly over USB/CDC — no penumbra/mtkclient
needed. It performs the BootROM handshake in a tight loop, auto-detects BROM
USB `0e8d:0003` (bulk endpoints taken from the CDC class-0x0A data interface,
the way penumbra does) or a MediaTek serial/VCOM port, polls every 20 ms and
uses a 0.25 s per-byte echo timeout with 3 tries so it can still catch the
short BROM USB window.

## Modes

| Mode | Sequence | Expected |
|---|---|---|
| `probe` (default) | handshake, `0xFD` (GET_HW_CODE), then `0xD6` with **no prior write** | `0x0000, 0x0000` and the device leaves BROM (jumps into the verified preloader) |
| `block` | handshake, `0xFD`, a policy-denied `0xD4` write32 to `0x100a00`, then `0xD6` | `D4` returns `0x1d02`; `0xD6` returns `0x0000, 0x1d0d` (SLA gate enforced) |
| `both` | `probe`, then waits for a replug into BROM and runs `block` | summary line |

Options: `--port COM7` (or `/dev/ttyACM0`; default auto-detect), `--wait`
seconds to wait for a fresh BROM session (default 30), `--window` seconds to
collect status words (default 3.0).

## Hardware result 1 — `probe` (owner's phone)

```text
note: usb backend loaded: libusb-1.0
waiting up to 400.0s for BROM USB 0e8d:0003 (or MediaTek/ACM serial)... plug the phone in now
handshake ok: 5ff5affa
hwcode=0x1208 status=0x0000 (connected -1 ms after device seen)
sending 0xD6 with NO prior write in this session...
  status word: 0x0000
  status word: 0x0000
RESULT: gate passed, 0xD6 accepted, device left BROM -> jumped into preloader.
```

## Hardware result 2 — `block` (owner's phone)

```text
note: usb backend loaded: libusb-1.0
waiting up to 400.0s for BROM USB 0e8d:0003 (or MediaTek/ACM serial)... plug the phone in now
handshake ok: 5ff5affa
hwcode=0x1208 status=0x0000 (connected 26 ms after device seen)
sending policy-denied 0xD4 write32 to 0x100a00 (sets write-seen flag)...
  D4 status: 0x1d02
sending 0xD6 after the write...
  status word: 0x0000
  status word: 0x1d0d
RESULT: 0x1d0d -> SLA gate enforced once write flag is set (control OK).
```

## Interpretation

| Run | Sequence | Result | Meaning |
|---|---|---|---|
| probe | fresh session, `0xD6` only | `0x0000, 0x0000`, device leaves BROM | SLA was skipped because the write-seen flag `0x102e0e` was 0; jump accepted and landed in the preloader |
| block | `0xD4` to `0x100a00` (denied `0x1d02`), then `0xD6` | `0x0000, 0x1d0d` | even a denied write sets `0x102e0e`, and then the gate fires exactly as the ROM disassembly predicts |

This is the first hardware confirmation that the `0xD4`-denied write still
flips the write-seen byte — i.e. the gate is controlled solely by "did any
write command appear in this session", not by whether the write succeeded.

It also confirms that a BootROM session with no SLA handshake can reach the
verified preloader, and that the `0xD6` status words come back as two 16-bit
values (`0x0000, 0x0000` or `0x0000, 0x1d0d`) as seen in the capture.

## What this does not show

- It is not an attack: the device ends up in the preloader it would reach
  anyway on a normal boot; no unverified code runs.
- The write was to `0x100a00` (denied). A hardware write test to
  `0x1001a080` / `0x1001a098` (the `security_ao` window that the emulated policy
  allows pre-SLA) was proposed but not run.
- The script's mock-link checks (handshake, `probe` -> `jump`, `block` ->
  `blocked`, bad port) were run in this workspace and pass; the real outputs
  above are from the owner's Windows machine (`C:\Users\Stark\Downloads`).

## Hardware result 3 — `0xE0` forged policy (`brom_e0_test.py e0`)

On 2026-12-27 the owner ran the embedded forged subtype-7 policy package
(2608 bytes, sha256 `641862ce...30c57`) with `brom_e0_test.py e0 --wait 400`:

```text
handshake ok: 5ff5affa
hwcode=0x1208 status=0x0000 (connected 24 ms after device seen)
baseline SLA probe: 0xD4 write32 0x100a00 <- 0x41414141 ...
  status: 0x1d02 (SLA required / write denied)

sending 0xE0 with 2608-byte policy package...
  pre-upload status: 0x0000 (accepted)
  upload checksum : 0x1ee9 (expected 0x1ee9)
  final status    : 0x700e

post-attempt SLA probe: 0xD4 write32 0x100a00 <- 0x41414141 ...
  status: 0x1d02 (SLA required / write denied)
```

Interpretation `[HW]`:

- `pre-upload 0x0000` shows the `0xfd62` wrapper allowed the package into
  `0x63d4` pre-SLA. On a fresh session `0x65ea()` returns 1, so `0xe0`/`0xe8`
  does not return `0x1d0d` first. The earlier claim that this path was blocked
  pre-SLA was a branch-polarity error; the parser and verifier are reachable
  pre-SLA.
- `final 0x700e` is the `0x63d4` generic verifier failure at `0x64ec`, taken
  after `0x8f2a` returned an error (`>= 0xff`). Header/TLV parsing passed and
  the cryptographic verifier rejected the forged package on silicon.
- `post-attempt 0x1d02` confirms SLA is still enforced and the failure path
  wiped the policy state. The upload checksum matches, so the USB transfer was
  intact. The one-shot byte `0x102e0f` is now consumed; another E0/E8 try needs
  a replug.

Not verified: no malformed-package E0/E8 parser fuzzing has been run on
hardware; only this forged policy blob was tested.

## Hardware result 4 (2026-12-28) — `brom_e0_test.py split`

The owner ran the split-package test from `09` section 10 twice on fresh BROM
sessions. The split package is embedded in `brom_e0_test.py` as mode `split`
(3932 bytes, sha256
`4cfff20a629a09463415c5b20c17aab012c8acc53487431ec15df2d423d567fe`; same blob in
`research/derived/e0_split_policy.bin`):

```text
baseline SLA probe: 0xD4 write32 0x100a00 <- 0x41414141 ...
  status: 0x1d02 (SLA required / write denied)

sending 0xE0 with 3932-byte policy package...
  pre-upload status: 0x700f

post-attempt SLA probe: 0xD4 write32 0x100a00 <- 0x41414141 ...
  status: 0x1d02 (SLA required / write denied)

RESULT: 0xE0 refused before blob upload (0x700f)
```

Both runs produced the same result. Interpretation `[HW][STATIC]`:

- `0xfd62` calls `0x5f9c(len)` before acknowledging and receiving the payload.
  `0x5f9c` computes `0x101500 - 0x100a00 = 0xB00` (2816), rejects `len == 0`
  and `len > 0xB00`, and returns `0x700f` (`0x5f9c`–`0x5faa`). The split
  package is `0xf5c` = 3932 bytes > `0xB00`, so the wrapper refused it before
  any bytes were uploaded. No upload or checksum line appeared.
- Both baseline and post-attempt `0xD4` probes returned `0x1d02`, so SLA stayed
  enforced and the rejected wrapper path did not alter policy state. The
  one-shot byte `0x102e0f` is consumed by any `0xE0` attempt, including this
  reject; replug before another E0/E8 test.
- This closes the split-package hardware test without reaching the emulated
  `0x63d4` bypass. The 3932-byte package cannot fit the device's `0xB00` upload
  window; the footprint analysis in `09` section 10 finds no way to shrink it
  or to supply the missing `0x14c` keyrec bytes from adjacent SRAM.

Not verified: no malformed-package E0/E8 parser fuzzing has been run on
hardware, and the split package's fuse-hash/token-compare behavior on silicon
was never reached (the earlier `e0` run reached `0x700e`).

## Hardware result 5 (2026-12-28) — all-in-one suite (`brom_all_test.py suite`)

Raw log: `research/outputs/hardware/brom_all_test_suite_2026-12-28.log`. The
`suite` command ran 14 tests on the owner's MT6789 (`hwcode=0x1208`,
`status=0x0000`), each in a fresh BROM session.

| Test | Observed on phone | Interpretation |
|---|---|---|
| `info` | policy allow/deny map matched expectations: `0x100a00`, `0x1001a07c`, `0x102ddc`, `0x102e0e` written -> `0x1d02` (`0x102e0e` returned `0x1d01`); `security_ao` `0x1001a080`, `0x1001a098`, `0x1001a0f0` -> `0x0001` | silicon matches emulated write policy (L7/L8); `security_ao` is writable pre-SLA, no SLA effect |
| `d6_fresh` | `0xD6` -> `0x0000, 0x0000` without any prior write | reproduces the known write-seen gate quirk (L1) |
| `d6_block` | after denied `0xD4`, `0xD6` -> `0x1d0d` | gate blocks once `0x102e0e` is set |
| `e0_forged` | upload accepted, final `0x700e`, post-`D4` `0x1d02` | forged selector-5/subtype-7 package rejected |
| `e0_sel2` | upload accepted, final `0x700e`, post-`D4` `0x1d02` | selector-2 package with stock keyrec rejected at PSS verify |
| `e0_cap0b00` | upload accepted, final `0x700e`, post-`D4` `0x1d02` | exact `0xB00` (2816-byte) package fits the receive window and reaches `0x63d4` |
| `e0_cap0b01` | pre-upload `0x700f`, no upload | exact cap boundary proven on silicon: `0xB01` refused before data |
| `e0_split` | pre-upload `0x700f`, no upload | 3932-byte split bypass package refused before upload (L14) |
| `e0_sub2` / `e0_sub6` | upload accepted, final `0x706c`, post-`D4` `0x1d02` | subtype byte patched from 7 to 2/6: rejected, SLA enforced; see below |
| `e8_forged` | upload accepted, final `0x700e`, status word `[0x102dd8]=0x6038`, post-`D4` `0x1d02` | `0xE8` path rejects; `0x6038` is the `0xa6cc` chunk-header check (`[r4+4] != 0x100`) |
| `e2_auth` | stock `auth_sv5.auth` accepted (expected), post-`D4` `0x1d02` | confirms E2 auth does not satisfy SLA (SLA signs only the challenge) |
| `da_read` | both `0xDA` windows readable pre-SLA, all zero in fresh session | confirms pre-SLA SRAM window access and zero state after power-up |
| `da_persist` | suite run: manual unplug at prompt -> canary `0` after replug; standalone rerun with no unplug: canary `0xa5a55a5a` and mask `0x42000002` still present | see reset finding below |

`e0_sub2`/`e0_sub6` note: `0x706c` here is **not** a new fuse-hash path. The
`0x12168`/`0x61e6` TLV validator returns `0x6035` when the subtype byte at `P`
is not 5 or 7 (`0x6202`/`0x6206`), and `0x63d4` stores `sl=0x706c` at `0x645e`
and falls through `mov r5, sl` at `0x64b4` for any `0x61e6` error `>= 0xff`,
reporting `0x706c` (`research/outputs/verification/disassembly/63d4_full.txt`,
`61e6.txt`). Hardware therefore confirms the subtype 5/7 gate; it does not
reopen the split-package path (which needs subtype 7 plus the trailing genuine
nodeB and still fails pre-upload at `0xB00`).

`da_persist` note: both runs show `0xD4` writes to `0x10007000 <- 0x22000005`
and `0x10007014 <- 0x1209` returning `0x0001` (allowed write), followed by
`device still answered after the reset writes`. The standalone rerun (owner
did not unplug) reconnected to the same live session in 24 ms, so the canary
persisted across a link close/reopen, **not** across a warm reset — the phone
did not restart. The suite run's zero canary followed the owner's manual
unplug (a power cycle, which clears SRAM as expected). The `rgu` sequence omits
the WDT restart key `[0x10007008]=0x1971` (and config `[0x10007004]`) that the
ROM's own reboot routine at `0xbfc8` writes; `brom_all_test.py` now accepts
`--style full`. See Hardware result 6 below for the `--style full` rerun.

No hardware result in this suite reopened a BROM SLA bypass lead; all E0/E8/E2
paths and the write-policy boundaries match the emulated/static model.

## Hardware result 6 (2026-12-28) — `da_persist --style full` warm reset and 0xDA window closure

Raw log: `research/outputs/hardware/brom_all_test_da_persist_full_2026-12-28.log`.
The owner ran `python brom_all_test.py test da_persist --style full --wait 400`
(`hwcode=0x1208`, fresh handshake `5ff5affa`).

```text
writing canary 0xa5a55a5a at 0x100004 ... status 0x0000 (accepted)
writing mask 0x42000002 at 0x100008 ... status 0x0000 (accepted)
  read-back verify: OK
warm reset via 0xD4 writes to 0x10007000 (RGU/WDT)...
  D4 write32 0x10007008 <- 0x00001971 -> 0x0001
  D4 write32 0x10007000 <- 0x22000014 -> 0x0001
  D4 write32 0x10007014 <- 0x00001209 -> 0x0001
  device still answered after the reset writes
  post-write probe: link gone (need 1 bytes, got 0) -> reset likely
--- fresh BROM session ---
handshake ok: 5ff5affa, hwcode=0x1208 status=0x0000
after reset: window 1 and window 0 all zero
  0x100004 canary : 0x00000000
  0x100008 mask   : 0x00000000
  0x100020 magic  : 00000000000000000000000000000000
RESULT: PASS - reset fired; canary did NOT survive warm reset
```

Interpretation `[HW]`:

- The `--style full` RGU sequence actually restarted the device: the post-write
  probe lost the link, and the next command completed a fresh BROM handshake
  (not the 24 ms reconnect of the earlier run).
- After the reset the whole `0xDA` window (`0x100004..0x100040`) reads zero:
  neither the canary, the mask, nor the `0x100020` magic survives a true warm
  reset on this unit. Boot init `0xe110` (`RESV` at `0x100000`) cannot preserve
  the range across this reset, and `0x100000` is not reachable via `0xDA`.
- **Consequence:** the `0xDA` pre-SLA SRAM window is a same-session-only
  primitive. It cannot pre-stage the `0x7a8a` magic or the `0x11366` mask for
  the next boot. The `0xDA` lead (`07` section 3, `04` L15 / open item 9) is
  closed on silicon: no cross-boot state write via `0xDA`. SLA stayed enforced
  throughout (no `0xD4` probe was needed; the reset itself was the test).

Open from this run: `security_ao` (`0x1001a080..0x1001a10f`) is a *separate*
host-writable pre-SLA window (D4 accepted: `info` test). Its persistence across
the same `--style full` warm reset was not part of this run; see the new lead in
`04` L16 and the `e3_nonce` test added to `brom_all_test.py`.

## Hardware result 7 (2026-12-28) — E3 challenge nonce sampling (`e3_nonce`)

Log: `research/outputs/hardware/e3_nonce_samples_2026-12-28.log` (samples also
appended to `e3_nonces.log`). Six fresh BROM sessions (`5ff5affa`,
`hwcode=0x1208`), each: stock `auth_sv5.auth` via `0xE2` (`pre 0x0000`,
checksum `0x30da`, final `0x0000`), then `0xE3` challenge, then a 256-byte zero
signature, then a `0xD4` probe.

| run | challenge (16 B) | = captured `0bd45579...`? | repeat? | E3 final | post-D4 |
|---|---|---|---|---|---|
| 1 | `acc0eaf2c5bbb56c186a79104e162660` | no | no | `0x7020` | `0x1d02` |
| 2 | `d78b73bd7c1b2e4c7f3b2b1cc2621d27` | no | no | `0x7020` | `0x1d02` |
| 3 | `753a0b62aee239ee37b521c434da2de2` | no | no | `0x7020` | `0x1d02` |
| 4 | `d47de64b499dd4ffdb66dd85a3a46b43` | no | no | `0x7020` | `0x1d02` |
| 5 | `7c9fba74191b8c8c7d2682fd77d97b89` | no | no | `0x7020` | `0x1d02` |
| 6 | `fb3e7572ff338dadda8c73a4616c190b` | no | no | `0x7020` | `0x1d02` |

Interpretation `[HW]`:

- All six nonces are distinct and none matches the captured challenge: the
  `0x67f6` seed path (`0x1000a120` block read, `0x10008088` reads, or the
  hashed `0x103c00..0x106ca0` SRAM) produces fresh output on every power-up.
  The captured-signature replay path is therefore closed on this unit for
  these samples; SLA cannot be passed by replaying `628112a5...` unless the
  16-byte challenge repeats.
- The zero signature returned `0x7020` (from `0x6982` in `0xff84`): the RSA
  core `0x8e7e` accepted the length-valid 256-byte input (the `0x701f` branch
  at `0x697a` is the RSA-core failure) and the failure came from the 16-byte
  challenge compare at `0x6980`. This matches the static model: only the last
  16 bytes of `pow(sig,65537,n)` are checked; there is no PKCS#1 padding gate
  in the ROM. A zero signature cannot satisfy the compare.
- Post-attempt `0xD4` stayed `0x1d02` in all six runs: E3 failure leaves SLA
  enforced and the one-shot `0x102e11` consumed until the next replug.
- Update to `04` L16: the nonce-freshness lead is retired; remaining BROM SLA
  work is static (E0/E8 sub-parser fuzz, `0x8658`/`0xb2cc` audit) or the
  `security_ao` persistence question (not yet sampled across reset).

## Pending hardware tests added (2026-12-28) — `fuse_map`, `ao_persist`

Two new tests in `brom_all_test.py` (both in `suite`/`all`), plus a `0xD1`
read32 wire implementation in the `Brom` class:

- `0xD1` read32 framing (from `0xf8e0(1,0)`, dispatcher `0x103fa`): host sends
  `d1`, 4-byte BE address, 4-byte BE word count (each echoed); device sends
  2-byte status; if `<= 0xff` it sends `count * 4` bytes (big-endian words),
  then a 2-byte final status. Policy allows eFuse `0x11c10000..0x11c10fff`
  and `security_ao` `0x1001a080..0x1001a10f`; SRAM (`0x102ddc`, `0x100a00`)
  returns `0x1d08` (emulated 2026-12-28).
- `fuse_map`: read-only `0xD1` dump of `0x11c10000`, `0x11c10060` (SLA bit3,
  alt-hash bit7, hash/key selects bits13-15, OTP-reject bit17), `0x11c10120`
  bit2, `0x11c10130` bit4/bit14, `0x11c10140/44` (E3 seed words),
  `0x11c10810` popcount (version floor), and the 8-word `sbc_pub_key_hash`
  at `0x11c10090..0xaf` compared against
  `d1d93cd4...efc6c691`. Settles open item 2 and confirms which verification
  descriptor family (`0x81ee`/`0x8258`/`0x801a`) is active on silicon.
- `ao_persist` (`--style full`): writes canaries via `0xD4` to
  `0x1001a084` and `0x1001a098` (inside pre-SLA-writable `security_ao`),
  verifies in-session with `0xD1`, fires the full RGU warm reset, then reads
  both words in a fresh BROM session. `LEAD` if a canary survives: the AO
  block is retained across reset, so next-boot readers (`0x120c0` L3CF at
  `0xe7ee`/`0xe1d4`, `0x408c`/`0x40b2` LD magic at `0x3bd8`/`0x3d5a`) can be
  driven pre-SLA. `PASS` if cleared.

Run on the phone:

```
python brom_all_test.py test fuse_map --wait 400
python brom_all_test.py test ao_persist --style full --wait 400
```

## Hardware result 8 (2026-12-28) — eFuse configuration via 0xD1 (`fuse_map`)

Log: `research/outputs/hardware/fuse_map_ao_persist_2026-12-28.log`. Two identical
read-only runs (`hwcode=0x1208`, `5ff5affa`):

| Word | Value | Decode |
|---|---|---|
| `0x11c10000` | `0x80000001` | bits 0,31; `0x7ffa` slot sel = word&3 = 1 |
| `0x11c10060` | `0x0000004e` | bits 1,2,3,6 set: `0x7f9c`(SBC)=1, `0x7fa6`(DAA)=1, `0x7fb0`(SLA)=1, `0x7fba`(bit6)=1; bit7 alt-hash=0, bit8=0, bit13=0, bit14=0, bit15=0, bit17=0 |
| `0x11c10120` | `0x00001000` | bit12 set; bit2 alt-hash=0, bit4=0, bit5=0, bit8=0, bit9=0, bit11=0 |
| `0x11c10130` | `0x00008440` | bits 6,10,15 set (`0x7fce`=bit10=1); bit2=0, bit4=0, bit14=0 |
| `0x11c10140` | `0xb2f48271` | E3 seed word 0 (constant) |
| `0x11c10144` | `0x3e69d77b` | E3 seed word 1 (constant) |
| `0x11c10810` | `0x00000001` | popcount 1 -> version floor 1 for `0x60a8` |
| `0x11c10090..0xaf` | raw words `d43cd9d1 d9242d5f 3c37f57b e968543b 945e2653 e2e58af7 50652d2a 91c6c6ef` | memory byte order (word LE) = `d1d93cd45f2d24d97bf5373c3b5468e953265e94f78ae5e22a2d6550efc6c691` = SHA-256(`auth_sv5.auth[0x1ac:0x3b8]`) **MATCH** |

Interpretation `[HW]`:

- `sbc_pub_key_hash` matches stock keyblock 1 exactly. The first `fuse_map`
  run printed `MISMATCH` only because the test formatted the returned 32-bit
  words big-endian; the ROM copies the same words as memory bytes
  (`0x7fe2` -> `0x5c2e`), and the byte-order comparison matches. Test output
  fixed to print memory byte order.
- The fuse-hash pin path is the active one: `0x801a` = `0x800e`(bit2 of
  `0x11c10120`=0) or bit7 of `0x11c10060`=0 -> **0**, so `0x5cb8` always uses
  `0x5c2e` (SHA-256 vs fused hash) and the alternate table `0x6fe8` is
  unreachable on this unit even with E5 state.
- `0x80be` (bit14 of `0x11c10130`) = 0 -> `0x80be()` returns 1, so `0x120c0()`
  is already 1 on this fuse set; `0xe1d4` always takes the skip-patch branch
  and `0x120e0` returns `0x300000`. The L3CF magic in `security_ao` cannot
  change this further (fuse-fixed).
- `0x7fce` (bit10 of `0x11c10130`) = 1: this is the fuse bit used in the
  `0xf622`/`0xf65e` D8 predicate chain (D8=0xE7 bit6/5); the OTP-slot checks
  (`0x11b94`) still gate the other branch.
- Hash descriptor select `0x80ca` = 0 (bit13 of `0x11c10060` = bit4 of
  `0x11c10130` = 0): default `0x15828` software SHA-256 descriptor.
- E3 seed eFuse words are `0xb2f48271` / `0x3e69d77b` (constant; the fresh
  nonces in `05` result 7 therefore come from the hardware block/other seed
  terms, not these words).

## Hardware result 9 (2026-12-28) — `security_ao` does not persist across the full warm reset (`ao_persist`)

Two identical `--style full` runs (`hwcode=0x1208`):

```text
baseline D1: 0x1001a084=0x00000000, 0x1001a098=0x00000000
D4: 0x1001a084 <- 0xa5a55a5a -> 0x0001 (accepted)
D4: 0x1001a098 <- 0x5a5aa5a5 -> 0x0001 (accepted)
in-session D1 read-back: 0x1001a084=0xa5a55a5a, 0x1001a098=0x5a5aa5a5 (OK)
warm reset (full RGU): link dropped -> fresh session 5ff5affa, hwcode=0x1208
after reset: 0x1001a084=0x00000000, 0x1001a098=0x00000000
RESULT: PASS - reset fired; security_ao canaries cleared by warm reset
```

Interpretation `[HW]`:

- The `security_ao` window `0x1001a080..0x1001a10f` is readable via `0xD1`
  (`0x1001a084`, `0x1001a098` returned `0x0000` status + data) and writable via
  `0xD4` pre-SLA (status `0x0001`), but its contents are cleared by the full
  RGU warm reset. Pre-SLA AO writes cannot be pre-staged for the next boot's
  readers (`0x120c0` L3CF, `0x408c`/`0x40b2` LD magic).
- Combined with `0xDA` (result 6) and the E3 nonce samples (result 7), every
  cross-boot state-staging idea on this unit is closed. The AO persistence lead
  (`04` L15) is retired.

## Hardware result 10 (2026-12-30) - owner-device BROM SLA bypass (`brom_yunluo_test.py`)

The owner ran the public `yunluo-unbrick` `0xB00` trailing-token package
through the guarded harness on their MT6789 unit (`brom_yunluo_test.py run
--execute --wait 120`). Log:
`research/outputs/hardware/brom_yunluo_owner_test_2026-12-30.log`
(1384 B, sha256 `79440e6e3c32fe35492608b3711c7f53574854ee7f234a85614132c1dd2a90a1`).

```text
handshake ok: 5ff5affa
hwcode=0x1208 status=0x0000
target_config before: 0x000000e7 (SLA=True, D8 status 0x0000)
  EFUSE_60 @0x11c10060 = 0x0000004e
  EFUSE_120 @0x11c10120 = 0x00001000
  EFUSE_130 @0x11c10130 = 0x00008440
  EFUSE_10810 @0x11c10810 = 0x00000001
package: final ...tokpkg_sub7_final.bin
  len 2816 sha256 37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec
  TLV: 0x70(type1,size0x144) 0x1b4(type1,size0x52c) 0x6e0(type3,size0x350) 0xa30(type4,size0x144)
  token_off=0xa40 version=(1,0x1f)
0xE7 SOC_ID: len=32 status=0x0000 sha256=9181c24f88d60bbb3a01ba25868c6530bb39fd254856ca6b18991048522845d3
patched token at 0xa40; patched blob sha256=d56ccae421ccacce80801939970950d76fff615ff7c829e83aa8b7efe0f2d8c7 xor16=0xab7d
sending 0xE0 with 2816-byte policy package...
  pre-upload status: 0x0000 (accepted)
  upload checksum : 0xab7d (expected 0xab7d)
  final status    : 0x0000 (accepted)

target_config after: 0x000000e5 (SLA=False, D8 status 0x0000)
RESULT: BROM SLA BYPASSED (E0 final status 0000; SLA bit1 cleared).
```

Independent re-check of the saved log: `target_config` bit 1 is set before
(`0xe7 & 2`) and cleared after (`0xe5 & 2 == 0`); both D8 statuses are `0x0000`;
the eFuse words equal the known owner `fuse_map` values and yunluo live values;
the uploaded package hash matches `tokpkg_sub7_final.bin`; the upload checksum
equals the script's expected `xor16` (`0xab7d`); pre-upload and final statuses
are both `0x0000`. This confirms the yunluo mechanism on the owner's device
(`05`/`04` L21/`09` section 18). It does not yet test same-session
`SEND_AUTH`/`SEND_DA`/`JUMP_DA` on this unit, and no flash/eFuse write was
performed.

## Hardware result 11 (2026-12-30) - full penumbra chain and GPT read

Owner ran patched penumbra (`penumbra-mt6789-sla.patch`, `--no-default-features`,
`--da research/inputs/DA_BR.bin --auth research/inputs/auth_sv5.auth
--sla-token-pkg research/inputs/yunluo-unbrick/tokpkg_sub7_final.bin pgpt -v -l debug`).
Logs:
- `research/outputs/hardware/penumbra_pgpt_owner_2026-12-30.log`
  (sha256 `b3f0f9056c640401eb078fad6a1ed0d3ce539adbd6360efc3ac85146f34151de`)
- `research/outputs/hardware/penumbra_antumbra_owner_2026-12-30.log`
  (sha256 `01f4aad213744fb9b1abb2bdd4f055d43ae5263c1c9efe1226f0bdb786d15935`)

Sequence confirmed on device (`hwcode=0x1208`, handshake `5ff5affa`):
- Token package accepted, `target_config 0xE7 -> 0xE5` (SLA false).
- `SEND_AUTH` accepted (`auth_sv5.auth`), DA1 `0x69C04` uploaded/jumped to
  `0x00200000`.
- DA1 init order: `SET-RUNTIME-PARAMETER`, `HOST-SUPPORTED-COMMANDS`,
  `NOTIFY-INIT-HW` -> `CMD:PROGRESS-REPORT init-hw` -> host OK -> `OK!EOT` ->
  `CMD:END`, then `SET-HOST-INFO`, `GET-SYS-PROPERTY DA.SLA`.
- Penumbra `exploits` feature active: injected Ext-Loader, patched DA2 security
  policy (return 0), patched SBC disabled.
- DA2 booted at `0x40000000`; XML DA extensions uploaded at `0x68000000`
  (`0x1FA18` bytes); `GET-HW-INFO` reported UFS; 73 partitions returned.
- Detail log also records `misc` partition readback 0x80000 bytes (UPLOAD-FILE
  + completion).

Earlier 2026-12-30 attempt timed out after DA1 `CMD:PROGRESS-REPORT init-hw`.
The SP Flash Tool capture (`research/outputs/xml_frames.txt` DEV frames 8-10)
and mtkclient `Library/DA/xmlflash/xml_lib.py::setup_hw_init` order
`NOTIFY-INIT-HW` before `SET-HOST-INFO`, and the device replies `OK!EOT` then
`CMD:END` to the progress report. Penumbra was reordered to match and its
progress-wait timeout raised to 60 s.

The old claim that wrong command order caused the hung run is stale. Re-parsing
the owner timeout capture (`C:\Users\Stark\Documents\timeoutda1.pcapng`, sha256
`6a037f3780ed0e5302d3574aad0e9b62fee8f194dd063b7e6a3a04d8692264fe`; summary
`research/outputs/hardware/timeoutda1_pcap_summary_2026-12-30.txt`) shows MTK
traffic on USBPcap bus 2 dev 255 with the already-correct order:
`SET-RUNTIME-PARAMETER` (`log_channel UART`, `da_log_level DEBUG`,
`initialize_dram YES`) -> `HOST-SUPPORTED-COMMANDS` -> `NOTIFY-INIT-HW` ->
device `PROGRESS-REPORT init-hw` -> host `OK` -> 60.009 s silence -> USB IN
canceled (`0xc0010000`). The capture postdates the patched 60 s binary. Both
UART DEBUG and USB DEBUG runs have also completed on device, so the hang is a
residual intermittent DA1-init stall, not deterministic on log channel/level.
Static unbounded-poll candidates reachable from DA1 `init_hw`:
- UART TX wait loop `0x246b0c` (via `0x251d38`, when `log_channel` is UART).
- PWRAP status poll `0x2431e8` (battery/PMIC path `0x20aa00` -> `0x242654`/
  `0x2425dc`).
- I2C ACKERR path around `0x2381dc`/`0x2408d8` (successful run shows a
  nonfatal ACKERR on PMIC reg `0x122`).
- DRAM calibration/memory test `0x2022cc` (observed loops bounded so far).

Patch now adds log diagnostics for localization: `antumbra.log` `[+Nms]`
timestamps, `da.log` session header + per-line `[+Nms]` timestamps, and debug
markers around the DA1 `init-hw` wait/ACK/completion.

Writing status: not yet live-tested. Carbonara patched DA2 security-policy and
SBC helpers to return 0 and extensions are loaded, so the write path is
unlocked at DA level; next step is same-content read/write/readback test (e.g.
`readflash misc`, then `writeflash misc`, then `readflash` + hash compare)
before flashing real images.

## Hardware result 12 (2026-12-30) - owner BootROM readback matches public dump

The owner ran `peek 0x0 0x20000 brom.bin` through the same patched penumbra
path (DA2 XML `CMD:EXT-READ-MEM`, 131072 bytes, 10 s). Summary:
`research/outputs/hardware/owner_brom_peek_2026-12-30.txt`.

```text
owner dump: 131072 bytes, sha256 fa847757f9da27baf13567f49419a321bc1ac3280f91833c5cf82c6c8f27b687
public:     131072 bytes, sha256 fa847757f9da27baf13567f49419a321bc1ac3280f91833c5cf82c6c8f27b687
byte compare: identical (0 differing bytes)
```

This is a DA-stage physical readback, not a raw BROM-session hash, but it
removes the earlier "assumed to match the unit" caveat for the whole BootROM
image region. All local BootROM disassembly/emulation offsets apply directly
to the owner's unit.

## Prepared hardware test 13 (2026-12-30) - stock SPFT6 cert-file bypass (not yet run)

Static/source audit of unmodified SP Flash Tool v6.2404 `flash.dll` and the
v6.2228 source tree shows stock SPFT6 already contains the yunluo `0xE0`
bypass path via its existing Certification File setting (`<cert-file>` in
console XML, `-e`/`--cert_file` CLI, or GUI Security Mode). No SPFT patch is
needed. `flashtool_connect_device` loads the cert file raw and calls BootROM
vtable `+0x38` (`0x10009360` at `0x10041856`); that function sends `0xE0`
(`0x10007450`) when `D8` config bit 2 is set and cert is non-empty, then
`0xE2` auth (`0x100077b0`) when `config & 6` and auth are non-empty, then
calls `0xE3` (`0x10008840`) only when config bit 1 is set. An accepted token
package clears bit 1 (`0xe7 -> 0xe5`), so stock SPFT6 with the patched cert
sends E0, sends E2, and skips E3.

`Connection::connect()` always calls `conn_brom()` first, so a separate script
cannot hand over a session it already handshook; the safe route is offline
cert prep then one fresh BROM session owned entirely by SPFT6. Offline artifacts
prepared:

- `spft6_prep_cert.py` (layout/hash-pin checks, token patch at `0xA40`,
  LE-16 E0 checksum, optional XSD-validated config emitter).
- `research/inputs/yunluo-unbrick/tokpkg_sub7_final_owner.cert` (2816 B,
  sha256 `d56ccae421ccacce80801939970950d76fff615ff7c829e83aa8b7efe0f2d8c7`,
  xor16 `0xab7d`).
- `research/outputs/hardware/spft6_read_misc_owner.xml` (validated against
  v6.2404 `console_mode.xsd`): `conn_stage="2nd DA"`, patched cert-file,
  `auth_sv5.auth`, repair-kit `download_agent/flash.xml`, one read-only
  `READ-PARTITION misc` to `spft6_read_misc_owner.bin`.

Not yet hardware-run. First owner test must be fresh-session read-only
(`SPFlashToolV6.exe -i research/outputs/hardware/spft6_read_misc_owner.xml`
or GUI Security Mode + ReadBack). Expected proof: `D8 0xe7 -> 0xe5`, E0 final
status `0000`/checksum `0xab7d`, E2 auth, no E3 challenge/signature, DA2
connected, `misc` readback completes. Stock DA1/DA2 security-policy behavior
after BROM bypass and any USB flash write remain unknown until that test and a
same-content read/write/readback test pass.
