# 05 — Hardware validation (`brom_d6_test.py`, `brom_e0_test.py`)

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
