# Re-investigation scripts (2026-12-22)

Scratch scripts from the second pass (see `docs/mtk-v6-report/07-reinvestigation-addendum.md`).
All are Unicorn/capstone emulations of the real ROM bytes at
`research/inputs/bootrom/mt6789.bootrom.bin`; they use the same harness pattern as
`../brom_emu_test.py` (ROM at 0x0, SRAM 0x100000..0x110000, stack 0x60000000,
efuse 0x11c10000, periph 0x10000000/0x11000000, SENT 0x3ff00). They were run from
a scratch directory and kept as-is; adjust the ROM path constant if needed.

## Index

| Script(s) | Purpose |
|---|---|
| `audit1.py` .. `audit10.py` | Call-graph and literal-pool audits of the dispatcher, handlers and SRAM flag users |
| `b1.py` .. `b44.py` | Pass 1-2 checks: E0/E8 SLA gating, `0x5b54`/`0x7fb0` polarity, MT6855 byte identity, D6 gate re-confirmation, DF, RSA core, RNG seeding, E2 fallback, base+offset policy sweep, D1/line-coding edges |
| `b45.py`, `b51.py` | `0xe110` boot-init persistence and `0x7a8a` magic consumption (efuse bit 11) |
| `b59.py` | RGU/WDT reset function disassembly (`0xbfa8`, `0xbfc8`, `0xbff2`, `0xbffc`) |
| `b60.py` | `0xDA` wire protocol: read/write windows, status codes, echo order |
| `b61.py` .. `b78.py` | Supporting disassembly: `0xDA` handler, D4/D1 handlers, `0x7af0`/`0x79a8`/`0x7734`/`0x778c`/`0x14544`, `0x11f7c` boot-mode writer, `0x11366`/`0x1126c`/`0x1102c`/`0x746c` engineering gates, `0x8076` efuse bit 11, `0xe110` init, `0x5b54`/`0x7fb0` |
| `b79.py`, `b80.py` | Protocol selftest of `brom_da_test.py` (`BromDA` class) against the real ROM bytes: dump, write read-back, error codes |
| `b83.py` | `0x7a8a` return/state for efuse `0x11c10060` bit 11 set vs clear |
| `fuzz1.py` .. `fuzz5.py` | Fuzzing of the E0/E8 sub-parsers (`0x5c2e`, `0x6fe8`, `0x12168`) and the `0x61e6` mode-2 offsets |
| `patch.py` | Small helper used to build patched copies of repo scripts |

Outputs of the key runs are saved in `research/outputs/reinvestigation/`.
