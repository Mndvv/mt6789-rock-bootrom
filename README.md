# MediaTek MT6789 V6 SLA security research

A protocol- and firmware-level investigation into how flashing and authentication work on a
MediaTek MT6789 ("v6" XML Download Agent) Android device with BootROM SLA (Serial Link
Authentication) enabled, and whether its BootROM can be bypassed.

Sources analysed: two USB packet captures (`flash.pcapng` = BROM path, `FLASHpre.pcapng` =
preloader/DA2 path), the production and factory preloaders, the vendor DA container
(`DA_BR.bin`), the auth bundle (`auth_sv5.auth`), and a public `mt6789.bootrom.bin` dump
(compared against 13 older MediaTek BROM dumps).

## Findings

- **Both captures show a genuine, authorized V6 flash flow.** BROM DAA verified the signed DA1,
  BROM SLA issued a 16-byte challenge answered by a real 2048-bit RSA signature, then DA1
  verified DA2. No trace of HeapBait, Carbonara, Kamakiri or other known exploits.
- **SLA signs only the 16-byte challenge** (raw PKCS#1 v1.5, e = 65537), not a hash, SoC ID,
  ME ID or operation — the main structural weakness, since a signature is replayable if the
  challenge repeats.
- **One real BootROM logic flaw:** the `0xD6` jump-to-preloader command only enforces SLA if a
  write command was issued earlier in the session (`0xfa60`, checks at `0xfa74`/`0xfabe`).
  Confirmed in Unicorn emulation and on the physical device (`probe`: accepted with no prior
  write; `block`: after a rejected `0xD4` write, returns `0x1d0d`). It is **not** a BROM
  bypass — the only jump target is the already-verified preloader. The same gate shape exists
  in older BROMs (MT6768, MT6855, MT6895).
- **Weaker layers sit below BootROM:** preloader USBDL mode has DAA but no SLA; the production
  preloader disables USBDL while the factory preloader keeps it; DA2 reports `DA.SLA=DISABLED`
  and writes `logo_a` without image verification.
- **No BootROM bypass was proven.** Old primitives (register access `0xDA`, `0xE0` overwrite,
  `0xE5` TLV parser, `security_ao` window, override word, fuse bits) are patched or grant
  nothing pre-SLA in emulation; MT6789 shares basecode with MT6855 with no weaker sibling.

## Repository layout

| Path | Contents |
|---|---|
| `reports/mtk-v6-security-report.html` | Full self-contained report (printable to PDF) |
| `docs/mtk-v6-report/` | Markdown source: captures & flash flow, BootROM structure, secure-boot chain, findings & verdicts, hardware validation, references |
| `research/` | Complete archive of the investigation: inputs, derived payloads, scripts, emulation outputs, reference dumps (index in `research/README.md`) |
| `brom_d6_test.py` | Raw-BROM hardware probe for the `0xD6` gate (pyusb `0e8d:0003` or `--port COMx`, auto-detect) |

## `brom_d6_test.py`

Tests the `0xD6` write-seen gate on a real device in BROM mode. Auto-detects the BROM bulk
endpoints (CDC class `0x0A` data interface) or a MediaTek COM port.

```
python brom_d6_test.py probe   # fresh session: send 0xD6 only -> gate passed, jumps to preloader
python brom_d6_test.py block   # send 0xD4 write first, then 0xD6 -> 0x1d0d, SLA enforced
```

Useful flags: `--wait <seconds>`, `--port <COMx>`.

## Evidence levels

Report claims are tagged `[CAPTURE]` (parsed from USB captures), `[FILE]` (read from a binary),
`[STATIC]` (disassembly), `[EMU]` (Unicorn emulation of the real ROM bytes), `[HW]` (physical
device) and `[WEB]` (public sources, listed in `docs/mtk-v6-report/06-references.md`).

## Open items

- Hardware `0xD4` write probe of `0x1001a080` / `0x1001a098`.
- BROM-vs-ROTPK auth validation and challenge freshness across boots.
- Factory-preloader acceptance on a locked device.
- `0xE0`/`0xE8` sub-parser fuzzing.

## Limits

The BootROM dump is assumed to match the unit (same `0x1208` hardware code; the `0xD6` static
prediction matched hardware). Emulation is evidence about ROM code, not silicon behaviour.
