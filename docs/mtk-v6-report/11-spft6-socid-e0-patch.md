# SP Flash Tool v6.2228 SoC-ID cert patch and E0 rejection surfacing

Date: 2026-12-31

Relevant patch: `../../research/patches/spft6_socid_e0_2026-12-31.patch`
(sha256 `72b36107b141281f5857722885756dc167b1fcd6fcd01cea3c3e6d5ed3e130c7`).

## What the patch changes

Applied to the v6.2228 source tree at `C:\Users\Stark\Downloads\SP_Flash_Tool_src_6.2228`:

- Adds CLI options `--soc-id`/`--soc_id` (64 hex chars = raw 32-byte `0xE7`
  SOC_ID) and `--soc-id-file`/`--soc_id_file` (32 raw bytes or 64 hex chars).
- Adds optional XML elements under `<connect-args>`, after optional
  `<da-file>`:
  - `<soc-id>`: 64 hex chars.
  - `<soc-id-file>`: file path; wins over `<soc-id>` if both are present.
- Updates `Libs/console_mode.xsd` for these optional elements. Copy the rebuilt
  `console_mode.xsd` beside `SPFlashToolV6.exe` or XML schema validation will
  reject configs containing `<soc-id>`/`<soc-id-file>`.
- Before USB scan and `flashtool_connect_device()`, validates the `cert-file`
  as the yunluo `0xB00` selector-5 subtype-7 package (length, selector/subtype,
  TLV sequence, hash pin at `0x7cc`, fixed nodeC zero token at `0x8fc`) and
  replaces bytes `0xa40..0xa5f` with the supplied SOC_ID.
- Writes the patched package to a temporary `.cert` file, closes the write
  handle while keeping the `QTemporaryFile` alive for the connection, passes
  that path to `flashtool_connect_device()` without mutating the configured
  `cert-file`, and logs:
  - template path and temporary cert path
  - patched cert SHA-256 and E0 checksum `xor16`
  - SOC_ID SHA-256 (not the raw SOC_ID)
  - `token_offset=0xa40`
- Keeps the accepted package path unchanged: closed-source `flash.dll` sends
  `0xE0`, then `0xE2` auth, skips `0xE3` because the accepted package clears D8
  bit 1 (`0xe7 -> 0xe5`), and the normal app flow continues through `conn_da()`
  and the configured commands. No external Python step is needed at runtime.

The patch does not modify closed-source `flash.dll`. `flash.dll` reads the live
`0xE7` SOC_ID inside `flashtool_connect_device()` after the cert path has
already been chosen, so one-shot live SOC_ID capture inside SPFT would require
patching/hooking `flash.dll`. Supplying the SOC_ID explicitly is required;
`yunluo_target_mint.py --live` remains the read-only way to pull it before a
fresh replug/session.

## E0 rejection code surfacing

`flash.dll`'s `BootRom::send_cert_file` formats a device rejection as
`BROM_SCMD_SEND_CERT error. code 0x%X`. The patch parses that exact string from
`flashtool_get_last_error_msg()`, logs the raw code, appends a classification
to the original error, and rethrows. Successful connects take the normal path
with no classification message.

| Raw E0 code | Classification emitted | Operational meaning |
|---|---|---|
| `0x7011` | trailing SoC_ID token mismatch; only the 32-byte token is wrong for this package | Regenerate the cert from this exact device's raw `0xE7` SOC_ID and use a fresh BROM session. Target-specific key mint is not indicated by this code alone. |
| `0x700e` | package verifier/PSS policy rejected the cert chain on this BootROM | If the local package is intact, a SoC_ID-only patch is insufficient: mint a target-specific package from that target's BootROM (`ROM slot A0` + fresh constrained `K1/K2/K3` + PSS), then set the token. |
| `0x700f` | upload size rejected (expected exactly `0xB00` bytes) | Malformed/wrong cert package or size, not a token mismatch. |
| `0x7014` | selector rejected by this BootROM | Token-only retry cannot fix this; use a target-specific minted package/selector accepted by the target BootROM. |
| any other code | raw code surfaced unchanged, marked unmapped | Do not assume token-only vs target-mint without further evidence. |

The original device message is preserved before the appended classification.
`0xE0` is one-shot per BROM session: after any E0 rejection, replug before the
next attempt.

## Build requirements and exact build commands

Current environment check: MSVC 2022 Community x86 tools exist, but no Qt 5
development kit (`qmake.exe`, Qt headers, Qt import libraries) was found in the
source tree or standard locations. `Libs\QtWin\Release` contains runtime DLLs
only. The source tree was therefore patched and checked with `git apply
--check`, but not compiled here.

Required:

- Windows x86 build tools matching the Qt kit. The stock
  `Build\defines-windows.mk` targets Visual Studio 2017 Professional x86
  (`vcvars32.bat`, `Hostx86\x86\nmake.exe`).
- Qt 5.14.2 `msvc2017` 32-bit development kit (`qmake.exe`, headers, and
  import libraries for Core, Gui, Xml, XmlPatterns, SerialPort, Concurrent,
  Widgets). The bundled runtime DLLs under `Libs\QtWin\Release` can deploy the
  built app, but cannot link it.

Direct build from a clean or already-patched v6.2228 tree:

```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\2017\Professional\VC\Auxiliary\Build\vcvars32.bat"
cd /d C:\Users\Stark\Downloads\SP_Flash_Tool_src_6.2228
if not exist _build_release mkdir _build_release
cd /d _build_release
"C:\Qt\Qt5.14.2\5.14.2\msvc2017\bin\qmake.exe" ..\SPFlashToolV6.pro -r -spec win32-msvc "CONFIG+=release"
nmake /NOLOGO
```

If the tree is clean, apply the patch first:

```bat
cd /d C:\Users\Stark\Downloads\SP_Flash_Tool_src_6.2228
git apply -p1 C:\Users\Stark\Documents\brom_research\research\patches\spft6_socid_e0_2026-12-31.patch
```

Locate `SPFlashToolV6.exe`, set `OUT` to its directory, and deploy the stock
Libs plus the updated XSD beside it. For the standard qmake layout this is
`_build_release\release`:

```bat
set SRC=C:\Users\Stark\Downloads\SP_Flash_Tool_src_6.2228
set OUT=%SRC%\_build_release\release
copy /Y "%SRC%\Libs\*.dll" "%OUT%\"
copy /Y "%SRC%\Libs\*.xml" "%OUT%\"
copy /Y "%SRC%\Libs\*.xsd" "%OUT%\"
copy /Y "%SRC%\Libs\*.ini" "%OUT%\"
copy /Y "%SRC%\Libs\*.bin" "%OUT%\"
copy /Y "%SRC%\Libs\*.exe" "%OUT%\"
copy /Y "%SRC%\Libs\*.json" "%OUT%\"
copy /Y "%SRC%\Libs\QtWin\Release\*.dll" "%OUT%\"
xcopy /E /I /Y "%SRC%\Libs\QtWin\Release\plugins" "%OUT%\plugins"
```

Alternative using the repo build makefile: edit the hardcoded paths in
`Build\defines-windows.mk` (`QMAKE`, `JOM`, `ENV_EXE`, `SETUP_VCVAR`,
`QT_ENV_PATH`) to the installed kit, then run `make.bat release`; output lands
under `..\_Output\windows\release`.

## Runtime use

Start with a fresh BROM session and a read-only command/config. Point
`cert-file` at the `0xB00` template package, not at a stale personal cert.

Command-line override of an existing config (works with either the old or new
XSD, because the XML need not contain `<soc-id>`):

```bat
SPFlashToolV6.exe -i C:\path\to\read_only_config.xml --soc-id <64 hex chars>
```

XML form under `<connect-args>` (order is fixed by the XSD; optional
`<da-file>` comes before `<soc-id>`):

```xml
<connect-args version="1.0" com_port_type="USB-PCIE" com_port_name="" baud_rate="115200" timeout_ms="600000" conn_stage="2nd DA">
  <flash-xml>C:\path\to\images\download_agent\flash.xml</flash-xml>
  <auth-file>C:\path\to\auth_sv5.auth</auth-file>
  <cert-file>C:\path\to\tokpkg_sub7_final.bin</cert-file>
  <soc-id>c62ed214006ae7df1317146206ae12a5bb3e2f641a8f3fb407610b5264a62dd9</soc-id>
</connect-args>
```

File form:

```bat
SPFlashToolV6.exe -i <config.xml> --soc-id-file <socid.bin>
```

A successful run logs `generated SoC-ID-specific cert ...`, then
`connect brom successed.` and continues through DA and the configured commands.
An E0 rejection logs `E0 SLA device rejection: raw_code=0x....` and the
classification, then stops as before. Do not flash/write eFuse from this
workflow without explicit owner authorization; first validation must remain
read-only.

For a target that returns `0x700e`/`0x7014`, mint a target-specific package
first, then use it as the `cert-file` template for the patched SPFT:

```bat
python research\scripts\bootrom\verification\yunluo_target_mint.py --live --wait 120 --out-pkg target.bin --out-cert target.cert
```

Non-MT6789 static candidates require `--allow-static-only-target` and have no
emulator/live proof (see the selector-5 matrix output).
