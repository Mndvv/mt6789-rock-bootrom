import re, html, sys
from pathlib import Path
from markdown_it import MarkdownIt

HERE = Path(__file__).resolve()
REPO = HERE.parents[3] if len(HERE.parents) > 3 else Path("/vercel/sandbox/repo")
SRC = REPO / "docs" / "mtk-v6-report"
if not SRC.is_dir():
    SRC = Path("/vercel/sandbox/repo/docs/mtk-v6-report")
OUT = REPO / "reports" / "mtk-v6-security-report.html"
if not REPO.is_dir():
    OUT = Path("/vercel/sandbox/repo/reports/mtk-v6-security-report.html")
OUT.parent.mkdir(parents=True, exist_ok=True)

md = MarkdownIt("commonmark", {"linkify": True, "typographer": False})
md.enable("table")
md.enable("strikethrough")
md.enable("linkify")
md.linkify.set({"fuzzy_link": False})

FILES = [
    ("readme", "README.md", "Overview"),
    ("s01", "01-captures-and-flash-flow.md", "01 — Captures and flash flow"),
    ("s02", "02-bootrom-structure.md", "02 — MT6789 BootROM structure"),
    ("s03", "03-secure-boot-chain.md", "03 — Secure boot chain and authentication"),
    ("s04", "04-findings-and-verdicts.md", "04 — Flaw leads, experiments and verdicts"),
    ("s05", "05-hardware-validation.md", "05 — Hardware validation"),
    ("s06", "06-references.md", "06 — References, provenance and tooling"),
    ("s07", "07-reinvestigation-addendum.md", "07 — Re-investigation addendum (2026-12-22)"),
    ("s08", "08-rom-packages-and-efuse-map.md", "08 — Retail ROM packages and eFuse map (2026-12-27)"),
    ("s09", "09-certificate-and-sla-verification-chain.md", "09 — Certificate and SLA verification chain (compiled 2026-12-27)"),
]

def slug(s):
    s = re.sub(r"`", "", s)
    s = re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-").lower()
    return s or "x"

def add_ids(rendered, prefix):
    toc = []
    def repl(m):
        tag, attrs, inner = m.group(1), m.group(2), m.group(3)
        hid = f"{prefix}-{slug(inner)}"
        toc.append((tag, hid, inner))
        return f'<{tag} id="{hid}"{attrs}>{inner}</{tag}>'
    out = re.sub(r"<(h[123])([^>]*)>(.*?)</\1>", repl, rendered, flags=re.S)
    return out, toc

def link_fix(rendered):
    def repl(m):
        href, text = m.group(1), m.group(2)
        import urllib.parse
        cls = ' class="bare"' if urllib.parse.unquote(href) == html.unescape(text) else ""
        return f'<a href="{href}"{cls}>{text}</a>'
    return re.sub(r'<a href="([^"]+)"[^>]*>(.*?)</a>', repl, rendered, flags=re.S)

sections = []
toc_rows = []
for sid, fn, label in FILES:
    text = (SRC / fn).read_text(encoding="utf-8")
    rendered = md.render(text)
    rendered, toc = add_ids(rendered, sid)
    rendered = link_fix(rendered)
    # drop the first h1 from body flow (used as section header bar)
    rendered = re.sub(r'<h1 id="[^"]*">(.*?)</h1>', r'<p class="doclabel">\1</p>', rendered, count=1, flags=re.S)
    cls = "doc cover" if sid == "readme" else "doc"
    sections.append((sid, label, f'<section class="{cls}" id="{sid}">\n{rendered}\n</section>'))
    subs = [(hid, re.sub(r"<[^>]+>", "", inner)) for tag, hid, inner in toc if tag == "h2"]
    toc_rows.append((sid, label, subs))

toc_html = ['<nav class="toc" id="toc"><h2 class="toc-title">Contents</h2><ol>']
for sid, label, subs in toc_rows:
    toc_html.append(f'<li><a href="#{sid}">{html.escape(label)}</a>')
    if subs:
        toc_html.append("<ul>")
        for hid, inner in subs:
            toc_html.append(f'<li><a href="#{hid}">{html.escape(inner)}</a></li>')
        toc_html.append("</ul>")
    toc_html.append("</li>")
toc_html.append("</ol></nav>")
toc_html = "\n".join(toc_html)

CSS = """
:root { --ink:#16181d; --muted:#555b66; --rule:#c9ccd2; --soft:#f3f4f6; --accent:#1f4e79; --warn:#8a2a12; }
* { box-sizing: border-box; }
html { font-size: 10.5pt; }
body { margin: 0 auto; max-width: 900px; padding: 28px 34px 60px; color: var(--ink);
  font: 10.5pt/1.5 -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  background: #fff; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
a { color: var(--accent); text-decoration: none; word-break: break-word; }
a:hover { text-decoration: underline; }
p { margin: 0.55em 0; }
h1 { font-size: 22pt; line-height: 1.2; margin: 0 0 0.4em; letter-spacing: -0.01em; }
h2 { font-size: 13.5pt; margin: 1.5em 0 0.45em; padding-bottom: 3px; border-bottom: 1.5px solid var(--ink); }
h3 { font-size: 11pt; margin: 1.15em 0 0.35em; color: #1d2a3a; }
ul, ol { margin: 0.4em 0 0.7em; padding-left: 1.4em; }
li { margin: 0.18em 0; }
code { font: 9pt/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  background: var(--soft); padding: 0.08em 0.3em; border-radius: 3px; word-break: break-word; }
pre { background: var(--soft); border: 1px solid #d8dbe0; border-radius: 4px; padding: 9px 11px;
  overflow-x: auto; white-space: pre-wrap; word-break: break-word; margin: 0.6em 0 0.9em; }
pre code { background: none; padding: 0; font-size: 8.6pt; line-height: 1.45; }
table { border-collapse: collapse; width: 100%; margin: 0.6em 0 1em; font-size: 8.8pt; line-height: 1.4; }
th, td { border: 1px solid var(--rule); padding: 4px 6px; text-align: left; vertical-align: top; word-break: break-word; }
th { background: #e9ecf0; font-weight: 600; }
tbody tr:nth-child(even) td { background: #fafafa; }
tr { break-inside: avoid; page-break-inside: avoid; }
blockquote { margin: 0.6em 0; padding: 4px 12px; border-left: 3px solid var(--accent); background: #f6f8fb; }
hr { border: 0; border-top: 1px solid var(--rule); margin: 1.4em 0; }
.doclabel { font-size: 8pt; letter-spacing: 0.12em; text-transform: uppercase; color: var(--muted);
  margin: 0 0 0.2em; font-weight: 600; }
section.doc { padding-top: 4px; }
section.cover { border-bottom: none; }
section.cover h1 { font-size: 25pt; margin-top: 6mm; }
section.cover { page-break-after: always; break-after: page; }
section.doc + section.doc { page-break-before: always; break-before: page; }
.toc { margin: 14px 0 0; padding: 14px 18px 10px; border: 1px solid var(--rule); border-radius: 6px; background: #fbfcfd; }
.toc .toc-title { border: 0; margin: 0 0 0.4em; font-size: 13pt; padding: 0; }
.toc ol { padding-left: 1.3em; margin: 0.2em 0; }
.toc ul { list-style: none; padding-left: 0.4em; margin: 0.15em 0 0.5em; font-size: 8.8pt; color: var(--muted); column-count: 2; column-gap: 28px; }
.toc ul li { break-inside: avoid; margin: 0.05em 0; }
.toc > ol > li { margin: 0.3em 0; font-weight: 600; }
.toc a { color: var(--ink); }
.toc ul a { color: var(--muted); font-weight: 400; }
.meta { color: var(--muted); font-size: 9.5pt; }
@page { size: A4; margin: 16mm 14mm 17mm; }
@media print {
  body { max-width: none; padding: 0; font-size: 9.8pt; }
  html { font-size: 9.8pt; }
  h1, h2, h3 { break-after: avoid; page-break-after: avoid; }
  pre, blockquote { break-inside: avoid; page-break-inside: avoid; }
  .toc { break-inside: auto; }
  a { color: var(--ink); }
  a[href^="http"]:not(.bare)::after { content: " (" attr(href) ")"; font-size: 80%; color: var(--muted); word-break: break-all; }
  tr:nth-child(even) td { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
"""

doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MediaTek MT6789 "v6" SLA-enabled security analysis report</title>
<style>{CSS}</style>
</head>
<body>
<header>
<p class="meta">Security analysis report · 2026-12-21 · MediaTek MT6789 (hw code 0x1208) · UFS · 4 GiB · firmware OS1.0.7.0.ULUIDXM</p>
</header>
{sections[0][2]}
{toc_html}
{chr(10).join(s[2] for s in sections[1:])}
</body>
</html>
"""

OUT.write_text(doc, encoding="utf-8")
print("wrote", OUT, len(doc), "bytes")
print("sections:", len(sections), "toc rows:", len(toc_rows))
