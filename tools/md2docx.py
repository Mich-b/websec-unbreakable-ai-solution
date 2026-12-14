"""Converts docs/verslag.md (a small Markdown subset) to a .docx with python-docx.

Supported: headings (#..###), paragraphs, bullet and numbered lists, pipe tables, images (![alt](path)),
horizontal rules, inline **bold**, *italic*, `code` and [links](url).
Usage: python tools/md2docx.py docs/verslag.md docs/verslag.docx
"""
import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

INLINE = re.compile(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\[[^\]]+\]\([^)]+\)|<https?://[^>]+>)")


def add_hyperlink(par, text, url):
    rel = par.part.relate_to(url, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink", is_external=True)
    link = OxmlElement("w:hyperlink")
    link.set(qn("r:id"), rel)
    run = OxmlElement("w:r")
    rpr = OxmlElement("w:rPr")
    color = OxmlElement("w:color"); color.set(qn("w:val"), "1F5FAD"); rpr.append(color)
    u = OxmlElement("w:u"); u.set(qn("w:val"), "single"); rpr.append(u)
    run.append(rpr)
    t = OxmlElement("w:t"); t.text = text; t.set(qn("xml:space"), "preserve"); run.append(t)
    link.append(run)
    par._p.append(link)


def add_inline(par, text, size=None):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**"):
            r = par.add_run(part[2:-2]); r.bold = True
        elif part.startswith("`"):
            r = par.add_run(part[1:-1]); r.font.name = "Consolas"; r.font.color.rgb = RGBColor(0x8B, 0x1A, 0x1A)
        elif part.startswith("["):
            m = re.match(r"\[([^\]]+)\]\(([^)]+)\)", part)
            if m.group(2).startswith("http"):
                add_hyperlink(par, m.group(1), m.group(2)); continue
            r = par.add_run(m.group(1)); r.italic = True
        elif part.startswith("<http"):
            add_hyperlink(par, part[1:-1], part[1:-1]); continue
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            r = par.add_run(part[1:-1]); r.italic = True
        else:
            r = par.add_run(part)
        if size:
            r.font.size = size


def set_cell_shade(cell, hex_color):
    tcpr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd"); shd.set(qn("w:val"), "clear"); shd.set(qn("w:color"), "auto"); shd.set(qn("w:fill"), hex_color)
    tcpr.append(shd)


def convert(src: Path, dst: Path):
    doc = Document()
    st = doc.styles["Normal"]; st.font.name = "Calibri"; st.font.size = Pt(10.5)
    for s in doc.sections:
        s.left_margin = s.right_margin = Cm(2); s.top_margin = s.bottom_margin = Cm(2)
    lines = src.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.strip() == "---":
            i += 1; continue
        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            h = doc.add_heading(level=min(level, 3))
            add_inline(h, line[level:].strip())
            i += 1; continue
        m = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", line.strip())
        if m:
            img = (src.parent / m.group(2)).resolve()
            if img.exists():
                doc.add_picture(str(img), width=Cm(17))
                cap = doc.add_paragraph(); r = cap.add_run(m.group(1)); r.italic = True; r.font.size = Pt(9)
            i += 1; continue
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                if not re.match(r"^\|[\s:|-]+\|$", lines[i]):
                    rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            t = doc.add_table(rows=len(rows), cols=len(rows[0]))
            t.style = "Table Grid"; t.alignment = WD_TABLE_ALIGNMENT.CENTER
            for r_i, row in enumerate(rows):
                for c_i, val in enumerate(row[: len(rows[0])]):
                    cell = t.cell(r_i, c_i); cell.text = ""
                    add_inline(cell.paragraphs[0], val, size=Pt(8.5))
                    if r_i == 0:
                        for run in cell.paragraphs[0].runs:
                            run.bold = True
                        set_cell_shade(cell, "DDE6F2")
            doc.add_paragraph()
            continue
        if re.match(r"^\s*([*-]|\d+\.)\s", line):
            num = re.match(r"^\s*(\d+)\.", line)
            text = re.sub(r"^\s*([*-]|\d+\.)\s+", "", line)
            i += 1
            while i < len(lines) and lines[i].startswith("  ") and lines[i].strip() and not re.match(r"^\s*([*-]|\d+\.)\s", lines[i]):
                text += " " + lines[i].strip(); i += 1
            if num:  # keep the source number: Word's "List Number" would continue numbering across lists
                p = doc.add_paragraph()
                p.paragraph_format.left_indent = Cm(0.9); p.paragraph_format.first_line_indent = Cm(-0.5)
                add_inline(p, f"{num.group(1)}. {text}")
            else:
                p = doc.add_paragraph(style="List Bullet")
                add_inline(p, text)
            continue
        para = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r"^(#|\||!\[|\s*([*-]|\d+\.)\s|---)", lines[i]):
            para.append(lines[i].strip()); i += 1
        add_inline(doc.add_paragraph(), " ".join(para))
    doc.save(dst)


if __name__ == "__main__":
    convert(Path(sys.argv[1]), Path(sys.argv[2]))
    print("written", sys.argv[2])
