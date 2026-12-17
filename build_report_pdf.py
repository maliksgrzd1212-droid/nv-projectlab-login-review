#!/usr/bin/env python3
"""README.md-den MalikAsgarzada_NVPL_Cyber.pdf hesabatini qurur.

PDF-in mezmunu README.md ile eynidir: ayrica metn burada saxlanilmir.

Istifade:
    .venv/bin/python3 build_report_pdf.py
"""
import os
import re
import sys

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (CondPageBreak, HRFlowable, Paragraph, Preformatted,
                                SimpleDocTemplate, Table, TableStyle)

ROOT = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(ROOT, "README.md")
OUTPUT_PDF = os.path.join(ROOT, "MalikAsgarzada_NVPL_Cyber.pdf")
AUTHOR = "Malik Asgarzada"
TITLE = "NVPL-CY-01 -- Login Security Review"

PAGE_W, PAGE_H = A4
MARGIN = 1.8 * cm
CONTENT_WIDTH = PAGE_W - 2 * MARGIN - 12      # 12 = Frame-in daxili boshlugu
MONO_SIZE = 7.6
MONO_MAX_CHARS = int((CONTENT_WIDTH - 16) // (0.6 * MONO_SIZE))

INK = colors.HexColor("#1F2328")
MUTED = colors.HexColor("#59636E")
PANEL = colors.HexColor("#F6F8FA")
RULE = colors.HexColor("#D1D9E0")
# README-deki rengli emoji-ler PDF shriftinde yoxdur: rengli noqte ile evez olunur
MARKS = {"🔴": "#B42318", "🟠": "#D9480F", "🟡": "#B7791F", "🟢": "#1E7F43"}
LABELS = {"❌": "#B42318", "✅": "#1E7F43"}

# (normal, bold, italic, mono) -- ilk movcud olan desteden istifade edilir
FONT_SETS = [
    ("/System/Library/Fonts/Supplemental/",
     ("Arial.ttf", "Arial Bold.ttf", "Arial Italic.ttf", "Courier New.ttf")),
    ("C:/Windows/Fonts/", ("arial.ttf", "arialbd.ttf", "ariali.ttf", "cour.ttf")),
    ("/usr/share/fonts/truetype/dejavu/",
     ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans-Oblique.ttf", "DejaVuSansMono.ttf")),
]


def register_fonts():
    names = ("NVSans", "NVSans-Bold", "NVSans-Italic", "NVMono")
    for folder, files in FONT_SETS:
        paths = [folder + name for name in files]
        if all(os.path.exists(path) for path in paths):
            for name, path in zip(names, paths):
                pdfmetrics.registerFont(TTFont(name, path))
            pdfmetrics.registerFontFamily("NVSans", normal="NVSans", bold="NVSans-Bold",
                                          italic="NVSans-Italic", boldItalic="NVSans-Bold")
            return
    sys.exit("Unicode shrift tapilmadi (Arial ve ya DejaVu lazimdir).")


def style(name, size, leading=None, font="NVSans", **extra):
    extra.setdefault("textColor", INK)
    return ParagraphStyle(name, fontName=font, fontSize=size, leading=leading or size * 1.42, **extra)


def build_styles():
    heading = dict(font="NVSans-Bold", keepWithNext=True)
    return {
        "h1": style("h1", 19, 24, spaceAfter=4, **heading),
        "h2": style("h2", 14.5, 19, spaceBefore=12, spaceAfter=3, **heading),
        "h3": style("h3", 11.5, 15, spaceBefore=10, spaceAfter=4, **heading),
        "body": style("body", 9.6, spaceAfter=6),
        "lead": style("lead", 9.6, spaceAfter=4, keepWithNext=True),
        "item": style("item", 9.6, leftIndent=16, bulletIndent=5, spaceAfter=2),
        "quote": style("quote", 9.3, textColor=MUTED),
        "cell": style("cell", 8.5, 11.4),
        "head": style("head", 8.5, 11.4, font="NVSans-Bold"),
        "mono": style("mono", MONO_SIZE, 10, font="NVMono"),
    }


def slugify(text):
    """GitHub-un basliq anchor qaydasi: kichik herf, durgu silinir, boshluq -> tire."""
    plain = re.sub(r"[`*]", "", text).strip().lower()
    return "".join(ch for ch in plain if ch.isalnum() or ch in " -_").replace(" ", "-")


def inline(text):
    """Setirdaxili Markdown -> ReportLab markup. Kod parchalari toxunulmaz qalir."""
    codes = []

    def stash(match):
        codes.append(match.group(1))
        return "\x00%d\x00" % (len(codes) - 1)

    def escape(value):
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    markup = escape(re.sub(r"`([^`]*)`", stash, text))
    markup = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", markup)
    markup = re.sub(r"\[([^\]]+)\]\((#[^)]+)\)",
                    r"<a href='\2' color='#0969DA'>\1</a>", markup)
    for mark, color in MARKS.items():
        markup = markup.replace(mark, "<font color='%s'>●</font>" % color)
    for mark, color in LABELS.items():
        markup = re.sub(r"<b>%s\s*(.*?)</b>" % mark,
                        r"<font color='%s'><b>\1</b></font>" % color, markup)
    return re.sub("\x00(\\d+)\x00",
                  lambda m: "<font face='NVMono'>%s</font>" % escape(codes[int(m.group(1))]), markup)


def boxed(content, left_bar=None):
    """Kod ve sitat ucun fonlu chercheve (sehifeler arasi bolunmur)."""
    table = Table([[content]], colWidths=[CONTENT_WIDTH], splitByRow=0,
                  spaceBefore=2, spaceAfter=8)
    commands = [("BACKGROUND", (0, 0), (-1, -1), PANEL),
                ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]
    if left_bar:
        commands.append(("LINEBEFORE", (0, 0), (0, -1), 3, left_bar))
    table.setStyle(TableStyle(commands))
    return table


def data_table(lines, styles):
    rows = [[cell.strip() for cell in line.strip().strip("|").split("|")] for line in lines]
    rows = [row for row in rows if not all(set(cell) <= {"-", ":"} for cell in row)]
    need, floor = [], []
    for col in range(len(rows[0])):
        cells = [(row[col], "NVSans-Bold" if i == 0 else "NVSans") for i, row in enumerate(rows)]
        need.append(max(pdfmetrics.stringWidth(re.sub(r"[`*]", "", c), f, 8.5) for c, f in cells) + 14)
        floor.append(max(pdfmetrics.stringWidth(word, "NVMono" if "`" in c else f, 8.5)
                         for c, f in cells for word in re.sub(r"[`*]", "", c).split(" ") or [""]) + 14)
    # Her sutun evvelce en uzun sozu qeder yer alir, qalan en ehtiyaca gore bolunur
    spare = CONTENT_WIDTH - sum(floor)
    extra = [max(n - f, 1) for n, f in zip(need, floor)]
    widths = [f + spare * e / sum(extra) for f, e in zip(floor, extra)]
    data = [[Paragraph(inline(cell), styles["head" if i == 0 else "cell"]) for cell in row]
            for i, row in enumerate(rows)]
    table = Table(data, colWidths=widths, repeatRows=1, spaceBefore=2, spaceAfter=9,
                  splitByRow=1 if len(data) > 6 else 0)
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, RULE),
        ("BACKGROUND", (0, 0), (-1, 0), PANEL),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return table


def parse(markdown, styles):
    """README-de istifade olunan Markdown alt-coxlugunu flowable-lere chevirir."""
    flow, paragraph = [], []
    lines = markdown.split("\n")
    i = 0

    def flush():
        if paragraph:
            text = " ".join(paragraph)
            key = "lead" if text.rstrip("* ").endswith(":") else "body"
            flow.append(Paragraph(inline(text), styles[key]))
            paragraph.clear()

    def take(belongs):
        nonlocal i
        block = []
        while i < len(lines) and belongs(lines[i]):
            block.append(lines[i])
            i += 1
        return block

    while i < len(lines):
        line = lines[i].rstrip()
        heading = re.match(r"(#{1,3}) (.*)", line)
        item = re.match(r"(- |\d+\. )(.*)", line)
        if line.startswith("```"):
            flush()
            i += 1
            code = take(lambda row: not row.startswith("```"))
            i += 1
            flow.append(boxed(Preformatted("\n".join(code), styles["mono"],
                                           maxLineLength=MONO_MAX_CHARS, newLineChars="")))
            continue
        if line.startswith("|"):
            flush()
            flow.append(data_table(take(lambda row: row.startswith("|")), styles))
            continue
        if line.startswith(">"):
            flush()
            quote = " ".join(row.lstrip("> ") for row in take(lambda row: row.startswith(">")))
            flow.append(boxed(Paragraph(inline(quote), styles["quote"]), left_bar=RULE))
            continue
        if heading:
            flush()
            level, text = len(heading.group(1)), heading.group(2)
            if level == 2:
                # Yeni bolme sehifenin en dibinde bashlamasin
                flow.append(CondPageBreak(4.5 * cm))
            title = Paragraph("<a name='%s'/>%s" % (slugify(text), inline(text)),
                              styles["h%d" % level])
            title.outline = (level, re.sub("[`*%s]" % "".join(MARKS), "", text).strip(" ·"))
            flow.append(title)
            if level < 3:
                rule = HRFlowable(width="100%", thickness=0.6, color=RULE, spaceAfter=8)
                rule.keepWithNext = True
                flow.append(rule)
        elif item:
            flush()
            bullet = "•" if item.group(1) == "- " else item.group(1).strip()
            flow.append(Paragraph(inline(item.group(2)), styles["item"], bulletText=bullet))
        elif not line or line == "---":
            flush()
        else:
            paragraph.append(line.strip())
        i += 1
    flush()
    return flow


class Report(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        outline = getattr(flowable, "outline", None)
        if outline:
            level, text = outline
            key = "o%d" % id(flowable)
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=level - 1)


def chrome(canvas, doc):
    canvas.saveState()
    canvas.setFont("NVSans", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(MARGIN, 1.0 * cm, "NV ProjectLab · Login Security Review (NVPL-CY-01)")
    canvas.drawRightString(PAGE_W - MARGIN, 1.0 * cm, "Səhifə %d" % doc.page)
    canvas.restoreState()


def main():
    register_fonts()
    with open(SOURCE, encoding="utf-8") as handle:
        flow = parse(handle.read(), build_styles())
    document = Report(OUTPUT_PDF, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
                      topMargin=1.6 * cm, bottomMargin=1.7 * cm, title=TITLE, author=AUTHOR)
    document.build(flow, onFirstPage=chrome, onLaterPages=chrome)
    print("Yazildi:", OUTPUT_PDF)
    return 0


if __name__ == "__main__":
    sys.exit(main())
