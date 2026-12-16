#!/usr/bin/env python3
"""README.md ve evidence/ melumatlarindan peshekar gorunushlu
MalikAsgarzada_NVPL_Cyber.pdf hesabatini qurur.

Istifade: REPORT_AUTHOR_DISPLAY / REPORT_AUTHOR_SLUG deyishenlerini
ashagida ozunuzun ad-soyadi ile deyishin, sonra bu skripti ishe salin:
    .venv/bin/python3 build_report_pdf.py
"""
import datetime
import os
import re
import sys

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, Frame, HRFlowable, Image, KeepTogether,
                                 PageBreak, PageTemplate, Paragraph, Preformatted,
                                 Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

# ---------------------------------------------------------------- sazlamalar
REPORT_AUTHOR_DISPLAY = "Malik Asgarzada"   # <-- Bura ozunuzun ad-soyadinizi yazin (boshluqla)
REPORT_AUTHOR_SLUG = "MalikAsgarzada"       # <-- Eyni ad-soyad, chixish fayl adi ucun (boshluqsuz)
REPORT_AUTHOR = REPORT_AUTHOR_DISPLAY
REPORT_TITLE = "Login Security Review"
REPORT_CODE = "NVPL-CY-01"
REPORT_SCENARIO = "Intern Access Portal"

ROOT = os.path.dirname(os.path.abspath(__file__))
EVIDENCE_DIR = os.path.join(ROOT, "evidence")
TESTS_DIR = os.path.join(ROOT, "tests")
OUTPUT_PDF = os.path.join(ROOT, REPORT_AUTHOR_SLUG + "_NVPL_Cyber.pdf")
PAGE_W, PAGE_H = A4
CONTENT_WIDTH = PAGE_W - 4 * cm

# Azerbaycan herflerini (ı, ə, ş, ç, ğ, ö, ü) dogru gostermek ucun Unicode
# dastekli TrueType font qeydiyyatdan kechirilir (baza-14 Helvetica bunlari
# dasteklemir).
FONT_DIR = "/System/Library/Fonts/Supplemental"
pdfmetrics.registerFont(TTFont("NVSans", FONT_DIR + "/Arial.ttf"))
pdfmetrics.registerFont(TTFont("NVSans-Bold", FONT_DIR + "/Arial Bold.ttf"))
pdfmetrics.registerFont(TTFont("NVSans-Italic", FONT_DIR + "/Arial Italic.ttf"))
pdfmetrics.registerFont(TTFont("NVMono", FONT_DIR + "/Courier New.ttf"))
pdfmetrics.registerFont(TTFont("NVMono-Bold", FONT_DIR + "/Courier New Bold.ttf"))
pdfmetrics.registerFontFamily("NVSans", normal="NVSans", bold="NVSans-Bold",
                              italic="NVSans-Italic")

INK = colors.HexColor("#1B2631")
ACCENT = colors.HexColor("#1B4F72")
MUTED = colors.HexColor("#5D6D7E")
PANEL_BG = colors.HexColor("#F4F6F6")
RULE = colors.HexColor("#D5D8DC")
SEVERITY_COLOR = {
    "Critical": colors.HexColor("#922B21"),
    "High": colors.HexColor("#C0392B"),
    "Medium": colors.HexColor("#B9770E"),
    "Low": colors.HexColor("#1E8449"),
}

# Bu layihede README.md-de GitHub-a uygun gorunush uchun istifade olunan
# emoji-ler PDF-de duzgun render olunmur (Arial-de rengli emoji glyph-i
# yoxdur) -- PDF-e kechirilende bunlar sadece chixarilir, yaninda artiq
# sozle (Critical/Duzeldildi ve s.) izah var.
EMOJI_STRIP = re.compile("[⚠️\U0001F534\U0001F7E0\U0001F7E1\U0001F7E2✅⬆]\\s*")
MARKDOWN_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
MARKDOWN_IMAGE = re.compile(r"^!\[([^\]]*)\]\(([^)]+)\)$")


def strip_emoji(text):
    return EMOJI_STRIP.sub("", text)


# ------------------------------------------------------------------ stillər
def build_styles():
    base = getSampleStyleSheet()
    base.add(ParagraphStyle("CoverKicker", parent=base["Normal"], fontName="NVSans",
                            fontSize=12, textColor=MUTED, spaceAfter=4))
    base.add(ParagraphStyle("CoverTitle", parent=base["Title"], fontName="NVSans-Bold",
                            fontSize=28, leading=33, textColor=INK, spaceAfter=4))
    base.add(ParagraphStyle("CoverSubtitle", parent=base["Heading2"], fontName="NVSans-Bold",
                            fontSize=15, textColor=ACCENT, spaceAfter=18))
    base.add(ParagraphStyle("CoverMeta", parent=base["BodyText"], fontName="NVSans",
                            fontSize=10.5, leading=16, textColor=INK))
    base.add(ParagraphStyle("TocTitle", parent=base["Heading1"], fontName="NVSans-Bold",
                            fontSize=17, textColor=INK, spaceAfter=10))
    base.add(ParagraphStyle("Heading1Nv", parent=base["Heading1"], fontName="NVSans-Bold",
                            fontSize=14, textColor=INK, spaceBefore=13, spaceAfter=6,
                            keepWithNext=True))
    base.add(ParagraphStyle("Heading2Nv", parent=base["Heading2"], fontName="NVSans-Bold",
                            fontSize=11.5, textColor=ACCENT, spaceBefore=9, spaceAfter=5,
                            keepWithNext=True))
    base.add(ParagraphStyle("BodyNv", parent=base["BodyText"], fontName="NVSans",
                            fontSize=9.5, leading=13.2))
    base.add(ParagraphStyle("QuoteNv", parent=base["BodyText"], fontName="NVSans-Italic",
                            fontSize=9.8, leading=13.8, textColor=ACCENT,
                            leftIndent=10, borderColor=ACCENT, borderWidth=0,
                            spaceBefore=3, spaceAfter=6))
    base.add(ParagraphStyle("BulletNv", parent=base["BodyNv"], leftIndent=12,
                            bulletIndent=0))
    base.add(ParagraphStyle("MonoNv", parent=base["Code"], fontName="NVMono",
                            fontSize=7.6, leading=10.2, backColor=PANEL_BG,
                            borderPadding=6, borderColor=RULE, borderWidth=0.5))
    base.add(ParagraphStyle("MetaNv", parent=base["BodyText"], fontName="NVSans",
                            fontSize=8.6, textColor=MUTED))
    base.add(ParagraphStyle("CellNv", parent=base["BodyText"], fontName="NVSans",
                            fontSize=8.4, leading=11))
    base.add(ParagraphStyle("CellHeadNv", parent=base["BodyText"], fontName="NVSans-Bold",
                            fontSize=8.4, leading=11, textColor=colors.white))
    base.add(ParagraphStyle("TocH1", parent=base["Normal"], fontName="NVSans-Bold",
                            fontSize=10, leading=13.5, textColor=INK, leftIndent=0,
                            spaceBefore=3))
    base.add(ParagraphStyle("TocH2", parent=base["Normal"], fontName="NVSans",
                            fontSize=9, leading=12, textColor=MUTED, leftIndent=14))
    return base


# -------------------------------------------------------------- markdown -> PDF
MONO_SAFE = str.maketrans({"▶": ">", "◀": "<", "▼": "v", "▲": "^"})


def mono_safe(text):
    """Kod/ASCII diaqram bloklarindaki oxlari (▶◀▼▲) Courier New-in
    dasteklemediyi glyph-lerden ASCII ekvivalentlerine chevirir."""
    return text.translate(MONO_SAFE)


def escape_html(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def clean_heading_text(text):
    """Basliqlardaki xam Markdown simvollarini (backtick, link mötərizələri,
    emoji) tam temizleyir -- hem gorunen basliqda, hem de ondan avtomatik
    qurulan TOC/bookmark girishinde (getPlainText() vasitesile) eyni temiz
    metn gorunsun deye."""
    text = MARKDOWN_LINK.sub(r"\1", strip_emoji(text))
    text = text.replace("`", "").replace("**", "")
    return escape_html(text)


def render_inline_markdown(text):
    text = MARKDOWN_LINK.sub(r"\1", strip_emoji(text))
    text = escape_html(text)
    out, bold_open, i = [], False, 0
    while i < len(text):
        if text[i:i + 2] == "**":
            out.append("<b>" if not bold_open else "</b>")
            bold_open = not bold_open
            i += 2
        elif text[i] == "`":
            closing = text.find("`", i + 1)
            if closing == -1:
                out.append(text[i:])
                break
            out.append("<font face='Courier'>" + text[i + 1:closing] + "</font>")
            i = closing + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def join_wrapped_lines(raw_text):
    merged, inside_code = [], False
    for line in raw_text.strip("\n").split("\n"):
        line = line.rstrip()
        if line.startswith("```"):
            inside_code = not inside_code
            merged.append(line)
            continue
        starts_block = (inside_code or not line or line[0] in "#->|!"
                        or line[:2] in ("- ", "* ")
                        or (line[:1].isdigit() and ". " in line[:4]))
        if starts_block:
            merged.append(line)
        elif merged and merged[-1]:
            merged[-1] = merged[-1] + " " + line
        else:
            merged.append(line)
    return merged


def flush_paragraph(flow, style, buffer):
    if buffer:
        flow.append(Paragraph(render_inline_markdown(" ".join(buffer)), style))
        buffer.clear()


def build_pipe_table(table_lines, styles):
    rows = []
    for line in table_lines:
        if set(line.replace("|", "").strip()) <= {"-", ":", " "}:
            continue
        rows.append([cell.strip() for cell in line.strip("|").split("|")])
    if not rows:
        return None
    n_cols = len(rows[0])
    weights = []
    for col in range(n_cols):
        longest = max(len(re.sub(r"[*`\[\]()]", "", row[col])) for row in rows if col < len(row))
        weights.append(max(longest, 4))
    total_weight = sum(weights)
    col_widths = [CONTENT_WIDTH * w / total_weight for w in weights]
    min_width = 2.0 * cm
    col_widths = [max(w, min_width) for w in col_widths]
    scale = CONTENT_WIDTH / sum(col_widths)
    col_widths = [w * scale for w in col_widths]

    data = []
    for row_index, row in enumerate(rows):
        style_name = "CellHeadNv" if row_index == 0 else "CellNv"
        data.append([Paragraph(render_inline_markdown(cell), styles[style_name]) for cell in row])

    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), INK),
        ("FONTSIZE", (0, 0), (-1, -1), 8.6),
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PANEL_BG]),
    ]))
    return KeepTogether(table)


def render_body_lines(flow, styles, raw_text, heading_registry=None):
    """Markdown proza metnini (basliqlar, siyahilar, kod bloklari, cedveller,
    sitatlar) PDF flowable-lerine chevirir. `heading_registry`-ye heading
    paraqraflari elave olunur ki, TOC onlari tutsun (BaseDocTemplate uchun
    bu artiq avtomatik ishleyir, arqument sadece uygunluq ucundur)."""
    inside_code, code_lines, paragraph_lines, table_lines = False, [], [], []

    def flush_table():
        if table_lines:
            table = build_pipe_table(table_lines, styles)
            if table is not None:
                flow.append(table)
                flow.append(Spacer(1, 8))
            table_lines.clear()

    for line in join_wrapped_lines(raw_text):
        if line.startswith("```"):
            flush_table()
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            if inside_code:
                flow.append(KeepTogether(Preformatted(mono_safe("\n".join(code_lines)), styles["MonoNv"])))
                flow.append(Spacer(1, 6))
                code_lines = []
            inside_code = not inside_code
            continue
        if inside_code:
            code_lines.append(line)
            continue
        if line.startswith("|"):
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            table_lines.append(line)
            continue
        flush_table()
        if "Mündəricata qayıt" in line or "Mündəricata qayit" in line:
            continue
        image_match = MARKDOWN_IMAGE.match(line.strip())
        if image_match:
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            alt_text, img_path = image_match.group(1), image_match.group(2)
            full_path = os.path.join(ROOT, img_path)
            if os.path.exists(full_path):
                block = [Image(full_path, width=10 * cm, height=10 * cm * 0.6, kind="proportional")]
                if alt_text:
                    block += [Spacer(1, 3), Paragraph(render_inline_markdown(alt_text), styles["MetaNv"])]
                flow.append(Spacer(1, 4))
                flow.append(KeepTogether(block))
                flow.append(Spacer(1, 8))
            else:
                flow.append(Paragraph("[Şəkil tapılmadı: " + escape_html(img_path) + "]", styles["MetaNv"]))
            continue
        if line.strip() == "---":
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            flow.append(Spacer(1, 4))
            flow.append(HRFlowable(width="100%", thickness=0.6, color=RULE,
                                   spaceBefore=0, spaceAfter=10))
            continue
        if not line:
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            flow.append(Spacer(1, 3))
        elif line.startswith("### "):
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            flow.append(Paragraph(clean_heading_text(line[4:]), styles["Heading2Nv"]))
        elif line.startswith("## "):
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            flow.append(Paragraph(clean_heading_text(line[3:]), styles["Heading1Nv"]))
        elif line.startswith("- ") or line.startswith("* "):
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            flow.append(Paragraph("&bull;&nbsp; " + render_inline_markdown(line[2:]), styles["BulletNv"]))
        elif line.startswith("> "):
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            flow.append(Paragraph(render_inline_markdown(line[2:]), styles["QuoteNv"]))
        elif line[:1].isdigit() and ". " in line[:4]:
            flush_paragraph(flow, styles["BodyNv"], paragraph_lines)
            flow.append(Paragraph(render_inline_markdown(line), styles["BodyNv"]))
        else:
            paragraph_lines.append(line)
    flush_table()
    flush_paragraph(flow, styles["BodyNv"], paragraph_lines)


# ------------------------------------------------------------------ bolmeler
def split_h2_sections(markdown_text):
    """README-ni '## ' basligina gore boler. Qaytarir: [(baslig_setri, govde), ...]."""
    parts = re.split(r"(?m)^## ", markdown_text)
    sections = []
    for part in parts[1:]:
        title_line, _, body = part.partition("\n")
        sections.append((strip_emoji(title_line.strip()), body))
    return sections


def render_cover(flow, styles, catalog):
    today = datetime.date.today().strftime("%d.%m.%Y")
    counts = {}
    for entry in catalog:
        counts[entry["severity"]] = counts.get(entry["severity"], 0) + 1
    first_id, last_id = catalog[0]["id"], catalog[-1]["id"]
    severity_order = ["Critical", "High", "Medium", "Low"]
    severity_line = " &nbsp;&bull;&nbsp; ".join(
        "<font color='%s'><b>%s</b></font>: %d" % (SEVERITY_COLOR.get(sev, INK), sev, counts[sev])
        for sev in severity_order if sev in counts)

    flow.append(Spacer(1, 2.3 * cm))
    flow.append(Paragraph("NV ProjectLab &mdash; Təhlükəsizlik Auditi", styles["CoverKicker"]))
    flow.append(Paragraph(REPORT_TITLE, styles["CoverTitle"]))
    flow.append(Paragraph(REPORT_CODE + " &mdash; Ssenari: " + REPORT_SCENARIO, styles["CoverSubtitle"]))
    flow.append(HRFlowable(width="38%", thickness=2, color=ACCENT, spaceBefore=0, spaceAfter=16,
                           hAlign="LEFT"))
    flow.append(Paragraph(
        "Bu hesabat NV ProjectLab-in daxili təcrübəçi idarəetmə sistemini "
        "simulyasiya edən «Intern Access Portal» login axınında aparılan "
        "təhlükəsizlik auditinin nəticələrini təqdim edir. "
        "Dəqiq %d fərqli autentifikasiya zəifliyi (%s&ndash;%s) aşkar edilmiş, "
        "avtomatik testlərlə subut olunmuş və tam şəkildə "
        "düzəldilmişdir. Bütün iş yalnız lokal (127.0.0.1 / localhost) "
        "test mühitində aparılmışdır." % (len(catalog), first_id, last_id),
        styles["CoverMeta"]))
    flow.append(Spacer(1, 0.6 * cm))

    meta_rows = [
        ["Hazırlayan", REPORT_AUTHOR_DISPLAY],
        ["Tarix", today],
        ["Mühit", "Yalnız lokal test mühiti (127.0.0.1 / localhost / ::1)"],
        ["Tapıntı sayı", "%d (%s–%s)" % (len(catalog), first_id, last_id)],
        ["Yoxlama nəticəsi", "9/9 EXPLOITABLE (insecure) → 9/9 MITIGATED (hardened)"],
        ["Ciddiyyət bölgüsü", severity_line],
    ]
    meta_table = Table(
        [[Paragraph("<b>%s</b>" % k, styles["CellNv"]), Paragraph(v, styles["CellNv"])] for k, v in meta_rows],
        colWidths=[4.2 * cm, CONTENT_WIDTH - 4.2 * cm])
    meta_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("BACKGROUND", (0, 0), (0, -1), PANEL_BG),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    flow.append(meta_table)
    flow.append(Spacer(1, 0.9 * cm))

    flow.append(Paragraph("TAPINTILARA SÜRƏTLİ BAXIŞ", styles["MetaNv"]))
    flow.append(Spacer(1, 0.2 * cm))
    chip_cols = 3
    chip_rows = [catalog[i:i + chip_cols] for i in range(0, len(catalog), chip_cols)]
    chip_data = []
    for row in chip_rows:
        cells = []
        for entry in row:
            color = SEVERITY_COLOR.get(entry["severity"], INK)
            cells.append(Paragraph(
                "<font color='%s'><b>%s</b></font> &nbsp;&middot;&nbsp; %s<br/>"
                "<font size='7.5' color='#5D6D7E'>%s</font>" % (
                    color, entry["id"], entry["severity"], entry["fix_id"]),
                styles["CellNv"]))
        chip_data.append(cells)
    chip_table = Table(chip_data, colWidths=[CONTENT_WIDTH / chip_cols] * chip_cols)
    chip_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("BACKGROUND", (0, 0), (-1, -1), PANEL_BG),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
    ]))
    flow.append(chip_table)

    flow.append(Spacer(1, 1.6 * cm))
    flow.append(HRFlowable(width="100%", thickness=0.6, color=RULE, spaceAfter=8))
    flow.append(Paragraph(
        "NV ProjectLab &copy; " + today.split(".")[-1] + " &nbsp;&mdash;&nbsp; "
        "Məxfi, yalnız daxili qiymətləndirmə üçün &nbsp;&mdash;&nbsp; "
        "Tam metodologiya və sübutlar üçün bu sənədin qalan hissəsinə bax",
        styles["MetaNv"]))
    flow.append(PageBreak())


def render_toc_page(flow, styles):
    flow.append(Paragraph("Mündəricat", styles["TocTitle"]))
    toc = TableOfContents()
    toc.levelStyles = [styles["TocH1"], styles["TocH2"]]
    flow.append(toc)
    # Burada qesden PageBreak qoyulmur: TOC neçe sehife tutursa tutsun,
    # ardinca gelen mezmun elave bosh sehife yaratmadan, TOC-un bitdiyi
    # yerden davam edir (bax: render_safety_callout ozu "## " basligi
    # ile basladigi ucun keepWithNext samiminicasina novbeti sehifeye
    # kecid lazim olanda ozu edir).


def render_safety_callout(flow, styles, preamble_text, sections):
    status_match = re.search(r"^> (\*\*Status:\*\*.*)$", preamble_text, re.M)
    if status_match:
        flow.append(Paragraph(render_inline_markdown(status_match.group(1)), styles["QuoteNv"]))
        flow.append(Spacer(1, 6))

    callout_body = None
    for title, body in sections:
        if title.startswith("Təhlükəsizlik"):
            callout_body = body
            break
    if callout_body is None:
        return
    inner = []
    render_body_lines(inner, styles, callout_body)
    box = Table([[inner]], colWidths=[CONTENT_WIDTH])
    box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FDEBD0")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#D68910")),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    flow.append(Paragraph("Təhlükəsizlik və Mühit Qaydası", styles["Heading1Nv"]))
    flow.append(box)
    flow.append(Spacer(1, 10))


def render_finding_meta_table(flow, styles, entry):
    sev_color = SEVERITY_COLOR.get(entry["severity"], INK)
    rows = [
        ["Yer", entry["location"]],
        ["Risk səviyyəsi", "<font color='%s'><b>%s</b></font>" % (sev_color, entry["severity"])],
        ["CVSS v3.1", "<b>%s</b> &mdash; <font face='Courier'>%s</font>" % (
            entry["cvss_score"], entry["cvss_vector"])],
        ["OWASP Top 10", entry["owasp"]],
        ["CWE", entry["cwe"]],
    ]
    table = Table(
        [[Paragraph("<b>%s</b>" % k, styles["CellNv"]), Paragraph(v, styles["CellNv"])] for k, v in rows],
        colWidths=[3.4 * cm, CONTENT_WIDTH - 3.4 * cm])
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("BACKGROUND", (0, 0), (0, -1), PANEL_BG),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
    ]))
    flow.append(KeepTogether(table))
    flow.append(Spacer(1, 8))


def render_finding(flow, styles, title, body, entry):
    flow.append(Paragraph(clean_heading_text(title), styles["Heading1Nv"]))
    render_finding_meta_table(flow, styles, entry)
    body_without_html_table = re.sub(r"<table>.*?</table>", "", body, flags=re.S)
    render_body_lines(flow, styles, body_without_html_table)
    flow.append(Spacer(1, 6))


def render_screenshots(flow, styles):
    flow.append(Paragraph("Əlavə B — Bütün Ekran Şəkilləri (tam ölçülü, referans üçün)",
                          styles["Heading1Nv"]))
    flow.append(Paragraph(
        "V1 və V5 bölmələrində eyni şəkillər artıq kiçik ölçüdə, müvafiq izahın "
        "yanında göstərilib; burada hamısı bir yerdə, tam ölçüdə təkrarlanır.",
        styles["MetaNv"]))
    flow.append(Spacer(1, 6))
    names = sorted(f for f in os.listdir(EVIDENCE_DIR) if f.endswith(".png"))
    captions = {
        "shot_01_insecure_login_form.png": "Insecure build — giriş forması",
        "shot_02_insecure_sqli_bypass_dashboard.png": "V1 sübutu — SQLi ilə admin panelin açılması (insecure)",
        "shot_03_hardened_login_form.png": "Hardened build — giriş forması",
        "shot_04_hardened_successful_login_dashboard.png": "Hardened build — normal uğurlu giriş",
        "shot_05_hardened_sqli_rejected.png": "V1 düzəlişi — eyni SQLi payload-ı rədd edilir (hardened)",
        "shot_06_insecure_xss_proof.png": "V5 sübutu — XSS payload-ı HTML kimi icra olunur (insecure)",
        "shot_07_hardened_xss_escaped.png": "V5 düzəlişi — eyni payload escape olunmuş mətn kimi (hardened)",
    }
    for name in names:
        block = [Paragraph("<b>%s</b>" % captions.get(name, name), styles["MetaNv"]),
                Spacer(1, 3),
                Image(os.path.join(EVIDENCE_DIR, name), width=11.5 * cm,
                      height=11.5 * cm * 0.6, kind="proportional"),
                Spacer(1, 12)]
        flow.append(KeepTogether(block))


def render_test_transcripts(flow, styles):
    flow.append(Paragraph("Əlavə A — Avtomatlaşdırılmış Test Çıxışları", styles["Heading1Nv"]))
    for filename, title in (("insecure_build_transcript.txt", "Insecure build — test_insecure_flow.py"),
                            ("hardened_build_transcript.txt", "Hardened build — test_hardened_flow.py")):
        path = os.path.join(EVIDENCE_DIR, filename)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        flow.append(Paragraph(title, styles["Heading2Nv"]))
        flow.append(Preformatted(mono_safe(text), styles["MonoNv"]))
        flow.append(Spacer(1, 10))


# ------------------------------------------------------------------ document
class AuditReportDocument(BaseDocTemplate):
    def __init__(self, filename, **kwargs):
        super().__init__(filename, pagesize=A4,
                         leftMargin=2 * cm, rightMargin=2 * cm,
                         topMargin=2.1 * cm, bottomMargin=2 * cm, **kwargs)
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="normal")
        self.addPageTemplates([PageTemplate(id="all", frames=frame, onPage=self._draw_chrome)])

    def _draw_chrome(self, canvas, doc):
        canvas.saveState()
        canvas.setFont("NVSans", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(2 * cm, PAGE_H - 1.4 * cm,
                          "NV ProjectLab — " + REPORT_TITLE + " (" + REPORT_CODE + ")")
        canvas.drawRightString(PAGE_W - 2 * cm, PAGE_H - 1.4 * cm, REPORT_SCENARIO)
        canvas.setStrokeColor(RULE)
        canvas.line(2 * cm, PAGE_H - 1.5 * cm, PAGE_W - 2 * cm, PAGE_H - 1.5 * cm)
        canvas.line(2 * cm, 1.5 * cm, PAGE_W - 2 * cm, 1.5 * cm)
        canvas.setFont("NVSans", 8)
        canvas.drawCentredString(PAGE_W / 2, 1.1 * cm, "Səhifə %d" % doc.page)
        canvas.drawString(2 * cm, 1.1 * cm, "Məxfi — daxili istifadə üçün")
        canvas.restoreState()

    def afterFlowable(self, flowable):
        if not isinstance(flowable, Paragraph):
            return
        style_name = flowable.style.name
        text = flowable.getPlainText()
        if style_name == "Heading1Nv":
            key = "h1-%d" % id(flowable)
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=0, closed=False)
            self.notify("TOCEntry", (0, text, self.page, key))
        elif style_name == "Heading2Nv":
            key = "h2-%d" % id(flowable)
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=1, closed=True)
            self.notify("TOCEntry", (1, text, self.page, key))


def load_catalog():
    sys.path.insert(0, TESTS_DIR)
    import vulnerabilities_catalog as catalog_module
    catalog_module.self_check()
    return catalog_module.CATALOG


def main():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme_text = handle.read()
    catalog = load_catalog()
    catalog_by_id = {entry["id"]: entry for entry in catalog}

    preamble, _, _ = readme_text.partition("\n## ")
    sections = split_h2_sections(readme_text)

    styles = build_styles()
    flow = []

    render_cover(flow, styles, catalog)
    render_toc_page(flow, styles)
    render_safety_callout(flow, styles, preamble, sections)

    for title, body in sections:
        if title.startswith("Təhlükəsizlik") or title.startswith("Mündəricat"):
            continue
        finding_id = title.split(" ", 1)[0]
        if finding_id in catalog_by_id:
            render_finding(flow, styles, title, body, catalog_by_id[finding_id])
            continue
        flow.append(Paragraph(clean_heading_text(title), styles["Heading1Nv"]))
        render_body_lines(flow, styles, body)

    render_test_transcripts(flow, styles)
    flow.append(PageBreak())
    render_screenshots(flow, styles)

    document = AuditReportDocument(OUTPUT_PDF, title=REPORT_CODE + " -- " + REPORT_AUTHOR_DISPLAY,
                                   author=REPORT_AUTHOR_DISPLAY)
    document.multiBuild(flow)
    print("Yazildi:", OUTPUT_PDF)


if __name__ == "__main__":
    main()
