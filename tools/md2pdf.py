#!/usr/bin/env python3
"""Minimal, dependency-light Markdown -> PDF for the FitTrack report.

Handles: #..#### headings, paragraphs, **bold**, `code`, bullet/numbered lists,
fenced code blocks, pipe tables, --- rules, > blockquotes. Core fonts are
latin-1 only, so a small unicode->ascii map keeps output clean.
"""
import re
import sys

from fpdf import FPDF

SUBS = {
    "\u2192": "->", "\u2265": ">=", "\u2264": "<=", "\u2260": "!=",
    "\u2026": "...", "\u2013": "-", "\u2014": "--", "\u2019": "'",
    "\u2018": "'", "\u201c": '"', "\u201d": '"', "\u00b7": "-",
    "\U0001f534": "[CRIT]", "\U0001f7e0": "[HIGH]", "\U0001f7e1": "[MED]",
    "\U0001f535": "[LOW]", "\u26a0": "(!)", "\ufe0f": "",
}


def clean(text: str) -> str:
    for k, v in SUBS.items():
        text = text.replace(k, v)
    return text.encode("latin-1", "replace").decode("latin-1")


def inline_md(text: str) -> str:
    """Strip Markdown inline syntax for plain PDF text: links, bold, code."""
    # [label](#anchor) -> label ; [label](url) -> label (url)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)",
                  lambda m: m.group(1) if m.group(2).startswith("#")
                  else f"{m.group(1)} ({m.group(2)})", text)
    text = text.replace("`", "")
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text)
    text = re.sub(r"(?<!\*)\*(?!\*)(.+?)\*", r"\1", text)   # single-* italics
    return text


class PDF(FPDF):
    def header(self):
        if self.page_no() == 1:
            return
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(130)
        self.cell(0, 6, "FitTrack Fitness API - Security Project (Confidential)",
                  align="R")
        self.ln(8)
        self.set_text_color(0)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(130)
        self.cell(0, 6, f"Page {self.page_no()}", align="C")
        self.set_text_color(0)


def write_inline(pdf, text, size=10.5, lh=5.2, indent=0):
    """Render a paragraph with **bold** spans; wraps robustly (incl. long URLs).

    Uses fpdf2 markdown for bold; inline `code` backticks are stripped (the
    Markdown source keeps the monospaced form). wrapmode=CHAR guarantees even an
    unbreakable token (a long URL) fits.
    """
    pdf.set_font("Helvetica", "", size)
    txt = clean(inline_md(text))
    pdf.set_x(pdf.l_margin + indent)
    pdf.multi_cell(pdf.epw - indent, lh, txt, wrapmode="CHAR",
                   new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1.2)


def render_table(pdf, rows):
    if not rows:
        return
    rows = [r for r in rows if not re.match(r"^[\s|:-]+$", r)]
    cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
    ncol = max(len(r) for r in cells)
    cells = [r + [""] * (ncol - len(r)) for r in cells]
    avail = pdf.w - pdf.l_margin - pdf.r_margin
    cw = avail / ncol
    pdf.set_font("Helvetica", "", 8.5)
    line_h = 4.2
    for ri, row in enumerate(cells):
        heights = []
        wrapped = []
        for c in row:
            txt = clean(inline_md(c))
            lines = pdf.multi_cell(cw, line_h, txt, split_only=True, wrapmode="CHAR")
            wrapped.append(lines)
            heights.append(max(1, len(lines)) * line_h)
        rh = max(heights) + 1
        if pdf.get_y() + rh > pdf.page_break_trigger:
            pdf.add_page()
        x0, y0 = pdf.get_x(), pdf.get_y()
        for ci, lines in enumerate(wrapped):
            x = x0 + ci * cw
            pdf.set_xy(x, y0)
            if ri == 0:
                pdf.set_fill_color(230, 236, 245)
                pdf.set_font("Helvetica", "B", 8.5)
            else:
                pdf.set_fill_color(248, 248, 248)
                pdf.set_font("Helvetica", "", 8.5)
            pdf.multi_cell(cw, rh / max(1, len(lines)), "\n".join(lines),
                           border=1, align="L", fill=(ri == 0 or ri % 2 == 0),
                           wrapmode="CHAR")
        pdf.set_xy(x0, y0 + rh)
    pdf.ln(2)


def render(md_path, pdf_path):
    with open(md_path) as f:
        lines = f.readlines()
    pdf = PDF()
    pdf.set_auto_page_break(True, margin=15)
    pdf.set_margins(18, 16, 18)
    pdf.add_page()
    i = 0
    in_code = False
    code_buf = []
    table_buf = []
    para_buf: list[str] = []

    def flush_para():
        if para_buf:
            write_inline(pdf, " ".join(para_buf), 10.5, 5.2)
            para_buf.clear()

    while i < len(lines):
        raw = lines[i].rstrip("\n")
        stripped = raw.strip()

        # A plain paragraph line continues the buffer; anything else flushes it.
        is_meta = bool(re.match(r"^\*\*[^*]+:\*\*", stripped))   # "**Key:** value" line
        is_special = (stripped.startswith(("```", "|", "#", ">", "---", "***", "___"))
                      or not stripped or is_meta
                      or re.match(r"^([-*] |\d+\. )", stripped))
        if not in_code and is_special:
            flush_para()

        if stripped.startswith("```"):
            if in_code:
                pdf.set_font("Courier", "", 8)
                pdf.set_fill_color(244, 244, 244)
                for cl in code_buf:
                    pdf.set_x(pdf.l_margin)
                    pdf.multi_cell(pdf.epw, 4, clean(cl) or " ", fill=True,
                                   wrapmode="CHAR", new_x="LMARGIN", new_y="NEXT")
                pdf.ln(2)
                code_buf = []
            in_code = not in_code
            i += 1
            continue
        if in_code:
            code_buf.append(raw)
            i += 1
            continue

        if stripped.startswith("|"):
            table_buf.append(raw)
            i += 1
            if i >= len(lines) or not lines[i].strip().startswith("|"):
                render_table(pdf, table_buf)
                table_buf = []
            continue

        if not stripped:
            i += 1
            continue

        if stripped.startswith("####"):
            pdf.set_font("Helvetica", "B", 11)
            pdf.ln(1); pdf.multi_cell(0, 5.5, clean(stripped.lstrip("# ").strip())); pdf.ln(1)
        elif stripped.startswith("###"):
            pdf.set_font("Helvetica", "B", 12.5)
            pdf.ln(1.5); pdf.multi_cell(0, 6, clean(stripped.lstrip("# ").strip())); pdf.ln(1)
        elif stripped.startswith("##"):
            # Slide decks: start every "## Slide N" on its own page.
            if re.match(r"^##\s+Slide\b", stripped) and pdf.get_y() > 40:
                pdf.add_page()
            elif pdf.get_y() > pdf.page_break_trigger - 30:
                pdf.add_page()
            pdf.set_font("Helvetica", "B", 15)
            pdf.set_text_color(20, 40, 80)
            pdf.ln(2); pdf.multi_cell(0, 7, clean(stripped.lstrip("# ").strip()))
            pdf.set_text_color(0); pdf.ln(1.5)
        elif stripped.startswith("#"):
            pdf.set_font("Helvetica", "B", 20)
            pdf.set_text_color(20, 40, 80)
            pdf.multi_cell(0, 9, clean(stripped.lstrip("# ").strip()))
            pdf.set_text_color(0); pdf.ln(2)
        elif stripped in ("---", "***", "___"):
            pdf.ln(1); y = pdf.get_y()
            pdf.set_draw_color(200); pdf.line(pdf.l_margin, y, pdf.w - pdf.r_margin, y)
            pdf.ln(3)
        elif stripped.startswith(">"):
            pdf.set_font("Helvetica", "I", 10)
            pdf.set_fill_color(245, 245, 230)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(pdf.epw, 5, clean(inline_md(stripped.lstrip("> ").strip())),
                           fill=True, wrapmode="CHAR", new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1.5)
        elif is_meta:
            write_inline(pdf, stripped, 10.5, 5)
        elif re.match(r"^[-*] ", stripped):
            write_inline(pdf, "- " + stripped[2:], 10.5, 5, indent=4)
        elif re.match(r"^\d+\. ", stripped):
            num = stripped.split(".", 1)[0]
            write_inline(pdf, f"{num}. " + stripped.split(". ", 1)[1], 10.5, 5, indent=4)
        else:
            para_buf.append(stripped)
        i += 1
    flush_para()
    pdf.output(pdf_path)
    print(f"wrote {pdf_path}")


if __name__ == "__main__":
    render(sys.argv[1], sys.argv[2])
