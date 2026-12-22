"""Professional Studio Exporters: ReportLab A4 Unicode VN PDF (4-style TTF + Smart Option Grid + PyMuPDF glyph verify), Word (.docx), MD/JSON."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from src.debrander import debrand_text
from src.exam_compiler import sanitize_math_and_pua_text
from src.io_utils import atomic_write_json, atomic_write_text, safe_windows_slug
from src.text_utils import normalize_nfc


def choose_option_grid_columns(options: list[str]) -> int:
    """Smart Option Grid: <= 14 chars -> 4 cols, <= 34 chars -> 2x2 cols, else 1 col."""
    if not options:
        return 1
    max_len = max(len(str(o or "").strip()) for o in options)
    if len(options) == 4 and max_len <= 14:
        return 4
    if len(options) >= 3 and max_len <= 34:
        return 2
    return 1


def _find_vietnamese_ttf_family() -> dict[str, Path]:
    """Locate 4-style Unicode Vietnamese TTF font family on Windows/Linux (never falls back to Helvetica)."""
    win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    candidates = [
        {
            "regular": win_fonts / "arial.ttf",
            "bold": win_fonts / "arialbd.ttf",
            "italic": win_fonts / "ariali.ttf",
            "bold_italic": win_fonts / "arialbi.ttf",
        },
        {
            "regular": win_fonts / "times.ttf",
            "bold": win_fonts / "timesbd.ttf",
            "italic": win_fonts / "timesi.ttf",
            "bold_italic": win_fonts / "timesbi.ttf",
        },
        {
            "regular": win_fonts / "segoeui.ttf",
            "bold": win_fonts / "segoeuib.ttf",
            "italic": win_fonts / "segoeuii.ttf",
            "bold_italic": win_fonts / "segoeuiz.ttf",
        },
        {
            "regular": Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
            "bold": Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
            "italic": Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf"),
            "bold_italic": Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-BoldOblique.ttf"),
        },
    ]
    for fam in candidates:
        if fam["regular"].exists():
            reg = fam["regular"]
            return {
                "regular": reg,
                "bold": fam["bold"] if fam["bold"].exists() else reg,
                "italic": fam["italic"] if fam["italic"].exists() else reg,
                "bold_italic": fam["bold_italic"] if fam["bold_italic"].exists() else reg,
            }
    raise RuntimeError("Không tìm thấy font TTF hỗ trợ Unicode tiếng Việt (arial.ttf / times.ttf / DejaVuSans.ttf)")


def verify_pdf_vietnamese_glyphs(pdf_path: Path | str) -> dict[str, Any]:
    """Read generated PDF back with PyMuPDF and verify zero replacement/broken glyphs."""
    import pymupdf

    doc = pymupdf.open(str(pdf_path))
    try:
        full_text = "\n".join(doc[i].get_text() for i in range(len(doc)))
        bad_repl = full_text.count("\ufffd")
        bad_pua = sum(1 for ch in full_text if (0xE000 <= ord(ch) <= 0xF8FF) or (0x1D400 <= ord(ch) <= 0x1D7FF))
        return {
            "ok": (bad_repl == 0 and bad_pua == 0 and len(full_text.strip()) > 0),
            "pages": len(doc),
            "chars": len(full_text),
            "replacement_chars": bad_repl,
            "pua_tofu_chars": bad_pua,
        }
    finally:
        doc.close()


def _parse_json_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(x) for x in val if str(x).strip()]
    if isinstance(val, str) and val.strip():
        try:
            loaded = json.loads(val)
            if isinstance(loaded, list):
                return [str(x) for x in loaded if str(x).strip()]
        except json.JSONDecodeError:
            pass
    return []


def _pdf_rich_escape(text: str) -> str:
    """XML-escape text for ReportLab and render typographic <sub>/<super> markers cleanly (zero □ tofu)."""
    s, _ = sanitize_math_and_pua_text(text, keep_sub_sup_tags=True)
    esc = xml_escape(_wrap_long_urls(s))
    esc = re.sub(r"\x01SUB([^\x02]+)\x02", r"<sub>\1</sub>", esc)
    esc = re.sub(r"\x01SUP([^\x02]+)\x02", r"<super>\1</super>", esc)
    return esc.replace("\n", "<br/>")


def _wrap_long_urls(text: str, width: int = 55) -> str:
    def _brk(m: re.Match[str]) -> str:
        u = m.group(0)
        return "\u200b".join(u[i : i + width] for i in range(0, len(u), width))

    return re.sub(r"https?://\S{45,}", _brk, text)


def _section_group_for_qtype(qtype: str) -> str:
    qt = (qtype or "ESSAY").upper()
    if qt == "MCQ_4":
        return "MCQ"
    if qt == "TRUE_FALSE_4":
        return "TF"
    return "SHORT"


_SECTION_TITLES: dict[str, tuple[str, str]] = {
    "MCQ": ("CÂU TRẮC NGHIỆM NHIỀU PHƯƠNG ÁN LỰA CHỌN", "Mỗi câu hỏi thí sinh chỉ chọn một phương án đúng nhất."),
    "TF": ("CÂU TRẮC NGHIỆM ĐÚNG SAI", "Trong mỗi ý a), b), c), d) ở mỗi câu, thí sinh chọn Đúng hoặc Sai."),
    "SHORT": ("CÂU TRẢ LỜI NGẮN / TỰ LUẬN ÔN TẬP", "Trình bày ngắn gọn, rõ ràng hoặc điền kết quả chính xác."),
}
_ROMAN = ("I", "II", "III", "IV")


def _debrand_items_for_export(
    draft_meta: dict[str, Any],
    draft_items: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Automatically de-brand AND sanitize Symbol/MathType PUA glyphs before every export (zero tofu boxes)."""
    terms = _parse_json_list(draft_meta.get("custom_remove_terms_json") or draft_meta.get("custom_remove_terms"))
    cleaned_items: list[dict[str, Any]] = []
    for raw in draft_items:
        it = dict(raw)
        for fld in ("edited_text", "question_text", "solution_text", "shared_context_text"):
            val = str(it.get(fld) or "")
            if val:
                c_val, _rm = debrand_text(val, custom_terms=terms)
                c_val, _pua = sanitize_math_and_pua_text(c_val)
                it[fld] = c_val
        opts = _parse_json_list(it.get("options_json") or it.get("options"))
        if opts:
            c_opts = []
            for o in opts:
                co, _rmo = debrand_text(o, custom_terms=terms) if terms else (o, [])
                co, _puo = sanitize_math_and_pua_text(co)
                if co.strip():
                    c_opts.append(co)
            it["options"] = c_opts
            it["options_json"] = json.dumps(c_opts, ensure_ascii=False)
        cleaned_items.append(it)
    return cleaned_items


def export_studio_pdf(
    draft_meta: dict[str, Any],
    draft_items: list[dict[str, Any]],
    output_path: Path | str,
    *,
    separate_answers: bool = True,
    source_urls: list[str] | None = None,
) -> dict[str, Any]:
    """Render A4 Vietnamese Unicode PDF with 4-style TTF, KeepTogether, Smart Option Grid, images, watermark, and PyMuPDF verify."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.pdfmetrics import registerFontFamily
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (
        Image as RLImage,
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    fam = _find_vietnamese_ttf_family()
    pdfmetrics.registerFont(TTFont("VNFont", str(fam["regular"])))
    pdfmetrics.registerFont(TTFont("VNFont-Bold", str(fam["bold"])))
    pdfmetrics.registerFont(TTFont("VNFont-Italic", str(fam["italic"])))
    pdfmetrics.registerFont(TTFont("VNFont-BoldItalic", str(fam["bold_italic"])))
    registerFontFamily(
        "VNFont",
        normal="VNFont",
        bold="VNFont-Bold",
        italic="VNFont-Italic",
        boldItalic="VNFont-BoldItalic",
    )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    draft_items = _debrand_items_for_export(draft_meta, draft_items)
    title = normalize_nfc(str(draft_meta.get("title") or "Tài Liệu Ôn Tập")).strip()
    org_name = normalize_nfc(str(draft_meta.get("org_name") or "")).strip()
    watermark = normalize_nfc(str(draft_meta.get("watermark_text") or "")).strip()
    logo_path = str(draft_meta.get("logo_path") or "").strip()

    page_w, page_h = A4
    margin_lr = 18 * mm
    printable_w = page_w - 2 * margin_lr

    st_title = ParagraphStyle("VNTitle", fontName="VNFont-Bold", fontSize=16, leading=21, alignment=1, spaceAfter=6)
    st_org = ParagraphStyle("VNOrg", fontName="VNFont-Italic", fontSize=10, leading=14, alignment=1, textColor=colors.HexColor("#444444"), spaceAfter=10)
    st_body = ParagraphStyle("VNBody", fontName="VNFont", fontSize=10.5, leading=15, spaceAfter=4)
    st_ctx = ParagraphStyle("VNCtx", fontName="VNFont-Italic", fontSize=10, leading=14, leftIndent=8, textColor=colors.HexColor("#222222"), spaceAfter=6)
    st_h2 = ParagraphStyle("VNH2", fontName="VNFont-Bold", fontSize=12.5, leading=17, spaceBefore=10, spaceAfter=6)

    story: list[Any] = []
    if logo_path and Path(logo_path).exists():
        try:
            from PIL import Image as PILImage

            with PILImage.open(logo_path) as im:
                iw, ih = im.size
            max_logo_w = 32 * mm
            ratio = min(max_logo_w / max(1, iw), (22 * mm) / max(1, ih))
            story.append(RLImage(logo_path, width=iw * ratio, height=ih * ratio))
            story.append(Spacer(1, 3 * mm))
        except Exception:
            pass

    if org_name:
        story.append(Paragraph(xml_escape(org_name), st_org))
    story.append(Paragraph(xml_escape(title), st_title))
    st_sub = ParagraphStyle("VNSub", fontName="VNFont", fontSize=9.5, leading=13, alignment=1, textColor=colors.HexColor("#555555"), spaceAfter=8)
    story.append(
        Paragraph(
            xml_escape(f"Tổng số: {len(draft_items)} câu  |  Họ và tên: ........................................  Lớp: ............"),
            st_sub,
        )
    )
    story.append(Spacer(1, 2 * mm))

    st_sec = ParagraphStyle("VNSec", fontName="VNFont-Bold", fontSize=11.5, leading=16, textColor=colors.HexColor("#1B365D"), spaceBefore=8, spaceAfter=2)
    st_sec_sub = ParagraphStyle("VNSecSub", fontName="VNFont-Italic", fontSize=9.5, leading=13, textColor=colors.HexColor("#555555"), spaceAfter=6)

    seen_contexts: set[str] = set()
    renumbered_answers: list[tuple[int, str, str]] = []
    distinct_groups = {_section_group_for_qtype(str(x.get("question_type") or "ESSAY")) for x in draft_items}
    emit_sections = len(distinct_groups) >= 2 or (len(draft_items) >= 10 and "MCQ" in distinct_groups)
    cur_sec_grp = ""
    sec_num = 0

    for new_idx, item in enumerate(draft_items, start=1):
        if emit_sections:
            grp = _section_group_for_qtype(str(item.get("question_type") or "ESSAY"))
            if grp != cur_sec_grp:
                cur_sec_grp = grp
                sec_title, sec_hint = _SECTION_TITLES[grp]
                roman = _ROMAN[sec_num] if sec_num < len(_ROMAN) else str(sec_num + 1)
                sec_num += 1
                story.append(Paragraph(f"PHẦN {roman}. {xml_escape(sec_title)}", st_sec))
                story.append(Paragraph(xml_escape(sec_hint), st_sec_sub))
        ctx_id = str(item.get("shared_context_id") or "")
        ctx_txt = normalize_nfc(str(item.get("shared_context_text") or "")).strip()
        if ctx_id and ctx_txt and ctx_id not in seen_contexts:
            seen_contexts.add(ctx_id)
            story.append(Paragraph(xml_escape(ctx_txt).replace("\n", "<br/>"), st_ctx))

        q_text = normalize_nfc(str(item.get("edited_text") or item.get("question_text") or "")).strip()
        options = _parse_json_list(item.get("options_json") or item.get("options"))
        img_paths = _parse_json_list(item.get("image_paths_json") or item.get("image_paths"))
        ans_key = normalize_nfc(str(item.get("answer_key") or "")).strip()
        sol_txt = normalize_nfc(str(item.get("solution_text") or "")).strip()
        renumbered_answers.append((new_idx, ans_key, sol_txt))

        block: list[Any] = [
            Paragraph(f"<b>Câu {new_idx}.</b> {_pdf_rich_escape(q_text)}", st_body)
        ]

        # Embed question diagrams scaled <= 75% printable width
        for img_p in img_paths:
            if not Path(img_p).exists():
                continue
            try:
                from PIL import Image as PILImage

                with PILImage.open(img_p) as im:
                    iw, ih = im.size
                max_w = printable_w * 0.75
                max_h = 85 * mm
                scale = min(max_w / max(1, iw), max_h / max(1, ih), 1.0)
                block.append(RLImage(img_p, width=iw * scale, height=ih * scale))
                block.append(Spacer(1, 2 * mm))
            except Exception:
                continue

        if options:
            cols = choose_option_grid_columns(options)
            if cols == 1:
                for opt in options:
                    block.append(Paragraph(_pdf_rich_escape(opt), st_body))
            else:
                rows_grid: list[list[Any]] = []
                for i in range(0, len(options), cols):
                    chunk = [Paragraph(_pdf_rich_escape(o), st_body) for o in options[i : i + cols]]
                    while len(chunk) < cols:
                        chunk.append(Paragraph("", st_body))
                    rows_grid.append(chunk)
                col_w = printable_w / cols
                tbl = Table(rows_grid, colWidths=[col_w] * cols)
                tbl.setStyle(
                    TableStyle(
                        [
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("LEFTPADDING", (0, 0), (-1, -1), 2),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                            ("TOPPADDING", (0, 0), (-1, -1), 1),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                        ]
                    )
                )
                block.append(tbl)

        block.append(Spacer(1, 3 * mm))
        story.append(KeepTogether(block))

    # Auto-renumbered Answer Key table & Detailed Solutions at end
    if separate_answers and any(a or s for _i, a, s in renumbered_answers):
        story.append(PageBreak())
        story.append(Paragraph("BẢNG ĐÁP ÁN (TỰ ĐỘNG ĐÁNH SỐ KHỚP ĐỀ)", st_h2))
        ans_rows: list[list[Any]] = []
        cols_ans = 5
        for i in range(0, len(renumbered_answers), cols_ans):
            chunk_cells = [
                Paragraph(f"<b>Câu {num}:</b> {xml_escape(ans or '—')}", st_body)
                for num, ans, _s in renumbered_answers[i : i + cols_ans]
            ]
            while len(chunk_cells) < cols_ans:
                chunk_cells.append(Paragraph("", st_body))
            ans_rows.append(chunk_cells)
        ans_tbl = Table(ans_rows, colWidths=[printable_w / cols_ans] * cols_ans)
        ans_tbl.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8f9fa")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ans_tbl)
        story.append(Spacer(1, 5 * mm))

        sols = [(num, ans, sol) for num, ans, sol in renumbered_answers if sol]
        if sols:
            story.append(Paragraph("HƯỚNG DẪN GIẢI CHI TIẾT", st_h2))
            for num, ans, sol in sols:
                prefix = f"<b>Câu {num} ({xml_escape(ans)}):</b> " if ans else f"<b>Câu {num}:</b> "
                story.append(Paragraph(prefix + xml_escape(_wrap_long_urls(sol)).replace("\n", "<br/>"), st_body))

    if source_urls:
        story.append(Spacer(1, 6 * mm))
        story.append(Paragraph("PHỤ LỤC NGUỒN THAM KHẢO", st_h2))
        for idx, u in enumerate(source_urls[:40], start=1):
            story.append(Paragraph(f"[{idx}] {xml_escape(_wrap_long_urls(u))}", st_body))

    class _NumberedCanvas(object):
        pass

    from reportlab.pdfgen import canvas as rl_canvas

    class _StudioCanvas(rl_canvas.Canvas):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._saved_page_states: list[dict[str, Any]] = []

        def showPage(self) -> None:
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            total_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._draw_chrome(total_pages)
                super().showPage()
            super().save()

        def _draw_chrome(self, total_pages: int) -> None:
            self.saveState()
            if watermark:
                self.setFont("VNFont-Bold", 38)
                self.setFillColorRGB(0.85, 0.85, 0.85, alpha=0.35)
                self.translate(page_w / 2.0, page_h / 2.0)
                self.rotate(45)
                self.drawCentredString(0, 0, watermark[:40])
                self.restoreState()
                self.saveState()
            self.setFont("VNFont", 8.5)
            self.setFillColorRGB(0.4, 0.4, 0.4)
            if org_name:
                self.drawString(margin_lr, page_h - 12 * mm, org_name[:80])
            self.drawRightString(page_w - margin_lr, 10 * mm, f"Trang {self._pageNumber}/{total_pages}")
            self.restoreState()

    doc = SimpleDocTemplate(
        str(out),
        pagesize=A4,
        leftMargin=margin_lr,
        rightMargin=margin_lr,
        topMargin=18 * mm,
        bottomMargin=16 * mm,
        title=title,
    )
    doc.build(story, canvasmaker=_StudioCanvas)
    glyph_check = verify_pdf_vietnamese_glyphs(out)
    return {"path": str(out), "question_count": len(draft_items), "glyph_check": glyph_check}


def export_studio_docx(
    draft_meta: dict[str, Any],
    draft_items: list[dict[str, Any]],
    output_path: Path | str,
    *,
    separate_answers: bool = True,
    source_urls: list[str] | None = None,
) -> dict[str, Any]:
    """Export clean Word .docx with Arial Unicode font, keep_with_next, cantSplit, Smart Option Grid, and answer table."""
    import docx as python_docx
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Inches, Pt

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    draft_items = _debrand_items_for_export(draft_meta, draft_items)
    title = normalize_nfc(str(draft_meta.get("title") or "Tài Liệu Ôn Tập")).strip()
    org_name = normalize_nfc(str(draft_meta.get("org_name") or "")).strip()
    logo_path = str(draft_meta.get("logo_path") or "").strip()

    doc = python_docx.Document()
    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Arial"
    normal_style.font.size = Pt(11)

    section = doc.sections[0]
    if org_name:
        hdr_p = section.header.paragraphs[0]
        hdr_p.text = org_name
        hdr_p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    ftr_p = section.footer.paragraphs[0]
    ftr_p.text = f"{title} — {org_name}" if org_name else title
    ftr_p.alignment = WD_ALIGN_PARAGRAPH.CENTER

    if logo_path and Path(logo_path).exists():
        try:
            p_logo = doc.add_paragraph()
            p_logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p_logo.add_run().add_picture(logo_path, width=Inches(0.85))
        except Exception:
            pass

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_t = p_title.add_run(title)
    run_t.bold = True
    run_t.font.size = Pt(15)
    run_t.font.name = "Arial"

    def _set_table_borderless(tbl: Any) -> None:
        tblPr = tbl._tbl.tblPr
        borders = OxmlElement("w:tblBorders")
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
            el = OxmlElement(f"w:{edge}")
            el.set(qn("w:val"), "none")
            borders.append(el)
        tblPr.append(borders)

    def _set_row_cant_split(row: Any) -> None:
        trPr = row._tr.get_or_add_trPr()
        trPr.append(OxmlElement("w:cantSplit"))

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_sub = p_sub.add_run(f"Tổng số: {len(draft_items)} câu  |  Họ và tên: ........................................  Lớp: ............")
    r_sub.italic = True
    r_sub.font.size = Pt(10)

    seen_contexts: set[str] = set()
    renumbered_answers: list[tuple[int, str, str]] = []
    distinct_groups = {_section_group_for_qtype(str(x.get("question_type") or "ESSAY")) for x in draft_items}
    emit_sections = len(distinct_groups) >= 2 or (len(draft_items) >= 10 and "MCQ" in distinct_groups)
    cur_sec_grp = ""
    sec_num = 0

    for new_idx, item in enumerate(draft_items, start=1):
        if emit_sections:
            grp = _section_group_for_qtype(str(item.get("question_type") or "ESSAY"))
            if grp != cur_sec_grp:
                cur_sec_grp = grp
                sec_title, sec_hint = _SECTION_TITLES[grp]
                roman = _ROMAN[sec_num] if sec_num < len(_ROMAN) else str(sec_num + 1)
                sec_num += 1
                p_sec = doc.add_paragraph()
                r_sec = p_sec.add_run(f"PHẦN {roman}. {sec_title}")
                r_sec.bold = True
                r_sec.font.size = Pt(12)
                p_sh = doc.add_paragraph()
                r_sh = p_sh.add_run(sec_hint)
                r_sh.italic = True
                r_sh.font.size = Pt(10)
        ctx_id = str(item.get("shared_context_id") or "")
        ctx_txt = normalize_nfc(str(item.get("shared_context_text") or "")).strip()
        if ctx_id and ctx_txt and ctx_id not in seen_contexts:
            seen_contexts.add(ctx_id)
            p_ctx = doc.add_paragraph()
            r_ctx = p_ctx.add_run(ctx_txt)
            r_ctx.italic = True

        q_text = normalize_nfc(str(item.get("edited_text") or item.get("question_text") or "")).strip()
        options = _parse_json_list(item.get("options_json") or item.get("options"))
        img_paths = _parse_json_list(item.get("image_paths_json") or item.get("image_paths"))
        ans_key = normalize_nfc(str(item.get("answer_key") or "")).strip()
        sol_txt = normalize_nfc(str(item.get("solution_text") or "")).strip()
        renumbered_answers.append((new_idx, ans_key, sol_txt))

        p_q = doc.add_paragraph()
        p_q.paragraph_format.keep_with_next = bool(options or img_paths)
        r_num = p_q.add_run(f"Câu {new_idx}. ")
        r_num.bold = True
        p_q.add_run(q_text)

        for img_p in img_paths:
            if Path(img_p).exists():
                try:
                    p_img = doc.add_paragraph()
                    p_img.paragraph_format.keep_with_next = bool(options)
                    p_img.add_run().add_picture(img_p, width=Inches(4.2))
                except Exception:
                    continue

        if options:
            cols = choose_option_grid_columns(options)
            if cols == 1:
                for opt in options:
                    doc.add_paragraph(opt)
            else:
                num_rows = (len(options) + cols - 1) // cols
                tbl = doc.add_table(rows=num_rows, cols=cols)
                _set_table_borderless(tbl)
                for r_i in range(num_rows):
                    _set_row_cant_split(tbl.rows[r_i])
                    for c_i in range(cols):
                        idx = r_i * cols + c_i
                        tbl.cell(r_i, c_i).text = options[idx] if idx < len(options) else ""

    if separate_answers and any(a or s for _i, a, s in renumbered_answers):
        doc.add_page_break()
        p_ah = doc.add_paragraph()
        r_ah = p_ah.add_run("BẢNG ĐÁP ÁN (TỰ ĐỘNG ĐÁNH SỐ KHỚP ĐỀ)")
        r_ah.bold = True
        cols_a = 5
        rows_a = (len(renumbered_answers) + cols_a - 1) // cols_a
        t_ans = doc.add_table(rows=rows_a, cols=cols_a)
        for r_i in range(rows_a):
            _set_row_cant_split(t_ans.rows[r_i])
            for c_i in range(cols_a):
                idx = r_i * cols_a + c_i
                if idx < len(renumbered_answers):
                    q_n, a_k, _s = renumbered_answers[idx]
                    t_ans.cell(r_i, c_i).text = f"Câu {q_n}: {a_k or '—'}"

        sols = [(n, a, s) for n, a, s in renumbered_answers if s]
        if sols:
            p_sh = doc.add_paragraph()
            p_sh.add_run("HƯỚNG DẪN GIẢI CHI TIẾT").bold = True
            for n, a, s in sols:
                p_s = doc.add_paragraph()
                p_s.add_run(f"Câu {n} ({a}): " if a else f"Câu {n}: ").bold = True
                p_s.add_run(s)

    if source_urls:
        p_rh = doc.add_paragraph()
        p_rh.add_run("PHỤ LỤC NGUỒN THAM KHẢO").bold = True
        for i, u in enumerate(source_urls[:40], start=1):
            doc.add_paragraph(f"[{i}] {u}")

    doc.save(str(out))
    return {"path": str(out), "question_count": len(draft_items)}


def export_studio_markdown_and_json(
    draft_meta: dict[str, Any],
    draft_items: list[dict[str, Any]],
    exports_dir: Path | str,
) -> dict[str, str]:
    """Export auto-renumbered Markdown and Quiz JSON into exports_dir."""
    draft_items = _debrand_items_for_export(draft_meta, draft_items)
    title = normalize_nfc(str(draft_meta.get("title") or "Tài Liệu Ôn Tập")).strip()
    slug = safe_windows_slug(title)
    out_dir = Path(exports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    md_lines = [f"# {title}\n"]
    json_items: list[dict[str, Any]] = []
    answers: list[tuple[int, str, str]] = []

    for new_idx, item in enumerate(draft_items, start=1):
        q_text = normalize_nfc(str(item.get("edited_text") or item.get("question_text") or "")).strip()
        options = _parse_json_list(item.get("options_json") or item.get("options"))
        ans = normalize_nfc(str(item.get("answer_key") or "")).strip()
        sol = normalize_nfc(str(item.get("solution_text") or "")).strip()
        answers.append((new_idx, ans, sol))

        md_lines.append(f"**Câu {new_idx}.** {q_text}")
        for o in options:
            md_lines.append(f"- {o}")
        md_lines.append("")
        json_items.append(
            {
                "number": new_idx,
                "question_type": str(item.get("question_type") or "ESSAY"),
                "question": q_text,
                "options": options,
                "answer_key": ans,
                "solution": sol,
                "source_doc_id": str(item.get("source_doc_id") or ""),
            }
        )

    if any(a or s for _n, a, s in answers):
        md_lines.append("## Bảng Đáp Án")
        md_lines.append("| Câu | Đáp án |")
        md_lines.append("| --- | --- |")
        for n, a, _s in answers:
            md_lines.append(f"| {n} | {a or '—'} |")
        md_lines.append("")

    md_path = out_dir / f"{slug}.studio.md"
    json_path = out_dir / f"{slug}.studio.json"
    atomic_write_text(md_path, "\n".join(md_lines), encoding="utf-8")
    atomic_write_json(json_path, {"title": title, "org_name": draft_meta.get("org_name", ""), "items": json_items})
    return {"md_path": str(md_path), "json_path": str(json_path)}
