"""DOCX parser reading paragraphs, w:tbl Markdown tables, m:oMath equations, and extracting word/media/* images."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

import docx as python_docx

from src.text_utils import normalize_nfc

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_M_NS = "http://schemas.openxmlformats.org/officeDocument/2006/math"
_W = f"{{{_W_NS}}}"
_M = f"{{{_M_NS}}}"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def omml_to_text(node: ET.Element) -> str:
    """Recursively convert an Office Math (m:oMath / m:oMathPara) XML element to readable text."""
    tag = _local(node.tag)
    if tag == "t":
        return node.text or ""
    if tag == "f":  # fraction: m:num / m:den
        num = "".join(omml_to_text(c) for c in node if _local(c.tag) == "num").strip()
        den = "".join(omml_to_text(c) for c in node if _local(c.tag) == "den").strip()
        return f"({num})/({den})"
    if tag == "sSup":  # superscript: m:e ^ m:sup
        base = "".join(omml_to_text(c) for c in node if _local(c.tag) == "e").strip()
        sup = "".join(omml_to_text(c) for c in node if _local(c.tag) == "sup").strip()
        return f"{base}^({sup})" if len(sup) > 1 else f"{base}^{sup}"
    if tag == "sSub":  # subscript: m:e _ m:sub
        base = "".join(omml_to_text(c) for c in node if _local(c.tag) == "e").strip()
        sub = "".join(omml_to_text(c) for c in node if _local(c.tag) == "sub").strip()
        return f"{base}_({sub})" if len(sub) > 1 else f"{base}_{sub}"
    if tag == "sSubSup":
        base = "".join(omml_to_text(c) for c in node if _local(c.tag) == "e").strip()
        sub = "".join(omml_to_text(c) for c in node if _local(c.tag) == "sub").strip()
        sup = "".join(omml_to_text(c) for c in node if _local(c.tag) == "sup").strip()
        return f"{base}_{sub}^{sup}"
    if tag == "rad":  # radical: sqrt(...)
        deg = "".join(omml_to_text(c) for c in node if _local(c.tag) == "deg").strip()
        expr = "".join(omml_to_text(c) for c in node if _local(c.tag) == "e").strip()
        return f"root[{deg}]({expr})" if deg else f"sqrt({expr})"
    if tag == "nary":  # integral / summation
        sub = "".join(omml_to_text(c) for c in node if _local(c.tag) == "sub").strip()
        sup = "".join(omml_to_text(c) for c in node if _local(c.tag) == "sup").strip()
        expr = "".join(omml_to_text(c) for c in node if _local(c.tag) == "e").strip()
        sym = "∑"
        pr = node.find(f"{_M}naryPr")
        if pr is not None:
            chr_el = pr.find(f"{_M}chr")
            if chr_el is not None and chr_el.attrib.get(f"{_M}val"):
                sym = chr_el.attrib[f"{_M}val"]
        bounds = f"_{{{sub}}}^{{{sup}}}" if (sub or sup) else ""
        return f"{sym}{bounds}({expr})"
    if tag == "d":  # delimiter parentheses/brackets
        inner = ", ".join(omml_to_text(c).strip() for c in node if _local(c.tag) == "e")
        return f"({inner})"
    return "".join(omml_to_text(child) for child in node)


def _paragraph_xml_to_text(p_elem: ET.Element) -> tuple[str, bool]:
    parts: list[str] = []
    has_math = False
    for child in p_elem:
        tag = _local(child.tag)
        if tag in ("oMath", "oMathPara"):
            has_math = True
            math_txt = omml_to_text(child).strip()
            if math_txt:
                parts.append(f" {math_txt} ")
        elif tag == "r":
            for sub in child:
                if _local(sub.tag) == "t" and sub.text:
                    parts.append(sub.text)
                elif _local(sub.tag) == "tab":
                    parts.append("\t")
                elif _local(sub.tag) == "br":
                    parts.append("\n")
        elif tag == "hyperlink":
            for r in child.findall(f".//{_W}t"):
                if r.text:
                    parts.append(r.text)
    return normalize_nfc("".join(parts)).strip(), has_math


def _table_xml_to_markdown(tbl_elem: ET.Element) -> tuple[str, bool]:
    rows_out: list[list[str]] = []
    has_math = False
    for tr in tbl_elem.findall(f"{_W}tr"):
        row_cells: list[str] = []
        for tc in tr.findall(f"{_W}tc"):
            cell_parts: list[str] = []
            for p in tc.findall(f"{_W}p"):
                txt, hm = _paragraph_xml_to_text(p)
                if hm:
                    has_math = True
                if txt:
                    cell_parts.append(txt)
            row_cells.append(" ".join(cell_parts).replace("|", "\\|").strip())
        if any(row_cells):
            rows_out.append(row_cells)
    if not rows_out:
        return "", has_math
    max_cols = max(len(r) for r in rows_out)
    lines: list[str] = []
    for idx, r in enumerate(rows_out):
        padded = r + [""] * (max_cols - len(r))
        lines.append("| " + " | ".join(padded) + " |")
        if idx == 0:
            lines.append("| " + " | ".join("---" for _ in range(max_cols)) + " |")
    return "\n".join(lines), has_math


def extract_docx_media(raw_bytes: bytes, out_media_dir: Path) -> list[str]:
    """Extract embedded images from word/media/* into out_media_dir safely."""
    saved: list[str] = []
    allowed_exts = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp"}
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for name in sorted(zf.namelist()):
                if not name.startswith("word/media/"):
                    continue
                fname = Path(name).name
                if not fname or Path(fname).suffix.lower() not in allowed_exts:
                    continue
                data = zf.read(name)
                if not data or len(data) > 10 * 1024 * 1024:
                    continue
                out_media_dir.mkdir(parents=True, exist_ok=True)
                target = out_media_dir / fname
                target.write_bytes(data)
                saved.append(str(target))
    except (zipfile.BadZipFile, OSError):
        return []
    return saved


def parse_docx_bytes(
    raw_bytes: bytes,
    *,
    doc_id: str = "",
    originals_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Parse DOCX bytes preserving document order (paragraphs + m:oMath + Markdown tables + media)."""
    doc = python_docx.Document(io.BytesIO(raw_bytes))
    body_xml = ET.fromstring(doc.element.body.xml)
    blocks: list[str] = []
    has_omml = False

    for child in body_xml:
        tag = _local(child.tag)
        if tag == "p":
            txt, hm = _paragraph_xml_to_text(child)
            if hm:
                has_omml = True
            if txt:
                blocks.append(txt)
        elif tag == "tbl":
            md_tbl, hm = _table_xml_to_markdown(child)
            if hm:
                has_omml = True
            if md_tbl:
                blocks.append(md_tbl)

    media_paths: list[str] = []
    if doc_id and originals_dir is not None:
        media_dir = Path(originals_dir) / f"{doc_id}_media"
        media_paths = extract_docx_media(raw_bytes, media_dir)

    full_text = normalize_nfc("\n\n".join(blocks)).strip()
    title = (doc.core_properties.title or (blocks[0][:120] if blocks else "")).strip()
    return {
        "title": title,
        "text": full_text,
        "has_omml_math": has_omml,
        "media_paths": media_paths,
        "page_count": max(1, len(full_text) // 2500),
    }
