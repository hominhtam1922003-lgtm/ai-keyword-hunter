"""Persistent single-worker extractor: job_uuid IPC (0.25s poll), charset tournament, colspan/rowspan grid, XY-Cut PDF triage, JSON-LD/OG dates."""

from __future__ import annotations

import json
import multiprocessing
import queue
import re
import threading
import time
import uuid
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import charset_normalizer
from bs4 import BeautifulSoup, Tag

from src.asset_resolver import resolve_assets_from_html, resolve_assets_from_soup
from src.config import (
    IPC_DIR,
    IPC_POLL_SECONDS,
    MAX_CHARS_PER_PDF_PAGE,
    MAX_HTML_BYTES,
    MAX_HUB_OUTLINKS,
    MAX_PDF_BYTES,
    MAX_PDF_PAGES,
    MAX_PDF_PIXELS_PER_PAGE,
    MAX_STORED_CONTENT_CHARS,
    TASK_TIMEOUT_SECONDS,
)
from src.io_utils import atomic_write_json
from src.security import (
    DecompressionBombError,
    SSRFSecurityError,
    check_pdf_safety,
    is_docx_bytes,
    is_pdf_bytes,
    safe_http_get,
    strip_hidden_html,
)
from src.text_utils import (
    canonicalize_url,
    detect_access_wall,
    detect_vietnamese_mojibake,
    normalize_nfc,
    repair_pdf_text,
    strip_pdf_running_headers_footers,
)

_MAX_TABLE_DIM = 64
# Serialize heavy CPU HTML/PDF parsing to 1 thread at a time so Tkinter GUI never starves for the Python GIL
_CPU_PARSE_SEM = threading.Semaphore(1)
_HIDDEN_STYLE_RE = re.compile(r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|font-size\s*:\s*0(?:px|em|rem)?\s*(?:;|$))", re.I)
_MAIN_CONTENT_SEL = ("article", "main", "[role='main']", ".entry-content", ".post-content", ".article-content", ".content-detail", "#content", ".box-question", ".detail-content")
_LICENSE_RE = re.compile(
    r"(creative\s+commons|cc\s+by(?:-sa|-nc|-nd)?|mit\s+license|apache\s+2\.0|all\s+rights\s+reserved|bản\s+quyền\s+thuộc|©\s*\d{4})",
    re.I,
)
_META_CHARSET_RE = re.compile(rb'charset=["\']?\s*([A-Za-z0-9._-]+)', re.I)
_ISO_DATE_RE = re.compile(r"\b(20\d{2}|19\d{2})-(\d{2})-(\d{2})\b")


def decode_html_tournament(raw_bytes: bytes, content_type: str = "") -> tuple[str, str]:
    """Multi-candidate charset tournament: BOM -> meta charset -> UTF-8 strict -> charset_normalizer -> windows-1258/header."""
    if not raw_bytes:
        return "", "utf-8"

    # 1. BOM check
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes[3:].decode("utf-8", errors="replace"), "utf-8-sig"
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw_bytes.decode("utf-16", errors="replace"), "utf-16"

    # 2. Fast-path UTF-8 strict (0.1ms in C — skips slow charset_normalizer on 98% of modern VN web pages)
    try:
        utf8_fast = raw_bytes.decode("utf-8", errors="strict")
        if not detect_vietnamese_mojibake(utf8_fast[:4000]):
            return utf8_fast, "utf-8"
    except UnicodeDecodeError:
        pass

    candidates: list[str] = []
    m_meta = _META_CHARSET_RE.search(raw_bytes[:4096])
    if m_meta:
        candidates.append(m_meta.group(1).decode("ascii", errors="ignore").lower())

    candidates.append("utf-8")

    try:
        best_match = charset_normalizer.from_bytes(raw_bytes[:32768]).best()
        if best_match and best_match.encoding:
            candidates.append(best_match.encoding.lower())
    except Exception:
        pass

    ct_low = (content_type or "").lower()
    if "charset=" in ct_low:
        candidates.append(ct_low.split("charset=", 1)[1].split(";", 1)[0].strip())
    candidates.extend(["windows-1258", "cp1252"])

    seen: set[str] = set()
    best_text = ""
    best_enc = "utf-8"
    best_penalty = float("inf")

    for enc in candidates:
        if not enc or enc in seen:
            continue
        seen.add(enc)
        try:
            decoded = raw_bytes.decode(enc, errors="strict") if enc == "utf-8" else raw_bytes.decode(enc, errors="replace")
        except (UnicodeDecodeError, LookupError):
            if enc == "utf-8":
                decoded = raw_bytes.decode("utf-8", errors="replace")
                enc_label = "utf-8-replace"
            else:
                continue
        else:
            enc_label = enc

        repl_ratio = decoded.count("\ufffd") / max(1, len(decoded))
        moji_pen = 0.5 if detect_vietnamese_mojibake(decoded[:4000]) else 0.0
        penalty = repl_ratio * 10.0 + moji_pen + (0.0 if enc_label == "utf-8" else 0.01)
        if penalty < best_penalty:
            best_penalty = penalty
            best_text = decoded
            best_enc = enc_label
        if penalty == 0.0:
            break

    return best_text, best_enc


def _parse_int_span(val: Any, default: int = 1) -> int:
    try:
        n = int(str(val).strip())
        return max(1, min(_MAX_TABLE_DIM, n))
    except (TypeError, ValueError):
        return default


def html_table_to_markdown(table_tag: Tag) -> str:
    """Expand HTML <table> with colspan/rowspan safely into a 2D grid and render Markdown table."""
    rows = table_tag.find_all("tr")
    if not rows:
        return ""
    grid: list[list[str]] = []
    occupied: dict[tuple[int, int], str] = {}
    max_cols = 0

    for r_idx, tr in enumerate(rows[:_MAX_TABLE_DIM * 4]):
        cells = tr.find_all(["th", "td"], recursive=False)
        if not cells:
            cells = tr.find_all(["th", "td"])
        c_idx = 0
        row_out: list[str] = []
        for cell in cells:
            while (r_idx, c_idx) in occupied:
                row_out.append(occupied[(r_idx, c_idx)])
                c_idx += 1
                if c_idx >= _MAX_TABLE_DIM:
                    break
            if c_idx >= _MAX_TABLE_DIM:
                break
            text = re.sub(r"\s+", " ", normalize_nfc(cell.get_text(" ", strip=True))).replace("|", "\\|").strip()
            colspan = _parse_int_span(cell.get("colspan"), 1)
            rowspan = _parse_int_span(cell.get("rowspan"), 1)
            colspan = min(colspan, _MAX_TABLE_DIM - c_idx)
            for dr in range(rowspan):
                for dc in range(colspan):
                    if dr == 0 and dc == 0:
                        continue
                    occupied[(r_idx + dr, c_idx + dc)] = text if dc == 0 else ""
            row_out.append(text)
            for _ in range(1, colspan):
                row_out.append("")
            c_idx += colspan

        while (r_idx, c_idx) in occupied and c_idx < _MAX_TABLE_DIM:
            row_out.append(occupied[(r_idx, c_idx)])
            c_idx += 1
        if row_out:
            max_cols = max(max_cols, len(row_out))
            grid.append(row_out)

    if not grid or max_cols == 0:
        return ""

    md_lines: list[str] = []
    for idx, r in enumerate(grid):
        padded = r + [""] * (max_cols - len(r))
        md_lines.append("| " + " | ".join(padded) + " |")
        if idx == 0:
            md_lines.append("| " + " | ".join("---" for _ in range(max_cols)) + " |")
    return "\n".join(md_lines)


def _bound_and_validate_date(raw_val: str | None) -> str | None:
    if not raw_val:
        return None
    m = _ISO_DATE_RE.search(str(raw_val))
    if not m:
        return None
    try:
        dt = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None
    today_plus_1 = date.today().toordinal() + 1
    if dt.year < 2000 or dt.toordinal() > today_plus_1:
        return None
    return dt.isoformat()


def extract_best_date(soup: BeautifulSoup, html: str, base_url: str, *, use_htmldate: bool = True) -> tuple[str | None, str]:
    """Date priority: JSON-LD -> OG -> meta -> htmldate, bounded to 2000..today+1."""
    # 1. JSON-LD
    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        try:
            data = json.loads(script.string or script.get_text() or "")
        except json.JSONDecodeError:
            continue
        items = data if isinstance(data, list) else [data]
        for obj in items:
            if not isinstance(obj, dict):
                continue
            nodes = [obj]
            if isinstance(obj.get("@graph"), list):
                nodes.extend(x for x in obj["@graph"] if isinstance(x, dict))
            for node in nodes:
                for key in ("datePublished", "dateCreated", "dateModified"):
                    dt = _bound_and_validate_date(node.get(key))
                    if dt:
                        return dt, "high:json-ld"

    # 2. OpenGraph
    for prop in ("article:published_time", "og:published_time", "article:modified_time"):
        tag = soup.find("meta", attrs={"property": prop})
        if tag and tag.get("content"):
            dt = _bound_and_validate_date(str(tag["content"]))
            if dt:
                return dt, "high:og"

    # 3. Standard meta name
    for name in ("pubdate", "publishdate", "date", "dc.date", "article.published", "parsely-pub-date"):
        tag = soup.find("meta", attrs={"name": re.compile(f"^{re.escape(name)}$", re.I)})
        if tag and tag.get("content"):
            dt = _bound_and_validate_date(str(tag["content"]))
            if dt:
                return dt, "medium:meta"

    # 4. htmldate fallback (skipped in fast mode when max_age_days == 0 to avoid extra full DOM parse)
    if use_htmldate:
        try:
            import htmldate

            raw = htmldate.find_date(html, url=base_url, original_date=True)
            dt = _bound_and_validate_date(raw)
            if dt:
                return dt, "low:htmldate"
        except Exception:
            pass
    return None, "none"


def _xy_cut_sort_blocks(blocks: list[tuple], page_width: float, depth: int = 0) -> list[tuple]:
    """Recursive XY-Cut layout sort handling mixed 1/2/3-column PDF pages."""
    if len(blocks) <= 1 or depth >= 4:
        return sorted(blocks, key=lambda b: (round(float(b[1]), 1), float(b[0])))

    # Try vertical gutter split (columns) if blocks cluster with an X gap >= 18pt
    x_intervals = sorted((float(b[0]), float(b[2])) for b in blocks)
    best_x_cut: float | None = None
    max_x_gap = 18.0
    cur_end = x_intervals[0][1]
    for s, e in x_intervals[1:]:
        gap = s - cur_end
        if gap > max_x_gap:
            max_x_gap = gap
            best_x_cut = (cur_end + s) * 0.5
        cur_end = max(cur_end, e)

    if best_x_cut is not None and 0.15 * page_width <= best_x_cut <= 0.85 * page_width:
        left = [b for b in blocks if float(b[2]) <= best_x_cut + 2.0]
        right = [b for b in blocks if float(b[0]) >= best_x_cut - 2.0]
        spanning = [b for b in blocks if b not in left and b not in right]
        if left and right and not spanning:
            return _xy_cut_sort_blocks(left, page_width, depth + 1) + _xy_cut_sort_blocks(right, page_width, depth + 1)

    # Try horizontal cut separating spanning header/banner from column body
    y_sorted = sorted(blocks, key=lambda b: (float(b[1]), float(b[3])))
    cur_y_end = float(y_sorted[0][3])
    for i in range(1, len(y_sorted)):
        gap = float(y_sorted[i][1]) - cur_y_end
        if gap >= 14.0:
            top = y_sorted[:i]
            bottom = y_sorted[i:]
            return _xy_cut_sort_blocks(top, page_width, depth + 1) + _xy_cut_sort_blocks(bottom, page_width, depth + 1)
        cur_y_end = max(cur_y_end, float(y_sorted[i][3]))

    return sorted(blocks, key=lambda b: (round(float(b[1]), 1), float(b[0])))


def _triage_pdf_page_text(text: str, has_images: bool) -> str:
    stripped = (text or "").strip()
    if not stripped:
        return "LOW_TEXT_IMAGE" if has_images else "BLANK"
    if len(stripped) < 60 and has_images:
        return "LOW_TEXT_IMAGE"
    if detect_vietnamese_mojibake(stripped):
        return "SUSPECT_PDF_TEXT"
    # High private-use or replacement glyph ratio signals broken font CMap
    bad = sum(1 for ch in stripped if ch == "\ufffd" or 0xE000 <= ord(ch) <= 0xF8FF)
    if (bad / max(1, len(stripped))) > 0.03:
        return "SUSPECT_PDF_TEXT"
    return "TEXT_OK"


def _extract_pdf_bytes(raw_bytes: bytes, max_pages: int = MAX_PDF_PAGES) -> dict[str, Any]:
    import pymupdf

    doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
    try:
        safe_ok, safe_reason = check_pdf_safety(doc, max_pixels_per_page=MAX_PDF_PIXELS_PER_PAGE)
        if not safe_ok:
            return {
                "source_type": "encrypted_pdf" if safe_reason == "ENCRYPTED_PDF" else "pdf",
                "title": "",
                "text": "",
                "page_triage": [safe_reason],
                "published_at": None,
                "date_confidence": "none",
                "meta_robots": "",
                "license_hint": "",
                "link_density": 0.0,
                "outlinks": [],
                "error_flag": safe_reason,
            }

        total_pages = len(doc)
        pages_to_read = min(total_pages, max_pages)
        title = str((doc.metadata or {}).get("title") or "").strip()
        raw_pages: list[str] = []
        triage: list[str] = []

        for idx in range(pages_to_read):
            page = doc[idx]
            blocks = [b for b in (page.get_text("blocks") or []) if len(b) >= 7 and b[6] == 0 and str(b[4]).strip()]
            ordered = _xy_cut_sort_blocks(blocks, float(page.rect.width or 600.0))
            page_text = repair_pdf_text("\n".join(str(b[4]).strip() for b in ordered))
            if len(page_text) > MAX_CHARS_PER_PDF_PAGE:
                page_text = page_text[:MAX_CHARS_PER_PDF_PAGE]
            has_imgs = bool(page.get_images(full=False))
            triage.append(_triage_pdf_page_text(page_text, has_imgs))
            raw_pages.append(page_text)

        cleaned_pages = strip_pdf_running_headers_footers(raw_pages)
        full_text = normalize_nfc("\n\n".join(p for p in cleaned_pages if p.strip())).strip()

        ok_pages = triage.count("TEXT_OK")
        suspect_pages = triage.count("SUSPECT_PDF_TEXT")
        img_pages = triage.count("LOW_TEXT_IMAGE")
        if ok_pages == 0 and suspect_pages > 0:
            src_type = "suspect_pdf_text"
        elif ok_pages == 0 and (img_pages > 0 or len(full_text) < 120):
            src_type = "scanned_pdf"
        elif suspect_pages > ok_pages:
            src_type = "suspect_pdf_text"
        else:
            src_type = "pdf"

        return {
            "source_type": src_type,
            "file_ext": "pdf",
            "page_count": total_pages,
            "title": title,
            "text": full_text[:MAX_STORED_CONTENT_CHARS],
            "page_triage": triage,
            "published_at": _bound_and_validate_date(str((doc.metadata or {}).get("creationDate") or "")),
            "date_confidence": "low:pdf_meta" if (doc.metadata or {}).get("creationDate") else "none",
            "meta_robots": "",
            "license_hint": "",
            "link_density": 0.0,
            "outlinks": [],
            "asset_links": [],
        }
    finally:
        doc.close()


def _extract_docx_bytes(raw_bytes: bytes) -> dict[str, Any]:
    """Extract text, tables, and OMML math equations from .docx bytes via docx_parser."""
    from src.docx_parser import parse_docx_bytes

    parsed = parse_docx_bytes(raw_bytes)
    return {
        "source_type": "docx",
        "file_ext": "docx",
        "page_count": int(parsed.get("page_count", 1)),
        "has_omml_math": bool(parsed.get("has_omml_math", False)),
        "title": str(parsed.get("title") or ""),
        "text": str(parsed.get("text") or "")[:MAX_STORED_CONTENT_CHARS],
        "published_at": None,
        "date_confidence": "none",
        "meta_robots": "",
        "license_hint": "",
        "link_density": 0.0,
        "outlinks": [],
        "asset_links": [],
    }


def _extract_html_text_structured(html: str, base_url: str) -> str:
    """Strip hidden nodes, convert tables (colspan/rowspan), preserve <pre><code> and <math alttext>."""
    visible_html = strip_hidden_html(html)
    soup = BeautifulSoup(visible_html, "lxml")

    # Preserve <math alttext="..."> as inline LaTeX markers
    for math_tag in soup.find_all("math"):
        alt = str(math_tag.get("alttext") or math_tag.get_text(" ", strip=True)).strip()
        if alt:
            math_tag.replace_with(f" ${alt}$ ")

    # Convert HTML tables via 2D grid before trafilatura or fallback
    tables_md: list[str] = []
    for tbl in soup.find_all("table"):
        md_tbl = html_table_to_markdown(tbl)
        if md_tbl:
            tables_md.append(md_tbl)
            tbl.replace_with(soup.new_string("\n" + md_tbl + "\n"))

    # Preserve code blocks with fences
    for pre in soup.find_all("pre"):
        code_el = pre.find("code")
        lang = ""
        if code_el and code_el.get("class"):
            for cls in code_el.get("class", []):
                if str(cls).startswith(("language-", "lang-")):
                    lang = str(cls).split("-", 1)[1]
                    break
        code_txt = (code_el or pre).get_text()
        pre.replace_with(soup.new_string(f"\n```{lang}\n{code_txt.strip()}\n```\n"))

    processed_html = str(soup)
    text = ""
    try:
        import trafilatura

        extracted = trafilatura.extract(
            processed_html,
            url=base_url,
            include_tables=True,
            include_comments=False,
            include_formatting=True,
            favor_recall=True,
        )
        if extracted:
            text = normalize_nfc(extracted).strip()
    except Exception:
        text = ""

    if len(text) >= 180 and (not tables_md or "|" in text):
        return text[:MAX_STORED_CONTENT_CHARS]

    for junk in soup.find_all(["script", "style", "noscript", "svg", "iframe", "nav", "aside", "form", "footer"]):
        junk.decompose()

    parts: list[str] = []
    for tag in soup.find_all(["h1", "h2", "h3", "h4", "p", "li"]):
        line = normalize_nfc(tag.get_text(" ", strip=True)).strip()
        if not line:
            continue
        if tag.name in ("h1", "h2", "h3", "h4"):
            parts.append(f"{'#' * int(tag.name[1])} {line}")
        else:
            parts.append(line)

    fallback = "\n".join(parts).strip()
    if tables_md and "|" not in fallback:
        fallback = (fallback + "\n\n" + "\n\n".join(tables_md)).strip()
    if not fallback:
        fallback = normalize_nfc(soup.get_text("\n", strip=True)).strip()
    return fallback[:MAX_STORED_CONTENT_CHARS]


def _extract_html_text_from_soup_fast(soup: BeautifulSoup, base_url: str) -> str:
    """Single-pass in-place DOM extraction (~10ms, zero re-parse, preserves tables, math, code, and MCQ options)."""
    # 1. Strip hidden/junk nodes in-place
    for junk in list(soup.find_all(["script", "style", "noscript", "svg", "iframe", "nav", "aside", "form", "footer", "header", "template"])):
        if junk is not None and getattr(junk, "parent", None) is not None:
            junk.decompose()

    for tag in list(soup.find_all(True)):
        if tag is None or getattr(tag, "attrs", None) is None:
            continue
        if tag.has_attr("hidden") or str(tag.get("aria-hidden", "")).lower() == "true":
            tag.decompose()
            continue
        style = str(tag.get("style") or "")
        if style and _HIDDEN_STYLE_RE.search(style):
            tag.decompose()

    # 2. Pick primary semantic container if present & substantive
    root: Tag | BeautifulSoup = soup
    for sel in _MAIN_CONTENT_SEL:
        cand = soup.select_one(sel)
        if cand is not None and len(cand.get_text(" ", strip=True)) >= 250:
            root = cand
            break

    # 3. Preserve <math alttext>, <table>, <pre><code>
    for math_tag in list(root.find_all("math")):
        alt = str(math_tag.get("alttext") or math_tag.get_text(" ", strip=True)).strip()
        if alt:
            math_tag.replace_with(f" ${alt}$ ")

    tables_md: list[str] = []
    for tbl in list(root.find_all("table")):
        md_tbl = html_table_to_markdown(tbl)
        if md_tbl:
            tables_md.append(md_tbl)
            tbl.replace_with(soup.new_string("\n" + md_tbl + "\n"))

    for pre in list(root.find_all("pre")):
        code_el = pre.find("code")
        lang = ""
        if code_el and code_el.get("class"):
            for cls in code_el.get("class", []):
                if str(cls).startswith(("language-", "lang-")):
                    lang = str(cls).split("-", 1)[1]
                    break
        code_txt = (code_el or pre).get_text()
        pre.replace_with(soup.new_string(f"\n```{lang}\n{code_txt.strip()}\n```\n"))

    # 4. Collect structured blocks in document order
    parts: list[str] = []
    seen_lines: set[str] = set()
    for tag in root.find_all(["h1", "h2", "h3", "h4", "p", "li", "blockquote"]):
        if tag.find_parent(["p", "li", "blockquote"]):
            continue
        line = normalize_nfc(tag.get_text(" ", strip=True)).strip()
        if not line:
            continue
        if tag.name in ("h1", "h2", "h3", "h4"):
            line = f"{'#' * int(tag.name[1])} {line}"
        if len(line) > 3 and line not in seen_lines:
            seen_lines.add(line)
            parts.append(line)

    text = "\n".join(parts).strip()
    if tables_md and "|" not in text:
        text = (text + "\n\n" + "\n\n".join(tables_md)).strip()
    if len(text) < 250:
        fallback = normalize_nfc(root.get_text("\n", strip=True)).strip()
        if len(fallback) > len(text):
            text = fallback
    return text[:MAX_STORED_CONTENT_CHARS]


def _extract_html_metadata_and_outlinks(
    soup: BeautifulSoup,
    html: str,
    base_url: str,
    keyword: str,
    max_outlinks: int = MAX_HUB_OUTLINKS,
    use_htmldate: bool = True,
) -> tuple[str, str, str, str | None, str, float, list[dict[str, Any]]]:
    title = normalize_nfc(soup.title.string).strip() if (soup.title and soup.title.string) else ""
    mr_tag = soup.find("meta", attrs={"name": re.compile(r"^robots$", re.I)})
    meta_robots = str(mr_tag["content"]).strip().lower() if (mr_tag and mr_tag.get("content")) else ""

    license_hint = ""
    lic_tag = soup.find("a", attrs={"rel": lambda v: v and ("license" in ([v] if isinstance(v, str) else v))})
    if lic_tag:
        license_hint = normalize_nfc(lic_tag.get_text(" ", strip=True) or str(lic_tag.get("href", ""))).strip()[:160]
    if not license_hint:
        footer_text = " ".join(el.get_text(" ", strip=True) for el in soup.find_all(["footer"]))
        m = _LICENSE_RE.search(footer_text or html[:50000])
        if m:
            license_hint = m.group(0).strip()[:120]

    body_len = max(1, len(soup.get_text(" ", strip=True)))
    a_tags = soup.find_all("a", href=True)
    link_density = round(min(1.0, sum(len(a.get_text(" ", strip=True)) for a in a_tags) / body_len), 4)

    kw_tokens = [t for t in normalize_nfc(keyword or "").lower().split() if len(t) >= 2]
    scored_links: list[tuple[int, str, str]] = []
    seen_urls: set[str] = set()
    canon_base = canonicalize_url(base_url)
    for a in a_tags:
        href = str(a.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        joined = canonicalize_url(urljoin(base_url, href))
        parsed = urlparse(joined)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        if joined == canon_base or joined in seen_urls:
            continue
        seen_urls.add(joined)
        anchor = normalize_nfc(a.get_text(" ", strip=True))[:160]
        score = (10 if parsed.path.lower().endswith(".pdf") else 0)
        score += sum(2 for t in kw_tokens if t in anchor.lower())
        score += sum(1 for t in kw_tokens if t in joined.lower())
        if score > 0:
            scored_links.append((score, joined, anchor))

    scored_links.sort(key=lambda x: (-x[0], x[1]))
    outlinks = [{"url": u, "title": t, "is_pdf": u.lower().endswith(".pdf")} for _s, u, t in scored_links[:max_outlinks]]
    published_at, date_confidence = extract_best_date(soup, html, base_url, use_htmldate=use_htmldate)
    return title, meta_robots, license_hint, published_at, date_confidence, link_density, outlinks


def extract_from_response(
    *,
    final_url: str,
    content_type: str,
    raw_bytes: bytes,
    status_code: int,
    keyword: str,
    response_headers: dict[str, str] | None = None,
    fast_date_only: bool = False,
) -> dict[str, Any]:
    hdrs = response_headers or {}
    if status_code == 304:
        return {
            "final_url": final_url,
            "status_code": 304,
            "not_modified": True,
            "access_wall": False,
            "source_type": "web",
            "etag": hdrs.get("etag", ""),
            "last_modified": hdrs.get("last-modified", ""),
        }

    if is_pdf_bytes(raw_bytes, content_type):
        res = _extract_pdf_bytes(raw_bytes)
        res["final_url"] = final_url
        res["status_code"] = status_code
        res["access_wall"] = False
        res["wall_reason"] = "ok"
        res["etag"] = hdrs.get("etag", "")
        res["last_modified"] = hdrs.get("last-modified", "")
        return res

    if is_docx_bytes(raw_bytes, content_type):
        res = _extract_docx_bytes(raw_bytes)
        res["final_url"] = final_url
        res["status_code"] = status_code
        res["access_wall"] = False
        res["wall_reason"] = "ok"
        res["etag"] = hdrs.get("etag", "")
        res["last_modified"] = hdrs.get("last-modified", "")
        return res

    html, used_encoding = decode_html_tournament(raw_bytes, content_type=content_type)
    soup = BeautifulSoup(html, "lxml")
    try:
        text_preview = soup.get_text(" ", strip=True)[:8000]
        is_wall, wall_reason = detect_access_wall(status_code, html[:20000], text_preview)
        if is_wall:
            return {
                "final_url": final_url,
                "status_code": status_code,
                "access_wall": True,
                "wall_reason": wall_reason,
                "source_type": "web",
                "encoding": used_encoding,
                "title": (soup.title.string.strip() if soup.title and soup.title.string else ""),
                "text": text_preview[:1000],
                "published_at": None,
                "date_confidence": "none",
                "meta_robots": "",
                "license_hint": "",
                "link_density": 0.0,
                "outlinks": [],
            }

        title, meta_robots, license_hint, published_at, date_confidence, link_density, outlinks = (
            _extract_html_metadata_and_outlinks(soup, html, final_url, keyword, use_htmldate=not fast_date_only)
        )
        assets = resolve_assets_from_soup(soup, final_url, max_candidates=6)
        asset_links = [{"url": a.url, "kind": a.kind, "title": a.label} for a in assets]
        # Single-pass in-place extraction (~10ms); only invoke trafilatura fallback if short
        text = _extract_html_text_from_soup_fast(soup, final_url)
    finally:
        # Break BeautifulSoup cyclic parent/sibling references immediately so RAM stays flat (<120MB)
        soup.decompose()
    if len(text) < 280:
        trafi_text = _extract_html_text_structured(html, final_url)
        if len(trafi_text) > len(text):
            text = trafi_text
    return {
        "final_url": final_url,
        "status_code": status_code,
        "access_wall": False,
        "wall_reason": "ok",
        "source_type": "web",
        "file_ext": "html",
        "page_count": 1,
        "encoding": used_encoding,
        "title": title,
        "text": text,
        "published_at": published_at,
        "date_confidence": date_confidence,
        "meta_robots": meta_robots,
        "license_hint": license_hint,
        "link_density": link_density,
        "outlinks": outlinks,
        "asset_links": asset_links,
        "etag": hdrs.get("etag", ""),
        "last_modified": hdrs.get("last-modified", ""),
    }


def _handle_worker_request(req: dict[str, Any]) -> dict[str, Any]:
    task_type = req.get("type", "extract")
    if task_type == "ipc_echo":
        return {
            "ok": True,
            "type": "ipc_echo",
            "job_uuid": req.get("job_uuid", ""),
            "echo_len": len(str(req.get("payload", ""))),
            "payload": req.get("payload", ""),
        }

    url = str(req["url"])
    keyword = str(req.get("keyword", ""))
    strict_pinning = bool(req.get("strict_pinning", False))
    is_bin_hint = (
        url.lower().split("?", 1)[0].endswith((".pdf", ".docx"))
        or "drive.google.com/uc" in url.lower()
        or req.get("source_type") in ("pdf", "docx")
    )
    max_bytes = MAX_PDF_BYTES if is_bin_hint else MAX_HTML_BYTES
    extra_headers: dict[str, str] = {}
    if req.get("etag"):
        extra_headers["If-None-Match"] = str(req["etag"])
    if req.get("last_modified"):
        extra_headers["If-Modified-Since"] = str(req["last_modified"])

    try:
        final_url, content_type, raw_bytes, status_code, resp_hdrs = safe_http_get(
            url,
            max_bytes=max_bytes,
            timeout=12,
            total_timeout=18.0,
            max_redirects=4,
            strict_pinning=strict_pinning,
            headers=extra_headers or None,
        )
        with _CPU_PARSE_SEM:
            data = extract_from_response(
                final_url=final_url,
                content_type=content_type,
                raw_bytes=raw_bytes,
                status_code=status_code,
                keyword=keyword,
                response_headers=resp_hdrs,
                fast_date_only=bool(req.get("fast_date_only", False)),
            )
        # Brief GIL yield so Tkinter main loop stays 60fps responsive while downloads run
        time.sleep(0.004)
        # Persist raw original bytes into IPC staging file if requested (avoids JSON bloat for PDFs/DOCX)
        raw_stage_dir = req.get("raw_stage_dir")
        if raw_stage_dir and raw_bytes and not data.get("access_wall") and not data.get("not_modified"):
            stage_path = Path(str(raw_stage_dir)) / f"raw_{req.get('job_uuid', uuid.uuid4().hex)}.bin"
            stage_path.parent.mkdir(parents=True, exist_ok=True)
            stage_path.write_bytes(raw_bytes)
            data["raw_stage_path"] = str(stage_path)
        del raw_bytes
        return {"ok": True, "job_uuid": req.get("job_uuid", ""), "data": data}
    except (SSRFSecurityError, DecompressionBombError) as exc:
        return {"ok": False, "job_uuid": req.get("job_uuid", ""), "error_kind": "security", "error": f"{type(exc).__name__}: {exc}"}
    except Exception as exc:
        return {"ok": False, "job_uuid": req.get("job_uuid", ""), "error_kind": "runtime", "error": f"{type(exc).__name__}: {exc}"}


def persistent_worker_loop(cmd_queue: Any, evt_queue: Any, ipc_dir_str: str) -> None:
    ipc_dir = Path(ipc_dir_str)
    ipc_dir.mkdir(parents=True, exist_ok=True)
    while True:
        try:
            msg = cmd_queue.get()
        except (EOFError, OSError, KeyboardInterrupt):
            break
        if msg is None:
            break
        job_uuid = str(msg.get("job_uuid", ""))
        req_path = Path(msg.get("req_path", ""))
        resp_path = ipc_dir / f"resp_{job_uuid}.json"
        try:
            req = json.loads(req_path.read_text(encoding="utf-8"))
            req.setdefault("job_uuid", job_uuid)
            result = _handle_worker_request(req)
        except Exception as exc:
            result = {"ok": False, "job_uuid": job_uuid, "error_kind": "ipc", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            try:
                if req_path.exists():
                    req_path.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            atomic_write_json(resp_path, result, indent=0)
            evt_queue.put({"job_uuid": job_uuid, "resp_path": str(resp_path)})
        except Exception:
            break


class _WorkerSlot:
    """One persistent extraction subprocess slot."""

    def __init__(self, ctx: Any, ipc_dir: Path, poll_interval: float) -> None:
        self._ctx = ctx
        self.ipc_dir = ipc_dir
        self.poll_interval = poll_interval
        self._proc: Any = None
        self._cmd_q: Any = None
        self._evt_q: Any = None

    def start(self) -> None:
        self.stop()
        self._cmd_q = self._ctx.Queue()
        self._evt_q = self._ctx.Queue()
        self._proc = self._ctx.Process(
            target=persistent_worker_loop,
            args=(self._cmd_q, self._evt_q, str(self.ipc_dir)),
            daemon=True,
        )
        self._proc.start()

    def stop(self) -> None:
        proc, cmd_q, evt_q = self._proc, self._cmd_q, self._evt_q
        self._proc = self._cmd_q = self._evt_q = None
        if proc is not None:
            try:
                if cmd_q is not None and proc.is_alive():
                    cmd_q.put(None)
                proc.join(timeout=1.5)
            except Exception:
                pass
            if proc.is_alive():
                try:
                    proc.terminate()
                    proc.join(timeout=1.5)
                except Exception:
                    pass
            if proc.is_alive():
                try:
                    proc.kill()
                    proc.join(timeout=1.0)
                except Exception:
                    pass
        for q in (cmd_q, evt_q):
            if q is not None:
                try:
                    q.close()
                    q.join_thread()
                except Exception:
                    pass

    def ensure_alive(self) -> None:
        if self._proc is None or not self._proc.is_alive():
            self.start()

    def dispatch(
        self,
        payload: dict[str, Any],
        wait_s: float,
        stop_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        self.ensure_alive()
        job_uuid = uuid.uuid4().hex
        payload = dict(payload)
        payload["job_uuid"] = job_uuid
        req_path = self.ipc_dir / f"req_{job_uuid}.json"
        resp_path = self.ipc_dir / f"resp_{job_uuid}.json"
        atomic_write_json(req_path, payload, indent=0)
        deadline = time.monotonic() + wait_s

        try:
            self._cmd_q.put({"job_uuid": job_uuid, "req_path": str(req_path)})
            while True:
                if stop_event is not None and stop_event.is_set():
                    self.start()
                    return {"ok": False, "error_kind": "stopped", "error": "Stopped by stop_event"}
                if self._proc is None or not self._proc.is_alive():
                    self.start()
                    return {"ok": False, "error_kind": "worker_died", "error": "Worker exited unexpectedly; restarted"}
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    self.start()
                    return {"ok": False, "error_kind": "timeout", "error": f"Extraction timed out after {wait_s}s; worker restarted"}
                try:
                    evt = self._evt_q.get(timeout=min(self.poll_interval, remaining))
                except queue.Empty:
                    continue
                if evt.get("job_uuid") != job_uuid:
                    stale_p = Path(evt.get("resp_path", ""))
                    if stale_p.exists():
                        try:
                            stale_p.unlink(missing_ok=True)
                        except OSError:
                            pass
                    continue
                actual_resp = Path(evt.get("resp_path", resp_path))
                if not actual_resp.exists():
                    return {"ok": False, "error_kind": "ipc", "error": "Response IPC file missing"}
                data = json.loads(actual_resp.read_text(encoding="utf-8"))
                if data.get("job_uuid") not in ("", job_uuid):
                    return {"ok": False, "error_kind": "ipc_mismatch", "error": "job_uuid mismatch in worker response"}
                return data
        except Exception as exc:
            self.start()
            return {"ok": False, "error_kind": "ipc", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            for p in (req_path, resp_path):
                try:
                    if p.exists():
                        p.unlink(missing_ok=True)
                except OSError:
                    pass


class ExtractorPool:
    """Multi-worker persistent subprocess extractor pool with job_uuid atomic JSON IPC."""

    def __init__(
        self,
        ipc_dir: Path | str = IPC_DIR,
        task_timeout: int = TASK_TIMEOUT_SECONDS,
        poll_interval: float = IPC_POLL_SECONDS,
        num_workers: int = 1,
    ) -> None:
        self.ipc_dir = Path(ipc_dir)
        self.ipc_dir.mkdir(parents=True, exist_ok=True)
        self.task_timeout = int(task_timeout)
        self.poll_interval = float(poll_interval)
        self.num_workers = max(1, min(8, int(num_workers)))
        self._ctx = multiprocessing.get_context("spawn")
        self._slots: list[_WorkerSlot] = [
            _WorkerSlot(self._ctx, self.ipc_dir, self.poll_interval) for _ in range(self.num_workers)
        ]
        self._free_slots: queue.Queue[_WorkerSlot] = queue.Queue()
        for slot in self._slots:
            self._free_slots.put(slot)
        self._close_lock = threading.Lock()
        self._closed = False

    def _dispatch(
        self,
        payload: dict[str, Any],
        timeout: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        if self._closed:
            return {"ok": False, "error_kind": "closed", "error": "ExtractorPool is closed"}
        wait_s = float(timeout if timeout is not None else self.task_timeout)
        slot: _WorkerSlot | None = None
        while slot is None:
            if self._closed or (stop_event is not None and stop_event.is_set()):
                return {"ok": False, "error_kind": "stopped", "error": "Stopped while waiting for worker"}
            try:
                slot = self._free_slots.get(timeout=0.25)
            except queue.Empty:
                continue
        try:
            if self._closed:
                return {"ok": False, "error_kind": "closed", "error": "ExtractorPool is closed"}
            return slot.dispatch(payload, wait_s=wait_s, stop_event=stop_event)
        finally:
            self._free_slots.put(slot)

    def extract(
        self,
        url: str,
        keyword: str,
        strict_pinning: bool = False,
        source_type: str = "web",
        timeout: int | None = None,
        etag: str = "",
        last_modified: str = "",
        stop_event: threading.Event | None = None,
        save_raw: bool = True,
    ) -> dict[str, Any]:
        return self._dispatch(
            {
                "type": "extract",
                "url": url,
                "keyword": keyword,
                "strict_pinning": bool(strict_pinning),
                "source_type": source_type,
                "etag": etag,
                "last_modified": last_modified,
                "raw_stage_dir": str(self.ipc_dir) if save_raw else "",
            },
            timeout=timeout,
            stop_event=stop_event,
        )

    def echo_ipc(self, payload: str, timeout: int = 10) -> dict[str, Any]:
        return self._dispatch({"type": "ipc_echo", "payload": payload}, timeout=timeout)

    def close(self) -> None:
        with self._close_lock:
            self._closed = True
            for slot in self._slots:
                slot.stop()
