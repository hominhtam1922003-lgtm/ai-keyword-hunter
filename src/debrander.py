"""De-branding cleaner: PDF top/bottom 8% repeated margin filter + standalone source/URL/phone strip with Diff output."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from src.text_utils import normalize_nfc

_STANDALONE_BRAND_RE = re.compile(
    r"^\s*(?:"
    r"(?:https?://|www\.)\S+"
    r"|(?:vietjack|vndoc|loigiaihay|hoc247|toanmath|tailieuonthi|thuvienhoclieu|hocmai|olm)\.(?:com|vn|net|edu\.vn)\b.*"
    r"|(?:zalo|hotline|liên\s*hệ|điện\s*thoại|sđt|fanpage|group\s+facebook)\s*[:\-]?\s*.*"
    r"|(?:trang|page)\s*\d+\s*(?:/\s*\d+)?$"
    r"|(?:biên\s+soạn|sưu\s+tầm|tải\s+nhiều\s+tài\s+liệu\s+tại|nguồn\s*:).*"
    r")\s*$",
    re.I,
)

_PHONE_ONLY_LINE_RE = re.compile(r"^\s*(?:0|\+84)\d{2,3}[\s.\-]?\d{3}[\s.\-]?\d{3,4}\s*$")


def debrand_pdf_pages(
    pdf_path: Path | str,
    *,
    margin_ratio: float = 0.08,
    min_repeat_ratio: float = 0.40,
    custom_terms: list[str] | None = None,
    page_numbers: list[int] | None = None,
) -> tuple[str, list[str]]:
    """Extract PDF text while stripping repeated top/bottom 8% margin blocks and standalone brand lines."""
    import pymupdf

    doc = pymupdf.open(str(pdf_path))
    try:
        total = len(doc)
        indices = (
            [p - 1 for p in page_numbers if 1 <= p <= total]
            if page_numbers
            else list(range(total))
        )
        margin_counts: Counter[str] = Counter()
        page_blocks: list[list[tuple[bool, str]]] = []

        for p_idx in indices:
            page = doc[p_idx]
            h = float(page.rect.height or 842.0)
            top_y = h * margin_ratio
            bot_y = h * (1.0 - margin_ratio)
            blocks = sorted(
                [b for b in (page.get_text("blocks") or []) if len(b) >= 7 and b[6] == 0 and str(b[4]).strip()],
                key=lambda b: (round(float(b[1]), 1), float(b[0])),
            )
            seen_margin_this_page: set[str] = set()
            entries: list[tuple[bool, str]] = []
            for b in blocks:
                txt = normalize_nfc(str(b[4])).strip()
                in_margin = (float(b[3]) <= top_y) or (float(b[1]) >= bot_y)
                entries.append((in_margin, txt))
                if in_margin and txt not in seen_margin_this_page:
                    seen_margin_this_page.add(txt)
                    margin_counts[txt] += 1
            page_blocks.append(entries)

        repeat_thresh = max(2, int(math.ceil(len(indices) * min_repeat_ratio)))
        removed_lines: list[str] = []
        cleaned_pages: list[str] = []

        for entries in page_blocks:
            kept: list[str] = []
            for in_margin, txt in entries:
                if in_margin and (
                    margin_counts[txt] >= repeat_thresh
                    or _STANDALONE_BRAND_RE.match(txt)
                ):
                    removed_lines.append(txt)
                    continue
                kept.append(txt)
            cleaned_pages.append("\n".join(kept))

        combined = "\n\n".join(cleaned_pages)
        final_text, line_removed = debrand_text(combined, custom_terms=custom_terms)
        removed_lines.extend(line_removed)
        # Deduplicate removed preview list preserving order
        seen_rm: set[str] = set()
        uniq_rm: list[str] = []
        for rm in removed_lines:
            if rm not in seen_rm:
                seen_rm.add(rm)
                uniq_rm.append(rm)
        return final_text, uniq_rm
    finally:
        doc.close()


def debrand_text(
    text: str,
    *,
    custom_terms: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Remove standalone old-brand/URL/phone lines AND inline custom brand mentions without touching numbers."""
    norm = normalize_nfc(text or "")
    custom_clean = [t.strip() for t in (custom_terms or []) if t and t.strip()]
    custom_low = [t.lower() for t in custom_clean]
    # Pre-compile safe inline scrubber for custom terms (matches "(Nguồn: vietjack.com)", "https://vietjack.com/...", or bare term)
    inline_re = None
    if custom_clean:
        escaped = "|".join(re.escape(t) for t in sorted(custom_clean, key=len, reverse=True))
        inline_re = re.compile(
            rf"(?:\(\s*(?:nguồn|theo|xem\s+thêm)?\s*[:\-]?\s*[^()\n]*?(?:{escaped})[^()\n]*?\)"
            rf"|https?://\S*(?:{escaped})\S*"
            rf"|(?:nguồn|theo|biên\s+soạn|sưu\s+tầm)\s*[:\-]?\s*(?:{escaped})(?:\.[a-z.]{{2,8}})?"
            rf"|(?<![0-9A-Za-zÀ-ỹĐđ])(?:{escaped})(?:\.(?:com|vn|net|edu\.vn|org))?(?![0-9A-Za-zÀ-ỹĐđ]))",
            re.I,
        )

    kept: list[str] = []
    removed: list[str] = []

    for line in norm.splitlines():
        stripped = line.strip()
        if not stripped:
            kept.append("")
            continue
        if _STANDALONE_BRAND_RE.match(stripped) or _PHONE_ONLY_LINE_RE.match(stripped):
            removed.append(stripped)
            continue
        # Strip inline brand tokens / parentheticals / URLs without nuking actual question text
        if inline_re is not None and inline_re.search(line):
            hits = [m.group(0).strip() for m in inline_re.finditer(line) if m.group(0).strip()]
            new_line = inline_re.sub("", line)
            new_line = re.sub(r"[ \t]{2,}", " ", new_line).strip(" -–—|:,;")
            # Drop the leftover stub only if it was purely a source/promo wrapper (e.g. "Xem thêm tại", "Tải về tại")
            stub_low = new_line.lower()
            is_promo_stub = (not new_line) or (
                len(new_line) <= 32
                and any(tok in stub_low for tok in ("xem thêm", "tải về", "tải tại", "nguồn", "biên soạn", "sưu tầm", "tham khảo tại", "theo"))
            )
            if hits:
                removed.extend(hits if not is_promo_stub else [stripped])
            if not is_promo_stub:
                kept.append(new_line)
            continue
        kept.append(line)

    cleaned = re.sub(r"\n{3,}", "\n\n", "\n".join(kept)).strip()
    return cleaned, removed
