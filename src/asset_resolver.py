"""2-Step Asset Resolver: discover downloadable PDF/DOCX/Google Drive assets from HTML and validate magic bytes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

from bs4 import BeautifulSoup

from src.config import MAX_PDF_BYTES
from src.security import is_docx_bytes, is_pdf_bytes, safe_http_get
from src.text_utils import canonicalize_url, normalize_nfc

_GDRIVE_FILE_RE = re.compile(r"drive\.google\.com/file/d/([A-Za-z0-9_-]{15,64})", re.I)
_GDRIVE_OPEN_RE = re.compile(r"drive\.google\.com/(?:open|uc)\?", re.I)
_ASSET_EXT_RE = re.compile(r"\.(pdf|docx)(?:$|\?|#)", re.I)


@dataclass(slots=True)
class AssetCandidate:
    url: str
    kind: str  # "docx" | "pdf" | "gdrive" | "download"
    label: str
    priority: int


def rewrite_google_drive_url(url: str) -> str | None:
    """Convert public Google Drive viewer URLs to direct download endpoints."""
    raw = (url or "").strip()
    if not raw:
        return None
    m = _GDRIVE_FILE_RE.search(raw)
    if m:
        file_id = m.group(1)
        return f"https://drive.google.com/uc?export=download&id={file_id}"
    if _GDRIVE_OPEN_RE.search(raw):
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        file_id = (qs.get("id") or [""])[0].strip()
        if re.fullmatch(r"[A-Za-z0-9_-]{15,64}", file_id):
            return f"https://drive.google.com/uc?export=download&id={file_id}"
    return None


def resolve_assets_from_soup(
    soup: BeautifulSoup,
    base_url: str,
    *,
    max_candidates: int = 8,
) -> list[AssetCandidate]:
    """Scan an already-parsed BeautifulSoup tree for PDF/DOCX/Google Drive assets (zero re-parse)."""
    seen: set[str] = set()
    candidates: list[AssetCandidate] = []

    def _add(raw_href: str, label: str, explicit_download: bool = False) -> None:
        href = (raw_href or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return
        full = urljoin(base_url, href)
        parsed = urlparse(full)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return

        gd_direct = rewrite_google_drive_url(full)
        if gd_direct:
            key = gd_direct
            if key not in seen:
                seen.add(key)
                candidates.append(AssetCandidate(url=gd_direct, kind="gdrive", label=label[:160], priority=70))
            return

        canon = canonicalize_url(full)
        if not canon or canon in seen:
            return

        m_ext = _ASSET_EXT_RE.search(parsed.path)
        if m_ext:
            ext = m_ext.group(1).lower()
            prio = 100 if ext == "docx" else 90
            seen.add(canon)
            candidates.append(AssetCandidate(url=canon, kind=ext, label=label[:160], priority=prio))
            return

        if explicit_download:
            low_lbl = (label + " " + canon).lower()
            if any(tok in low_lbl for tok in ("pdf", "doc", "tai-ve", "tải về", "download", "de-thi", "đề thi")):
                seen.add(canon)
                candidates.append(AssetCandidate(url=canon, kind="download", label=label[:160], priority=60))

    # 1. Anchor tags: <a href="...pdf|.docx"> and <a download>
    for a in soup.find_all("a", href=True):
        label = normalize_nfc(a.get_text(" ", strip=True) or str(a.get("title") or ""))
        _add(str(a.get("href", "")), label, explicit_download=a.has_attr("download"))

    # 2. Embedded PDF viewers: <iframe>, <embed>, <object>
    for tag_name, attr in (("iframe", "src"), ("embed", "src"), ("object", "data")):
        for el in soup.find_all(tag_name):
            src = str(el.get(attr) or "").strip()
            if src:
                _add(src, str(el.get("title") or tag_name), explicit_download=False)

    candidates.sort(key=lambda c: (-c.priority, c.url))
    return candidates[:max_candidates]


def resolve_assets_from_html(
    html: str,
    base_url: str,
    *,
    max_candidates: int = 8,
) -> list[AssetCandidate]:
    """Scan HTML for direct .pdf/.docx links, <a download>, <iframe>/<embed>/<object>, and Google Drive links."""
    if not html:
        return []
    return resolve_assets_from_soup(BeautifulSoup(html, "lxml"), base_url, max_candidates=max_candidates)


def detect_verified_asset_ext(raw_bytes: bytes, content_type: str = "") -> str | None:
    """Return 'pdf' or 'docx' strictly verified via magic bytes; None for fake/HTML payloads."""
    if is_pdf_bytes(raw_bytes, content_type):
        return "pdf"
    if is_docx_bytes(raw_bytes, content_type):
        return "docx"
    return None


def download_verified_asset(
    url: str,
    *,
    strict_pinning: bool = False,
    max_bytes: int = MAX_PDF_BYTES,
    timeout: int = 25,
) -> dict[str, Any]:
    """Download an asset URL and verify genuine PDF/DOCX magic bytes."""
    final_url, content_type, raw_bytes, status_code, hdrs = safe_http_get(
        url,
        max_bytes=max_bytes,
        timeout=timeout,
        max_redirects=5,
        strict_pinning=strict_pinning,
    )
    if status_code >= 400:
        return {"ok": False, "error": f"HTTP {status_code}", "status_code": status_code, "final_url": final_url}

    ext = detect_verified_asset_ext(raw_bytes, content_type)
    if not ext:
        return {
            "ok": False,
            "error": f"Not a valid PDF/DOCX binary (content-type={content_type[:60]})",
            "status_code": status_code,
            "final_url": final_url,
        }
    return {
        "ok": True,
        "ext": ext,
        "raw_bytes": raw_bytes,
        "final_url": final_url,
        "content_type": content_type,
        "status_code": status_code,
        "headers": hdrs,
    }
