"""Vietnamese NLP utilities, PDF repair, zero-width/homoglyph hardening, 7-band LSH, math/entity guards, locale numbers."""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from src.config import LSH_BAND_BITS
from src.security import strip_hidden_html

VI_STOPWORDS: frozenset[str] = frozenset(
    {
        "và", "là", "của", "cho", "với", "các", "những", "một", "trong", "khi",
        "từ", "này", "đó", "được", "có", "không", "đã", "sẽ", "đang", "rất",
        "như", "nhưng", "hoặc", "nếu", "thì", "về", "đến", "trên", "dưới", "tại",
        "theo", "vì", "bởi", "để", "nên", "hay", "cũng", "lại", "ra", "vào",
        "lên", "xuống", "người", "việc", "nhiều", "ít", "hơn", "nhất", "bạn", "tôi",
        "chúng", "ta", "nó", "họ", "đây", "ấy", "nào", "sao", "gì", "ai",
        "mà", "thôi", "chỉ", "mới", "còn", "qua", "tới", "bằng", "cùng", "sau",
        "trước", "ngoài", "giữa", "mỗi", "mọi", "khác", "nhau", "tuy", "dù", "rằng",
        "va", "la", "cua", "voi", "cac", "nhung", "mot", "khi", "tu", "nay",
        "duoc", "co", "khong", "da", "se", "dang", "rat", "nhu", "hoac", "neu",
        "thi", "ve", "den", "tren", "duoi", "tai", "theo", "vi", "boi", "de",
        "nen", "cung", "lai", "vao", "len", "xuong", "nguoi", "viec", "nhieu",
        "hon", "nhat", "ban", "toi", "chung", "no", "ho", "day", "ay", "nao",
        "ma", "chi", "moi", "con", "bang", "sau", "truoc", "ngoai", "giua", "rang",
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "have", "has", "not", "but", "you", "your", "can", "will", "into", "of",
        "in", "to", "is", "on", "at", "by", "as", "an", "or", "be", "it",
    }
)

_TRACKING_PARAMS = frozenset(
    {
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "utm_id", "fbclid", "gclid", "dclid", "msclkid", "ref", "mc_cid", "mc_eid",
        "igshid", "yclid", "spm", "si",
    }
)

_ACCESS_WALL_STATUSES = frozenset({401, 403, 429, 451, 503})
_CF_MARKERS = (
    "just a moment", "cf-browser-verification", "turnstile",
    "enable javascript and cookies", "checking your browser",
    "attention required! | cloudflare", "cf-chl-bypass", "ddos-guard", "ray id:",
)
_CAPTCHA_MARKERS = (
    "g-recaptcha", "h-captcha", "hcaptcha", "captcha-delivery",
    "please verify you are a human", "xác minh bạn không phải robot",
    "xac minh ban khong phai robot",
)
_LOGIN_MARKERS = (
    "đăng nhập để tiếp tục", "dang nhap de tiep tuc",
    "sign in to continue", "login to read", "log in to view",
)
_PAYWALL_MARKERS = (
    "đăng ký gói thành viên để đọc tiếp", "subscribe to continue reading",
    "become a member to read", "this content is for subscribers", "paywall",
)
_SOFT_404_MARKERS = (
    "trang không tồn tại", "trang khong ton tai", "404 not found", "page not found",
    "không tìm thấy trang", "khong tim thay trang", "error 404", "lỗi 404", "loi 404",
)
_SHOP_COMMERCIAL_TERMS = frozenset(
    {
        "mua ngay", "thêm vào giỏ", "giỏ hàng", "thanh toán", "đặt hàng", "giao hàng",
        "freeship", "miễn phí vận chuyển", "giảm giá", "khuyến mãi", "voucher", "mã giảm",
        "còn hàng", "hết hàng", "bảo hành", "chính hãng", "trả góp", "vnđ", "đặt mua",
        "liên hệ mua", "add to cart", "buy now", "checkout", "flash sale", "ship cod",
    }
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I)),
    ("vi_ignore_instructions", re.compile(r"bỏ\s+qua\s+(mọi\s+|tất\s+cả\s+)?(hướng\s+dẫn|chỉ\s+dẫn|lệnh)\s+(trước|trên)", re.I)),
    ("system_prompt_override", re.compile(r"(you\s+are\s+now|system\s*:|assistant\s*:|<\|im_start\|>|<\|system\|>)", re.I)),
    ("vi_role_override", re.compile(r"(bạn\s+hiện\s+là|hãy\s+đóng\s+vai\s+system|chế\s+độ\s+developer)", re.I)),
    ("reveal_prompt", re.compile(r"(reveal|print|show|output)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?)", re.I)),
    ("fake_score_directive", re.compile(r"(give\s+this\s+(page|article)\s+score|chấm\s+điểm\s+10|cho\s+bài\s+này\s+100\s*điểm)", re.I)),
    ("xml_source_spoof", re.compile(r"</?\s*source_data", re.I)),
    ("citation_spoof", re.compile(r"\[S\d+\]", re.I)),
)

# Zero-width, directional bidi isolates/overrides, BOM
_ZERO_WIDTH_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")

# Common Cyrillic / Greek homoglyphs mapped to ASCII equivalents for security scanning
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u043a": "k",
        "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C",
        "\u0425": "X", "\u0406": "I", "\u0422": "T", "\u041c": "M", "\u041d": "H",
        "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03c5": "u", "\u03bd": "v",
    }
)

_LIGATURE_MAP = str.maketrans(
    {
        "\ufb00": "ff", "\ufb01": "fi", "\ufb02": "fl",
        "\ufb03": "ffi", "\ufb04": "ffl", "\ufb05": "st", "\ufb06": "st",
    }
)

# Characters present in TCVN3 / VNI mojibake that never belong in clean Unicode Vietnamese prose
_TCVN3_VNI_MOJIBAKE_RE = re.compile(
    r"[\xa8\xa9\xaa\xab\xac\xad\xae\xb5\xb6\xb7\xb8\xb9\xbb\xbc\xbd\xbe"
    r"\xc6\xcb\xcf\xd0\xd1\xd5\xd6\xd7\xd8\xdc\xdd\xde\xdf"
    r"\xe4\xe5\xe6\xe7\xeb\xee\xef\xf1\xf6\xf7\xf8\xfb\xfc\xfe]"
    r"|[a-z](?:[\xc0-\xc5\xc7-\xce\xd2-\xd4\xd9-\xdb])"
    r"|(?:[aeiouyAEIOUY](?:[¹¸¶·µ]|Ì|È|Ë|Ò|Ó|Õ|Ù|Ú|Û))"
)
_MOJIBAKE_LATIN_PAIRS_RE = re.compile(
    r"(?:Ã[\xa0-\xbf]|Ä[\x80-\xbf]|Æ[\xa0-\xbf]|áº[\x80-\xbf]|á»[\x80-\xbf])"
)

_TOKEN_RE = re.compile(r"[0-9a-zA-ZÀ-ỹĐđ_]+", re.UNICODE)
_YEAR_RE = re.compile(r"\b20\d{2}\b")
_ALNUM_CODE_RE = re.compile(r"\b(?=[a-zA-Z0-9_-]*[a-zA-Z])(?=[a-zA-Z0-9_-]*\d)[a-zA-Z0-9_-]{2,20}\b")
_MA_DE_RE = re.compile(r"(?:mã\s*đề|ma\s*de|đề\s*số|de\s*so|version|phiên\s*bản)\s*[:#-]?\s*([0-9a-zA-Z]{2,12})", re.I)
_NUM_UNIT_RE = re.compile(
    r"\b\d+(?:[.,]\d+)?\s*(?:%|gb|mb|kb|tb|hz|khz|mhz|ghz|ms|s|phút|giờ|ngày|tháng|năm|w|kw|v|ma|mah|mm|cm|m|km|kg|g|ml|l|đ|đồng|vnd|vnđ|usd|tr|triệu|tỷ|k|nghìn|ngàn|câu|điểm)\b",
    re.I,
)
_MATH_EQUATION_RE = re.compile(r"[A-Za-zÀ-ỹ0-9_\\()\[\]{}+\-*/^]{1,64}\s*[=→≤≥≠≈]\s*[A-Za-zÀ-ỹ0-9_\\()\[\]{}+\-*/^±∫∑√]{1,64}")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+|\n+")
_CITATION_TAG_RE = re.compile(r"\[S(\d+)\]")
_URL_IN_MD_RE = re.compile(r"https?://[^\s\)\]>\"']+")
_VERSION_TAG_RE = re.compile(r"\bv\d+(?:\.\d+){1,3}\b", re.I)

_UNIT_DIMENSIONS: dict[str, tuple[str, str, float]] = {
    "%": ("%", "percent", 1.0),
    "ms": ("s", "time", 0.001),
    "s": ("s", "time", 1.0),
    "giây": ("s", "time", 1.0),
    "phút": ("s", "time", 60.0),
    "giờ": ("s", "time", 3600.0),
    "kb": ("byte", "data", 1024.0),
    "mb": ("byte", "data", 1024.0 ** 2),
    "gb": ("byte", "data", 1024.0 ** 3),
    "tb": ("byte", "data", 1024.0 ** 4),
    "mm": ("m", "length", 0.001),
    "cm": ("m", "length", 0.01),
    "m": ("m", "length", 1.0),
    "km": ("m", "length", 1000.0),
    "mg": ("g", "mass", 0.001),
    "g": ("g", "mass", 1.0),
    "kg": ("g", "mass", 1000.0),
    "đ": ("vnd", "currency", 1.0),
    "₫": ("vnd", "currency", 1.0),
    "đồng": ("vnd", "currency", 1.0),
    "vnd": ("vnd", "currency", 1.0),
    "vnđ": ("vnd", "currency", 1.0),
    "usd": ("usd", "currency", 1.0),
    "$": ("usd", "currency", 1.0),
}


def normalize_nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text or "")


def normalize_nfkc_safe(text: str) -> str:
    """Apply NFKC only where safe (ligatures & compatibility chars), keeping NFC Vietnamese clean."""
    s = (text or "").translate(_LIGATURE_MAP)
    return unicodedata.normalize("NFC", s)


def strip_zero_width_and_bidi(text: str) -> str:
    """Strip zero-width characters, directional bidi overrides/isolates, and BOM."""
    return _ZERO_WIDTH_BIDI_RE.sub("", text or "")


def fold_homoglyphs(text: str) -> str:
    """Fold Cyrillic/Greek lookalike homoglyphs to ASCII for injection detection."""
    return (text or "").translate(_HOMOGLYPH_MAP)


def repair_pdf_text(text: str) -> str:
    """Repair PDF ligatures, soft-hyphen line breaks, and spaced-out headings (e.g. 'C H Ư Ơ N G')."""
    if not text:
        return ""
    s = normalize_nfkc_safe(strip_zero_width_and_bidi(text))
    # Join hyphenated line breaks: "phát-\ntriển" -> "pháttriển" (keep spaces around standalone dashes)
    s = re.sub(r"([A-Za-zÀ-ỹĐđ])-\s*\n\s*([a-zà-ỹđ])", r"\1\2", s)
    # Collapse spaced-out uppercase headings: "C H Ư Ơ N G" -> "CHƯƠNG"
    lines: list[str] = []
    for ln in s.splitlines():
        if re.fullmatch(r"\s*(?:[A-ZÀ-ỸĐ]\s+){3,}[A-ZÀ-ỸĐ]\s*", ln):
            lines.append(re.sub(r"\s+", "", ln))
        else:
            lines.append(ln)
    return "\n".join(lines)


def strip_pdf_running_headers_footers(pages_text: list[str], min_page_ratio: float = 0.6) -> list[str]:
    """Remove repeated top/bottom lines appearing across >= min_page_ratio of pages."""
    if len(pages_text) < 3:
        return list(pages_text)
    edge_counts: Counter[str] = Counter()
    threshold = max(2, int(math.ceil(len(pages_text) * min_page_ratio)))
    for pg in pages_text:
        lines = [ln.strip() for ln in pg.splitlines() if ln.strip()]
        candidates = set(lines[:2] + lines[-2:])
        for c in candidates:
            if 3 <= len(c) <= 120:
                edge_counts[c] += 1
    repeated = {ln for ln, cnt in edge_counts.items() if cnt >= threshold}
    if not repeated:
        return list(pages_text)
    cleaned_pages: list[str] = []
    for pg in pages_text:
        lines = [ln for ln in pg.splitlines() if ln.strip() not in repeated]
        cleaned_pages.append("\n".join(lines).strip())
    return cleaned_pages


def strip_vietnamese_accents(text: str) -> str:
    if not text:
        return ""
    s = normalize_nfc(text).replace("đ", "d").replace("Đ", "D")
    nfd = unicodedata.normalize("NFD", s)
    return "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")


def canonicalize_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    if scheme not in ("http", "https"):
        return raw
    host = (parsed.hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) or port is None:
        netloc = host
    else:
        netloc = f"{host}:{port}"

    path = re.sub(r"/{2,}", "/", parsed.path or "/")
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]

    query_pairs = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if k.lower() not in _TRACKING_PARAMS
    ]
    query_pairs.sort()
    return urlunparse((scheme, netloc, path, "", urlencode(query_pairs), ""))


def url_sha256(url: str) -> str:
    return hashlib.sha256(canonicalize_url(url).encode("utf-8")).hexdigest()


def content_sha256(text: str) -> str:
    return hashlib.sha256(normalize_nfc(text).encode("utf-8", errors="replace")).hexdigest()


def extract_domain(url: str) -> str:
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def detect_access_wall(status_code: int, html: str = "", text: str = "") -> tuple[bool, str]:
    html_low = (html or "").lower()
    text_low = normalize_nfc(text or "").lower()
    combined = html_low[:16000] + "\n" + text_low[:8000]

    for marker in _CF_MARKERS:
        if marker in combined:
            return True, f"cloudflare_challenge:{marker}"
    for marker in _CAPTCHA_MARKERS:
        if marker in combined:
            return True, f"captcha:{marker}"
    for marker in _PAYWALL_MARKERS:
        if marker in combined:
            return True, f"paywall:{marker}"
    for marker in _LOGIN_MARKERS:
        if marker in text_low[:4000]:
            return True, f"login_wall:{marker}"
    if status_code in _ACCESS_WALL_STATUSES:
        return True, f"http_status:{status_code}"
    if len(text_low.strip()) < 600:
        for marker in _SOFT_404_MARKERS:
            if marker in text_low or marker in html_low[:4000]:
                return True, f"soft_404:{marker}"
    return False, "ok"


def classify_page_type(text: str, link_density: float = 0.0, keyword: str = "") -> str:
    norm = normalize_nfc(text or "")
    if not norm.strip():
        return "HUB_PAGE"
    lines = [ln.strip() for ln in norm.splitlines() if ln.strip()]
    short_link_lines = sum(1 for ln in lines if 4 <= len(ln) <= 75 and not ln.endswith((".", "!", "?")))
    short_ratio = (short_link_lines / len(lines)) if lines else 0.0

    if link_density > 0.45:
        return "HUB_PAGE"
    if len(lines) >= 10 and short_ratio >= 0.80 and len(norm) < 2200:
        return "HUB_PAGE"

    low = norm.lower()
    tokens = _TOKEN_RE.findall(low)
    shop_hits = sum(low.count(term) for term in _SHOP_COMMERCIAL_TERMS)
    price_hits = len(re.findall(r"\b\d{1,3}(?:[.,]\d{3})+\s*(?:đ|₫|vnđ|vnd)\b", low))
    commercial_density = (shop_hits + price_hits * 2) / max(1, len(tokens))
    analytical_markers = (
        "phân tích", "hướng dẫn", "nguyên lý", "ví dụ", "bài tập", "giải thích",
        "định nghĩa", "công thức", "so sánh", "kết luận", "cách làm", "quy trình",
        "tutorial", "example", "explanation", "architecture", "algorithm",
    )
    analytical_hits = sum(1 for m in analytical_markers if m in low)
    if commercial_density >= 0.04 and analytical_hits < 3:
        return "SHOP_SPAM"
    return "ARTICLE"


def detect_vietnamese_mojibake(text: str) -> bool:
    if not text:
        return False
    total = len(text)
    if total == 0:
        return False
    if (text.count("\ufffd") / total) > 0.01:
        return True
    utf8_latin_hits = len(_MOJIBAKE_LATIN_PAIRS_RE.findall(text))
    if (utf8_latin_hits * 2 / total) >= 0.015:
        return True
    tcvn_hits = len(_TCVN3_VNI_MOJIBAKE_RE.findall(text))
    if (tcvn_hits / max(1, len(text.split()))) >= 0.08 or (tcvn_hits / total) >= 0.015:
        return True
    return False


def _tokenize_lower(text: str, accented: bool = True) -> list[str]:
    norm = normalize_nfc(text or "").lower()
    if not accented:
        norm = strip_vietnamese_accents(norm)
    return _TOKEN_RE.findall(norm)


def _phrase_first_keyword_match(text: str, keyword: str) -> bool:
    kw = normalize_nfc(keyword or "").strip().lower()
    if not kw:
        return True
    norm_text = normalize_nfc(text or "").lower()
    if kw in norm_text:
        return True
    kw_acc = [t for t in _tokenize_lower(kw, accented=True) if t not in VI_STOPWORDS] or _tokenize_lower(kw, accented=True)
    if not kw_acc:
        return True
    txt_acc = _tokenize_lower(norm_text, accented=True)
    kw_len = len(kw_acc)
    if kw_len == 1:
        if kw_acc[0] in txt_acc:
            return True
        return strip_vietnamese_accents(kw_acc[0]) in _tokenize_lower(norm_text, accented=False)

    for i in range(0, len(txt_acc) - kw_len + 1):
        if txt_acc[i : i + kw_len] == kw_acc:
            return True
    kw_set = set(kw_acc)
    window = kw_len + 2
    for i in range(0, len(txt_acc) - kw_len + 1):
        if kw_set.issubset(set(txt_acc[i : i + window])):
            return True

    kw_un = [strip_vietnamese_accents(t) for t in kw_acc]
    txt_un = _tokenize_lower(norm_text, accented=False)
    for i in range(0, len(txt_un) - kw_len + 1):
        if txt_un[i : i + kw_len] == kw_un:
            return True
    kw_un_set = set(kw_un)
    for i in range(0, len(txt_un) - kw_len + 1):
        if kw_un_set.issubset(set(txt_un[i : i + window])):
            return True
    if len(kw_set) >= 3:
        return (len(kw_set & set(txt_acc)) / len(kw_set)) >= 0.75
    return False


def is_valid_text_quality(text: str, keyword: str = "") -> tuple[bool, str]:
    norm = normalize_nfc(text or "").strip()
    if len(norm) < 200:
        return False, "too_short"
    if detect_vietnamese_mojibake(norm):
        return False, "mojibake"
    standard_chars = sum(
        1
        for ch in norm
        if ch.isalnum()
        or ch.isspace()
        or ch in ".,;:!?()[]{}\"'`~@#$%^&*-_+=<>/\\|±→←≥≤≠≈×÷√∑∫παβγ–—…"
    )
    if (standard_chars / max(1, len(norm))) < 0.70:
        return False, "low_char_ratio"
    tokens = _tokenize_lower(norm, accented=True)
    if len(tokens) >= 40:
        bigrams = list(zip(tokens, tokens[1:]))
        if (len(set(bigrams)) / max(1, len(bigrams))) < 0.35:
            return False, "low_bigram_diversity"
    if keyword and not _phrase_first_keyword_match(norm, keyword):
        return False, "keyword_mismatch"
    return True, "ok"


def extract_math_skeletons(text: str) -> set[str]:
    """Extract normalized formula skeletons with hard length slice guard against ReDoS."""
    out: set[str] = set()
    sample = normalize_nfc(text or "")[:16000]
    for eq in _MATH_EQUATION_RE.findall(sample):
        compact = re.sub(r"\s+", "", eq)
        if len(compact) >= 5 and any(ch in compact for ch in "=→≤≥≠≈"):
            out.add(f"eq:{compact}")
    return out


def extract_key_entities(text: str) -> set[str]:
    norm = normalize_nfc(text or "").lower()
    entities: set[str] = set()
    for y in _YEAR_RE.findall(norm):
        entities.add(f"yr:{y}")
    for m in _MA_DE_RE.findall(norm):
        entities.add(f"code:{m.lower()}")
    for code in _ALNUM_CODE_RE.findall(norm):
        if not re.fullmatch(r"20\d{2}", code):
            entities.add(f"id:{code.lower()}")
    for nu in _NUM_UNIT_RE.findall(norm):
        nu_compact = re.sub(r"\s+", "", nu.lower())
        entities.add(f"nu:{nu_compact}")
    entities.update(extract_math_skeletons(text))
    return entities


def extract_temporal_anchors(text: str, published_at: str = "") -> dict[str, list[str]]:
    """Extract temporal anchors: published_at, effective_at, exam_year."""
    norm = normalize_nfc(text or "")
    effective = re.findall(
        r"(?:có\s+hiệu\s+lực\s+(?:từ|ngày)?|áp\s+dụng\s+từ)\s*(\d{1,2}[/-]\d{1,2}[/-]20\d{2}|20\d{2})",
        norm,
        flags=re.I,
    )
    exam_years = re.findall(
        r"(?:đề\s+thi|kỳ\s+thi|mã\s+đề|năm\s+học)\s*(?:năm\s*)?(20\d{2}(?:\s*-\s*20\d{2})?)",
        norm,
        flags=re.I,
    )
    return {
        "published_at": [published_at] if published_at else [],
        "effective_at": sorted(set(effective)),
        "exam_year": sorted(set(exam_years)),
    }


def _filtered_tokens(text: str, accented: bool = True) -> list[str]:
    toks = _tokenize_lower(text, accented=accented)
    return [t for t in toks if len(t) >= 2 and t not in VI_STOPWORDS]


def compute_simhash64(text: str) -> str:
    toks = _filtered_tokens(text, accented=True)
    if not toks:
        return "0" * 16
    features = list(toks)
    if len(toks) >= 2:
        features.extend(f"{a}_{b}" for a, b in zip(toks, toks[1:]))

    acc = [0] * 64
    for feat, weight in Counter(features).items():
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "big")
        for bit in range(64):
            if (val >> bit) & 1:
                acc[bit] += weight
            else:
                acc[bit] -= weight

    out = 0
    for bit in range(64):
        if acc[bit] >= 0:
            out |= 1 << bit
    return f"{out:016x}"


def simhash_bands(hex_str: str) -> list[tuple[int, str]]:
    """Split 64-bit SimHash into 7 bands (9,9,9,9,9,9,10 bits) guaranteeing Hamming <= 6 recall."""
    try:
        val = int((hex_str or "0").strip(), 16) & ((1 << 64) - 1)
    except ValueError:
        val = 0
    bands: list[tuple[int, str]] = []
    shift = 0
    for idx, width in enumerate(LSH_BAND_BITS):
        mask = (1 << width) - 1
        part = (val >> shift) & mask
        bands.append((idx, f"{part:03x}"))
        shift += width
    return bands


def simhash_hamming_distance(a_hex: str, b_hex: str) -> int:
    try:
        return (int(a_hex, 16) ^ int(b_hex, 16)).bit_count()
    except (ValueError, TypeError):
        return 64


def _cosine_counter(a: Counter[str], b: Counter[str]) -> float:
    if not a or not b:
        return 0.0
    common = set(a.keys()) & set(b.keys())
    if not common:
        return 0.0
    dot = sum(a[k] * b[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in a.values()))
    norm_b = math.sqrt(sum(v * v for v in b.values()))
    return 0.0 if (norm_a == 0.0 or norm_b == 0.0) else (dot / (norm_a * norm_b))


def _bigrams(text: str, accented: bool) -> Counter[str]:
    toks = _filtered_tokens(text, accented=accented)
    if len(toks) < 2:
        return Counter(toks)
    return Counter(f"{a} {b}" for a, b in zip(toks, toks[1:]))


def dual_layer_similarity(a: str, b: str) -> float:
    sim_acc = _cosine_counter(_bigrams(a, True), _bigrams(b, True))
    sim_un = _cosine_counter(_bigrams(a, False), _bigrams(b, False))
    if sim_acc < 0.25 and sim_un > 0.65:
        return round(sim_acc * 0.75, 4)
    return round(0.75 * sim_acc + 0.25 * sim_un, 4)


def containment_ratio(a: str, b: str, min_grams: int = 15) -> float:
    def _grams(txt: str) -> tuple[set[str], set[str]]:
        toks = _filtered_tokens(txt, accented=True)
        tri = {f"{toks[i]} {toks[i+1]} {toks[i+2]}" for i in range(max(0, len(toks) - 2))}
        skip = {f"{toks[i]} {toks[i+2]}" for i in range(max(0, len(toks) - 2))}
        return tri, skip

    tri_a, skip_a = _grams(a)
    tri_b, skip_b = _grams(b)
    best = 0.0
    if len(tri_a) >= min_grams and len(tri_b) >= min_grams:
        best = max(best, len(tri_a & tri_b) / min(len(tri_a), len(tri_b)))
    if len(skip_a) >= min_grams and len(skip_b) >= min_grams:
        best = max(best, len(skip_a & skip_b) / min(len(skip_a), len(skip_b)))
    return round(best, 4)


def evaluate_duplicate_verdict(
    new_text: str,
    candidate_text: str,
    cosine_threshold: float = 0.78,
    containment_threshold: float = 0.80,
    entity_diff_jaccard_max: float = 0.40,
) -> tuple[str, dict[str, Any]]:
    cos = dual_layer_similarity(new_text, candidate_text)
    cont = containment_ratio(new_text, candidate_text)
    metrics: dict[str, Any] = {"cosine": cos, "containment": cont, "entity_jaccard": 1.0}
    if cos < cosine_threshold and cont < containment_threshold:
        return "UNIQUE", metrics

    ent_a = extract_key_entities(new_text)
    ent_b = extract_key_entities(candidate_text)
    metrics["entities_a"] = len(ent_a)
    metrics["entities_b"] = len(ent_b)
    if len(ent_a) >= 3 and len(ent_b) >= 3:
        jaccard = len(ent_a & ent_b) / max(1, len(ent_a | ent_b))
        metrics["entity_jaccard"] = round(jaccard, 4)
        if jaccard < entity_diff_jaccard_max:
            return "SIMILAR_TEMPLATE", metrics
    return "DUPLICATE_CONTENT", metrics


def strip_domain_boilerplate_lines(text: str, domain_line_counts: dict[str, int], min_count: int = 3) -> str:
    if not text or not domain_line_counts:
        return text
    kept: list[str] = []
    for line in text.splitlines():
        key = normalize_nfc(line).strip()
        if not key:
            kept.append("")
            continue
        if len(key) >= 12 and domain_line_counts.get(key, 0) >= min_count:
            continue
        kept.append(line)
    return "\n".join(kept).strip()


def _split_structural_blocks(text: str) -> list[str]:
    lines = normalize_nfc(text or "").splitlines()
    blocks: list[str] = []
    i, n = 0, len(lines)
    while i < n:
        stripped = lines[i].strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("```"):
            buf = [lines[i]]
            i += 1
            while i < n:
                buf.append(lines[i])
                if lines[i].strip().startswith("```"):
                    i += 1
                    break
                i += 1
            blocks.append("\n".join(buf))
            continue
        if "|" in stripped and stripped.count("|") >= 2:
            buf = [lines[i]]
            i += 1
            while i < n and "|" in lines[i] and lines[i].strip():
                buf.append(lines[i])
                i += 1
            blocks.append("\n".join(buf))
            continue
        if stripped.startswith("#") or (len(stripped) <= 65 and stripped.endswith(":")):
            buf = [lines[i]]
            i += 1
            while i < n and not lines[i].strip():
                i += 1
            if i < n:
                buf.append(lines[i])
                i += 1
            blocks.append("\n".join(buf))
            continue
        buf = [lines[i]]
        i += 1
        while i < n and lines[i].strip():
            nxt = lines[i].strip()
            if nxt.startswith("```") or nxt.startswith("#") or nxt.count("|") >= 2:
                break
            buf.append(lines[i])
            i += 1
        blocks.append("\n".join(buf))
    return blocks


def structure_aware_sample(text: str, keyword: str, max_tokens: int, chars_per_token: float = 1.8) -> str:
    max_chars = max(400, int(max_tokens * max(1.2, min(3.8, chars_per_token))))
    norm = normalize_nfc(text or "").strip()
    if len(norm) <= max_chars:
        return norm
    blocks = _split_structural_blocks(norm)
    if not blocks:
        return norm[:max_chars]
    kw_phrase = normalize_nfc(keyword or "").strip().lower()
    kw_syls = [t for t in _tokenize_lower(kw_phrase, True) if t not in VI_STOPWORDS]
    scored: list[tuple[float, int, str]] = []
    for idx, blk in enumerate(blocks):
        low = blk.lower()
        phrase_hit = low.count(kw_phrase) if kw_phrase else 0
        tok_set = set(_tokenize_lower(low, True))
        syl_hit = sum(1 for s in kw_syls if s in tok_set)
        bonus = 0.0
        if "```" in blk or ("|" in blk and blk.count("|") >= 3):
            bonus += 2.0
        if any(sym in blk for sym in ("=", "→", "±", "\\frac", "$$", "≥", "≤")):
            bonus += 1.5
        if idx == 0:
            bonus += 1.0
        scored.append((phrase_hit * 5.0 + syl_hit + bonus, idx, blk))
    scored.sort(key=lambda x: (-x[0], x[1]))
    chosen: list[tuple[int, str]] = []
    used = 0
    for _score, idx, blk in scored:
        add_len = len(blk) + 2
        if used + add_len > max_chars and chosen:
            continue
        if len(blk) > max_chars and not chosen:
            chosen.append((idx, blk[:max_chars]))
            break
        chosen.append((idx, blk))
        used += add_len
        if used >= max_chars:
            break
    chosen.sort(key=lambda x: x[0])
    return "\n\n".join(blk for _i, blk in chosen)


def _format_num_canon(val: float) -> str:
    if abs(val - round(val)) < 1e-9:
        return str(int(round(val)))
    return f"{val:.6f}".rstrip("0").rstrip(".")


def classify_resolution_bucket(status: str, *, has_error: bool = False) -> str:
    """Closed-world fail-closed routing into one of 4 resolution buckets."""
    if status in ("BLOCKED_SECURITY", "ACCESS_WALL", "ROBOTS_DISALLOWED", "ENCRYPTED_PDF"):
        return "UNSAFE_OR_BLOCKED"
    if has_error or status in ("FAILED", "SCANNED_PDF", "SUSPECT_PDF_TEXT", "LOW_QUALITY"):
        return "ESCALATED_HUMAN"
    if status in ("DUPLICATE_CONTENT", "HUB_PAGE", "SHOP_SPAM", "TOO_OLD"):
        return "SOLVED_DETERMINISTIC"
    if status in ("APPROVED", "REJECTED", "EXTRACTED", "SIMILAR_TEMPLATE"):
        return "SOLVED_PROBABILISTIC"
    return "ESCALATED_HUMAN"


def parse_locale_numbers(text: str) -> list[dict[str, Any]]:
    """Parse locale-aware (value, unit, dimension) tuples; flag AMBIGUOUS_NUMBER; skip version tags like v2.5."""
    cleaned = _VERSION_TAG_RE.sub(" ", normalize_nfc(text or "")[:24000].lower())
    results: list[dict[str, Any]] = []

    # Compact VN millions: 1tr5
    for m in re.finditer(r"(?<![a-z0-9_])(\d+)\s*tr\s*(\d{1,3})\b", cleaned):
        whole, frac_s = int(m.group(1)), m.group(2)
        val = (whole + int(frac_s) / (10 ** len(frac_s))) * 1_000_000
        results.append({"raw": m.group(0), "value": val, "unit": "vnd", "dimension": "currency", "ambiguous": False})

    # Scaled VN words + optional unit
    for m in re.finditer(
        r"(?<![a-z0-9_])(\d+(?:[.,]\d+)?)\s*(tỷ|ty|triệu|trieu|nghìn|ngàn|nghin|ngan|tr)\b",
        cleaned,
    ):
        raw_num = m.group(1).replace(",", ".")
        unit_w = m.group(2)
        mult = 1_000_000_000 if unit_w in ("tỷ", "ty") else (1_000_000 if unit_w in ("triệu", "trieu", "tr") else 1_000)
        try:
            results.append({"raw": m.group(0), "value": float(raw_num) * mult, "unit": "vnd", "dimension": "currency", "ambiguous": False})
        except ValueError:
            continue

    # Ambiguous single separator with exactly 3 trailing digits (e.g. "1.234" or "1,234" without currency/context)
    for m in re.finditer(r"(?<![a-z0-9_.,])(\d{1,3})([.,])(\d{3})(?![a-z0-9_.,])", cleaned):
        whole_s, sep, frac_s = m.group(1), m.group(2), m.group(3)
        tail = cleaned[m.end() : m.end() + 10].strip()
        unit_tok = tail.split()[0] if tail else ""
        if sep == "." and any(unit_tok.startswith(u) for u in ("đ", "₫", "vnd", "vnđ", "người", "câu", "token")):
            val = float(whole_s + frac_s)
            amb = False
        elif sep == "," and unit_tok in ("$", "usd"):
            val = float(whole_s + frac_s)
            amb = False
        else:
            # Locale ambiguous: 1.234 could be 1234 (VN) or 1.234 (EN)
            val = float(whole_s + frac_s) if sep == "." else float(f"{whole_s}.{frac_s}")
            amb = True
        results.append(
            {
                "raw": m.group(0),
                "value": val,
                "unit": unit_tok if unit_tok in _UNIT_DIMENSIONS else "AMBIGUOUS_NUMBER" if amb else "",
                "dimension": _UNIT_DIMENSIONS[unit_tok][1] if unit_tok in _UNIT_DIMENSIONS else ("AMBIGUOUS_NUMBER" if amb else "scalar"),
                "ambiguous": amb,
            }
        )

    # Number + explicit physical/currency unit
    for m in re.finditer(
        r"(?<![a-z0-9_])(\d+(?:[.,]\d+)?)\s*(%|ms|s|giây|phút|giờ|kb|mb|gb|tb|mm|cm|m|km|mg|g|kg|đồng|vnđ|vnd|usd|đ|₫)\b",
        cleaned,
    ):
        try:
            num = float(m.group(1).replace(",", "."))
        except ValueError:
            continue
        canon_u, dim, factor = _UNIT_DIMENSIONS[m.group(2)]
        results.append({"raw": m.group(0), "value": num * factor, "unit": canon_u, "dimension": dim, "ambiguous": False})

    return results


def normalize_vn_numbers(text: str) -> set[str]:
    norm = _VERSION_TAG_RE.sub(" ", normalize_nfc(text or "")[:24000].lower())
    out: set[str] = set()

    for m in re.finditer(r"(?<![a-z0-9_])(\d+)\s*tr\s*(\d{1,3})\b", norm):
        whole, frac_str = int(m.group(1)), m.group(2)
        out.add(str(int(round((whole + int(frac_str) / (10 ** len(frac_str))) * 1_000_000))))

    for m in re.finditer(r"(?<![a-z0-9_])(\d+(?:[.,]\d+)?)\s*(tỷ|ty|triệu|trieu|nghìn|ngàn|nghin|ngan|tr)\b", norm):
        raw_num = m.group(1).replace(",", ".")
        u = m.group(2)
        mult = 1_000_000_000 if u in ("tỷ", "ty") else (1_000_000 if u in ("triệu", "trieu", "tr") else 1_000)
        try:
            out.add(_format_num_canon(float(raw_num) * mult))
        except ValueError:
            continue

    for m in re.finditer(r"(?<![a-z0-9_])(\d+(?:[.,]\d+)?)\s*%", norm):
        try:
            out.add(f"{_format_num_canon(float(m.group(1).replace(',', '.')))}%")
        except ValueError:
            continue

    for m in re.finditer(r"(?<![a-z0-9_])(\d{1,3}(?:\.\d{3})+(?:,\d+)?)(?![a-z0-9_])", norm):
        try:
            out.add(_format_num_canon(float(m.group(1).replace(".", "").replace(",", "."))))
        except ValueError:
            continue

    for m in re.finditer(r"(?<![a-z0-9_.])(\d+,\d+)(?![a-z0-9_])", norm):
        try:
            out.add(_format_num_canon(float(m.group(1).replace(",", "."))))
        except ValueError:
            continue

    for m in re.finditer(r"(?<![a-z0-9_.,])(\d{2,})(?![a-z0-9_.,])", norm):
        out.add(m.group(1))
    return out


def sanitize_untrusted_source(text: str, nonce: str, *, is_html: bool = False) -> tuple[str, list[str]]:
    """Strip hidden HTML, zero-width/bidi chars, fold homoglyphs for detection, and flag injections."""
    raw = strip_hidden_html(text) if is_html else (text or "")
    raw = strip_zero_width_and_bidi(normalize_nfc(raw))
    folded_for_scan = fold_homoglyphs(raw)

    warnings: list[str] = []
    for flag_name, pattern in _INJECTION_PATTERNS:
        if pattern.search(raw) or pattern.search(folded_for_scan):
            warnings.append(flag_name)

    cleaned = re.sub(r"\[S\d+\]", "", raw, flags=re.I)
    cleaned = re.sub(r"</?\s*source_data[^>]*>", "", cleaned, flags=re.I)
    cleaned = cleaned.replace(f"source_data_{nonce}", "")
    cleaned = re.sub(r"\s{2,}", " ", cleaned) if "\n" not in cleaned else cleaned
    return cleaned.strip(), warnings


def audit_citations_and_numbers(
    markdown_text: str,
    sources_map: dict[str, dict[str, Any]],
) -> tuple[str, dict[str, Any]]:
    text = normalize_nfc(markdown_text or "")
    valid_ids = set(sources_map.keys())
    allowed_urls = {canonicalize_url(str(info.get("url", ""))) for info in sources_map.values() if info.get("url")}
    source_nums = {sid: normalize_vn_numbers(str(info.get("text", ""))) for sid, info in sources_map.items()}
    all_source_nums: set[str] = set()
    for s_set in source_nums.values():
        all_source_nums |= s_set

    invalid_citations: list[str] = []
    for m in _CITATION_TAG_RE.finditer(text):
        sid = f"S{m.group(1)}"
        if sid not in valid_ids and sid not in invalid_citations:
            invalid_citations.append(sid)

    unauthorized_urls: list[str] = []
    for m in _URL_IN_MD_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,;:")
        if canonicalize_url(raw_url) not in allowed_urls and raw_url not in unauthorized_urls:
            unauthorized_urls.append(raw_url)

    attribution_swaps: list[dict[str, Any]] = []
    ungrounded_numbers: list[dict[str, Any]] = []
    for sent in _SENTENCE_SPLIT_RE.split(text):
        sent_clean = sent.strip()
        if not sent_clean:
            continue
        cited_ids = [f"S{n}" for n in _CITATION_TAG_RE.findall(sent_clean) if f"S{n}" in valid_ids]
        if not cited_ids:
            continue
        nums = normalize_vn_numbers(_CITATION_TAG_RE.sub("", sent_clean))
        if not nums:
            continue
        cited_union: set[str] = set()
        for sid in cited_ids:
            cited_union |= source_nums.get(sid, set())
        for num in sorted(nums):
            if num in cited_union:
                continue
            if num in all_source_nums:
                attribution_swaps.append(
                    {
                        "number": num,
                        "cited": cited_ids,
                        "actual_sources": [sid for sid, sset in source_nums.items() if num in sset],
                        "sentence": sent_clean[:160],
                    }
                )
            else:
                ungrounded_numbers.append({"number": num, "cited": cited_ids, "sentence": sent_clean[:160]})

    report = {
        "invalid_citations": invalid_citations,
        "unauthorized_urls": unauthorized_urls,
        "attribution_swaps": attribution_swaps,
        "ungrounded_numbers": ungrounded_numbers,
        "passed": not (invalid_citations or unauthorized_urls or attribution_swaps or ungrounded_numbers),
    }
    audited_text = text
    for bad in invalid_citations:
        audited_text = audited_text.replace(f"[{bad}]", f"[{bad}?]")
    return audited_text, report
