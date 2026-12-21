"""Vietnamese bidirectional maximal matching tokenizer, tech/math/LaTeX/CJK tokens, and Lucene IDF."""

from __future__ import annotations

import math
import re
import unicodedata
from typing import Iterable

# High-frequency Vietnamese compound lexicon (technical, academic, business, daily)
VN_COMPOUNDS: frozenset[str] = frozenset(
    {
        "học tập", "máy tính", "lập trình", "phần mềm", "phần cứng", "hệ thống",
        "dữ liệu", "cơ sở", "mạng máy", "bảo mật", "trí tuệ", "nhân tạo",
        "xử lý", "ngôn ngữ", "tự nhiên", "mô hình", "thuật toán", "tối ưu",
        "hiệu năng", "kiến trúc", "triển khai", "kiểm thử", "tài liệu", "hướng dẫn",
        "phân tích", "nghiên cứu", "bài viết", "nội dung", "từ khóa", "tìm kiếm",
        "kết quả", "nguồn tin", "chính xác", "đánh giá", "chất lượng", "người dùng",
        "trình duyệt", "giao diện", "ứng dụng", "môi trường", "thư viện", "phiên bản",
        "cấu hình", "tự động", "đồng bộ", "bất đồng", "bộ nhớ", "đồ họa",
        "tín chỉ", "đào tạo", "quy chế", "đại học", "sinh viên", "giảng viên",
        "học sinh", "giáo dục", "trung học", "phổ thông", "đánh giá", "năng lực",
        "tư duy", "định lượng", "định tính", "khoa học", "công nghệ", "thông tin",
        "điện tử", "kinh doanh", "doanh nghiệp", "tài chính", "dòng tiền", "chi phí",
        "doanh thu", "lợi nhuận", "đầu tư", "tài sản", "cố định", "báo cáo",
        "kế toán", "ngân hàng", "thanh toán", "giỏ hàng", "vận chuyển", "khuyến mãi",
        "bảo hành", "chính hãng", "đặt hàng", "giao hàng", "giảm giá", "mã giảm",
        "dao động", "điều hòa", "sóng cơ", "đáp án", "lời giải", "vật lý",
        "hóa học", "sinh học", "toán học", "trắc nghiệm", "tự luận", "đề thi",
        "mã đề", "thí sinh", "giám thị", "phòng thi", "thời gian", "dung lượng",
        "trích dẫn", "ngữ nghĩa", "tổng hợp", "tự chọn", "bắt buộc", "chuyên đề",
        "chuyên ngành", "biến đổi", "khí hậu", "toàn cầu", "bảo tồn", "nhiệt đới",
        "giấc ngủ", "nhịp sinh", "cảm biến", "nhiệt độ", "độ ẩm", "vi điều",
        "mã hóa", "an toàn", "kết nối", "ngoại lệ", "độc lập", "nguyên nhân",
        "hệ quả", "kết luận", "quy trình", "giải thích", "so sánh", "công thức",
        "phương trình", "phương pháp", "sản xuất", "xuất khẩu", "vận tải", "hàng hóa",
        "cao tốc", "quốc tế", "tuyệt đối", "tương đối", "hiển nhiên", "chi tiết",
        "thực tế", "cơ bản", "nâng cao", "chuyên sâu", "tiêu chuẩn", "quy định",
        "phát triển", "sử dụng", "xây dựng", "thực hiện", "cập nhật", "lưu trữ",
        "kiểm tra", "đối chiếu", "khắc phục", "tính toán", "quản lý", "giám sát",
        "bán bạc", "bàn bạc", "đá bóng", "đa dạng", "tốt nghiệp", "điều kiện",
        "cơ sở dữ liệu", "trí tuệ nhân tạo", "mạng máy tính", "học máy", "học sâu",
        "mã nguồn mở", "hệ điều hành", "xử lý ngôn ngữ", "bảo mật mạng",
    }
)

_MAX_COMPOUND_WORDS = max(len(w.split()) for w in VN_COMPOUNDS)

# Preserve LaTeX commands, code/tech identifiers (C++, C#, snake_case, versioned tokens), math ops, and CJK runs
_SPECIAL_TOKEN_RE = re.compile(
    r"\\[a-zA-Z]+(?:\{[^}\s]{1,24}\})?"  # LaTeX commands like \frac{1}{2}, \omega
    r"|[A-Za-z][A-Za-z0-9_+#.-]*[0-9+#._-][A-Za-z0-9_+#.-]*"  # tech/model/code e.g. c++, rtx4070, python3.11
    r"|[A-Za-z]+_[A-Za-z0-9_]+"  # snake_case identifiers
    r"|[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]+"  # CJK runs
    r"|[0-9]+(?:[.,][0-9]+)?%?"  # numeric tokens
    r"|[a-zA-ZÀ-ỹĐđ]+"  # Vietnamese/Latin word syllables
)
_CJK_RE = re.compile(r"^[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]+$")


def _normalize_for_tok(text: str) -> str:
    return unicodedata.normalize("NFC", text or "").lower()


def _max_match_forward(words: list[str], lexicon: frozenset[str]) -> list[str]:
    out: list[str] = []
    i = 0
    n = len(words)
    while i < n:
        matched = None
        max_len = min(_MAX_COMPOUND_WORDS, n - i)
        for length in range(max_len, 1, -1):
            cand = " ".join(words[i : i + length])
            if cand in lexicon:
                matched = (cand.replace(" ", "_"), length)
                break
        if matched:
            out.append(matched[0])
            i += matched[1]
        else:
            out.append(words[i])
            i += 1
    return out


def _max_match_backward(words: list[str], lexicon: frozenset[str]) -> list[str]:
    out: list[str] = []
    i = len(words)
    while i > 0:
        matched = None
        max_len = min(_MAX_COMPOUND_WORDS, i)
        for length in range(max_len, 1, -1):
            cand = " ".join(words[i - length : i])
            if cand in lexicon:
                matched = (cand.replace(" ", "_"), length)
                break
        if matched:
            out.append(matched[0])
            i -= matched[1]
        else:
            out.append(words[i - 1])
            i -= 1
    out.reverse()
    return out


def _count_single_tokens(tokens: list[str]) -> int:
    return sum(1 for t in tokens if "_" not in t)


def segment_vietnamese_words(words: list[str], lexicon: frozenset[str] = VN_COMPOUNDS) -> list[str]:
    """Bidirectional Maximal Matching selecting segmentation with fewer tokens / fewer single syllables."""
    if len(words) <= 1:
        return list(words)
    fwd = _max_match_forward(words, lexicon)
    bwd = _max_match_backward(words, lexicon)
    if fwd == bwd:
        return fwd
    if len(fwd) != len(bwd):
        return fwd if len(fwd) < len(bwd) else bwd
    return fwd if _count_single_tokens(fwd) <= _count_single_tokens(bwd) else bwd


def _is_plain_vn_syllable(tok: str) -> bool:
    return bool(tok) and tok[0].isalpha() and all(ch.isalpha() for ch in tok) and "_" not in tok and not _CJK_RE.match(tok)


def tokenize_vn_weighted(
    text: str,
    *,
    fallback_syllable_weight: float = 0.35,
    include_cjk_bigrams: bool = True,
) -> dict[str, float]:
    """Tokenize Vietnamese + tech/math/LaTeX/CJK text into weighted term frequencies.

    Compound VN words get weight 1.0; their constituent syllables are added as dual-granularity
    fallback terms with weight `fallback_syllable_weight` (default 0.35).
    """
    raw = _normalize_for_tok(text)
    raw_tokens = _SPECIAL_TOKEN_RE.findall(raw)
    weights: dict[str, float] = {}

    i = 0
    n = len(raw_tokens)
    while i < n:
        tok = raw_tokens[i]
        if _is_plain_vn_syllable(tok):
            # Collect contiguous plain syllable run for bidirectional max matching
            run: list[str] = []
            while i < n and _is_plain_vn_syllable(raw_tokens[i]):
                run.append(raw_tokens[i])
                i += 1
            for seg in segment_vietnamese_words(run):
                weights[seg] = weights.get(seg, 0.0) + 1.0
                if "_" in seg and fallback_syllable_weight > 0.0:
                    for syl in seg.split("_"):
                        weights[syl] = weights.get(syl, 0.0) + fallback_syllable_weight
            continue

        if _CJK_RE.match(tok):
            if len(tok) == 1 or not include_cjk_bigrams:
                weights[tok] = weights.get(tok, 0.0) + 1.0
            else:
                for ch in tok:
                    weights[ch] = weights.get(ch, 0.0) + 0.5
                for j in range(len(tok) - 1):
                    bg = tok[j : j + 2]
                    weights[bg] = weights.get(bg, 0.0) + 1.0
        else:
            # Preserve exact tech/math/LaTeX/number tokens
            weights[tok] = weights.get(tok, 0.0) + 1.0
        i += 1

    return weights


def tokenize_vn(text: str) -> list[str]:
    """Return ordered list of segmented tokens (preserving compounds, code, LaTeX, CJK)."""
    raw = _normalize_for_tok(text)
    raw_tokens = _SPECIAL_TOKEN_RE.findall(raw)
    out: list[str] = []
    i = 0
    n = len(raw_tokens)
    while i < n:
        tok = raw_tokens[i]
        if _is_plain_vn_syllable(tok):
            run: list[str] = []
            while i < n and _is_plain_vn_syllable(raw_tokens[i]):
                run.append(raw_tokens[i])
                i += 1
            out.extend(segment_vietnamese_words(run))
        elif _CJK_RE.match(tok) and len(tok) > 1:
            out.extend(tok[j : j + 2] for j in range(len(tok) - 1))
            i += 1
        else:
            out.append(tok)
            i += 1
    return out


def lucene_idf(df: int, num_docs: int) -> float:
    """Non-negative Lucene BM25 IDF: ln(1 + (N - df + 0.5) / (df + 0.5))."""
    n = max(0, int(num_docs))
    d = max(0, int(df))
    val = 1.0 + (n - d + 0.5) / (d + 0.5)
    return math.log(max(val, 1.0))


def compute_corpus_idf(docs_tokens: Iterable[Iterable[str]]) -> tuple[dict[str, float], int]:
    """Compute non-negative Lucene IDF table across a corpus of tokenized documents."""
    df: dict[str, int] = {}
    n = 0
    for toks in docs_tokens:
        n += 1
        for term in set(toks):
            df[term] = df.get(term, 0) + 1
    return ({term: lucene_idf(count, n) for term, count in df.items()}, n)
