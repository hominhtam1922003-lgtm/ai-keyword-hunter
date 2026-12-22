"""Smart Vietnamese Exam Compiler (0% AI): PUA/MathType sanitizer, publishability scorer, subject splitter, and GDPT 2018 structured exam assembler."""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from typing import Any

from src.debrander import debrand_text
from src.exam_splitter import _extract_inline_qa, _split_options, split_exam_questions
from src.keyword_researcher import infer_subject_from_text
from src.studio_editor import (
    clean_and_normalize_question,
    detect_cognitive_level,
    find_duplicate_draft_items,
    has_missing_figure_ref,
    is_junk_draft_item,
)
from src.text_utils import normalize_nfc

# Windows Symbol / MT Extra PUA codepoints commonly leaked by Vietnamese MathType/LaTeX PDFs
_SYMBOL_PUA_MAP: dict[int, str] = {
    0xF020: " ",
    0xF021: "!",
    0xF025: "%",
    0xF028: "(",
    0xF029: ")",
    0xF02A: "*",
    0xF02B: "+",
    0xF02C: ",",
    0xF02D: "-",
    0xF02E: ".",
    0xF02F: "/",
    0xF03A: ":",
    0xF03B: ";",
    0xF03C: "<",
    0xF03D: "=",
    0xF03E: ">",
    0xF044: "Δ",
    0xF046: "Φ",
    0xF057: "Ω",
    0xF05B: "[",
    0xF05D: "]",
    0xF061: "α",
    0xF062: "β",
    0xF064: "δ",
    0xF065: "ε",
    0xF066: "φ",
    0xF067: "γ",
    0xF06C: "λ",
    0xF06D: "μ",
    0xF070: "π",
    0xF072: "ρ",
    0xF073: "σ",
    0xF077: "ω",
    0xF07B: "{",
    0xF07C: "|",
    0xF07D: "}",
    0xF0A3: "≤",
    0xF0A5: "∞",
    0xF0AB: "↔",
    0xF0AE: "→",
    0xF0B0: "°",
    0xF0B1: "±",
    0xF0B3: "≥",
    0xF0B4: "×",
    0xF0B7: "·",
    0xF0B8: "÷",
    0xF0B9: "≠",
    0xF0BA: "≡",
    0xF0BB: "≈",
    0xF0BC: "…",
    0xF0C7: "∩",
    0xF0C8: "∪",
    0xF0CC: "⊂",
    0xF0CE: "∈",
    0xF0CF: "∉",
    0xF0D0: "∠",
    0xF0D6: "√",
    0xF0DB: "⇔",
    0xF0DE: "⇒",
    0xF0E5: "Σ",
}

# Website landing/tool/intro phrases that are NEVER exam questions
_NON_QUESTION_BOILERPLATE_RE = re.compile(
    r"(?:"
    r"tải\s+file\s+mẫu\s+để\s+soạn|"
    r"hệ\s+thống\s+sẽ\s+lấy\s+câu\s+hỏi\s+từ\s+file|"
    r"tạo\s+đề\s+thi\s*&\s*đáp\s+án|"
    r"ngân\s+hàng\s+câu\s+hỏi\s*\(đề\s+cương\)|"
    r"với\s+\d+\s+câu\s+hỏi\s+trắc\s+nghiệm|"
    r"giải\s+chuyên\s+đề\s+học\s+tập|"
    r"học\s+\S+\s+lớp\s+\d+\s+với\s+lời\s+giải\s+bài\s+tập|"
    r"đăng\s+nhập\s+để\s+tải|bấm\s+vào\s+đây\s+để\s+tải|"
    r"xem\s+thêm\s+các\s+bài\s+giải|mục\s+lục\s+bài\s+viết"
    r")",
    re.I,
)

EXAM_PRESETS: dict[str, dict[str, Any]] = {
    "GDPT_2018_CHUAN": {
        "label": "Đề Chuẩn GDPT 2018 (18 TN + 4 Đ/S + 6 TLN = 28 câu)",
        "mcq": 18,
        "tf": 4,
        "short_essay": 6,
        "total": 28,
        "duration_min": 50,
    },
    "THPT_40_MCQ": {
        "label": "Đề Thi THPT 40 Câu Trắc Nghiệm Chuẩn (50 phút)",
        "mcq": 40,
        "tf": 0,
        "short_essay": 0,
        "total": 40,
        "duration_min": 50,
    },
    "ON_TAP_50": {
        "label": "Bộ Đề Ôn Tập Tổng Hợp 50 Câu (38 TN + 4 Đ/S + 8 Tự luận)",
        "mcq": 38,
        "tf": 4,
        "short_essay": 8,
        "total": 50,
        "duration_min": 90,
    },
    "SO_TAY_100": {
        "label": "Sổ Tay 100 Câu Trọng Tâm (80 TN + 8 Đ/S + 12 Tự luận)",
        "mcq": 80,
        "tf": 8,
        "short_essay": 12,
        "total": 100,
        "duration_min": 120,
    },
}

_LEVEL_ORDER = {"NB": 0, "TH": 1, "VD": 2, "VDC": 3, "": 1}


# Unicode subscripts/superscripts that Arial TTF lacks (causes □ tofu boxes in ReportLab PDF)
_SUB_MAP = str.maketrans("₀₁₂₃₄₅₆₇₈₉₊₋₌₍₎ₐₑₒₓₕₖₗₘₙₚₛₜ", "0123456789+-=()aeoxhklmnpst")
_SUP_MAP = str.maketrans("⁰¹²³⁴⁵⁶⁷⁸⁹⁺⁻⁼⁽⁾ⁿⁱ", "0123456789+-=()ni")

# Strong content-first subject classifiers (prevents Biology/Chemistry questions tagged by parent doc as Math)
_STRONG_SUBJECT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Sinh học", re.compile(r"\b(?:allele|alen|gene|gen\b|nhiễm sắc thể|nst\b|adn\b|arn\b|marn|tarn|quần thể|quần xã|hệ sinh thái|tiến hóa|tiến hoá|chọn lọc tự nhiên|đột biến|sinh quyển|di truyền|ribosome|protein|axit amin|nucleotit|giảm phân|nguyên phân|quang hợp|hô hấp tế bào)\b", re.I)),
    ("Hóa học", re.compile(r"\b(?:polymer|polime|monosaccharide|glucose|fructose|saccharose|cellulose|maltose|tinh bột|ester|este\b|amine|amino acid|peptide|kim loại|điện phân|ăn mòn|oxit|axit|acid|bazơ|base|muối|dung dịch|kết tủa|tráng bạc|thủy phân|agno3|cu\(oh\)|h2so4|hcl|naoh|khối lượng phân tử|số mol|\bmol\b|đktc)\b", re.I)),
    ("Vật lý", re.compile(r"\b(?:tia x|tia gamma|tia hồng ngoại|tia tử ngoại|dao động điều hòa|con lắc|sóng cơ|sóng điện từ|giao thoa|từ trường|điện trường|dòng điện|suất điện động|cảm ứng từ|lực từ|hạt nhân|phóng xạ|quang điện|khúc xạ|lăng kính|nhiệt dung riêng|nhiệt nóng chảy|khí lí tưởng|áp suất khí|vận tốc|gia tốc|nước đá|thể rắn|thể lỏng|chuyển động nhiệt|an toàn điện|nguyên tử|rutherford|electron|proton|neutron|j/kg|tesla)\b", re.I)),
    ("Toán", re.compile(r"\b(?:hàm số|đạo hàm|nguyên hàm|tích phân|cực trị|tiệm cận|đồng biến|nghịch biến|logarit|mũ và logarit|hình chóp|hình lăng trụ|mặt cầu|mặt phẳng|tọa độ|vectơ|vector|phương trình|bất phương trình|cấp số cộng|cấp số nhân|xác suất|tổ hợp|chỉnh hợp|khoảng tứ phân vị|độ lệch chuẩn)\b", re.I)),
    ("Tiếng Anh", re.compile(r"\b(?:choose the best|mark the letter|closest in meaning|opposite in meaning|pronunciation|primary stress|passage|according to the|which of the following)\b", re.I)),
    ("Lịch sử", re.compile(r"\b(?:chiến tranh thế giới|cách mạng tháng tám|điện biên phủ|hiệp định giơ-ne-vơ|hiệp định pa-ri|asean|liên hợp quốc|chiến tranh lạnh|kháng chiến chống|đổi mới 1986|hồ chí minh|đảng cộng sản)\b", re.I)),
    ("Địa lý", re.compile(r"\b(?:đồng bằng sông hồng|đồng bằng sông cửu long|tây nguyên|duyên hải nam trung bộ|khí hậu nhiệt đới|gió mùa|tài nguyên khoáng sản|công nghiệp chế biến|nông nghiệp nước ta|vùng kinh tế|biển đông|đô thị hóa)\b", re.I)),
    ("Ngữ văn", re.compile(r"\b(?:nghị luận|phân tích tác phẩm|biện pháp tu từ|phương thức biểu đạt|phong cách ngôn ngữ|nhân vật trữ tình|đoạn trích|tác giả|thơ mới|truyện ngắn|tùy bút|kịch)\b", re.I)),
]


def infer_question_subject_strict(text: str, fallback_doc_subject: str = "") -> str:
    """Classify subject primarily from the question's OWN terminology so subjects never cross-contaminate."""
    norm = normalize_nfc(text or "")
    best_subj = ""
    best_hits = 0
    for subj, pat in _STRONG_SUBJECT_PATTERNS:
        hits = len(pat.findall(norm))
        if hits > best_hits:
            best_hits = hits
            best_subj = subj
    if best_hits >= 1:
        return best_subj
    fb = (fallback_doc_subject or "").strip()
    if fb and fb != "Tổng hợp":
        return fb
    return infer_subject_from_text(norm) or "Tổng hợp"


def _clean_latex_and_mathjax(text: str) -> str:
    """Convert leaked raw LaTeX / duplicated MathJax ($5 5$, \\dfrac{1}{3}, \\overrightarrow{AB}) into clean readable math."""
    s = text or ""
    if not s:
        return ""

    # 1. Strip duplicated MathJax inline "$...$" blocks: e.g. "$5 5$" -> "5", "$3,00 3{,}00$" -> "3,00"
    s = s.replace("{,}", ",")

    def _clean_dollar(m: re.Match[str]) -> str:
        inner = m.group(1).strip()
        # If inner contains \overrightarrow{X} or \vec{X} alongside raw "X →", keep clean form
        inner = re.sub(r"\\overrightarrow\{([^{}]+)\}", r"vectơ \1", inner)
        inner = re.sub(r"\\vec\s*\{?([A-Za-z0-9]+)\}?", r"vectơ \1", inner)
        # Drop duplicated prefix before "vectơ" when MathML+LaTeX doubled it
        inner = re.sub(r"[A-Za-z0-9\s\-+→]+\s+(vectơ\s+[A-Za-z0-9]+)", r"\1", inner)
        # Drop exact/spaced duplicate halves like "5 5", "O x y z Oxyz", "( O y z ) (Oyz)"
        parts = inner.split()
        if len(parts) == 2 and parts[0] == parts[1]:
            return parts[0]
        m_dup = re.match(r"^(.+?)\s+(\S+)$", inner)
        if m_dup and re.sub(r"\s+", "", m_dup.group(1)) == m_dup.group(2):
            return m_dup.group(2)
        return inner

    s = re.sub(r"\$([^$\n]{1,180})\$", _clean_dollar, s)

    # 2. Convert common LaTeX commands into clean Arial Unicode
    for pat, repl in (
        (r"\\dfrac\{([^{}]+)\}\{([^{}]+)\}", r"(\1/\2)"),
        (r"\\frac\{([^{}]+)\}\{([^{}]+)\}", r"(\1/\2)"),
        (r"\\sqrt\{([^{}]+)\}", r"√(\1)"),
        (r"\\overrightarrow\{([^{}]+)\}", r"vectơ \1"),
        (r"\\vec\s*\{?([A-Za-z0-9]+)\}?", r"vectơ \1"),
        (r"\\mathbb\{([A-Z])\}", r"\1"),
        (r"\\left\s*([(\[{|.])", r"\1"),
        (r"\\right\s*([)\]}|.])", r"\1"),
        (r"\\left\\\{", "{"),
        (r"\\right\\\}", "}"),
        (r"\\begin\{array\}\{[^{}]*\}", ""),
        (r"\\end\{array\}", ""),
        (r"\\log\s*_\{?([0-9a-zA-Z]+)\}?", r"log_\1 "),
        (r"\\ln\b", "ln"),
        (r"\\sin\b", "sin"),
        (r"\\cos\b", "cos"),
        (r"\\tan\b", "tan"),
        (r"\\infty\b", "∞"),
        (r"\\backslash\b", r"\\"),
        (r"\\Leftrightarrow\b", "⇔"),
        (r"\\Rightarrow\b", "⇒"),
        (r"\\leftrightarrow\b", "↔"),
        (r"\\rightarrow\b", "→"),
        (r"\\pm\b", "±"),
        (r"\\ne\b", "≠"),
        (r"\\le\b", "≤"),
        (r"\\ge\b", "≥"),
        (r"\\cdot\b", "·"),
        (r"\\times\b", "×"),
        (r"\\in\b", "∈"),
        (r"\\notin\b", "∉"),
        (r"\\subset\b", "⊂"),
        (r"\\cup\b", "∪"),
        (r"\\cap\b", "∩"),
        (r"\\pi\b", "π"),
        (r"\\alpha\b", "α"),
        (r"\\beta\b", "β"),
        (r"\\Delta\b", "Δ"),
        (r"\\,", " "),
        (r"\\;", " "),
        (r"\\\\", "; "),
    ):
        s = re.sub(pat, repl, s)
    # Clean redundant nested braces like {x^2} -> x^2
    for _ in range(3):
        s = re.sub(r"\{([^{};,]+)\}", r"\1", s)
    s = re.sub(r"[ \t]{2,}", " ", s)
    return s.strip()


def sanitize_math_and_pua_text(text: str, *, keep_sub_sup_tags: bool = False) -> tuple[str, int]:
    """Convert Symbol/MathType PUA, Math Alphanumeric, LaTeX/MathJax, and Sub/Superscripts into Arial-safe text."""
    raw = _clean_latex_and_mathjax(normalize_nfc(text or ""))
    if not raw:
        return "", 0

    out: list[str] = []
    unmapped = 0
    for ch in raw:
        cp = ord(ch)
        # Invisible control, zero-width, math function application, combining vector arrows Arial lacks
        if cp in (0x000C, 0x200B, 0x200C, 0x200D, 0xFEFF, 0xFFFD, 0x00AD, 0x2061, 0x2062, 0x2063, 0x2064) or (0x20D0 <= cp <= 0x20FF):
            if cp == 0xFFFD:
                unmapped += 1
            continue
        if cp == 0x22C5:
            out.append("·")
            continue
        if cp == 0x2212:
            out.append("-")
            continue
        if cp == 0x2028 or cp == 0x2029:
            out.append("\n")
            continue
        if 0x1D400 <= cp <= 0x1D7FF:
            out.append(unicodedata.normalize("NFKC", ch))
            continue
        if 0x2080 <= cp <= 0x209F:
            mapped_sub = ch.translate(_SUB_MAP)
            out.append(f"\x01SUB{mapped_sub}\x02" if keep_sub_sup_tags else mapped_sub)
            continue
        if 0x2070 <= cp <= 0x207F or cp in (0x00B2, 0x00B3, 0x00B9):
            if cp == 0x00B2:
                mapped_sup = "2"
            elif cp == 0x00B3:
                mapped_sup = "3"
            elif cp == 0x00B9:
                mapped_sup = "1"
            else:
                mapped_sup = ch.translate(_SUP_MAP)
            out.append(f"\x01SUP{mapped_sup}\x02" if keep_sub_sup_tags else mapped_sup)
            continue
        if 0x239B <= cp <= 0x23AE:
            unmapped += 1
            continue
        if 0xE000 <= cp <= 0xF8FF:
            mapped = _SYMBOL_PUA_MAP.get(cp)
            if mapped is not None:
                out.append(mapped)
            else:
                unmapped += 1
            continue
        out.append(ch)

    cleaned = "".join(out)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip(), unmapped


def is_broken_vertical_math(text: str) -> bool:
    """Detect shattered MathType/LaTeX PDF text where tokens collapsed to 1-5 chars per line."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if len(lines) < 5:
        return False
    tiny = sum(1 for ln in lines if len(ln) <= 5)
    if (tiny / len(lines)) >= 0.35:
        return True
    run = 0
    for ln in lines:
        if len(ln) <= 5:
            run += 1
            if run >= 4:
                return True
        else:
            run = 0
    return False


_EMBEDDED_Q_RE = re.compile(r"(?:^|\s)(?:Câu|Cau)\s+\d{1,3}\s*[:.)\-]\s*")
_BOLD_OPT_RE = re.compile(r"\*\*\s*([A-D])\s*[.)]\s*([^*]+?)\s*\*\*")


def _unpack_blob_if_needed(item: dict[str, Any]) -> list[dict[str, Any]]:
    """Unpack multi-question blobs (both multi-line AND inline 'Câu 31: ... Câu 32: ...') into individual units."""
    txt = str(item.get("edited_text") or item.get("question_text") or "").strip()
    raw_opts = item.get("options_json") or item.get("options")
    if isinstance(raw_opts, str) and raw_opts.strip().startswith("["):
        try:
            opts_list = json.loads(raw_opts)
            if isinstance(opts_list, list) and any(len(str(o)) > 260 or len(_EMBEDDED_Q_RE.findall(str(o))) >= 1 for o in opts_list):
                txt = (txt + "\n" + "\n".join(str(o) for o in opts_list)).strip()
        except json.JSONDecodeError:
            pass
    if len(txt) < 350:
        return [item]
    # Insert newlines before inline "Câu N:" / "Câu N." so exam_splitter separates glued questions cleanly
    normalized_blob = re.sub(r"(?<!\n)\s+((?:Câu|Cau)\s+\d{1,3}\s*[:.)\-]\s+)", r"\n\1", txt)
    q_hits = len(re.findall(r"(?m)^\s*(?:Câu|Cau|Bài|Bai)\s+\d{1,3}\s*[:.)\-]", normalized_blob))
    if q_hits < 2:
        return [item]
    units = split_exam_questions(normalized_blob)
    if len(units) < 2:
        return [item]
    out: list[dict[str, Any]] = []
    for idx, u in enumerate(units):
        sub = dict(item)
        sub["item_id"] = f"{item.get('item_id', 'sub')}_u{idx}"
        sub["question_type"] = u.question_type
        sub["question_text"] = u.question_text
        sub["edited_text"] = u.question_text
        sub["options_json"] = json.dumps(u.options, ensure_ascii=False)
        sub["answer_key"] = u.answer_key
        sub["solution_text"] = u.solution_text
        sub["shared_context_id"] = u.shared_context_id
        sub["shared_context_text"] = u.shared_context_text
        out.append(sub)
    return out


def evaluate_and_clean_candidate(
    item: dict[str, Any],
    *,
    doc_subject_map: dict[str, str] | None = None,
    custom_remove_terms: list[str] | None = None,
    drop_missing_figure: bool = True,
) -> dict[str, Any] | None:
    """Clean, sanitize, classify, and score 1 candidate question (0..100). Returns None if rejected as junk/corrupted."""
    cleaned = clean_and_normalize_question(item, custom_remove_terms=custom_remove_terms, strip_level_prefix=True)
    raw_stem = cleaned["edited_text"]
    raw_sol = cleaned["solution_text"]
    raw_opts: list[str] = json.loads(cleaned["options_json"] or "[]")

    # 1. Extract bold-highlighted MCQ answer key (e.g. "**B. 4,5 gam.**") & strip Markdown bold **
    ans = cleaned["answer_key"].strip()
    bold_source = raw_stem + " " + " ".join(raw_opts)
    if not ans:
        m_bold = _BOLD_OPT_RE.search(bold_source)
        if m_bold:
            ans = m_bold.group(1).upper()
    raw_stem = raw_stem.replace("**", "")
    raw_sol = raw_sol.replace("**", "")
    raw_opts = [o.replace("**", "") for o in raw_opts]

    # 2. Sanitize Symbol/MathType PUA & Math Alphanumeric & Subscript/Superscript glyphs
    stem, bad_stem = sanitize_math_and_pua_text(raw_stem)
    sol, bad_sol = sanitize_math_and_pua_text(raw_sol)
    clean_opts: list[str] = []
    bad_opts = 0
    for o in raw_opts:
        co, bo = sanitize_math_and_pua_text(o)
        bad_opts += bo
        if co and len(co.strip()) >= 3:
            clean_opts.append(co)

    total_bad_pua = bad_stem + bad_opts

    # 3. Hard quality rejections (never allow trash, glued multi-questions, or broken vertical math into a published exam)
    if not stem or len(stem) < 25 or len(stem) > 1200:
        return None
    if len(_EMBEDDED_Q_RE.findall(stem)) >= 1 or any(len(_EMBEDDED_Q_RE.findall(o)) >= 1 or len(o) > 260 for o in clean_opts):
        return None
    if stem.startswith("#") and "\n" in stem and len(stem.splitlines()[0]) > 20:
        rest = "\n".join(ln for ln in stem.splitlines()[1:] if not ln.strip().startswith("#")).strip()
        if len(rest) < 30 or _NON_QUESTION_BOILERPLATE_RE.search(stem):
            return None
        stem = rest
    if _NON_QUESTION_BOILERPLATE_RE.search(stem):
        return None
    is_junk, _why = is_junk_draft_item(stem)
    if is_junk:
        return None
    if total_bad_pua >= 2:
        return None
    if is_broken_vertical_math(stem) or any(is_broken_vertical_math(o) for o in clean_opts):
        return None
    if sol and is_broken_vertical_math(sol):
        sol = ""
    if drop_missing_figure and has_missing_figure_ref(stem, item.get("image_paths_json")):
        return None

    # 3. Validate MCQ options & strip leaked trailing explanation ("Đáp án đúng là: B Ta có: ...") from last option
    qtype = cleaned["question_type"]
    if qtype == "MCQ_4":
        fixed_opts: list[str] = []
        for idx_o, o in enumerate(clean_opts):
            if idx_o == len(clean_opts) - 1:
                m_tail = re.search(r"\s+(?:Đáp\s+án\s+đúng(?:\s+là)?\s*[:.\-]?\s*([A-D])\b.*|Ta\s+có\s*[:.].*)$", o, re.I)
                if m_tail:
                    if m_tail.group(1) and not ans:
                        ans = m_tail.group(1).upper()
                    if not sol:
                        sol = m_tail.group(0).strip()
                    o = o[: m_tail.start()].strip()
            fixed_opts.append(o)
        clean_opts = fixed_opts
        valid_opts = [o for o in clean_opts if len(re.sub(r"^[A-D]\s*[.)]\s*", "", o).strip()) >= 1]
        if len(valid_opts) < 3:
            if "?" not in stem:
                return None
            qtype = "ESSAY"
            clean_opts = []
        else:
            clean_opts = valid_opts[:4]
        # Reject broken empty-body stems like "Giá trị nhỏ nhất của hàm số ()"
        if re.search(r"\(\s*\)\s*$", stem) or len(re.sub(r"[\s().:?!]", "", stem)) < 16:
            return None
        # Validate MCQ answer_key must be A/B/C/D; recover from solution_text if corrupted ("2", "1", "Đ")
        if ans.upper() not in ("A", "B", "C", "D"):
            m_sol_ans = re.search(r"(?:chọn(?:\s+đáp\s+án)?|đáp\s+án(?:\s+đúng(?:\s+là)?)?)\s*[:.\-]?\s*([A-D])\b", sol, re.I)
            ans = m_sol_ans.group(1).upper() if m_sol_ans else ""
        else:
            ans = ans.upper()
    elif qtype == "TRUE_FALSE_4":
        if len(clean_opts) < 2:
            return None
        clean_opts = clean_opts[:4]
    elif qtype == "ESSAY":
        low_s = stem.lower()
        has_prompt = (
            "?" in stem
            or any(
                k in low_s
                for k in (
                    "hãy ", "tính ", "giải ", "chứng minh", "tìm ", "xác định", "nêu ", "trình bày",
                    "phân tích", "so sánh", "giải thích", "cho biết", "tại sao", "vì sao", "phát biểu nào",
                    "nhận định nào", "kết luận nào", "đáp án nào", "nào sau đây", "là gì", "bao nhiêu",
                )
            )
        )
        if not has_prompt:
            return None

    # 4. Content-first subject classification (prevents Biology/Chemistry questions tagged by parent doc as Math)
    src_id = str(item.get("source_doc_id") or "")
    fb_subj = (doc_subject_map or {}).get(src_id, "")
    subj = infer_question_subject_strict(stem + " " + " ".join(clean_opts), fallback_doc_subject=fb_subj)
    level = detect_cognitive_level(str(item.get("edited_text") or item.get("question_text") or ""))
    if not level:
        if len(stem) <= 130:
            level = "NB"
        elif len(stem) <= 260:
            level = "TH"
        else:
            level = "VD"

    # 5. Publishability score (0..100)
    score = 0.0
    if qtype == "MCQ_4" and len(clean_opts) == 4:
        score += 35.0
    elif qtype == "TRUE_FALSE_4" and len(clean_opts) == 4:
        score += 35.0
    elif qtype in ("MCQ_4", "TRUE_FALSE_4"):
        score += 25.0
    else:
        score += 20.0

    if ans:
        score += 30.0
    if sol and len(sol) >= 15 and bad_sol <= 1:
        score += 15.0
    if total_bad_pua == 0:
        score += 12.0
    if 45 <= len(stem) <= 450:
        score += 8.0

    res = dict(item)
    res["question_text"] = stem
    res["edited_text"] = stem
    res["question_type"] = qtype
    res["options"] = clean_opts
    res["options_json"] = json.dumps(clean_opts, ensure_ascii=False)
    res["answer_key"] = ans
    res["solution_text"] = sol if bad_sol <= 2 else ""
    res["ai_status"] = "COMPILED_0_AI"
    res["_subject"] = subj
    res["_level"] = level
    res["_score"] = round(score, 2)
    return res


def detect_bank_subjects(
    draft_items: list[dict[str, Any]],
    doc_subject_map: dict[str, str] | None = None,
) -> list[tuple[str, int]]:
    """Summarize available subjects in a raw question bank using content-first classification."""
    counts: Counter[str] = Counter()
    for it in draft_items:
        src_id = str(it.get("source_doc_id") or "")
        fb = (doc_subject_map or {}).get(src_id, "")
        txt = str(it.get("edited_text") or it.get("question_text") or "")[:320]
        subj = infer_question_subject_strict(txt, fallback_doc_subject=fb)
        counts[subj] += 1
    return counts.most_common()


def compile_structured_exam(
    draft_items: list[dict[str, Any]],
    *,
    preset_key: str = "GDPT_2018_CHUAN",
    subject_filter: str = "",
    doc_subject_map: dict[str, str] | None = None,
    custom_remove_terms: list[str] | None = None,
    require_answer: bool = False,
    drop_missing_figure: bool = True,
) -> dict[str, Any]:
    """Automatically unpack, sanitize, score, deduplicate, and assemble a publication-ready Vietnamese exam.

    Returns {"items": [...], "stats": {...}, "subject": ..., "preset": ...}.
    Each item carries `section_title` in `shared_context_text` only when needed, or clean `question_type`
    so `studio_exporters.py` renders PHẦN I / PHẦN II / PHẦN III automatically.
    """
    preset = EXAM_PRESETS.get(preset_key, EXAM_PRESETS["GDPT_2018_CHUAN"])

    # Step 1: Unpack whole-article blobs & evaluate/clean every single candidate
    expanded: list[dict[str, Any]] = []
    for raw in draft_items:
        expanded.extend(_unpack_blob_if_needed(raw))

    candidates: list[dict[str, Any]] = []
    rejected_junk = 0
    for raw in expanded:
        ev = evaluate_and_clean_candidate(
            raw,
            doc_subject_map=doc_subject_map,
            custom_remove_terms=custom_remove_terms,
            drop_missing_figure=drop_missing_figure,
        )
        if ev is None:
            rejected_junk += 1
            continue
        if require_answer and not ev["answer_key"]:
            continue
        candidates.append(ev)

    # Step 2: Subject filter (auto-choose single dominant subject if subject_filter == "AUTO")
    subj_counts = Counter(c["_subject"] for c in candidates)
    chosen_subject = subject_filter.strip()
    if chosen_subject.upper() == "AUTO":
        non_generic = [(s, n) for s, n in subj_counts.most_common() if s != "Tổng hợp"]
        chosen_subject = non_generic[0][0] if non_generic else (subj_counts.most_common(1)[0][0] if subj_counts else "Tổng hợp")
    if chosen_subject and chosen_subject not in ("Tất cả", "Tổng hợp nhiều môn"):
        filtered = [c for c in candidates if c["_subject"] == chosen_subject]
        if filtered:
            candidates = filtered

    # Step 3: Sort highest publishability first (clean MCQ + answer + solution on top), then fast O(N) dedupe
    candidates.sort(key=lambda c: (-float(c["_score"]), _LEVEL_ORDER.get(c["_level"], 1)))
    dup_pairs = find_duplicate_draft_items(candidates, threshold=0.85)
    dup_ids = {p["item_b_id"] for p in dup_pairs if p.get("item_b_id")}
    unique_cands = [c for c in candidates if str(c.get("item_id", "")) not in dup_ids]

    # Step 4: Partition by question type & spread across source_doc_id for topical diversity
    def _pick_diverse(pool: list[dict[str, Any]], quota: int) -> list[dict[str, Any]]:
        if quota <= 0 or not pool:
            return []
        by_src: dict[str, list[dict[str, Any]]] = {}
        for it in pool:
            by_src.setdefault(str(it.get("source_doc_id") or "default"), []).append(it)
        chosen: list[dict[str, Any]] = []
        buckets = list(by_src.values())
        while len(chosen) < quota and any(buckets):
            for b in buckets:
                if b and len(chosen) < quota:
                    chosen.append(b.pop(0))
        # Order within section from Easy -> Hard (NB -> TH -> VD -> VDC)
        chosen.sort(key=lambda c: (_LEVEL_ORDER.get(c["_level"], 1), -float(c["_score"])))
        return chosen

    mcq_pool = [c for c in unique_cands if c["question_type"] == "MCQ_4"]
    tf_pool = [c for c in unique_cands if c["question_type"] == "TRUE_FALSE_4"]
    short_pool = [c for c in unique_cands if c["question_type"] in ("SHORT_ANSWER", "ESSAY")]

    picked_mcq = _pick_diverse(mcq_pool, int(preset["mcq"]))
    picked_tf = _pick_diverse(tf_pool, int(preset["tf"]))
    picked_short = _pick_diverse(short_pool, int(preset["short_essay"]))

    # Graceful top-up if a part had fewer items than quota so total hits target cleanly
    picked_ids = {id(x) for x in (picked_mcq + picked_tf + picked_short)}
    deficit = int(preset["total"]) - len(picked_ids)
    if deficit > 0:
        leftover_mcq = [c for c in mcq_pool if id(c) not in picked_ids]
        extra = _pick_diverse(leftover_mcq, deficit)
        picked_mcq.extend(extra)
        picked_mcq.sort(key=lambda c: (_LEVEL_ORDER.get(c["_level"], 1), -float(c["_score"])))
        picked_ids.update(id(x) for x in extra)
        deficit = int(preset["total"]) - len(picked_ids)
    if deficit > 0:
        leftover_other = [c for c in (tf_pool + short_pool) if id(c) not in picked_ids]
        extra2 = _pick_diverse(leftover_other, deficit)
        picked_short.extend(extra2)

    final_items = picked_mcq + picked_tf + picked_short
    with_ans = sum(1 for x in final_items if str(x.get("answer_key") or "").strip())
    with_sol = sum(1 for x in final_items if str(x.get("solution_text") or "").strip())

    # Strip internal temp keys before returning
    for it in final_items:
        it.pop("_subject", None)
        it.pop("_level", None)
        it.pop("_score", None)

    return {
        "items": final_items,
        "subject": chosen_subject or "Tổng hợp",
        "preset": preset,
        "stats": {
            "raw_in": len(draft_items),
            "unpacked": len(expanded),
            "rejected_junk_or_broken": rejected_junk,
            "deduped_removed": len(dup_ids),
            "clean_pool": len(unique_cands),
            "selected_total": len(final_items),
            "selected_mcq": len(picked_mcq),
            "selected_tf": len(picked_tf),
            "selected_short_essay": len(picked_short),
            "with_answer": with_ans,
            "with_solution": with_sol,
            "subjects_available": dict(subj_counts.most_common(12)),
        },
    }
