"""3-layer Vietnamese Keyword Researcher: structured matrix (0ms), optional Ollama niche expansion, Strict Topic Guard."""

from __future__ import annotations

import json
import random
import re
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import date
from typing import Any
from urllib.parse import unquote

from src.text_utils import normalize_nfc, strip_vietnamese_accents

EXAM_SUBJECTS: tuple[str, ...] = (
    "Toán",
    "Ngữ văn",
    "Tiếng Anh",
    "Vật lý",
    "Hóa học",
    "Sinh học",
    "Lịch sử",
    "Địa lý",
    "Tin học",
    "GDKTPL",
    "Công nghệ",
)

_SUBJECT_ALIASES: dict[str, tuple[str, ...]] = {
    "Toán": ("toán", "toan"),
    "Ngữ văn": ("ngữ văn", "ngu van", "môn văn", "mon van"),
    "Tiếng Anh": ("tiếng anh", "tieng anh", "anh văn", "anh van"),
    "Vật lý": ("vật lý", "vat ly", "vật lí", "vat li"),
    "Hóa học": ("hóa học", "hoa hoc", "môn hóa", "mon hoa"),
    "Sinh học": ("sinh học", "sinh hoc", "môn sinh", "mon sinh"),
    "Lịch sử": ("lịch sử", "lich su", "môn sử", "mon su"),
    "Địa lý": ("địa lý", "dia ly", "địa lí", "dia li"),
    "Tin học": ("tin học", "tin hoc"),
    "GDKTPL": ("gdktpl", "kinh tế và pháp luật", "kinh te va phap luat", "gdcd"),
    "Công nghệ": ("công nghệ", "cong nghe"),
}

EXAM_DOC_TYPES: tuple[str, ...] = (
    "đề thi",
    "đề cương ôn tập",
    "bộ đề có đáp án",
    "bài tập trắc nghiệm",
    "ma trận đặc tả",
    "tóm tắt lý thuyết công thức",
)

# Subject-aware high-signal document templates (avoids absurd combos like "công thức Ngữ văn")
_SUBJECT_DOC_TYPES: dict[str, tuple[str, ...]] = {
    "Ngữ văn": (
        "đề thi đọc hiểu và nghị luận",
        "đề cương ôn tập",
        "bộ đề có đáp án chi tiết",
        "phân tích tác phẩm trọng tâm",
        "dàn ý nghị luận xã hội",
        "tổng hợp kiến thức trọng tâm",
    ),
    "Tiếng Anh": (
        "đề thi trắc nghiệm có đáp án",
        "đề cương ôn tập ngữ pháp từ vựng",
        "bộ đề thi thử có lời giải",
        "bài tập đọc hiểu và viết lại câu",
        "tổng hợp ngữ pháp trọng tâm",
        "bài tập trắc nghiệm",
    ),
    "Lịch sử": (
        "đề thi trắc nghiệm có đáp án",
        "đề cương ôn tập",
        "bộ đề có lời giải chi tiết",
        "tóm tắt sự kiện mốc thời gian",
        "bài tập trắc nghiệm đúng sai",
        "tổng hợp kiến thức trọng tâm",
    ),
    "Địa lý": (
        "đề thi trắc nghiệm có đáp án",
        "đề cương ôn tập",
        "bộ đề có lời giải",
        "bài tập kỹ năng biểu đồ bảng số liệu",
        "tóm tắt kiến thức trọng tâm",
        "bài tập trắc nghiệm đúng sai",
    ),
    "GDKTPL": (
        "đề thi trắc nghiệm có đáp án",
        "đề cương ôn tập",
        "bài tập tình huống có lời giải",
        "tóm tắt kiến thức trọng tâm",
        "bộ đề kiểm tra có đáp án",
        "bài tập trắc nghiệm đúng sai",
    ),
}

SGK_SERIES: tuple[str, ...] = (
    "Kết nối tri thức",
    "Chân trời sáng tạo",
    "Cánh diều",
)

GENERAL_INTENT_TEMPLATES: tuple[str, ...] = (
    "tổng hợp kiến thức {topic}",
    "hướng dẫn chi tiết {topic}",
    "tài liệu PDF {topic}",
    "so sánh {topic}",
    "ưu nhược điểm của {topic}",
    "lỗi thường gặp khi {topic}",
    "cách khắc phục lỗi {topic}",
    "bài tập thực hành {topic}",
    "kinh nghiệm thực tế {topic}",
    "lộ trình học {topic}",
    "ví dụ minh họa {topic}",
    "câu hỏi phỏng vấn {topic}",
    "tài liệu chuẩn {topic} mới nhất {year}",
    "cẩm nang {topic} cho người mới bắt đầu",
    "checklist triển khai {topic}",
    "kiến trúc và nguyên lý {topic}",
    "mẹo tối ưu {topic} hiệu quả",
    "đánh giá chi tiết {topic} {year}",
    "nguồn tham khảo uy tín về {topic}",
    "bài giảng chuyên sâu {topic}",
    "tóm tắt trọng tâm {topic}",
    "giải đáp thắc mắc về {topic}",
    "phân tích chuyên sâu {topic}",
    "case study thực tế {topic}",
)

GENERAL_MODIFIERS: tuple[str, ...] = (
    "cơ bản",
    "nâng cao",
    "từ A đến Z",
    "có ví dụ",
    "chuẩn xác",
    "dễ hiểu",
)

_NON_VI_HOST_PATTERNS: tuple[str, ...] = (
    "en.wikipedia.org",
    "grokipedia.com",
    "pinterest.",
    "quora.com",
    "reddit.com/r/",
)

_VI_DIACRITIC_RE = re.compile(r"[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđÀÁẠẢÃÂẦẤẬẨẪĂẰẮẶẲẴÈÉẸẺẼÊỀẾỆỂỄÌÍỊỈĨÒÓỌỎÕÔỒỐỘỔỖƠỜỚỢỞỠÙÚỤỦŨƯỪỨỰỬỮỲÝỴỶỸĐ]")


@dataclass(slots=True)
class TopicConstraints:
    root_topic: str
    is_exam: bool = False
    grade: int | None = None
    semester: int | None = None
    exam_stage: str = ""
    subject: str | None = None
    require_vietnamese: bool = True
    anchor_tokens: list[str] = field(default_factory=list)


def _norm_low(text: str) -> str:
    return normalize_nfc(text or "").strip().lower()


def _extract_constraints(root_topic: str) -> TopicConstraints:
    low = _norm_low(root_topic)
    un = strip_vietnamese_accents(low)

    grade: int | None = None
    m_grade = re.search(r"\b(?:lop|lớp|grade)\s*(\d{1,2})\b", low)
    if not m_grade:
        m_grade = re.search(r"\blop\s*(\d{1,2})\b", un)
    if m_grade:
        g = int(m_grade.group(1))
        if 1 <= g <= 12:
            grade = g

    semester: int | None = None
    if re.search(r"\b(?:hoc\s*k[iy]\s*1|hk\s*1|hki)\b", un):
        semester = 1
    elif re.search(r"\b(?:hoc\s*k[iy]\s*2|hk\s*2|hkii)\b", un):
        semester = 2

    exam_stage = ""
    if "giua ki" in un or "giua ky" in un:
        exam_stage = "giữa kì"
    elif "cuoi ki" in un or "cuoi ky" in un:
        exam_stage = "cuối kì"
    elif "tot nghiep thpt" in un or "thpt quoc gia" in un:
        exam_stage = "tốt nghiệp THPT"
    elif "tuyen sinh 10" in un or "vao 10" in un:
        exam_stage = "tuyển sinh 10"
    elif "dgnl" in un or "danh gia nang luc" in un:
        exam_stage = "đánh giá năng lực"
    elif semester is not None:
        exam_stage = f"học kì {semester}"

    detected_subject: str | None = None
    for subj, aliases in _SUBJECT_ALIASES.items():
        if any(re.search(rf"\b{re.escape(al)}\b", low) or re.search(rf"\b{re.escape(al)}\b", un) for al in aliases):
            detected_subject = subj
            break

    is_exam = bool(
        grade is not None
        or semester is not None
        or exam_stage
        or any(tok in un for tok in ("on thi", "de thi", "de cuong", "luyen thi", "kiem tra"))
    )

    require_vi = bool(_VI_DIACRITIC_RE.search(root_topic)) or is_exam
    stop = {"ôn", "thi", "học", "kì", "kỳ", "lớp", "tài", "liệu", "và", "của", "cho", "về", "các", "một", "trong", "với"}
    raw_words = re.findall(r"[0-9a-zA-ZÀ-ỹĐđ]+", low)
    anchors = [w for w in raw_words if len(w) >= 3 and w not in stop and not w.isdigit()]

    return TopicConstraints(
        root_topic=normalize_nfc(root_topic).strip(),
        is_exam=is_exam,
        grade=grade,
        semester=semester,
        exam_stage=exam_stage,
        subject=detected_subject,
        require_vietnamese=require_vi,
        anchor_tokens=anchors[:6],
    )


def _dedupe_keywords(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for kw in items:
        clean = re.sub(r"\s+", " ", normalize_nfc(kw or "")).strip(" ,;-")
        if len(clean.split()) < 3:
            continue
        key = clean.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(clean)
    return out


def infer_subject_from_text(text: str) -> str:
    """Detect subject label from a keyword/title/filename, or empty string."""
    low = _norm_low(text)
    un = strip_vietnamese_accents(low)
    for subj, aliases in _SUBJECT_ALIASES.items():
        if any(re.search(rf"\b{re.escape(al)}\b", low) or re.search(rf"\b{re.escape(al)}\b", un) for al in aliases):
            return subj
    return ""


class AdaptiveSearchCooldown:
    """Fast 0.35s base pacing; bumps delay to 6-12s only when DDGS returns 0 URLs twice in a row."""

    def __init__(self, base_delay: float = 0.35, min_cooldown: float = 6.0, max_cooldown: float = 12.0) -> None:
        self.base_delay = float(base_delay)
        self.min_cooldown = float(min_cooldown)
        self.max_cooldown = float(max_cooldown)
        self.consecutive_zeros = 0
        self._lock = threading.Lock()

    def record_result(self, result_count: int) -> float:
        """Record search yield and return recommended sleep seconds before next query."""
        with self._lock:
            if result_count <= 0:
                self.consecutive_zeros += 1
                if self.consecutive_zeros >= 2:
                    return round(random.uniform(self.min_cooldown, self.max_cooldown), 2)
                return self.base_delay
            self.consecutive_zeros = 0
            return self.base_delay

    def wait_if_needed(self, result_count: int, stop_event: threading.Event | None = None) -> float:
        delay = self.record_result(result_count)
        if delay > 0:
            if stop_event is not None:
                stop_event.wait(delay)
            else:
                time.sleep(delay)
        return delay


def generate_tiered_keywords(
    root_topic: str,
    *,
    tier: str = "all",  # "core" | "sgk" | "all"
    selected_subjects: list[str] | None = None,
    include_years: bool = True,
    max_count: int | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Generate 3-tier subject-aware Vietnamese keywords (Tier 1 Core, Tier 2 SGK GDPT 2018, Full Matrix)."""
    c = _extract_constraints(root_topic)
    today = date.today()
    # Realistic VN school year: Sep..Dec -> YYYY-(YYYY+1); Jan..Aug -> (YYYY-1)-YYYY
    if today.month >= 9:
        cur_sy = f"{today.year}-{today.year + 1}"
        prev_sy = f"{today.year - 1}-{today.year}"
    else:
        cur_sy = f"{today.year - 1}-{today.year}"
        prev_sy = f"{today.year - 2}-{today.year - 1}"
    school_years = [cur_sy, prev_sy] if include_years else [""]

    tier1_core: list[str] = []
    tier2_sgk: list[str] = []
    groups: dict[str, int] = {}

    if c.is_exam:
        if selected_subjects:
            subjects = [s for s in EXAM_SUBJECTS if s in selected_subjects] or list(EXAM_SUBJECTS)
        elif c.subject:
            subjects = [c.subject]
        else:
            subjects = list(EXAM_SUBJECTS)
        stage_label = c.exam_stage
        grade_label = f"lớp {c.grade}" if c.grade else ""
        base_ctx = " ".join(x for x in (stage_label, grade_label) if x).strip()

        for subj in subjects:
            doc_types = _SUBJECT_DOC_TYPES.get(subj, EXAM_DOC_TYPES)
            # Tier 1 (Core): 2 broad high-yield keywords per subject (no redundant "đề thi ôn thi")
            t1_subj = [
                " ".join(x for x in ("đề thi", stage_label, subj, grade_label, "có đáp án") if x).strip(),
                " ".join(x for x in ("đề cương ôn tập", stage_label, subj, grade_label, "pdf") if x).strip(),
            ]
            tier1_core.extend(t1_subj)

            # Tier 2 (SGK GDPT 2018 + subject-accurate doc matrix)
            t2_subj: list[str] = []
            for doc in doc_types:
                for yr in school_years:
                    t2_subj.append(f"{doc} {subj} {base_ctx} {yr}".strip())
                if c.grade is not None and doc in doc_types[:3]:
                    for sgk in SGK_SERIES:
                        t2_subj.append(f"{doc} {subj} {base_ctx} {sgk}".strip())
            t2_subj.append(f"tổng hợp kiến thức {subj} {base_ctx} có lời giải".strip())
            tier2_sgk.extend(t2_subj)
            groups[subj] = len(t1_subj) + (0 if tier == "core" else len(t2_subj))
    else:
        topic = c.root_topic
        cur_year = today.year
        tier1_core = [
            f"tài liệu {topic} đầy đủ PDF",
            f"hướng dẫn {topic} chi tiết {cur_year}",
            f"tổng hợp kiến thức {topic} mới nhất",
        ]
        base_kws = [tpl.format(topic=topic, year=cur_year) for tpl in GENERAL_INTENT_TEMPLATES]
        mod_kws: list[str] = []
        for mod in GENERAL_MODIFIERS:
            mod_kws.append(f"{topic} {mod}")
            mod_kws.append(f"hướng dẫn {topic} {mod} {cur_year}")
            mod_kws.append(f"tài liệu {topic} {mod} PDF")
            mod_kws.append(f"tổng hợp {topic} {mod} có ví dụ")
        sub_intents = (
            "quy trình chuẩn", "các bước thực hiện", "so sánh giải pháp",
            "tối ưu chi phí", "kiểm tra chất lượng", "công cụ hỗ trợ",
            "mẫu thực tế", "phân tích ưu nhược", "sai lầm cần tránh",
            "cập nhật mới nhất", "ứng dụng thực tiễn", "nghiên cứu chuyên sâu",
            "hỏi đáp thường gặp", "từ điển thuật ngữ", "bảng so sánh",
        )
        for sub in sub_intents:
            for mod in GENERAL_MODIFIERS[:4]:
                mod_kws.append(f"{topic} {sub} {mod}")
        tier2_sgk = base_kws + mod_kws
        groups["Chung"] = len(tier1_core) + (0 if tier == "core" else len(tier2_sgk))

    chosen = tier1_core if tier == "core" else (tier1_core + tier2_sgk)
    deduped = _dedupe_keywords(chosen)
    if max_count is not None and max_count > 0:
        deduped = deduped[:max_count]

    meta = {
        "root_topic": c.root_topic,
        "tier": tier,
        "is_exam": c.is_exam,
        "grade": c.grade,
        "semester": c.semester,
        "exam_stage": c.exam_stage,
        "subject": c.subject,
        "require_vietnamese": c.require_vietnamese,
        "tier1_count": len(_dedupe_keywords(tier1_core)),
        "tier2_count": len(_dedupe_keywords(tier2_sgk)),
        "total_generated": len(deduped),
        "groups": groups,
    }
    return deduped, meta


def generate_structured_keywords(
    root_topic: str,
    *,
    include_years: bool = True,
    max_count: int | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Backwards-compatible full matrix generator (Tier 1 + Tier 2)."""
    return generate_tiered_keywords(root_topic, tier="all", include_years=include_years, max_count=max_count)


def expand_missing_subjects_tier2(
    root_topic: str,
    subject_doc_counts: dict[str, int],
    *,
    min_docs_per_subject: int = 2,
) -> list[str]:
    """Trigger Tier-2 SGK keywords ONLY for subjects still below min_docs_per_subject."""
    c = _extract_constraints(root_topic)
    if not c.is_exam:
        return []
    subjects = [c.subject] if c.subject else list(EXAM_SUBJECTS)
    stage_label = c.exam_stage or "ôn thi"
    grade_label = f"lớp {c.grade}" if c.grade else ""
    base_ctx = " ".join(x for x in (stage_label, grade_label) if x).strip()
    out: list[str] = []
    for subj in subjects:
        if subject_doc_counts.get(subj, 0) >= min_docs_per_subject:
            continue
        for sgk in SGK_SERIES:
            out.append(f"đề thi {subj} {base_ctx} {sgk}".strip())
            out.append(f"đề cương ôn tập {subj} {base_ctx} {sgk}".strip())
    return _dedupe_keywords(out)


def expand_keywords_with_ollama(
    root_topic: str,
    ai_client: Any,
    *,
    target_count: int = 30,
) -> list[str]:
    """Layer 2: Optional single-shot Ollama JSON call returning 20-40 niche chapter/subtopic keywords."""
    schema = {
        "type": "object",
        "properties": {
            "keywords": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["keywords"],
    }
    res = ai_client.chat_sandboxed(
        system_prompt=(
            "Bạn là chuyên gia nghiên cứu từ khóa tiếng Việt có dấu. "
            "Chỉ trả về JSON gồm mảng `keywords` chứa các cụm tìm kiếm ngách/chương bài cụ thể "
            "(mỗi cụm 4-9 từ, luôn có dấu tiếng Việt đầy đủ, không trùng lặp, không chung chung)."
        ),
        user_prompt=(
            f"Chủ đề gốc: {root_topic}\n"
            f"Hãy sinh đúng {max(15, min(40, int(target_count)))} từ khóa ngách/chương bài cụ thể nhất "
            f"cho chủ đề này."
        ),
        json_schema=schema,
        temperature=0.35,
        keep_alive="2m",
        timeout=60,
    )
    raw = str(res.get("content") or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw, flags=re.I)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        parsed = json.loads(raw)
        items = parsed.get("keywords", []) if isinstance(parsed, dict) else []
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", raw, flags=re.S)
        if not m:
            return []
        try:
            items = json.loads(m.group(0)).get("keywords", [])
        except json.JSONDecodeError:
            return []
    return _dedupe_keywords([str(x) for x in items if isinstance(x, str)])


def research_keywords(
    root_topic: str,
    *,
    tier: str = "all",
    selected_subjects: list[str] | None = None,
    max_count: int | None = None,
    use_ollama: bool = False,
    ai_client: Any = None,
    include_years: bool = True,
) -> tuple[list[str], dict[str, Any]]:
    """Combined 3-tier keyword research pipeline (Tier 1 Core + Tier 2 SGK + optional Tier 3 Ollama)."""
    base_kws, meta = generate_tiered_keywords(
        root_topic,
        tier=tier,
        selected_subjects=selected_subjects,
        include_years=include_years,
        max_count=None,
    )
    ollama_kws: list[str] = []
    if use_ollama and ai_client is not None:
        try:
            ollama_kws = expand_keywords_with_ollama(root_topic, ai_client, target_count=30)
        except Exception as exc:
            meta["ollama_error"] = str(exc)

    merged = _dedupe_keywords(base_kws + ollama_kws)
    if max_count is not None and max_count > 0:
        merged = merged[:max_count]
    meta["ollama_added"] = len(ollama_kws)
    meta["total_generated"] = len(merged)
    return merged, meta


def strict_topic_guard(
    url: str,
    title: str,
    root_topic: str,
    *,
    snippet: str = "",
) -> tuple[bool, str]:
    """Layer 3: Block off-grade URLs/titles (e.g. lop-1 / lop-11 for grade 10) and wrong-language pages."""
    c = _extract_constraints(root_topic)
    decoded_url = unquote(url or "").lower()
    norm_title = normalize_nfc(title or "")
    norm_snip = normalize_nfc(snippet or "")
    combined_low = f"{decoded_url} {norm_title.lower()} {norm_snip.lower()}"
    combined_un = strip_vietnamese_accents(combined_low)

    # 1. Language guard for Vietnamese topics
    if c.require_vietnamese:
        if any(bad in decoded_url for bad in _NON_VI_HOST_PATTERNS):
            return False, "wrong_language_host"
        if "wikipedia.org/wiki/" in decoded_url and "vi.wikipedia.org" not in decoded_url:
            return False, "non_vi_wikipedia"
        # Reject clearly English-only titles/URLs with zero Vietnamese diacritics and zero topic matches
        if norm_title and not _VI_DIACRITIC_RE.search(norm_title):
            slug_part = decoded_url.rsplit("/", 1)[-1]
            has_vn_anchor = any(a in combined_un for a in c.anchor_tokens) if c.anchor_tokens else False
            has_grade = (c.grade is not None and re.search(rf"\b(?:lop|lớp|grade)[-_\s]*{c.grade}(?![0-9])", combined_un))
            if not has_vn_anchor and not has_grade and re.search(r"[a-z]+_[a-z]+", slug_part):
                return False, "non_vietnamese_result"

    # 2. Strict numeric grade boundary guard (lop-1 != lop-10, lop-11 != lop-10)
    if c.grade is not None:
        wrong_grade_matches: list[int] = []
        has_target_grade = False
        for m in re.finditer(r"(?:lop|lớp|grade)[-_\s]*(\d{1,2})(?![0-9])", combined_low):
            found_g = int(m.group(1))
            if found_g == c.grade:
                has_target_grade = True
            elif 1 <= found_g <= 12:
                wrong_grade_matches.append(found_g)
        # Also match ASCII URL slug form like "lop-1", "lop10", "de-thi-toan-11"
        for m in re.finditer(r"\blop[-_\s]*(\d{1,2})(?![0-9])", combined_un):
            found_g = int(m.group(1))
            if found_g == c.grade:
                has_target_grade = True
            elif 1 <= found_g <= 12:
                wrong_grade_matches.append(found_g)
        if wrong_grade_matches and not has_target_grade:
            return False, f"wrong_grade:{wrong_grade_matches[0]}!=expected:{c.grade}"

    # 3. Semester guard when explicitly requested (hk1 vs hk2)
    if c.semester is not None:
        other_sem = 2 if c.semester == 1 else 1
        has_target_sem = bool(re.search(rf"\b(?:hoc[-_\s]*k[iy][-_\s]*{c.semester}|hk[-_\s]*{c.semester})\b", combined_un))
        has_other_sem = bool(re.search(rf"\b(?:hoc[-_\s]*k[iy][-_\s]*{other_sem}|hk[-_\s]*{other_sem})\b", combined_un))
        if has_other_sem and not has_target_sem:
            return False, f"wrong_semester:{other_sem}!=expected:{c.semester}"

    return True, "ok"
