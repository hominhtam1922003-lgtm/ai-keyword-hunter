"""GDPT 2018 Exam Splitter: monotonic question state machine, shared context blocks, PDF figure crop, atomic QA binding."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.text_utils import normalize_nfc

# Line-start question heading: "Câu 1.", "Câu 12:", "Bài 2.", "Question 5:"
_Q_HEAD_RE = re.compile(r"^\s*(?:Câu|Cau|Bài|Bai|Question)\s+(\d{1,3})\s*[:.)\-]\s*(.*)$", re.I)
_PART_HEAD_RE = re.compile(r"^\s*(?:PHẦN|PART)\s+(?:I{1,3}|IV|[1-4])\b.*$", re.I)
_ANSWER_SECTION_RE = re.compile(
    r"^\s*(?:#{1,4}\s*)?(?:"
    r"BẢNG\s+ĐÁP\s+ÁN|"
    r"ĐÁP\s+ÁN\s*(?:(?:VÀ|&)\s*(?:HƯỚNG\s+DẪN|LỜI\s+GIẢI)(?:\s+CHI\s+TIẾT)?|THAM\s+KHẢO|CHÍNH\s+THỨC|ĐỀ\b)?\s*[:\-–—]?\s*$|"
    r"HƯỚNG\s+DẪN\s+GIẢI(?:\s+CHI\s+TIẾT)?\s*[:\-–—]?\s*$|"
    r"LỜI\s+GIẢI\s+CHI\s+TIẾT\s*[:\-–—]?\s*$|"
    r"ANSWER\s+KEY\s*[:\-–—]?\s*$"
    r")",
    re.I,
)
_CONTEXT_HEAD_RE = re.compile(
    r"^\s*(?:Read\s+the\s+following\s+passage|Đọc\s+(?:đoạn\s+văn|văn\s+bản|đoạn\s+trích|bài\s+thơ)\s+sau|Ngữ\s+liệu\s*:)",
    re.I,
)
_INLINE_ANSWER_RE = re.compile(
    r"(?:^|\n)\s*(?:Đáp\s+án(?:\s+đúng)?|Chọn(?:\s+đáp\s+án)?|Answer)\s*[:.\-]?\s*([A-D]|[ĐS]{4}|-?\d+(?:[.,]\d+)?)\b.*",
    re.I,
)
_INLINE_SOLUTION_SPLIT_RE = re.compile(
    r"(?:^|\n)\s*(?:Lời\s+giải|Hướng\s+dẫn\s+giải|Giải\s+thích|Giải\s*:)\s*[:.\-]?\s*",
    re.I,
)
_INLINE_OPT_SINGLE_SPACE_RE = re.compile(r"(?:^|\n|\s)([A-D])\s*[.)]\s+")
_TF_OPT_RE = re.compile(r"^\s*([a-d])\s*\)\s+(.+)$")
_INLINE_KEY_PAIR_RE = re.compile(r"\b(\d{1,3})\s*[.:\-)]\s*([A-D]|[ĐS]{4}|-?\d+(?:[.,]\d+)?)\b")


@dataclass
class QuestionUnit:
    orig_number: int
    question_type: str  # MCQ_4 | TRUE_FALSE_4 | SHORT_ANSWER | ESSAY
    question_text: str
    options: list[str] = field(default_factory=list)
    shared_context_id: str = ""
    shared_context_text: str = ""
    answer_key: str = ""
    solution_text: str = ""
    source_page: int = 0
    image_paths: list[str] = field(default_factory=list)


def _extract_inline_qa(raw_body: str) -> tuple[str, str, str]:
    """Strip inline 'Đáp án: X' and 'Lời giải: ...' out of a question body so stem/options stay clean."""
    body = raw_body or ""
    inline_sol = ""
    inline_ans = ""

    # 1. Split off inline solution block first if present
    m_sol = _INLINE_SOLUTION_SPLIT_RE.search(body)
    if m_sol:
        inline_sol = body[m_sol.end() :].strip()
        body = body[: m_sol.start()].strip()
        m_pick = re.search(r"(?:chọn|đáp\s+án(?:\s+đúng)?)\s*[:.\-]?\s*([A-D]|[ĐS]{4}|-?\d+(?:[.,]\d+)?)\b", inline_sol, re.I)
        if m_pick:
            inline_ans = m_pick.group(1).upper()

    # 2. Extract standalone inline answer line ("Đáp án: B", "Chọn C")
    m_ans = _INLINE_ANSWER_RE.search(body)
    if m_ans:
        if not inline_ans:
            inline_ans = m_ans.group(1).upper()
        body = (body[: m_ans.start()] + "\n" + body[m_ans.end() :]).strip()

    return body, inline_ans, inline_sol


def _split_options(body: str) -> tuple[str, list[str], str]:
    """Detect MCQ_4 (A/B/C/D single or multi-line), TRUE_FALSE_4 (a/b/c/d), SHORT_ANSWER, or ESSAY."""
    lines = [ln.rstrip() for ln in body.splitlines()]

    # Check True/False (a) b) c) d) at line start — GDPT 2018 Part II)
    tf_lines: list[tuple[int, str]] = []
    for idx, ln in enumerate(lines):
        m = _TF_OPT_RE.match(ln)
        if m:
            tf_lines.append((idx, f"{m.group(1)}) {m.group(2).strip()}"))
    if len(tf_lines) >= 2:
        first_idx = tf_lines[0][0]
        stem = "\n".join(lines[:first_idx]).strip()
        return stem, [opt for _i, opt in tf_lines[:4]], "TRUE_FALSE_4"

    # Check MCQ A. B. C. D. — supports both multi-line AND single-space inline options
    matches = list(_INLINE_OPT_SINGLE_SPACE_RE.finditer(body))
    if matches:
        # Search for the LAST clean A -> B -> C -> D (or A -> B -> C) sequence so stem letters like "A. Einstein" don't break it
        best_seq: list[re.Match[str]] = []
        for start_i, m_a in enumerate(matches):
            if m_a.group(1) != "A":
                continue
            seq = [m_a]
            expected = ["B", "C", "D"]
            for m_nxt in matches[start_i + 1 :]:
                if expected and m_nxt.group(1) == expected[0]:
                    seq.append(m_nxt)
                    expected.pop(0)
                    if not expected:
                        break
            if len(seq) >= 3 and len(seq) >= len(best_seq):
                best_seq = seq
        if len(best_seq) >= 3:
            stem = body[: best_seq[0].start()].strip()
            opts: list[str] = []
            for i, m in enumerate(best_seq):
                end = best_seq[i + 1].start() if i + 1 < len(best_seq) else len(body)
                opt_txt = re.sub(r"\s+", " ", body[m.end() : end]).strip()
                opts.append(f"{m.group(1)}. {opt_txt}")
            if stem and all(len(o) > 2 for o in opts):
                return stem, opts, "MCQ_4"

    low = body.lower()
    if any(tok in low for tok in ("trả lời ngắn", "điền đáp số", "kết quả làm tròn", "short answer")):
        return body.strip(), [], "SHORT_ANSWER"
    return body.strip(), [], "ESSAY"


def _parse_answer_and_solution_block(tail_text: str) -> tuple[dict[int, str], dict[int, str]]:
    """Extract {q_num: answer_key} and {q_num: solution_text} from trailing answer/solution block."""
    answers: dict[int, str] = {}
    solutions: dict[int, str] = {}
    if not tail_text.strip():
        return answers, solutions

    lines = tail_text.splitlines()
    # 1. Markdown tables: | Câu | Đáp án |  or horizontal | 1 | 2 | 3 | / | A | B | C |
    idx = 0
    while idx < len(lines):
        ln = lines[idx].strip()
        if ln.startswith("|") and ln.count("|") >= 3:
            cells = [c.strip() for c in ln.strip("|").split("|")]
            if len(cells) >= 2 and cells[0].isdigit():
                q_num = int(cells[0])
                if cells[1] and len(cells[1]) <= 24:
                    answers[q_num] = cells[1]
            elif all(c.isdigit() for c in cells if c) and idx + 1 < len(lines):
                nxt_idx = idx + 2 if "---" in lines[idx + 1] else idx + 1
                if nxt_idx < len(lines) and "|" in lines[nxt_idx]:
                    val_cells = [c.strip() for c in lines[nxt_idx].strip().strip("|").split("|")]
                    for c_num, c_ans in zip(cells, val_cells):
                        if c_num.isdigit() and c_ans:
                            answers[int(c_num)] = c_ans
        idx += 1

    # 2. Compact inline key pairs: "1.A  2.B  3.C  4.D"
    for m in _INLINE_KEY_PAIR_RE.finditer(tail_text):
        q_num = int(m.group(1))
        answers.setdefault(q_num, m.group(2).strip())

    # 3. Detailed per-question solutions: "Câu 1: Chọn A. Vì..."
    cur_q: int | None = None
    buf: list[str] = []
    for ln in lines:
        m = _Q_HEAD_RE.match(ln)
        if m:
            if cur_q is not None and buf:
                solutions[cur_q] = "\n".join(buf).strip()
            cur_q = int(m.group(1))
            rest = m.group(2).strip()
            buf = [rest] if rest else []
            m_pick = re.search(r"(?:chọn|đáp\s+án)\s*[:.]?\s*([A-D]|-?\d+(?:[.,]\d+)?)", rest, re.I)
            if m_pick:
                answers.setdefault(cur_q, m_pick.group(1).upper())
        elif cur_q is not None:
            buf.append(ln)
    if cur_q is not None and buf:
        solutions[cur_q] = "\n".join(buf).strip()

    return answers, solutions


def split_exam_questions(text: str) -> list[QuestionUnit]:
    """Split Vietnamese GDPT 2018 exam text into QuestionUnits with atomic answer/solution binding."""
    norm = normalize_nfc(text or "").strip()
    if not norm:
        return []

    lines = norm.splitlines()
    # Locate trailing Answer/Solution section:
    # Skip inline per-question "Hướng dẫn giải" / "Đáp án" if a subsequent monotonic Câu (last_q + 1) follows.
    answer_start: int | None = None
    min_idx = max(2, len(lines) // 4)
    seen_q_before = 0
    for i, ln in enumerate(lines):
        mq = _Q_HEAD_RE.match(ln)
        if mq:
            seen_q_before = max(seen_q_before, int(mq.group(1)))
            continue
        if i >= min_idx and _ANSWER_SECTION_RE.match(ln):
            # Look ahead to check if the next question continues monotonically (interleaved Q+A format)
            next_q: int | None = None
            for ahead in lines[i + 1 : i + 25]:
                m_ahead = _Q_HEAD_RE.match(ahead)
                if m_ahead:
                    next_q = int(m_ahead.group(1))
                    break
            if next_q is not None and seen_q_before > 0 and next_q == seen_q_before + 1:
                continue
            answer_start = i
            break

    body_lines = lines[:answer_start] if answer_start is not None else lines
    tail_text = "\n".join(lines[answer_start:]) if answer_start is not None else ""
    answers_map, solutions_map = _parse_answer_and_solution_block(tail_text)

    units: list[QuestionUnit] = []
    cur_part_num_reset = 0
    last_num = 0
    cur_q_num: int | None = None
    cur_buf: list[str] = []
    active_ctx_id = ""
    active_ctx_lines: list[str] = []
    collecting_ctx = False

    def _flush() -> None:
        nonlocal cur_q_num, cur_buf
        if cur_q_num is None:
            return
        raw_body = "\n".join(cur_buf).strip()
        clean_body, inline_ans, inline_sol = _extract_inline_qa(raw_body)
        stem, opts, qtype = _split_options(clean_body)
        ctx_text = "\n".join(active_ctx_lines).strip() if active_ctx_id else ""
        units.append(
            QuestionUnit(
                orig_number=cur_q_num,
                question_type=qtype,
                question_text=stem,
                options=opts,
                shared_context_id=active_ctx_id,
                shared_context_text=ctx_text,
                answer_key=answers_map.get(cur_q_num) or inline_ans,
                solution_text=solutions_map.get(cur_q_num) or inline_sol,
            )
        )
        cur_q_num = None
        cur_buf = []

    for ln in body_lines:
        if _PART_HEAD_RE.match(ln):
            _flush()
            last_num = 0
            cur_part_num_reset += 1
            active_ctx_id = ""
            active_ctx_lines = []
            collecting_ctx = False
            continue

        if _CONTEXT_HEAD_RE.match(ln):
            _flush()
            active_ctx_id = f"ctx_{uuid.uuid4().hex[:8]}"
            active_ctx_lines = [ln.strip()]
            collecting_ctx = True
            continue

        m = _Q_HEAD_RE.match(ln)
        if m:
            num = int(m.group(1))
            # Monotonic check: accept num == last_num + 1 (or first question / small skip <= 3)
            # Prevents inline references like "Câu 3 suy ra..." from splitting if not at monotonic step
            if cur_q_num is None or (last_num < num <= last_num + 4):
                _flush()
                collecting_ctx = False
                cur_q_num = num
                last_num = num
                first_txt = m.group(2).strip()
                cur_buf = [first_txt] if first_txt else []
                continue

        if collecting_ctx:
            active_ctx_lines.append(ln)
        elif cur_q_num is not None:
            cur_buf.append(ln)

    _flush()
    return units


def crop_pdf_question_images(
    pdf_path: Path | str,
    units: list[QuestionUnit],
    *,
    doc_id: str,
    out_dir: Path | str,
    page_numbers: list[int] | None = None,
) -> list[QuestionUnit]:
    """Crop PDF figures/diagrams lying between Y-band of Câu k and Câu k+1 into {doc_id}_q{k}.png."""
    import pymupdf

    src = Path(pdf_path)
    if not src.exists() or not units:
        return units
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    unit_by_num = {u.orig_number: u for u in units}

    doc = pymupdf.open(str(src))
    try:
        pages_iter = (
            [p - 1 for p in page_numbers if 1 <= p <= len(doc)]
            if page_numbers
            else list(range(len(doc)))
        )
        for p_idx in pages_iter:
            page = doc[p_idx]
            blocks = page.get_text("blocks") or []
            # Find Y positions of question headings on this page
            q_anchors: list[tuple[float, int]] = []
            for b in blocks:
                if len(b) >= 7 and b[6] == 0:
                    first_ln = str(b[4]).strip().splitlines()[0] if str(b[4]).strip() else ""
                    m = _Q_HEAD_RE.match(first_ln)
                    if m:
                        q_anchors.append((float(b[1]), int(m.group(1))))
            if not q_anchors:
                continue
            q_anchors.sort(key=lambda x: x[0])

            # Locate image bboxes on this page
            img_rects: list[pymupdf.Rect] = []
            for img_info in page.get_images(full=True):
                xref = img_info[0]
                for rect in page.get_image_rects(xref):
                    if rect.width >= 30 and rect.height >= 30:
                        img_rects.append(rect)
            if not img_rects:
                continue

            for idx, (y_start, q_num) in enumerate(q_anchors):
                unit = unit_by_num.get(q_num)
                if unit is None:
                    continue
                unit.source_page = p_idx + 1
                y_end = q_anchors[idx + 1][0] if idx + 1 < len(q_anchors) else float(page.rect.height)
                matched = [r for r in img_rects if (y_start - 5.0) <= ((r.y0 + r.y1) * 0.5) <= (y_end + 5.0)]
                for m_idx, rect in enumerate(matched[:2]):
                    clip = rect & page.rect
                    if clip.is_empty:
                        continue
                    pix = page.get_pixmap(clip=clip, dpi=150)
                    suffix = "" if m_idx == 0 else f"_{m_idx + 1}"
                    out_file = target_dir / f"{doc_id}_q{q_num}{suffix}.png"
                    pix.save(str(out_file))
                    if str(out_file) not in unit.image_paths:
                        unit.image_paths.append(str(out_file))
    finally:
        doc.close()
    return units


def parse_page_range(spec: str, total_pages: int) -> list[int]:
    """Parse user page range string like '1-4, 7' into sorted 1-based page numbers."""
    raw = (spec or "").strip()
    if not raw:
        return list(range(1, max(1, total_pages) + 1))
    pages: set[int] = set()
    for part in raw.split(","):
        tok = part.strip()
        if not tok:
            continue
        if "-" in tok:
            a_s, b_s = tok.split("-", 1)
            if a_s.strip().isdigit() and b_s.strip().isdigit():
                a, b = int(a_s.strip()), int(b_s.strip())
                for p in range(max(1, min(a, b)), min(total_pages, max(a, b)) + 1):
                    pages.add(p)
        elif tok.isdigit():
            p = int(tok)
            if 1 <= p <= total_pages:
                pages.add(p)
    return sorted(pages)
