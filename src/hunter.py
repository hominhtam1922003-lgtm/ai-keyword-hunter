"""Two-stage Producer-Consumer pipeline with time.monotonic() breakers/rate-limiter, consumer_failed_event, safe stop."""

from __future__ import annotations

import logging
import queue
import threading
import time
import urllib.robotparser
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from src.ai_client import OllamaClient
from src.config import (
    CONTAINMENT_THRESHOLD,
    DOMAIN_BREAKER_COOLDOWN_SECONDS,
    DOMAIN_BREAKER_THRESHOLD,
    DOMAIN_MIN_DELAY_SECONDS,
    DUPLICATE_COSINE_THRESHOLD,
    ENTITY_DIFF_JACCARD_MAX,
    MAX_CRAWL_DEPTH,
    MAX_HUB_OUTLINKS,
    METRICS_FILE,
    MIN_FREE_DISK_BYTES,
    PRODUCER_QUEUE_MAXSIZE,
    ROBOTS_CACHE_TTL_SECONDS,
    SEARCH_BREAKER_COOLDOWN_SECONDS,
    SEARCH_BREAKER_THRESHOLD,
    SIMHASH_MAX_HAMMING,
    is_domain_allowed,
    normalize_score_threshold,
    save_settings,
)
from src.db import HunterDB, read_content
from src.extractor import ExtractorPool
from src.io_utils import append_jsonl, has_enough_disk_space, keep_system_awake, utc_now_iso
from src.keyword_researcher import AdaptiveSearchCooldown, infer_subject_from_text, strict_topic_guard
from src.providers import RSSAndManualProvider, build_provider
from src.security import safe_http_get
from src.text_utils import (
    canonicalize_url,
    classify_page_type,
    compute_simhash64,
    content_sha256,
    evaluate_duplicate_verdict,
    extract_domain,
    is_valid_text_quality,
    simhash_hamming_distance,
    strip_domain_boilerplate_lines,
)

LogFn = Callable[[str], None]
ProgressFn = Callable[[float, dict[str, Any]], None]


@dataclass
class CircuitBreaker:
    threshold: int = 3
    cooldown_seconds: float = 120.0
    _failures: dict[str, int] = field(default_factory=dict)
    _opened_until: dict[str, float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def is_open(self, key: str) -> bool:
        with self._lock:
            until = self._opened_until.get(key, 0.0)
            if until <= 0.0:
                return False
            if time.monotonic() >= until:
                self._opened_until.pop(key, None)
                self._failures.pop(key, None)
                return False
            return True

    def record_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._opened_until.pop(key, None)

    def record_failure(self, key: str) -> bool:
        with self._lock:
            cnt = self._failures.get(key, 0) + 1
            self._failures[key] = cnt
            if cnt >= self.threshold:
                self._opened_until[key] = time.monotonic() + self.cooldown_seconds
                return True
            return False


class DomainRateLimiter:
    def __init__(self, min_delay_seconds: float = DOMAIN_MIN_DELAY_SECONDS) -> None:
        self.min_delay = float(min_delay_seconds)
        self._last_hit: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait_for(self, domain: str, stop_event: threading.Event | None = None) -> bool:
        while True:
            with self._lock:
                now = time.monotonic()
                last = self._last_hit.get(domain, 0.0)
                remaining = self.min_delay - (now - last)
                if remaining <= 0.0:
                    self._last_hit[domain] = now
                    return True
            if stop_event is not None:
                if stop_event.wait(min(remaining, 0.25)):
                    return False
            else:
                time.sleep(min(remaining, 0.25))


class RobotsCache:
    """Monotonic-TTL cached robots.txt fetcher using SSRF-guarded HTTP."""

    def __init__(self, ttl_seconds: int = ROBOTS_CACHE_TTL_SECONDS) -> None:
        self.ttl = float(ttl_seconds)
        self._cache: dict[str, tuple[float, urllib.robotparser.RobotFileParser | None]] = {}
        self._lock = threading.Lock()

    def is_allowed(self, url: str, strict_pinning: bool = True, user_agent: str = "*") -> tuple[bool, str]:
        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            return False, "invalid_url"
        origin = f"{parsed.scheme}://{parsed.netloc}"
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(origin)
        if cached and (now - cached[0]) < self.ttl:
            parser = cached[1]
        else:
            parser = urllib.robotparser.RobotFileParser()
            try:
                _fu, _ct, raw, status, _hdrs = safe_http_get(
                    f"{origin}/robots.txt",
                    max_bytes=256 * 1024,
                    timeout=8,
                    max_redirects=2,
                    strict_pinning=strict_pinning,
                )
                if status == 200 and raw:
                    parser.parse(raw.decode("utf-8", errors="replace").splitlines())
                else:
                    parser = None
            except Exception as exc:
                # Fail-open on robots.txt network/timeout/temp-block errors; only explicit Disallow blocks URLs
                logging.getLogger("hunter").debug("robots.txt fetch failed for %s (fail-open): %s", origin, exc)
                parser = None
            with self._lock:
                self._cache[origin] = (now, parser)

        if parser is None:
            return True, "allow_robots_unavailable"
        allowed = parser.can_fetch(user_agent, url)
        return (allowed, "allow" if allowed else "disallowed_by_robots")


def round_robin_schedule(items: list[Any], key_fn: Callable[[Any], str] | None = None) -> list[Any]:
    getter = key_fn or (lambda x: x["keyword"] if isinstance(x, dict) else getattr(x, "keyword", ""))
    buckets: dict[str, deque[Any]] = {}
    order: list[str] = []
    for item in items:
        kw = str(getter(item))
        if kw not in buckets:
            buckets[kw] = deque()
            order.append(kw)
        buckets[kw].append(item)
    scheduled: list[Any] = []
    while True:
        progressed = False
        for kw in order:
            if buckets[kw]:
                scheduled.append(buckets[kw].popleft())
                progressed = True
        if not progressed:
            break
    return scheduled


def is_within_max_age(published_at: str | None, max_age_days: int) -> bool:
    if not max_age_days or max_age_days <= 0 or not published_at:
        return True
    raw = str(published_at).strip()
    dt: datetime | None = None
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d"):
        try:
            dt = datetime.strptime(raw[: len(fmt.replace("%Y", "2024").replace("%m", "01").replace("%d", "01").replace("%H", "00").replace("%M", "00").replace("%S", "00"))], fmt)
            break
        except ValueError:
            continue
    if dt is None:
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return True
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return ((datetime.now(timezone.utc) - dt).total_seconds() / 86400.0) <= max_age_days


def replay_filter(
    db: HunterDB,
    *,
    cosine_threshold: float = DUPLICATE_COSINE_THRESHOLD,
    containment_threshold: float = CONTAINMENT_THRESHOLD,
    simhash_max_hamming: int = SIMHASH_MAX_HAMMING,
    entity_diff_jaccard_max: float = ENTITY_DIFF_JACCARD_MAX,
) -> dict[str, Any]:
    rows = db.query_jobs(limit=10000)
    diffs: list[dict[str, str]] = []
    seen_by_kw: dict[str, list[tuple[str, str, str]]] = {}
    counts_before: dict[str, int] = {}
    counts_after: dict[str, int] = {}

    for row in rows:
        old_status = str(row["status"])
        counts_before[old_status] = counts_before.get(old_status, 0) + 1
        text = read_content(row)
        if not text:
            counts_after[old_status] = counts_after.get(old_status, 0) + 1
            continue
        kw, url = str(row["keyword"]), str(row["url"])
        new_status = old_status
        ptype = classify_page_type(text, link_density=0.0, keyword=kw)
        if ptype in ("HUB_PAGE", "SHOP_SPAM"):
            new_status = ptype
        else:
            ok_q, _ = is_valid_text_quality(text, kw)
            if not ok_q:
                new_status = "LOW_QUALITY"
            else:
                sh = compute_simhash64(text)
                verdict = "UNIQUE"
                for _pu, prev_sh, prev_text in seen_by_kw.get(kw, []):
                    if simhash_hamming_distance(sh, prev_sh) <= simhash_max_hamming:
                        v, _ = evaluate_duplicate_verdict(
                            text, prev_text,
                            cosine_threshold=cosine_threshold,
                            containment_threshold=containment_threshold,
                            entity_diff_jaccard_max=entity_diff_jaccard_max,
                        )
                        if v != "UNIQUE":
                            verdict = v
                            break
                if verdict == "DUPLICATE_CONTENT":
                    new_status = "DUPLICATE_CONTENT"
                elif verdict == "SIMILAR_TEMPLATE":
                    new_status = "SIMILAR_TEMPLATE"
                    seen_by_kw.setdefault(kw, []).append((url, sh, text))
                else:
                    if old_status in ("DUPLICATE_CONTENT", "SIMILAR_TEMPLATE", "LOW_QUALITY", "HUB_PAGE", "SHOP_SPAM"):
                        new_status = "EXTRACTED"
                    seen_by_kw.setdefault(kw, []).append((url, sh, text))
        counts_after[new_status] = counts_after.get(new_status, 0) + 1
        if new_status != old_status:
            diffs.append({"url": url, "before": old_status, "after": new_status})

    return {
        "total_rows": len(rows),
        "changed_count": len(diffs),
        "counts_before": counts_before,
        "counts_after": counts_after,
        "diffs": diffs[:100],
    }


class HunterPipeline:
    """Two-stage Network Producer -> bounded Queue(8) -> GPU Consumer pipeline with safe teardown."""

    def __init__(
        self,
        db: HunterDB,
        settings: dict[str, Any],
        *,
        ai_client: OllamaClient | None = None,
        extractor_pool: ExtractorPool | None = None,
        log_fn: LogFn | None = None,
        progress_fn: ProgressFn | None = None,
        metrics_file: Path | str = METRICS_FILE,
    ) -> None:
        self.db = db
        self.settings = dict(settings)
        self.log_fn = log_fn or (lambda msg: logging.getLogger("hunter").info(msg))
        self.progress_fn = progress_fn
        self.metrics_file = Path(metrics_file)
        self.ai_client = ai_client or OllamaClient(
            base_url=str(self.settings.get("ollama_base_url", "http://localhost:11434")),
            model=str(self.settings.get("model", "qwen2.5:7b")),
            num_ctx=int(self.settings.get("num_ctx", 4096)),
            chars_per_token_ema=float(self.settings.get("chars_per_token_ema", 1.8)),
        )
        self.extractor = extractor_pool or ExtractorPool()
        self.owns_extractor = extractor_pool is None
        self.domain_breaker = CircuitBreaker(DOMAIN_BREAKER_THRESHOLD, DOMAIN_BREAKER_COOLDOWN_SECONDS)
        self.search_breaker = CircuitBreaker(SEARCH_BREAKER_THRESHOLD, SEARCH_BREAKER_COOLDOWN_SECONDS)
        self.rate_limiter = DomainRateLimiter(DOMAIN_MIN_DELAY_SECONDS)
        self.robots_cache = RobotsCache()
        self.stop_event = threading.Event()
        self.consumer_failed_event = threading.Event()
        self._logger = logging.getLogger("hunter")

    def _log(self, msg: str) -> None:
        self._logger.info(msg)
        try:
            self.log_fn(msg)
        except Exception as exc:
            self._logger.debug("log_fn callback error: %s", exc)

    def stop(self) -> None:
        self.stop_event.set()

    def _check_dedupe(self, keyword: str, url: str, cleaned_text: str, sh_hex: str) -> tuple[str, dict[str, Any]]:
        candidates = self.db.find_simhash_candidates(keyword, sh_hex, exclude_url=url)
        max_hamming = int(self.settings.get("simhash_max_hamming", SIMHASH_MAX_HAMMING))
        cos_th = float(self.settings.get("duplicate_cosine_threshold", DUPLICATE_COSINE_THRESHOLD))
        cont_th = float(self.settings.get("containment_threshold", CONTAINMENT_THRESHOLD))
        ent_max = float(self.settings.get("entity_diff_jaccard_max", ENTITY_DIFF_JACCARD_MAX))

        for cand in candidates:
            cand_sh = str(cand["simhash"] or "")
            if cand_sh and simhash_hamming_distance(sh_hex, cand_sh) > max_hamming:
                continue
            cand_text = read_content(cand)
            if not cand_text:
                continue
            verdict, metrics = evaluate_duplicate_verdict(
                cleaned_text, cand_text,
                cosine_threshold=cos_th,
                containment_threshold=cont_th,
                entity_diff_jaccard_max=ent_max,
            )
            if verdict != "UNIQUE":
                return verdict, metrics
        return "UNIQUE", {}

    def _enqueue_hub_outlinks(
        self,
        outlinks: list[dict[str, Any]],
        parent_url: str,
        keyword: str,
        parent_depth: int,
        stats: dict[str, int],
        pending_deque: deque[dict[str, Any]],
    ) -> int:
        if parent_depth >= MAX_CRAWL_DEPTH:
            return 0
        added = 0
        for link in outlinks[:MAX_HUB_OUTLINKS]:
            child_url = canonicalize_url(str(link.get("url", "")))
            if not child_url:
                continue
            allowed, _ = is_domain_allowed(extract_domain(child_url), self.settings)
            if not allowed:
                continue
            src_type = "pdf" if link.get("is_pdf") else "web"
            if self.db.upsert_discovered(
                child_url, keyword=keyword, title=str(link.get("title", "")),
                source_type=src_type, depth=parent_depth + 1, parent_url=parent_url, status="DISCOVERED",
            ):
                pending_deque.append(
                    {"url": child_url, "keyword": keyword, "depth": parent_depth + 1, "source_type": src_type, "title": str(link.get("title", ""))}
                )
                added += 1
        stats["hub_harvest_count"] += added
        return added

    def run_items(
        self,
        items: list[dict[str, Any]],
        *,
        skip_ai_scoring: bool = False,
        respect_rate_limit: bool = True,
        manage_keep_awake: bool = True,
    ) -> dict[str, Any]:
        self.stop_event.clear()
        self.consumer_failed_event.clear()
        stats: dict[str, int] = {
            "total": len(items), "processed": 0, "extracted": 0, "approved": 0, "rejected": 0,
            "pdf_count": 0, "docx_count": 0, "web_count": 0, "asset_harvest_count": 0,
            "access_wall": 0, "hub_page": 0, "hub_harvest_count": 0, "shop_spam": 0,
            "duplicate": 0, "similar_template": 0, "low_quality": 0, "scanned_pdf": 0,
            "suspect_pdf_text": 0, "encrypted_pdf": 0, "too_old": 0, "security_blocked": 0,
            "robots_blocked": 0, "failed": 0,
        }
        profile_name = str(self.settings.get("profile", "Tổng quát"))
        score_threshold = normalize_score_threshold(self.settings.get("score_threshold", 6.5))
        max_age_days = int(self.settings.get("max_age_days", 0) or 0)
        respect_robots = bool(self.settings.get("respect_robots", True))
        strict_pinning = bool(self.settings.get("strict_ssrf_pinning", False))
        prefer_assets = bool(self.settings.get("prefer_assets", True))

        pending: deque[dict[str, Any]] = deque(round_robin_schedule(items, key_fn=lambda x: str(x.get("keyword", ""))))
        gpu_queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=PRODUCER_QUEUE_MAXSIZE)

        def _push_queue(item: dict[str, Any] | None) -> bool:
            while True:
                if self.consumer_failed_event.is_set():
                    return False
                if item is not None and self.stop_event.is_set():
                    return False
                try:
                    gpu_queue.put(item, timeout=0.5)
                    return True
                except queue.Full:
                    continue

        def _producer() -> None:
            try:
                while pending and not self.stop_event.is_set() and not self.consumer_failed_event.is_set():
                    job = pending.popleft()
                    url = canonicalize_url(str(job["url"]))
                    kw = str(job.get("keyword", ""))
                    depth = int(job.get("depth", 0))
                    src_type = str(job.get("source_type", "web"))
                    domain = extract_domain(url)

                    allowed, reason = is_domain_allowed(domain, self.settings)
                    if not allowed:
                        self.db.mark_status(url, "BLOCKED_SECURITY", error_msg=reason)
                        self._log(f"[Producer] BLOCKED_SECURITY ({reason}): {url}")
                        stats["security_blocked"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue
                    if self.domain_breaker.is_open(domain):
                        self.db.mark_status(url, "FAILED", error_msg="domain_breaker_open")
                        self._log(f"[Producer] FAILED (domain_breaker_open): {url}")
                        stats["failed"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    robots_decision = "skipped"
                    if respect_robots:
                        r_ok, robots_decision = self.robots_cache.is_allowed(url, strict_pinning=strict_pinning)
                        if not r_ok:
                            self.db.save_document_atomic(url, status="ROBOTS_DISALLOWED", robots_decision=robots_decision, error_msg=robots_decision)
                            self._log(f"[Producer] ROBOTS_DISALLOWED ({robots_decision}): {url}")
                            stats["robots_blocked"] += 1
                            stats["processed"] += 1
                            self._emit_progress(stats)
                            continue

                    if respect_rate_limit and not self.rate_limiter.wait_for(domain, self.stop_event):
                        break

                    self.db.mark_status(url, "EXTRACTING", increment_attempts=True)
                    resp = self.extractor.extract(url, keyword=kw, strict_pinning=strict_pinning, source_type=src_type)

                    if not resp.get("ok"):
                        kind = resp.get("error_kind", "runtime")
                        err = str(resp.get("error", "unknown"))[:180]
                        if kind == "security":
                            self.db.mark_status(url, "BLOCKED_SECURITY", error_msg=err)
                            self._log(f"[Producer] BLOCKED_SECURITY ({err}): {url}")
                            stats["security_blocked"] += 1
                        else:
                            self.domain_breaker.record_failure(domain)
                            self.db.mark_status(url, "FAILED", error_msg=err)
                            self._log(f"[Producer] FAILED ({err}): {url}")
                            stats["failed"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    self.domain_breaker.record_success(domain)
                    data = resp["data"]
                    title = str(data.get("title") or job.get("title") or "")
                    text = str(data.get("text") or "")
                    published_at = data.get("published_at")
                    date_conf = str(data.get("date_confidence") or "")
                    etag = str(data.get("etag") or "")
                    last_mod = str(data.get("last_modified") or "")
                    meta_robots = str(data.get("meta_robots") or "")
                    license_hint = str(data.get("license_hint") or "")
                    real_type = str(data.get("source_type") or src_type)

                    if data.get("access_wall"):
                        self.domain_breaker.record_failure(domain)
                        wall_r = str(data.get("wall_reason", ""))[:120]
                        self.db.save_document_atomic(url, status="ACCESS_WALL", title=title, content=text, source_type=real_type, robots_decision=robots_decision, error_msg=wall_r)
                        self._log(f"[Producer] ACCESS_WALL ({wall_r}): {url}")
                        stats["access_wall"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    if real_type in ("scanned_pdf", "suspect_pdf_text", "encrypted_pdf"):
                        st_map = {
                            "scanned_pdf": "SCANNED_PDF",
                            "suspect_pdf_text": "SUSPECT_PDF_TEXT",
                            "encrypted_pdf": "ENCRYPTED_PDF",
                        }
                        self.db.save_document_atomic(url, status=st_map[real_type], title=title, content=text, source_type=real_type, robots_decision=robots_decision)
                        stats[real_type] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    if max_age_days > 0 and published_at and not is_within_max_age(published_at, max_age_days):
                        self.db.save_document_atomic(url, status="TOO_OLD", title=title, content=text, source_type=real_type, published_at=published_at, date_confidence=date_conf, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint)
                        stats["too_old"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    line_counts = self.db.get_domain_line_counts(domain)
                    cleaned_text = strip_domain_boilerplate_lines(text, line_counts) if line_counts else text

                    page_type = classify_page_type(cleaned_text, link_density=float(data.get("link_density", 0.0)), keyword=kw)
                    if page_type == "HUB_PAGE":
                        self.db.save_document_atomic(url, status="HUB_PAGE", title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, etag=etag, last_modified=last_mod, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint)
                        harvested = self._enqueue_hub_outlinks(data.get("outlinks") or [], url, kw, depth, stats, pending)
                        stats["total"] += harvested
                        stats["hub_page"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    if page_type == "SHOP_SPAM":
                        self.db.save_document_atomic(url, status="SHOP_SPAM", title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint)
                        stats["shop_spam"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    ok_q, q_reason = is_valid_text_quality(cleaned_text, kw)
                    if not ok_q:
                        self.db.save_document_atomic(url, status="LOW_QUALITY", title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint, error_msg=q_reason)
                        stats["low_quality"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    sh_hex = compute_simhash64(cleaned_text)
                    sha = content_sha256(cleaned_text)
                    verdict, _ = self._check_dedupe(kw, url, cleaned_text, sh_hex)
                    if verdict == "DUPLICATE_CONTENT":
                        self.db.save_document_atomic(url, status="DUPLICATE_CONTENT", title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, etag=etag, last_modified=last_mod, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint, content_sha=sha, simhash=sh_hex)
                        stats["duplicate"] += 1
                        stats["processed"] += 1
                        self._emit_progress(stats)
                        continue

                    initial_status = "SIMILAR_TEMPLATE" if verdict == "SIMILAR_TEMPLATE" else "EXTRACTED"
                    if verdict == "SIMILAR_TEMPLATE":
                        stats["similar_template"] += 1

                    # Persist original binary/HTML into ./data/originals/ when staged by extractor
                    raw_stage_path = str(data.get("raw_stage_path") or "")
                    file_ext = str(data.get("file_ext") or ("pdf" if real_type == "pdf" else "docx" if real_type == "docx" else "html"))
                    subject_val = infer_subject_from_text(f"{kw} {title}")
                    topic_grp = str(job.get("topic_group") or kw)
                    saved_vault = False
                    if raw_stage_path and Path(raw_stage_path).exists():
                        try:
                            raw_bytes = Path(raw_stage_path).read_bytes()
                            vault_res = self.db.save_vault_original(
                                url,
                                raw_bytes=raw_bytes,
                                file_ext=file_ext,
                                text_content=cleaned_text,
                                source_type=real_type,
                                title=title,
                                keyword=kw,
                                topic_group=topic_grp,
                                subject=subject_val,
                                page_count=int(data.get("page_count", 0) or 0),
                                has_omml_math=bool(data.get("has_omml_math", False)),
                                status=initial_status,
                                published_at=published_at,
                                date_confidence=date_conf,
                                etag=etag,
                                last_modified=last_mod,
                                robots_decision=robots_decision,
                                meta_robots=meta_robots,
                                license_hint=license_hint,
                            )
                            saved_vault = True
                            if vault_res.get("duplicate_binary"):
                                self.db.mark_status(url, "DUPLICATE_CONTENT", error_msg="duplicate_file_sha256")
                                stats["duplicate"] += 1
                                stats["processed"] += 1
                                self._emit_progress(stats)
                                continue
                        finally:
                            Path(raw_stage_path).unlink(missing_ok=True)
                    if not saved_vault:
                        self.db.save_document_atomic(url, status=initial_status, title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, etag=etag, last_modified=last_mod, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint, content_sha=sha, simhash=sh_hex)

                    if file_ext == "pdf":
                        stats["pdf_count"] += 1
                    elif file_ext == "docx":
                        stats["docx_count"] += 1
                    else:
                        stats["web_count"] += 1
                    stats["extracted"] += 1
                    self._log(f"[Producer] {initial_status} ({file_ext.upper()}, {len(cleaned_text)} chars): {url}")

                    # 2-Step Asset Resolver: enqueue real PDF/DOCX/GDrive links discovered on HTML pages (depth=0)
                    if prefer_assets and depth == 0 and file_ext == "html" and data.get("asset_links"):
                        for asset in (data.get("asset_links") or [])[:4]:
                            a_url = str(asset.get("url", ""))
                            a_kind = str(asset.get("kind", "pdf"))
                            if not a_url:
                                continue
                            a_allowed, _ = is_domain_allowed(extract_domain(a_url), self.settings)
                            if not a_allowed:
                                continue
                            if self.db.upsert_discovered(
                                a_url, kw, title=str(asset.get("title") or title),
                                source_type=("docx" if a_kind == "docx" else "pdf"),
                                depth=1, parent_url=url, topic_group=topic_grp,
                            ):
                                pending.append({"url": a_url, "keyword": kw, "topic_group": topic_grp, "depth": 1, "source_type": ("docx" if a_kind == "docx" else "pdf"), "title": str(asset.get("title") or title)})
                                stats["asset_harvest_count"] += 1
                                stats["total"] += 1

                    if skip_ai_scoring:
                        stats["processed"] += 1
                        self._emit_progress(stats)
                    else:
                        if not _push_queue({"url": url, "keyword": kw, "title": title, "content": cleaned_text}):
                            break
            finally:
                _push_queue(None)

        def _consumer() -> None:
            try:
                while True:
                    item = gpu_queue.get()
                    if item is None:
                        break
                    if skip_ai_scoring or self.stop_event.is_set():
                        stats["processed"] += 1
                        continue
                    url = item["url"]
                    self.db.mark_status(url, "SCORING")
                    try:
                        scored = self.ai_client.score_article(keyword=item["keyword"], title=item["title"], url=url, text=item["content"], profile_name=profile_name)
                        score = float(scored["ai_score"])
                        final_status = "APPROVED" if score >= score_threshold else "REJECTED"
                        if scored.get("injection_flags"):
                            self.db.save_document_atomic(url, status=final_status, title=item["title"], content=item["content"], injection_flags=scored["injection_flags"])
                        self.db.save_scoring(url, status=final_status, rubric=scored["rubric"], profile_name=profile_name, ai_score=score, ai_reason=scored["reason"], summary=scored["summary"])
                        stats["approved" if final_status == "APPROVED" else "rejected"] += 1
                    except Exception as exc:
                        self.db.mark_status(url, "EXTRACTED", error_msg=f"ai_score_error: {exc}")
                        stats["failed"] += 1
                        self._log(f"[Consumer/GPU] Lỗi chấm điểm {url}: {exc}")
                    finally:
                        stats["processed"] += 1
                        self._emit_progress(stats)
            except BaseException as exc:
                self.consumer_failed_event.set()
                self._log(f"[Consumer/GPU] Dừng khẩn cấp: {exc}")
            finally:
                if not skip_ai_scoring:
                    self.ai_client.unload_model()

        ctx_mgr = keep_system_awake() if manage_keep_awake else _NullContext()
        with ctx_mgr:
            prod = threading.Thread(target=_producer, name="HunterProducer", daemon=True)
            cons = threading.Thread(target=_consumer, name="HunterConsumer", daemon=True)
            prod.start()
            cons.start()
            prod.join()
            cons.join()
            if self.owns_extractor:
                self.extractor.close()
            self.db.checkpoint_wal()
        return stats

    def _emit_progress(self, stats: dict[str, int]) -> None:
        if self.progress_fn is None:
            return
        ratio = min(1.0, stats.get("processed", 0) / max(1, stats.get("total", 1)))
        try:
            self.progress_fn(ratio, dict(stats))
        except Exception as exc:
            self._logger.debug("progress_fn callback error: %s", exc)

    def run_session(
        self,
        *,
        keywords: list[str],
        manual_urls: list[str] | None = None,
        rss_feeds: list[str] | None = None,
        max_results_per_kw: int = 10,
        resume_only: bool = False,
        include_failed: bool = False,
        skip_ai_scoring: bool = False,
        topic_group: str = "",
        strict_topic_guard_enabled: bool = False,
        keyword_progress_fn: Callable[[int, int, str], None] | None = None,
    ) -> dict[str, Any]:
        ok_disk, free_bytes = has_enough_disk_space(self.db.db_path.parent, MIN_FREE_DISK_BYTES)
        if not ok_disk:
            raise RuntimeError(f"Không đủ dung lượng đĩa trống ({free_bytes // (1024*1024)}MB < {MIN_FREE_DISK_BYTES // (1024*1024)}MB)")
        recovered = self.db.recover_stale_jobs()
        if recovered:
            self._log(f"Đã khôi phục {recovered} tác vụ treo lease.")
        ttl_days = int(self.settings.get("content_ttl_days", 30) or 0)
        if ttl_days > 0:
            self.db.apply_ttl_cleanup(ttl_days)

        provider_name = str(self.settings.get("provider", "DDGS"))
        profile_name = str(self.settings.get("profile", "Tổng quát"))
        model = str(self.settings.get("model", "qwen2.5:7b"))
        num_ctx = int(self.settings.get("num_ctx", 4096))
        mode = str(self.settings.get("search_mode", "Cả hai"))
        q_exp = bool(self.settings.get("query_expansion", False))
        strict_pinning = bool(self.settings.get("strict_ssrf_pinning", False))
        cooldown = AdaptiveSearchCooldown()

        run_id = self.db.start_run(profile_name, model, num_ctx, provider_name, keywords)
        t_start = time.monotonic()
        discovered_count = 0

        if not resume_only:
            provider = build_provider(provider_name, str(self.settings.get("searxng_url", "")), self.settings.get("searxng_allowlist"))
            total_kws = len(keywords)
            guard_topic = topic_group.strip() or (keywords[0] if keywords else "")
            guard_rejected = 0
            for kw_idx, kw in enumerate(keywords, start=1):
                if self.stop_event.is_set() or self.search_breaker.is_open(provider_name):
                    break
                if keyword_progress_fn is not None:
                    try:
                        keyword_progress_fn(kw_idx, total_kws, kw)
                    except Exception as exc:
                        self._logger.debug("keyword_progress_fn error: %s", exc)
                try:
                    found = provider.search(kw, max_results=max_results_per_kw, mode=mode, query_expansion=q_exp, strict_pinning=strict_pinning)
                    self.search_breaker.record_success(provider_name)
                    kept = 0
                    for item in found:
                        if strict_topic_guard_enabled and guard_topic:
                            ok_t, why_t = strict_topic_guard(item.url, item.title, guard_topic, snippet=item.snippet)
                            if not ok_t:
                                guard_rejected += 1
                                self._logger.debug("[StrictGuard] Loại %s (%s)", item.url, why_t)
                                continue
                        if self.db.upsert_discovered(
                            item.url, kw, title=item.title, source_type=item.source_type, topic_group=topic_group
                        ):
                            discovered_count += 1
                        kept += 1
                    self._log(f"[Discovery:{provider_name}] Từ khóa {kw_idx}/{total_kws} '{kw}' -> {kept}/{len(found)} URL")
                    if kw_idx < total_kws:
                        delay = cooldown.wait_if_needed(len(found), self.stop_event)
                        if cooldown.consecutive_zeros >= 2:
                            self._log(f"[Cooldown] DDGS trả 0 URL liên tiếp ({cooldown.consecutive_zeros}x), nghỉ {delay:.1f}s")
                except Exception as exc:
                    self.search_breaker.record_failure(provider_name)
                    self._log(f"[Discovery:{provider_name}] Lỗi '{kw}': {type(exc).__name__}: {exc}")
            if guard_rejected:
                self._log(f"[StrictGuard] Đã loại {guard_rejected} URL lạc lớp/lạc ngôn ngữ.")

            if manual_urls or rss_feeds:
                extra = RSSAndManualProvider(urls=manual_urls, rss_feeds=rss_feeds).search(keywords[0] if keywords else "manual", strict_pinning=strict_pinning)
                for item in extra:
                    if self.db.upsert_discovered(item.url, item.keyword, title=item.title, source_type=item.source_type, topic_group=topic_group):
                        discovered_count += 1

        items = [dict(r) for r in self.db.fetch_pending_jobs(keywords=keywords or None, include_failed=include_failed)]
        stats = self.run_items(items, skip_ai_scoring=skip_ai_scoring)
        avg_tps = round(sum(self.ai_client.tok_per_sec_samples) / len(self.ai_client.tok_per_sec_samples), 2) if self.ai_client.tok_per_sec_samples else 0.0
        self.settings["chars_per_token_ema"] = self.ai_client.chars_per_token_ema
        try:
            save_settings(self.settings)
        except Exception as exc:
            self._logger.warning("Failed to persist settings EMA: %s", exc)

        total_proc = max(1, stats["processed"])
        telemetry = {
            "run_id": run_id,
            "timestamp": utc_now_iso(),
            "duration_s": round(time.monotonic() - t_start, 2),
            "provider": provider_name,
            "model": model,
            "num_ctx": num_ctx,
            "profile": profile_name,
            "discovered_new": discovered_count,
            "wall_rate": round(stats["access_wall"] / total_proc, 4),
            "hub_harvest_count": stats["hub_harvest_count"],
            "dup_count": stats["duplicate"],
            "similar_template_count": stats["similar_template"],
            "avg_tok_per_sec": avg_tps,
            "cpu_spill_count": self.ai_client.cpu_spill_count,
            "stats": stats,
        }
        self.db.finish_run(run_id, telemetry)
        try:
            append_jsonl(self.metrics_file, telemetry)
        except Exception as exc:
            self._logger.warning("Failed to append metrics JSONL: %s", exc)
        return telemetry


class _NullContext:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_args: Any) -> None:
        return None
