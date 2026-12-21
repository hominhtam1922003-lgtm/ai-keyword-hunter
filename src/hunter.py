"""High-throughput Streaming Discovery + Multi-Worker Concurrent Fetch + GPU Consumer pipeline."""

from __future__ import annotations

import logging
import queue
import threading
import time
import urllib.robotparser
from collections import deque
from concurrent.futures import ThreadPoolExecutor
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
    EXTRACTOR_POOL_WORKERS,
    IPC_DIR,
    MAX_CRAWL_DEPTH,
    MAX_DISCOVERY_WORKERS,
    MAX_FETCH_WORKERS,
    MAX_HUB_OUTLINKS,
    METRICS_FILE,
    MIN_FREE_DISK_BYTES,
    PRODUCER_QUEUE_MAXSIZE,
    ROBOTS_CACHE_TTL_SECONDS,
    SEARCH_BREAKER_COOLDOWN_SECONDS,
    SEARCH_BREAKER_THRESHOLD,
    SIMHASH_MAX_HAMMING,
    is_domain_allowed,
    is_trusted_domain,
    normalize_score_threshold,
    save_settings,
)
from src.db import HunterDB, read_content
from src.extractor import ExtractorPool, _handle_worker_request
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
    """Thread-safe per-domain reservation limiter (never blocks other domains)."""

    def __init__(self, min_delay_seconds: float = DOMAIN_MIN_DELAY_SECONDS) -> None:
        self.min_delay = float(min_delay_seconds)
        self._next_allowed: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait_for(self, domain: str, stop_event: threading.Event | None = None) -> bool:
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next_allowed.get(domain, 0.0))
            self._next_allowed[domain] = slot + self.min_delay
            wait_s = slot - now

        while wait_s > 0.0:
            if stop_event is not None:
                if stop_event.wait(min(wait_s, 0.25)):
                    return False
            else:
                time.sleep(min(wait_s, 0.25))
            wait_s = slot - time.monotonic()
        return True


class RobotsCache:
    """Monotonic-TTL cached robots.txt fetcher with single-flight origin lock & fail-open."""

    def __init__(self, ttl_seconds: int = ROBOTS_CACHE_TTL_SECONDS) -> None:
        self.ttl = float(ttl_seconds)
        self._cache: dict[str, tuple[float, urllib.robotparser.RobotFileParser | None]] = {}
        self._lock = threading.Lock()
        self._origin_locks: dict[str, threading.Lock] = {}

    def _get_origin_lock(self, origin: str) -> threading.Lock:
        with self._lock:
            lk = self._origin_locks.get(origin)
            if lk is None:
                lk = threading.Lock()
                self._origin_locks[origin] = lk
            return lk

    def is_allowed(self, url: str, strict_pinning: bool = False, user_agent: str = "*") -> tuple[bool, str]:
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
            with self._get_origin_lock(origin):
                with self._lock:
                    cached = self._cache.get(origin)
                if cached and (time.monotonic() - cached[0]) < self.ttl:
                    parser = cached[1]
                else:
                    parser = urllib.robotparser.RobotFileParser()
                    try:
                        _fu, _ct, raw, status, _hdrs = safe_http_get(
                            f"{origin}/robots.txt",
                            max_bytes=256 * 1024,
                            timeout=5,
                            total_timeout=6.0,
                            max_redirects=2,
                            strict_pinning=strict_pinning,
                        )
                        if status == 200 and raw:
                            parser.parse(raw.decode("utf-8", errors="replace").splitlines())
                        else:
                            parser = None
                    except Exception as exc:
                        logging.getLogger("hunter").debug("robots.txt fetch failed for %s (fail-open): %s", origin, exc)
                        parser = None
                    with self._lock:
                        self._cache[origin] = (time.monotonic(), parser)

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
            dt = datetime.strptime(
                raw[: len(fmt.replace("%Y", "2024").replace("%m", "01").replace("%d", "01").replace("%H", "00").replace("%M", "00").replace("%S", "00"))],
                fmt,
            )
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


class InProcessExtractor:
    """Lightweight thread-safe in-process extractor (avoids 4x160MB PyInstaller subprocess spawns)."""

    def __init__(self, stage_dir: Path | str = IPC_DIR) -> None:
        self.stage_dir = Path(stage_dir)
        self.stage_dir.mkdir(parents=True, exist_ok=True)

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
        fast_date_only: bool = True,
    ) -> dict[str, Any]:
        import uuid

        return _handle_worker_request(
            {
                "type": "extract",
                "job_uuid": uuid.uuid4().hex,
                "url": url,
                "keyword": keyword,
                "strict_pinning": bool(strict_pinning),
                "source_type": source_type,
                "etag": etag,
                "last_modified": last_modified,
                "raw_stage_dir": str(self.stage_dir) if save_raw else "",
                "fast_date_only": bool(fast_date_only),
            }
        )

    def close(self) -> None:
        return None


def compute_local_quality_score(
    *,
    text: str,
    title: str,
    domain: str,
    file_ext: str,
    keyword: str,
    settings: dict[str, Any],
) -> tuple[float, dict[str, float], str]:
    """0ms Ollama-free rule-based quality scorer on unified 0..10 scale."""
    import re

    low = (text or "").lower()
    tlen = len(text or "")
    ext = (file_ext or "html").lower()

    # Relevance (0..10)
    kw_toks = [t for t in re.findall(r"[0-9a-zA-ZÀ-ỹĐđ]+", (keyword or "").lower()) if len(t) >= 2]
    hit_ratio = (sum(1 for t in kw_toks if t in low or t in (title or "").lower()) / max(1, len(kw_toks))) if kw_toks else 0.7
    relevance = round(min(10.0, 4.0 + hit_ratio * 6.0), 2)

    # Depth (0..10)
    depth = 4.5
    if tlen >= 5000:
        depth += 3.0
    elif tlen >= 1800:
        depth += 2.0
    elif tlen >= 600:
        depth += 1.0
    q_count = len(re.findall(r"(?m)^\s*(?:câu|cau|bài|bai)\s+\d{1,3}\s*[:.)\-]", low))
    if q_count >= 5:
        depth += 2.0
    elif q_count >= 2:
        depth += 1.0
    if "|" in (text or "") or any(sym in (text or "") for sym in ("=", "→", "√", "≤", "≥")):
        depth += 0.7
    depth = round(min(10.0, depth), 2)

    # Credibility (0..10)
    credibility = 8.2 if is_trusted_domain(domain, settings) else 6.0
    if ext == "docx":
        credibility = min(10.0, credibility + 1.2)
    elif ext == "pdf":
        credibility = min(10.0, credibility + 1.0)
    credibility = round(credibility, 2)

    # Actionability (0..10)
    actionability = 5.5
    if ext in ("docx", "pdf"):
        actionability += 2.0
    if any(k in low for k in ("đáp án", "lời giải", "hướng dẫn giải", "hướng dẫn chấm")):
        actionability += 2.0
    if q_count >= 3:
        actionability += 0.8
    actionability = round(min(10.0, actionability), 2)

    score = round(0.30 * relevance + 0.30 * depth + 0.20 * credibility + 0.20 * actionability, 2)
    rubric = {
        "relevance": relevance,
        "depth": depth,
        "credibility": credibility,
        "actionability": actionability,
    }
    reason = f"LocalScore({ext.upper()}, {q_count} câu, {tlen}ch)"
    return score, rubric, reason


class HunterPipeline:
    """Streaming Discovery (4 threads) -> Fast In-Process Parallel Fetch (10 threads) -> 0ms Local Scorer / Optional GPU Consumer."""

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
        fetch_workers: int = MAX_FETCH_WORKERS,
        discovery_workers: int = MAX_DISCOVERY_WORKERS,
    ) -> None:
        self.db = db
        self.settings = dict(settings)
        self.log_fn = log_fn or (lambda msg: logging.getLogger("hunter").info(msg))
        self.progress_fn = progress_fn
        self.metrics_file = Path(metrics_file)
        self.fetch_workers = max(1, min(16, int(fetch_workers)))
        self.discovery_workers = max(1, min(6, int(discovery_workers)))
        self.ai_client = ai_client or OllamaClient(
            base_url=str(self.settings.get("ollama_base_url", "http://localhost:11434")),
            model=str(self.settings.get("model", "qwen2.5:7b")),
            num_ctx=int(self.settings.get("num_ctx", 4096)),
            chars_per_token_ema=float(self.settings.get("chars_per_token_ema", 1.8)),
        )
        # Lightweight in-process threaded extractor by default (0 subprocess spawn lag, ~100MB RAM)
        self.extractor: Any = extractor_pool if extractor_pool is not None else InProcessExtractor()
        self.owns_extractor = extractor_pool is None
        self.domain_breaker = CircuitBreaker(DOMAIN_BREAKER_THRESHOLD, DOMAIN_BREAKER_COOLDOWN_SECONDS)
        self.search_breaker = CircuitBreaker(SEARCH_BREAKER_THRESHOLD, SEARCH_BREAKER_COOLDOWN_SECONDS)
        self.rate_limiter = DomainRateLimiter(DOMAIN_MIN_DELAY_SECONDS)
        self.robots_cache = RobotsCache()
        self.stop_event = threading.Event()
        self.consumer_failed_event = threading.Event()
        self._logger = logging.getLogger("hunter")
        self._boilerplate_cache: dict[str, tuple[int, dict[str, int]]] = {}
        self._bp_lock = threading.Lock()

    def _log(self, msg: str) -> None:
        self._logger.info(msg)
        try:
            self.log_fn(msg)
        except Exception as exc:
            self._logger.debug("log_fn callback error: %s", exc)

    def stop(self) -> None:
        self.stop_event.set()

    def _get_cached_domain_lines(self, domain: str) -> dict[str, int]:
        with self._bp_lock:
            entry = self._boilerplate_cache.get(domain)
            if entry is not None and entry[0] < 8:
                self._boilerplate_cache[domain] = (entry[0] + 1, entry[1])
                return entry[1]
        counts = self.db.get_domain_line_counts(domain)
        with self._bp_lock:
            self._boilerplate_cache[domain] = (0, counts)
        return counts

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

    def _run_concurrent_core(
        self,
        *,
        initial_items: list[dict[str, Any]],
        discovery_fn: Callable[[Callable[[dict[str, Any]], None]], None] | None = None,
        skip_ai_scoring: bool = False,
        respect_rate_limit: bool = True,
        manage_keep_awake: bool = True,
    ) -> dict[str, Any]:
        """Core engine: optional streaming discovery + N concurrent fetch workers + 1 GPU consumer."""
        self.stop_event.clear()
        self.consumer_failed_event.clear()
        t_start = time.monotonic()

        stats_lock = threading.Lock()
        stats: dict[str, Any] = {
            "total": len(initial_items), "processed": 0, "extracted": 0, "approved": 0, "rejected": 0,
            "pdf_count": 0, "docx_count": 0, "web_count": 0, "asset_harvest_count": 0,
            "access_wall": 0, "hub_page": 0, "hub_harvest_count": 0, "shop_spam": 0,
            "duplicate": 0, "similar_template": 0, "low_quality": 0, "scanned_pdf": 0,
            "suspect_pdf_text": 0, "encrypted_pdf": 0, "too_old": 0, "security_blocked": 0,
            "robots_blocked": 0, "failed": 0, "urls_per_min": 0.0,
        }

        def _inc(key: str, delta: int = 1) -> None:
            with stats_lock:
                stats[key] = int(stats.get(key, 0)) + delta
                elapsed_m = max(0.02, (time.monotonic() - t_start) / 60.0)
                stats["urls_per_min"] = round(int(stats["processed"]) / elapsed_m, 1)

        def _snap_progress() -> None:
            with stats_lock:
                snap = dict(stats)
            self._emit_progress(snap)

        profile_name = str(self.settings.get("profile", "Tổng quát"))
        score_threshold = normalize_score_threshold(self.settings.get("score_threshold", 6.5))
        max_age_days = int(self.settings.get("max_age_days", 0) or 0)
        respect_robots = bool(self.settings.get("respect_robots", True))
        strict_pinning = bool(self.settings.get("strict_ssrf_pinning", False))
        prefer_assets = bool(self.settings.get("prefer_assets", True))

        # Domain-spread initial items so concurrent workers immediately hit distinct hosts
        spread_initial = round_robin_schedule(initial_items, key_fn=lambda x: extract_domain(str(x.get("url", ""))))
        fetch_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        gpu_queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=PRODUCER_QUEUE_MAXSIZE)
        discovery_done = threading.Event()
        seen_urls_lock = threading.Lock()
        enqueued_urls: set[str] = set()

        def _enqueue_job(job: dict[str, Any], count_as_new_total: bool = True) -> bool:
            canon = canonicalize_url(str(job.get("url", "")))
            if not canon:
                return False
            with seen_urls_lock:
                if canon in enqueued_urls:
                    return False
                enqueued_urls.add(canon)
            if count_as_new_total:
                _inc("total", 1)
            fetch_queue.put(job)
            return True

        for item in spread_initial:
            _enqueue_job(item, count_as_new_total=False)

        if discovery_fn is None:
            discovery_done.set()

        def _push_gpu(item: dict[str, Any] | None) -> bool:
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

        def _process_one_job(job: dict[str, Any]) -> None:
            url = canonicalize_url(str(job["url"]))
            kw = str(job.get("keyword", ""))
            depth = int(job.get("depth", 0))
            src_type = str(job.get("source_type", "web"))
            domain = extract_domain(url)
            topic_grp = str(job.get("topic_group") or kw)

            allowed, reason = is_domain_allowed(domain, self.settings)
            if not allowed:
                self.db.mark_status(url, "BLOCKED_SECURITY", error_msg=reason)
                self._log(f"[Producer] BLOCKED_SECURITY ({reason}): {url}")
                _inc("security_blocked")
                _inc("processed")
                _snap_progress()
                return

            if self.domain_breaker.is_open(domain):
                self.db.mark_status(url, "FAILED", error_msg="domain_breaker_open")
                self._log(f"[Producer] FAILED (domain_breaker_open): {url}")
                _inc("failed")
                _inc("processed")
                _snap_progress()
                return

            robots_decision = "skipped"
            if respect_robots:
                r_ok, robots_decision = self.robots_cache.is_allowed(url, strict_pinning=strict_pinning)
                if not r_ok:
                    self.db.save_document_atomic(url, status="ROBOTS_DISALLOWED", robots_decision=robots_decision, error_msg=robots_decision)
                    self._log(f"[Producer] ROBOTS_DISALLOWED ({robots_decision}): {url}")
                    _inc("robots_blocked")
                    _inc("processed")
                    _snap_progress()
                    return

            if respect_rate_limit and not self.rate_limiter.wait_for(domain, self.stop_event):
                return

            self.db.mark_status(url, "EXTRACTING", increment_attempts=True)
            ext_kwargs: dict[str, Any] = {
                "keyword": kw,
                "strict_pinning": strict_pinning,
                "source_type": src_type,
            }
            if isinstance(self.extractor, InProcessExtractor):
                ext_kwargs["fast_date_only"] = (max_age_days <= 0)
            resp = self.extractor.extract(url, **ext_kwargs)

            if not resp.get("ok"):
                kind = resp.get("error_kind", "runtime")
                err = str(resp.get("error", "unknown"))[:180]
                if kind == "security":
                    self.db.mark_status(url, "BLOCKED_SECURITY", error_msg=err)
                    self._log(f"[Producer] BLOCKED_SECURITY ({err}): {url}")
                    _inc("security_blocked")
                else:
                    self.domain_breaker.record_failure(domain)
                    self.db.mark_status(url, "FAILED", error_msg=err)
                    self._log(f"[Producer] FAILED ({err}): {url}")
                    _inc("failed")
                _inc("processed")
                _snap_progress()
                return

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
                _inc("access_wall")
                _inc("processed")
                _snap_progress()
                return

            if real_type in ("scanned_pdf", "suspect_pdf_text", "encrypted_pdf"):
                st_map = {"scanned_pdf": "SCANNED_PDF", "suspect_pdf_text": "SUSPECT_PDF_TEXT", "encrypted_pdf": "ENCRYPTED_PDF"}
                self.db.save_document_atomic(url, status=st_map[real_type], title=title, content=text, source_type=real_type, robots_decision=robots_decision)
                _inc(real_type)
                _inc("processed")
                _snap_progress()
                return

            if max_age_days > 0 and published_at and not is_within_max_age(published_at, max_age_days):
                self.db.save_document_atomic(url, status="TOO_OLD", title=title, content=text, source_type=real_type, published_at=published_at, date_confidence=date_conf, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint)
                _inc("too_old")
                _inc("processed")
                _snap_progress()
                return

            line_counts = self._get_cached_domain_lines(domain)
            cleaned_text = strip_domain_boilerplate_lines(text, line_counts) if line_counts else text

            page_type = classify_page_type(cleaned_text, link_density=float(data.get("link_density", 0.0)), keyword=kw)
            if page_type == "HUB_PAGE":
                self.db.save_document_atomic(url, status="HUB_PAGE", title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, etag=etag, last_modified=last_mod, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint)
                if depth < MAX_CRAWL_DEPTH:
                    for link in (data.get("outlinks") or [])[:MAX_HUB_OUTLINKS]:
                        c_url = canonicalize_url(str(link.get("url", "")))
                        if not c_url:
                            continue
                        if not is_domain_allowed(extract_domain(c_url), self.settings)[0]:
                            continue
                        c_type = "pdf" if link.get("is_pdf") else "web"
                        if self.db.upsert_discovered(c_url, keyword=kw, title=str(link.get("title", "")), source_type=c_type, depth=depth + 1, parent_url=url, topic_group=topic_grp):
                            if _enqueue_job({"url": c_url, "keyword": kw, "topic_group": topic_grp, "depth": depth + 1, "source_type": c_type, "title": str(link.get("title", ""))}):
                                _inc("hub_harvest_count")
                _inc("hub_page")
                _inc("processed")
                _snap_progress()
                return

            if page_type == "SHOP_SPAM":
                self.db.save_document_atomic(url, status="SHOP_SPAM", title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint)
                _inc("shop_spam")
                _inc("processed")
                _snap_progress()
                return

            ok_q, q_reason = is_valid_text_quality(cleaned_text, kw)
            if not ok_q:
                self.db.save_document_atomic(url, status="LOW_QUALITY", title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint, error_msg=q_reason)
                _inc("low_quality")
                _inc("processed")
                _snap_progress()
                return

            sh_hex = compute_simhash64(cleaned_text)
            sha = content_sha256(cleaned_text)
            verdict, _ = self._check_dedupe(kw, url, cleaned_text, sh_hex)
            if verdict == "DUPLICATE_CONTENT":
                self.db.save_document_atomic(url, status="DUPLICATE_CONTENT", title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, etag=etag, last_modified=last_mod, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint, content_sha=sha, simhash=sh_hex)
                _inc("duplicate")
                _inc("processed")
                _snap_progress()
                return

            initial_status = "SIMILAR_TEMPLATE" if verdict == "SIMILAR_TEMPLATE" else "EXTRACTED"
            if verdict == "SIMILAR_TEMPLATE":
                _inc("similar_template")

            raw_stage_path = str(data.get("raw_stage_path") or "")
            file_ext = str(data.get("file_ext") or ("pdf" if real_type == "pdf" else "docx" if real_type == "docx" else "html"))
            subject_val = infer_subject_from_text(f"{kw} {title}")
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
                        _inc("duplicate")
                        _inc("processed")
                        _snap_progress()
                        return
                finally:
                    Path(raw_stage_path).unlink(missing_ok=True)
            if not saved_vault:
                self.db.save_document_atomic(url, status=initial_status, title=title, content=cleaned_text, source_type=real_type, published_at=published_at, date_confidence=date_conf, etag=etag, last_modified=last_mod, robots_decision=robots_decision, meta_robots=meta_robots, license_hint=license_hint, content_sha=sha, simhash=sh_hex)

            _inc("pdf_count" if file_ext == "pdf" else "docx_count" if file_ext == "docx" else "web_count")
            _inc("extracted")
            self._log(f"[OK] {file_ext.upper()} ({len(cleaned_text)}ch): {url}")

            if prefer_assets and depth == 0 and file_ext == "html" and data.get("asset_links"):
                for asset in (data.get("asset_links") or [])[:4]:
                    a_url = str(asset.get("url", ""))
                    a_kind = str(asset.get("kind", "pdf"))
                    if not a_url or not is_domain_allowed(extract_domain(a_url), self.settings)[0]:
                        continue
                    a_type = "docx" if a_kind == "docx" else "pdf"
                    if self.db.upsert_discovered(a_url, kw, title=str(asset.get("title") or title), source_type=a_type, depth=1, parent_url=url, topic_group=topic_grp):
                        if _enqueue_job({"url": a_url, "keyword": kw, "topic_group": topic_grp, "depth": 1, "source_type": a_type, "title": str(asset.get("title") or title)}):
                            _inc("asset_harvest_count")

            if skip_ai_scoring:
                # 0ms local rule-based scoring (no Ollama required!)
                l_score, l_rubric, l_reason = compute_local_quality_score(
                    text=cleaned_text,
                    title=title,
                    domain=domain,
                    file_ext=file_ext,
                    keyword=kw,
                    settings=self.settings,
                )
                l_status = "APPROVED" if l_score >= score_threshold else "EXTRACTED"
                self.db.save_scoring(
                    url,
                    status=l_status,
                    rubric=l_rubric,
                    profile_name="LocalRule",
                    ai_score=l_score,
                    ai_reason=l_reason,
                )
                if l_status == "APPROVED":
                    _inc("approved")
                _inc("processed")
                _snap_progress()
            else:
                _push_gpu({"url": url, "keyword": kw, "title": title, "content": cleaned_text})

        active_workers_lock = threading.Lock()
        active_workers = [0]

        def _fetch_worker() -> None:
            while not self.stop_event.is_set() and not self.consumer_failed_event.is_set():
                try:
                    job = fetch_queue.get(timeout=0.25)
                except queue.Empty:
                    if discovery_done.is_set():
                        with active_workers_lock:
                            if active_workers[0] == 0 and fetch_queue.empty():
                                break
                    continue
                with active_workers_lock:
                    active_workers[0] += 1
                try:
                    _process_one_job(job)
                except Exception as exc:
                    self._log(f"[Worker] Lỗi không mong đợi: {type(exc).__name__}: {exc}")
                    _inc("failed")
                    _inc("processed")
                finally:
                    with active_workers_lock:
                        active_workers[0] -= 1
                    fetch_queue.task_done()

        def _consumer() -> None:
            try:
                while True:
                    item = gpu_queue.get()
                    if item is None:
                        break
                    if skip_ai_scoring or self.stop_event.is_set():
                        _inc("processed")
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
                        _inc("approved" if final_status == "APPROVED" else "rejected")
                    except Exception as exc:
                        self.db.mark_status(url, "EXTRACTED", error_msg=f"ai_score_error: {exc}")
                        _inc("failed")
                        self._log(f"[Consumer/GPU] Lỗi chấm điểm {url}: {exc}")
                    finally:
                        _inc("processed")
                        _snap_progress()
            except BaseException as exc:
                self.consumer_failed_event.set()
                self._log(f"[Consumer/GPU] Dừng khẩn cấp: {exc}")
            finally:
                if not skip_ai_scoring:
                    self.ai_client.unload_model()

        ctx_mgr = keep_system_awake() if manage_keep_awake else _NullContext()
        with ctx_mgr:
            cons = threading.Thread(target=_consumer, name="HunterConsumer", daemon=True)
            cons.start()

            n_fetch = min(self.fetch_workers, max(1, len(initial_items) if discovery_fn is None else self.fetch_workers))
            fetchers = [
                threading.Thread(target=_fetch_worker, name=f"HunterFetch-{i+1}", daemon=True)
                for i in range(n_fetch)
            ]
            for th in fetchers:
                th.start()

            if discovery_fn is not None:
                try:
                    discovery_fn(lambda job: _enqueue_job(job, count_as_new_total=True))
                finally:
                    discovery_done.set()

            for th in fetchers:
                th.join()
            _push_gpu(None)
            cons.join()
            if self.owns_extractor:
                self.extractor.close()
            self.db.checkpoint_wal("TRUNCATE")
        return stats

    def run_items(
        self,
        items: list[dict[str, Any]],
        *,
        skip_ai_scoring: bool = False,
        respect_rate_limit: bool = True,
        manage_keep_awake: bool = True,
    ) -> dict[str, Any]:
        return self._run_concurrent_core(
            initial_items=items,
            discovery_fn=None,
            skip_ai_scoring=skip_ai_scoring,
            respect_rate_limit=respect_rate_limit,
            manage_keep_awake=manage_keep_awake,
        )

    def _emit_progress(self, stats: dict[str, Any]) -> None:
        if self.progress_fn is None:
            return
        ratio = min(1.0, int(stats.get("processed", 0)) / max(1, int(stats.get("total", 1))))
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
        max_results_per_kw: int = 8,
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

        run_id = self.db.start_run(profile_name, model, num_ctx, provider_name, keywords)
        t_start = time.monotonic()
        discovered_count = [0]
        disc_lock = threading.Lock()

        pending_initial = [dict(r) for r in self.db.fetch_pending_jobs(keywords=keywords or None, include_failed=include_failed)]

        def _streaming_discovery(enqueue_fn: Callable[[dict[str, Any]], None]) -> None:
            provider = build_provider(provider_name, str(self.settings.get("searxng_url", "")), self.settings.get("searxng_allowlist"))
            cooldown = AdaptiveSearchCooldown()
            total_kws = len(keywords)
            guard_topic = topic_group.strip() or (keywords[0] if keywords else "")
            done_kws = [0]
            guard_rejected = [0]

            if manual_urls or rss_feeds:
                extra = RSSAndManualProvider(urls=manual_urls, rss_feeds=rss_feeds).search(keywords[0] if keywords else "manual", strict_pinning=strict_pinning)
                for item in extra:
                    if self.db.upsert_discovered(item.url, item.keyword, title=item.title, source_type=item.source_type, topic_group=topic_group):
                        with disc_lock:
                            discovered_count[0] += 1
                        enqueue_fn({"url": item.url, "keyword": item.keyword, "topic_group": topic_group or item.keyword, "depth": 0, "source_type": item.source_type, "title": item.title})

            def _search_one(kw: str) -> None:
                import re as _re

                if self.stop_event.is_set() or self.search_breaker.is_open(provider_name):
                    return
                try:
                    found = provider.search(kw, max_results=max_results_per_kw, mode=mode, query_expansion=q_exp, strict_pinning=strict_pinning)
                    # Auto-retry once with cleaner query if DDGS returned 0 (strip trailing 'pdf' / year)
                    if not found and not self.stop_event.is_set():
                        alt_kw = _re.sub(r"\b(?:pdf|20\d{2}-20\d{2}|20\d{2})\b", "", kw, flags=_re.I)
                        alt_kw = _re.sub(r"\s+", " ", alt_kw).strip()
                        if alt_kw and alt_kw.lower() != kw.lower():
                            if not self.stop_event.wait(0.6):
                                found = provider.search(alt_kw, max_results=max_results_per_kw, mode="Bài viết", query_expansion=False, strict_pinning=strict_pinning)
                    self.search_breaker.record_success(provider_name)
                    kept = 0
                    skipped_blocked = 0
                    for item in found:
                        # Pre-filter blocked_domains (scribd, studocu, 123doc...) BEFORE enqueuing so they never pollute errors
                        dom_ok, _dom_why = is_domain_allowed(extract_domain(item.url), self.settings)
                        if not dom_ok:
                            skipped_blocked += 1
                            continue
                        if strict_topic_guard_enabled and guard_topic:
                            ok_t, why_t = strict_topic_guard(item.url, item.title, guard_topic, snippet=item.snippet)
                            if not ok_t:
                                with disc_lock:
                                    guard_rejected[0] += 1
                                self._logger.debug("[StrictGuard] Loại %s (%s)", item.url, why_t)
                                continue
                        if self.db.upsert_discovered(item.url, kw, title=item.title, source_type=item.source_type, topic_group=topic_group):
                            with disc_lock:
                                discovered_count[0] += 1
                            enqueue_fn({"url": item.url, "keyword": kw, "topic_group": topic_group or kw, "depth": 0, "source_type": item.source_type, "title": item.title})
                        kept += 1
                    with disc_lock:
                        done_kws[0] += 1
                        cur_idx = done_kws[0]
                    if keyword_progress_fn is not None:
                        try:
                            keyword_progress_fn(cur_idx, total_kws, kw)
                        except Exception as exc:
                            self._logger.debug("keyword_progress_fn error: %s", exc)
                    skip_note = f" (bỏ {skipped_blocked} web chặn)" if skipped_blocked else ""
                    self._log(f"[Discovery] {cur_idx}/{total_kws} '{kw}' -> {kept}/{len(found)} URL{skip_note}")
                    delay = cooldown.wait_if_needed(len(found), self.stop_event)
                    if cooldown.consecutive_zeros >= 2:
                        self._log(f"[Cooldown] DDGS 0 URL ({cooldown.consecutive_zeros}x), nghỉ {delay:.1f}s")
                except Exception as exc:
                    self.search_breaker.record_failure(provider_name)
                    self._log(f"[Discovery] Lỗi '{kw}': {type(exc).__name__}: {exc}")

            if keywords:
                n_disc = min(self.discovery_workers, len(keywords))
                with ThreadPoolExecutor(max_workers=n_disc, thread_name_prefix="HunterDisc") as ex:
                    list(ex.map(_search_one, keywords))
            if guard_rejected[0]:
                self._log(f"[StrictGuard] Đã loại {guard_rejected[0]} URL lạc lớp/lạc ngôn ngữ.")

        stats = self._run_concurrent_core(
            initial_items=pending_initial,
            discovery_fn=None if resume_only else _streaming_discovery,
            skip_ai_scoring=skip_ai_scoring,
        )

        avg_tps = round(sum(self.ai_client.tok_per_sec_samples) / len(self.ai_client.tok_per_sec_samples), 2) if self.ai_client.tok_per_sec_samples else 0.0
        self.settings["chars_per_token_ema"] = self.ai_client.chars_per_token_ema
        try:
            save_settings(self.settings)
        except Exception as exc:
            self._logger.warning("Failed to persist settings EMA: %s", exc)

        total_proc = max(1, int(stats["processed"]))
        telemetry = {
            "run_id": run_id,
            "timestamp": utc_now_iso(),
            "duration_s": round(time.monotonic() - t_start, 2),
            "provider": provider_name,
            "model": model,
            "num_ctx": num_ctx,
            "profile": profile_name,
            "discovered_new": discovered_count[0],
            "urls_per_min": stats.get("urls_per_min", 0.0),
            "wall_rate": round(int(stats["access_wall"]) / total_proc, 4),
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
