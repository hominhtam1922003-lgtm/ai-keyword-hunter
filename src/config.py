"""Configuration, portable/fallback data directories, logging, domain policy, model prefixes, and scoring profiles."""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from src.io_utils import atomic_write_json

APP_NAME = "AI Keyword Hunter Studio"
APP_VERSION = "59.0"

# Pipeline/index schema version tags for parity and invalidation
CHUNKER_VER = "v59.1"
TOKENIZER_VER = "v59.1"

RESOLUTION_BUCKETS: tuple[str, ...] = (
    "SOLVED_DETERMINISTIC",
    "SOLVED_PROBABILISTIC",
    "ESCALATED_HUMAN",
    "UNSAFE_OR_BLOCKED",
)

# Ollama & inference defaults
OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5:7b"
DEFAULT_JUDGE_MODEL = ""
DEFAULT_EMBED_MODEL = "bge-m3"
DEFAULT_NUM_CTX = 4096
NUM_CTX_OPTIONS = (4096, 6144, 8192)
DEFAULT_CHARS_PER_TOKEN = 1.8
MIN_CHARS_PER_TOKEN = 1.2
MAX_CHARS_PER_TOKEN = 3.8
MIN_HEALTHY_TOK_PER_SEC = 8.0

# Embedding task prefix profiles keyed by model substring
EMBED_MODEL_PREFIXES: dict[str, dict[str, str]] = {
    "nomic-embed": {"query": "search_query: ", "document": "search_document: "},
    "mxbai-embed": {"query": "Represent this sentence for searching relevant passages: ", "document": ""},
    "bge-": {"query": "Represent this sentence for searching relevant passages: ", "document": ""},
    "e5-": {"query": "query: ", "document": "passage: "},
    "default": {"query": "", "document": ""},
}

# Content limits, compression & security caps
MAX_PDF_BYTES = 15 * 1024 * 1024
MAX_HTML_BYTES = 6 * 1024 * 1024
MAX_FEED_BYTES = 2 * 1024 * 1024
MAX_DECOMPRESS_RATIO = 50
MAX_PDF_PAGES = 15
MAX_PDF_PIXELS_PER_PAGE = 4_000_000
MAX_CHARS_PER_PDF_PAGE = 25000
MAX_STORED_CONTENT_CHARS = 120000
ZLIB_THRESHOLD_CHARS = 8000
MIN_FREE_DISK_BYTES = 512 * 1024 * 1024

# Concurrency, timeouts & scheduling (all durations measured via time.monotonic())
TASK_TIMEOUT_SECONDS = 20
IPC_POLL_SECONDS = 0.15
STALE_LEASE_SECONDS = 300
DOMAIN_MIN_DELAY_SECONDS = 0.45
MAX_DISCOVERY_WORKERS = 4
MAX_FETCH_WORKERS = 10
EXTRACTOR_POOL_WORKERS = 1
PRODUCER_QUEUE_MAXSIZE = 32
MAX_HUB_OUTLINKS = 6
MAX_CRAWL_DEPTH = 1
DOMAIN_BREAKER_COOLDOWN_SECONDS = 120.0
SEARCH_BREAKER_COOLDOWN_SECONDS = 45.0
DOMAIN_BREAKER_THRESHOLD = 3
SEARCH_BREAKER_THRESHOLD = 3
ROBOTS_CACHE_TTL_SECONDS = 3600

# Dedupe & similarity thresholds (7-band LSH covers Hamming <= 6 with pigeonhole guarantee)
DUPLICATE_COSINE_THRESHOLD = 0.78
CONTAINMENT_THRESHOLD = 0.80
SIMHASH_MAX_HAMMING = 6
ENTITY_DIFF_JACCARD_MAX = 0.40
LSH_BAND_BITS: tuple[int, ...] = (9, 9, 9, 9, 9, 9, 10)  # sum = 64

# Synthesis & retention (unified 1-10 score scale; legacy >10 values auto-migrate e.g. 65.0 -> 6.5)
MAX_SYNTH_SOURCES = 12
MAX_SOURCES_PER_DOMAIN = 3
DEFAULT_CONTENT_TTL_DAYS = 30
DEFAULT_SCORE_THRESHOLD = 6.5
DEFAULT_MAX_AGE_DAYS = 0

SCORING_PROFILES: dict[str, dict[str, float]] = {
    "Tổng quát": {
        "relevance": 0.35,
        "depth": 0.25,
        "credibility": 0.25,
        "actionability": 0.15,
    },
    "Ôn thi / Tài liệu": {
        "relevance": 0.30,
        "depth": 0.35,
        "credibility": 0.20,
        "actionability": 0.15,
    },
    "Tin nóng / Video ngắn": {
        "relevance": 0.35,
        "depth": 0.15,
        "credibility": 0.25,
        "actionability": 0.25,
    },
    "SEO / Affiliate": {
        "relevance": 0.30,
        "depth": 0.20,
        "credibility": 0.20,
        "actionability": 0.30,
    },
}

DEFAULT_BLOCKED_DOMAINS: list[str] = [
    "facebook.com",
    "tiktok.com",
    "shopee.vn",
    "lazada.vn",
    "instagram.com",
    "threads.net",
    "studocu.vn",
    "studocu.com",
    "scribd.com",
    "123docz.net",
]

DEFAULT_TRUSTED_SUFFIXES: list[str] = [
    ".gov.vn",
    ".edu.vn",
    "vietjack.com",
    "vndoc.com",
    "toanmath.com",
    "loigiaihay.com",
    "dethi.edu.vn",
    "tailieuonthi.edu.vn",
    "readthedocs.io",
    "github.com",
]

DEFAULT_SETTINGS: dict[str, Any] = {
    "ollama_base_url": OLLAMA_BASE_URL,
    "ollama_allowlist": ["localhost:11434", "127.0.0.1:11434"],
    "searxng_allowlist": [],
    "model": DEFAULT_MODEL,
    "judge_model": DEFAULT_JUDGE_MODEL,
    "embed_model": DEFAULT_EMBED_MODEL,
    "num_ctx": DEFAULT_NUM_CTX,
    "chars_per_token_ema": DEFAULT_CHARS_PER_TOKEN,
    "profile": "Tổng quát",
    "provider": "DDGS",
    "searxng_url": "",
    "score_threshold": DEFAULT_SCORE_THRESHOLD,
    "max_age_days": DEFAULT_MAX_AGE_DAYS,
    "content_ttl_days": DEFAULT_CONTENT_TTL_DAYS,
    "respect_robots": False,
    "query_expansion": False,
    "search_mode": "Cả hai",
    "export_template": "markdown_seo",
    "ocr_mode": "disabled",
    "use_ollama_scoring": False,
    "blocked_domains": list(DEFAULT_BLOCKED_DOMAINS),
    "allowed_domains": [],
    "trusted_suffixes": list(DEFAULT_TRUSTED_SUFFIXES),
    "strict_ssrf_pinning": False,  # Standard Safe Mode by default; toggle Strict IP Pinning in Tab 4
    "only_download_originals": True,
    "prefer_assets": True,
    "duplicate_cosine_threshold": DUPLICATE_COSINE_THRESHOLD,
    "containment_threshold": CONTAINMENT_THRESHOLD,
    "simhash_max_hamming": SIMHASH_MAX_HAMMING,
    "entity_diff_jaccard_max": ENTITY_DIFF_JACCARD_MAX,
}

_SETTINGS_LOCK = threading.Lock()
_LOG_LOCK = threading.Lock()


def get_embed_prefixes(model_name: str) -> dict[str, str]:
    """Return query/document task prefixes matched by embedding model name."""
    low = (model_name or "").strip().lower()
    for needle, prefixes in EMBED_MODEL_PREFIXES.items():
        if needle != "default" and needle in low:
            return dict(prefixes)
    return dict(EMBED_MODEL_PREFIXES["default"])


def get_app_dir() -> Path:
    """Return directory containing the frozen executable or the repository root."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _is_writable_dir(directory: Path) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / f".write_probe_{os.getpid()}"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def get_data_dir() -> Path:
    """Return portable {APP_DIR}/data if writable, else %LOCALAPPDATA%/AIKeywordHunter/data."""
    portable = get_app_dir() / "data"
    if _is_writable_dir(portable):
        return portable
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home())
    fallback = Path(local_app) / "AIKeywordHunter" / "data"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


APP_DIR: Path = get_app_dir()
DATA_DIR: Path = get_data_dir()
DB_PATH: Path = DATA_DIR / "hunter.db"
SETTINGS_PATH: Path = DATA_DIR / "settings.json"
IPC_DIR: Path = DATA_DIR / "ipc"
BACKUPS_DIR: Path = DATA_DIR / "backups"
LOGS_DIR: Path = DATA_DIR / "logs"
LOG_FILE: Path = LOGS_DIR / "hunter.log"
METRICS_FILE: Path = LOGS_DIR / "runs_metrics.jsonl"
EXPORTS_DIR: Path = DATA_DIR / "exports"
ORIGINALS_DIR: Path = DATA_DIR / "originals"


def ensure_directories(base_dir: Path | None = None) -> dict[str, Path]:
    root = Path(base_dir) if base_dir is not None else DATA_DIR
    paths = {
        "data": root,
        "db": root / "hunter.db",
        "settings": root / "settings.json",
        "ipc": root / "ipc",
        "backups": root / "backups",
        "logs": root / "logs",
        "log_file": root / "logs" / "hunter.log",
        "metrics_file": root / "logs" / "runs_metrics.jsonl",
        "exports": root / "exports",
        "originals": root / "originals",
    }
    for key in ("data", "ipc", "backups", "logs", "exports", "originals"):
        paths[key].mkdir(parents=True, exist_ok=True)
    return paths


ensure_directories()


def setup_logging(log_file: Path | None = None, level: int = logging.INFO) -> logging.Logger:
    target = Path(log_file) if log_file is not None else LOG_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("hunter")
    with _LOG_LOCK:
        logger.setLevel(level)
        if not any(
            isinstance(h, RotatingFileHandler) and Path(h.baseFilename).resolve() == target.resolve()
            for h in logger.handlers
        ):
            handler = RotatingFileHandler(
                target,
                maxBytes=5 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            formatter = logging.Formatter(
                "%(asctime)s [%(levelname)s] %(threadName)s %(name)s: %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
            handler.setFormatter(formatter)
            logger.addHandler(handler)
    return logger


def clamp_chars_per_token(value: float) -> float:
    return max(MIN_CHARS_PER_TOKEN, min(MAX_CHARS_PER_TOKEN, float(value)))


def update_chars_per_token_ema(current_ema: float, observed: float, alpha: float = 0.25) -> float:
    obs = clamp_chars_per_token(observed)
    cur = clamp_chars_per_token(current_ema)
    return round(clamp_chars_per_token((1.0 - alpha) * cur + alpha * obs), 4)


def compute_weighted_score(rubric: dict[str, Any], profile_name: str) -> float:
    """Compute unified 0..10 score from 4D rubric dimensions (auto-scales legacy 0..100 values)."""
    weights = SCORING_PROFILES.get(profile_name, SCORING_PROFILES["Tổng quát"])
    total = 0.0
    for dim, weight in weights.items():
        raw = float(rubric.get(dim, 0.0) or 0.0)
        normalized = (raw / 10.0) if raw > 10.0 else raw
        normalized = max(0.0, min(10.0, normalized))
        total += normalized * weight
    return round(total, 2)


def normalize_score_threshold(value: Any, default: float = DEFAULT_SCORE_THRESHOLD) -> float:
    """Normalize threshold onto unified 1..10 scale (auto-migrates legacy >10 values e.g. 65.0 -> 6.5)."""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return float(default)
    if num > 10.0:
        migrated = round(min(10.0, num / 10.0), 2)
        logging.getLogger("hunter").warning(
            "Migrated score_threshold from 0-100 scale (%s) to unified 1-10 scale (%s)", num, migrated
        )
        return migrated
    return max(0.0, min(10.0, round(num, 2)))


def normalize_domain_list(items: list[str] | str | None) -> list[str]:
    if items is None:
        return []
    raw_list = re.split(r"[\s,;]+", items) if isinstance(items, str) else list(items)
    seen: set[str] = set()
    out: list[str] = []
    for item in raw_list:
        val = str(item or "").strip().lower().rstrip(".")
        if not val:
            continue
        if val.startswith("http://") or val.startswith("https://"):
            val = val.split("://", 1)[1].split("/", 1)[0]
        if val.startswith("www."):
            val = val[4:]
        if val not in seen:
            seen.add(val)
            out.append(val)
    return out


def normalize_hostport_list(items: list[str] | str | None) -> list[str]:
    if items is None:
        return []
    raw_list = re.split(r"[\s,;]+", items) if isinstance(items, str) else list(items)
    seen: set[str] = set()
    out: list[str] = []
    for item in raw_list:
        val = str(item or "").strip().lower()
        if not val:
            continue
        if val.startswith(("http://", "https://")):
            val = val.split("://", 1)[1].split("/", 1)[0]
        if val not in seen:
            seen.add(val)
            out.append(val)
    return out


def domain_matches(host: str, pattern: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    p = (pattern or "").strip().lower().rstrip(".")
    if not h or not p:
        return False
    if p.startswith("."):
        return h.endswith(p) or h == p[1:]
    return h == p or h.endswith("." + p)


def is_domain_allowed(host: str, settings: dict[str, Any]) -> tuple[bool, str]:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False, "empty_domain"
    for blocked in settings.get("blocked_domains", []):
        if domain_matches(h, blocked):
            return False, f"blocked_domain:{blocked}"
    allowed = settings.get("allowed_domains", []) or []
    if allowed:
        if not any(domain_matches(h, pat) for pat in allowed):
            return False, "not_in_allowed_domains"
    return True, "ok"


def is_trusted_domain(host: str, settings: dict[str, Any]) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    return any(domain_matches(h, suf) for suf in settings.get("trusted_suffixes", []))


def load_settings(path: Path | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else SETTINGS_PATH
    with _SETTINGS_LOCK:
        merged = copy.deepcopy(DEFAULT_SETTINGS)
        if target.exists():
            try:
                loaded = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    merged.update(loaded)
            except (OSError, json.JSONDecodeError) as exc:
                logging.getLogger("hunter").warning("Failed to load %s, using defaults: %s", target, exc)
        else:
            try:
                atomic_write_json(target, merged)
            except OSError as exc:
                logging.getLogger("hunter").warning("Failed to write default settings to %s: %s", target, exc)
        merged["blocked_domains"] = normalize_domain_list(merged.get("blocked_domains"))
        merged["allowed_domains"] = normalize_domain_list(merged.get("allowed_domains"))
        merged["trusted_suffixes"] = normalize_domain_list(merged.get("trusted_suffixes"))
        merged["ollama_allowlist"] = normalize_hostport_list(merged.get("ollama_allowlist"))
        merged["searxng_allowlist"] = normalize_hostport_list(merged.get("searxng_allowlist"))
        merged["strict_ssrf_pinning"] = bool(merged.get("strict_ssrf_pinning", False))
        merged["score_threshold"] = normalize_score_threshold(merged.get("score_threshold", DEFAULT_SCORE_THRESHOLD))
        merged["chars_per_token_ema"] = clamp_chars_per_token(
            merged.get("chars_per_token_ema", DEFAULT_CHARS_PER_TOKEN)
        )
        if merged.get("num_ctx") not in NUM_CTX_OPTIONS:
            merged["num_ctx"] = DEFAULT_NUM_CTX
        if merged.get("profile") not in SCORING_PROFILES:
            merged["profile"] = "Tổng quát"
        return merged


def save_settings(settings: dict[str, Any], path: Path | None = None) -> Path:
    target = Path(path) if path is not None else SETTINGS_PATH
    merged = copy.deepcopy(DEFAULT_SETTINGS)
    merged.update(settings or {})
    merged["blocked_domains"] = normalize_domain_list(merged.get("blocked_domains"))
    merged["allowed_domains"] = normalize_domain_list(merged.get("allowed_domains"))
    merged["trusted_suffixes"] = normalize_domain_list(merged.get("trusted_suffixes"))
    merged["ollama_allowlist"] = normalize_hostport_list(merged.get("ollama_allowlist"))
    merged["searxng_allowlist"] = normalize_hostport_list(merged.get("searxng_allowlist"))
    merged["strict_ssrf_pinning"] = bool(merged.get("strict_ssrf_pinning", False))
    merged["score_threshold"] = normalize_score_threshold(merged.get("score_threshold", DEFAULT_SCORE_THRESHOLD))
    merged["chars_per_token_ema"] = clamp_chars_per_token(
        merged.get("chars_per_token_ema", DEFAULT_CHARS_PER_TOKEN)
    )
    with _SETTINGS_LOCK:
        return atomic_write_json(target, merged)
