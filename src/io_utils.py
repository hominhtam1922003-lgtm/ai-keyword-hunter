"""Safe I/O: atomic_write_text (WinError 5/32 retry jitter), slugs, JSONL, disk checks, keep_awake, prune_storage."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
import random
import re
import shutil
import sys
import threading
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

_JSONL_LOCK = threading.Lock()

_WINDOWS_RESERVED = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_INVALID_WIN_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_WHITESPACE_RE = re.compile(r"[\s_-]+")

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
_RETRYABLE_WINERRORS = frozenset({5, 32})


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def atomic_write_text(
    path: Path | str,
    content: str,
    encoding: str = "utf-8",
    max_retries: int = 5,
) -> Path:
    """Write text atomically via same-dir .tmp, fsync, and os.replace with WinError 5/32 jitter retries."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{target.name}.{os.getpid()}.{threading.get_ident()}.{random.randint(1000, 9999)}.tmp"
    tmp_path = target.parent / tmp_name
    try:
        with open(tmp_path, "w", encoding=encoding, newline="") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())

        last_err: OSError | None = None
        for attempt in range(max_retries):
            try:
                os.replace(tmp_path, target)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                winerr = getattr(exc, "winerror", None)
                if winerr is not None and winerr not in _RETRYABLE_WINERRORS and sys.platform == "win32":
                    raise
                delay = (0.04 * (2 ** attempt)) + random.uniform(0.01, 0.05)
                time.sleep(delay)
            except OSError as exc:
                winerr = getattr(exc, "winerror", None)
                if winerr in _RETRYABLE_WINERRORS:
                    last_err = exc
                    delay = (0.04 * (2 ** attempt)) + random.uniform(0.01, 0.05)
                    time.sleep(delay)
                else:
                    raise
        if last_err is not None:
            raise last_err
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
        except OSError as cleanup_exc:
            import logging
            logging.getLogger("hunter").debug("Temp file cleanup failed for %s: %s", tmp_path, cleanup_exc)
        raise
    return target


def atomic_write_json(path: Path | str, data: Any, indent: int = 2) -> Path:
    """Serialize JSON and write it atomically as UTF-8."""
    payload = json.dumps(data, ensure_ascii=False, indent=indent)
    return atomic_write_text(path, payload, encoding="utf-8")


def safe_windows_slug(text: str, max_len: int = 60) -> str:
    raw = unicodedata.normalize("NFC", text or "")
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]

    cleaned = _INVALID_WIN_CHARS_RE.sub(" ", raw).strip()
    cleaned = _WHITESPACE_RE.sub("-", cleaned).strip("-.")
    if not cleaned:
        cleaned = "item"

    upper_base = cleaned.split(".")[0].upper()
    if upper_base in _WINDOWS_RESERVED:
        cleaned = f"_{cleaned}"

    max_prefix = max(1, max_len - 9)
    prefix = cleaned[:max_prefix].rstrip("-.")
    if not prefix:
        prefix = "item"
    return f"{prefix}-{digest}"


def append_jsonl(path: Path | str, obj: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    with _JSONL_LOCK:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()


def has_enough_disk_space(
    target_dir: Path | str, min_bytes: int = 512 * 1024 * 1024
) -> tuple[bool, int]:
    path = Path(target_dir)
    probe = path if path.exists() else path.parent
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    try:
        usage = shutil.disk_usage(probe)
        return (usage.free >= min_bytes, int(usage.free))
    except OSError:
        return (False, 0)


def cleanup_stale_files(directory: Path | str, max_age_seconds: int = 600) -> int:
    target = Path(directory)
    if not target.exists():
        return 0
    now = time.time()
    removed = 0
    for entry in target.iterdir():
        try:
            if entry.is_file() and (now - entry.stat().st_mtime) >= max_age_seconds:
                entry.unlink(missing_ok=True)
                removed += 1
        except OSError:
            continue
    return removed


def prune_storage(
    *,
    ipc_dir: Path | str | None = None,
    backups_dir: Path | str | None = None,
    logs_dir: Path | str | None = None,
    exports_dir: Path | str | None = None,
    max_ipc_age_s: int = 600,
    max_backups: int = 3,
    max_log_backups: int = 3,
    max_export_age_days: int = 0,
) -> dict[str, int]:
    """Prune orphaned IPC files, excess DB backups, old rotated logs, and optionally old exports."""
    removed = {"ipc": 0, "backups": 0, "logs": 0, "exports": 0}
    if ipc_dir:
        removed["ipc"] = cleanup_stale_files(ipc_dir, max_age_seconds=max_ipc_age_s)

    if backups_dir:
        bdir = Path(backups_dir)
        if bdir.exists():
            baks = sorted(bdir.glob("*.bak"), key=lambda p: p.stat().st_mtime, reverse=True)
            for stale in baks[max(1, max_backups) :]:
                try:
                    stale.unlink(missing_ok=True)
                    removed["backups"] += 1
                except OSError:
                    continue

    if logs_dir:
        ldir = Path(logs_dir)
        if ldir.exists():
            rotated = sorted(ldir.glob("hunter.log.*"), key=lambda p: p.stat().st_mtime, reverse=True)
            for stale in rotated[max(1, max_log_backups) :]:
                try:
                    stale.unlink(missing_ok=True)
                    removed["logs"] += 1
                except OSError:
                    continue

    if exports_dir and max_export_age_days > 0:
        edir = Path(exports_dir)
        if edir.exists():
            cutoff = time.time() - (max_export_age_days * 86400)
            for entry in edir.iterdir():
                try:
                    if entry.is_file() and entry.stat().st_mtime < cutoff:
                        entry.unlink(missing_ok=True)
                        removed["exports"] += 1
                except OSError:
                    continue
    return removed


@contextlib.contextmanager
def keep_system_awake() -> Iterator[None]:
    engaged = False
    if sys.platform == "win32":
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            res = kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)
            engaged = bool(res)
        except Exception:
            engaged = False
    try:
        yield
    finally:
        if engaged and sys.platform == "win32":
            try:
                ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS)  # type: ignore[attr-defined]
            except Exception as exc:
                import logging
                logging.getLogger("hunter").debug("keep_system_awake release failed: %s", exc)
