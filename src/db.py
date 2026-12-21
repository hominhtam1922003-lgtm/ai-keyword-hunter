"""SQLite WAL database with sqlite3.backup(), verify_index_parity(), single-tx writes, zlib, llm_cache, and cascade purge."""

from __future__ import annotations

import csv
import io
import json
import queue
import sqlite3
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Callable

from src.config import (
    BACKUPS_DIR,
    CHUNKER_VER,
    DB_PATH,
    EXPORTS_DIR,
    RESOLUTION_BUCKETS,
    STALE_LEASE_SECONDS,
    TOKENIZER_VER,
    ZLIB_THRESHOLD_CHARS,
    compute_weighted_score,
)
from src.io_utils import atomic_write_text, utc_now_iso
from src.security import sanitize_csv_cell
from src.text_utils import canonicalize_url, extract_domain, simhash_bands, url_sha256

SCHEMA_VERSION = 6

VALID_STATUSES = frozenset(
    {
        "DISCOVERED", "EXTRACTING", "EXTRACTED", "SCORING", "APPROVED", "REJECTED",
        "SIMILAR_TEMPLATE", "DUPLICATE_CONTENT", "HUB_PAGE", "SHOP_SPAM",
        "ACCESS_WALL", "SCANNED_PDF", "SUSPECT_PDF_TEXT", "ENCRYPTED_PDF",
        "LOW_QUALITY", "BLOCKED_SECURITY", "ROBOTS_DISALLOWED", "TOO_OLD", "FAILED",
    }
)


def compress_content(text: str) -> tuple[str | None, bytes | None]:
    raw = text or ""
    if len(raw) > ZLIB_THRESHOLD_CHARS:
        return None, zlib.compress(raw.encode("utf-8"), level=6)
    return raw, None


def read_content(row: sqlite3.Row | dict[str, Any] | None) -> str:
    if row is None:
        return ""
    keys = row.keys()
    blob = row["content_zlib"] if "content_zlib" in keys else None
    if blob is not None:
        try:
            return zlib.decompress(bytes(blob)).decode("utf-8", errors="replace")
        except zlib.error:
            return ""
    txt = row["content"] if "content" in keys else ""
    return "" if txt is None else str(txt)


def _infer_resolution_bucket(status: str) -> str:
    """Closed-world fail-closed status -> resolution_bucket mapping."""
    if status in ("BLOCKED_SECURITY", "ACCESS_WALL", "ROBOTS_DISALLOWED", "ENCRYPTED_PDF"):
        return "UNSAFE_OR_BLOCKED"
    if status in ("DUPLICATE_CONTENT", "HUB_PAGE", "SHOP_SPAM", "TOO_OLD"):
        return "SOLVED_DETERMINISTIC"
    if status in ("APPROVED", "REJECTED", "EXTRACTED", "SIMILAR_TEMPLATE"):
        return "SOLVED_PROBABILISTIC"
    return "ESCALATED_HUMAN"


class _WriteTask:
    __slots__ = ("fn", "done", "result", "error")

    def __init__(self, fn: Callable[[sqlite3.Connection], Any]) -> None:
        self.fn = fn
        self.done = threading.Event()
        self.result: Any = None
        self.error: BaseException | None = None


class DBWriterThread(threading.Thread):
    """Single-writer actor thread batching short SQLite transactions to prevent WAL starvation."""

    def __init__(self, db_path: Path, lock: threading.RLock, max_batch: int = 8) -> None:
        super().__init__(name="DBWriterActor", daemon=True)
        self._db_path = db_path
        self._lock = lock
        self._max_batch = max_batch
        self._queue: queue.Queue[_WriteTask | None] = queue.Queue(maxsize=256)
        self._actor_started = False
        self._actor_closed = False
        self._start_lock = threading.Lock()

    def submit(self, fn: Callable[[sqlite3.Connection], Any], timeout: float = 15.0) -> Any:
        with self._start_lock:
            if self._actor_closed:
                raise RuntimeError("DBWriterThread is closed")
            if not self._actor_started:
                self.start()
                self._actor_started = True
        task = _WriteTask(fn)
        self._queue.put(task, timeout=timeout)
        if not task.done.wait(timeout=timeout):
            raise TimeoutError("DBWriterThread task timed out")
        if task.error is not None:
            raise task.error
        return task.result

    def close(self, timeout: float = 5.0) -> None:
        if self._actor_closed:
            return
        self._actor_closed = True
        if self._actor_started:
            self._queue.put(None)
            self.join(timeout=timeout)

    def run(self) -> None:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            while True:
                first = self._queue.get()
                if first is None:
                    break
                batch = [first]
                while len(batch) < self._max_batch:
                    try:
                        nxt = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if nxt is None:
                        self._flush_batch(conn, batch)
                        return
                    batch.append(nxt)
                self._flush_batch(conn, batch)
        finally:
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error as exc:
                import logging
                logging.getLogger("hunter").debug("DBWriterThread shutdown checkpoint failed: %s", exc)
            conn.close()

    def _flush_batch(self, conn: sqlite3.Connection, batch: list[_WriteTask]) -> None:
        with self._lock:
            for task in batch:
                try:
                    task.result = task.fn(conn)
                    conn.commit()
                except BaseException as exc:
                    try:
                        conn.rollback()
                    except sqlite3.Error as rb_exc:
                        import logging
                        logging.getLogger("hunter").debug("Rollback failed: %s", rb_exc)
                    task.error = exc
                finally:
                    task.done.set()


class HunterDB:
    """Thread-safe SQLite WAL repository with DBWriterThread actor, sqlite3.backup(), and short-lived readers."""

    def __init__(
        self,
        db_path: Path | str = DB_PATH,
        backups_dir: Path | str | None = None,
        exports_dir: Path | str | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.backups_dir = Path(backups_dir) if backups_dir is not None else (
            BACKUPS_DIR if self.db_path.resolve() == DB_PATH.resolve() else self.db_path.parent / "backups"
        )
        self.exports_dir = Path(exports_dir) if exports_dir is not None else (
            EXPORTS_DIR if self.db_path.resolve() == DB_PATH.resolve() else self.db_path.parent / "exports"
        )
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        self.conn.row_factory = sqlite3.Row
        try:
            self._configure_and_migrate()
        except Exception:
            self.conn.close()
            raise
        self._writer = DBWriterThread(self.db_path, self._lock)

    def execute_write(self, fn: Callable[[sqlite3.Connection], Any], timeout: float = 15.0) -> Any:
        """Execute a short write transaction strictly through the Single-Writer Actor."""
        return self._writer.submit(fn, timeout=timeout)

    def query_readonly(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> list[sqlite3.Row]:
        """Short-lived read query closing connection/cursor immediately to prevent WAL checkpoint starvation."""
        ro_conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        ro_conn.row_factory = sqlite3.Row
        try:
            cur = ro_conn.execute(sql, params)
            rows = cur.fetchall()
            cur.close()
            return rows
        finally:
            ro_conn.close()

    def _configure_and_migrate(self) -> None:
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute("PRAGMA synchronous=NORMAL;")
            self.conn.execute("PRAGMA busy_timeout=15000;")
            self.conn.execute("PRAGMA foreign_keys=ON;")

            cur_version = int(self.conn.execute("PRAGMA user_version;").fetchone()[0])
            has_tables = bool(
                self.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='jobs'"
                ).fetchone()
            )
            if cur_version < SCHEMA_VERSION:
                if has_tables and self.db_path.exists() and self.db_path.stat().st_size > 0:
                    integrity = self.conn.execute("PRAGMA integrity_check;").fetchone()[0]
                    if str(integrity).lower() != "ok":
                        raise RuntimeError(f"SQLite integrity check failed: {integrity}")
                    self._backup_via_sqlite_api(self.backups_dir / f"hunter.db.v{cur_version}.bak")
                self._apply_schema()
                self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")
                self.conn.commit()
            elif not has_tables:
                self._apply_schema()
                self.conn.commit()

    def _backup_via_sqlite_api(self, backup_path: Path) -> Path:
        """Consistent online backup using sqlite3.Connection.backup() (never shutil.copy2 on live WAL)."""
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        dest = sqlite3.connect(str(backup_path))
        try:
            self.conn.backup(dest)
        finally:
            dest.close()
        self._prune_backups(max_keep=3)
        return backup_path

    def _prune_backups(self, max_keep: int = 3) -> None:
        backups = sorted(self.backups_dir.glob("hunter.db*.bak"), key=lambda p: p.stat().st_mtime, reverse=True)
        for stale in backups[max_keep:]:
            try:
                stale.unlink(missing_ok=True)
            except OSError as exc:
                import logging
                logging.getLogger("hunter").debug("Failed removing stale backup %s: %s", stale, exc)

    def backup_db_rolling(self, max_keep: int = 3) -> Path:
        with self._lock:
            ts = int(time.time() * 1000)
            path = self._backup_via_sqlite_api(self.backups_dir / f"hunter.db.{ts}.bak")
            self._prune_backups(max_keep=max_keep)
            return path

    def _apply_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS jobs (
                url TEXT PRIMARY KEY,
                url_hash TEXT UNIQUE NOT NULL,
                domain TEXT NOT NULL,
                keyword TEXT NOT NULL,
                depth INTEGER DEFAULT 0,
                parent_url TEXT,
                source_type TEXT DEFAULT 'web',
                title TEXT DEFAULT '',
                published_at TEXT,
                date_confidence TEXT DEFAULT '',
                etag TEXT DEFAULT '',
                last_modified TEXT DEFAULT '',
                fetched_at TEXT,
                robots_decision TEXT DEFAULT '',
                meta_robots TEXT DEFAULT '',
                license_hint TEXT DEFAULT '',
                content_sha256 TEXT DEFAULT '',
                content TEXT,
                content_zlib BLOB,
                simhash TEXT DEFAULT '',
                rubric_json TEXT DEFAULT '{}',
                profile_name TEXT DEFAULT '',
                scorer_digest TEXT DEFAULT '',
                resolution_bucket TEXT DEFAULT 'ESCALATED_HUMAN',
                title_body_freshness_flag TEXT DEFAULT '',
                topic_half_life_profile TEXT DEFAULT 'general',
                ai_score REAL DEFAULT 0.0,
                ai_reason TEXT DEFAULT '',
                summary TEXT DEFAULT '',
                injection_flags_json TEXT DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'DISCOVERED',
                error_msg TEXT DEFAULT '',
                attempts INTEGER DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chunks (
                chunk_id TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                keyword TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                embed_text TEXT NOT NULL,
                body_text TEXT NOT NULL,
                section_path TEXT DEFAULT '',
                token_count INTEGER DEFAULT 0,
                embed_blob BLOB,
                embed_model TEXT DEFAULT '',
                embed_digest TEXT DEFAULT '',
                embed_dim INTEGER DEFAULT 0,
                chunker_ver TEXT DEFAULT '',
                tokenizer_ver TEXT DEFAULT '',
                updated_at TEXT NOT NULL,
                FOREIGN KEY (url) REFERENCES jobs(url) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS simhash_bands (
                band_idx INTEGER NOT NULL,
                band_val TEXT NOT NULL,
                keyword TEXT NOT NULL,
                url TEXT NOT NULL,
                PRIMARY KEY (band_idx, band_val, keyword, url)
            );

            CREATE TABLE IF NOT EXISTS labels (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                keyword TEXT NOT NULL,
                domain TEXT NOT NULL,
                label INTEGER NOT NULL,
                note TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS query_stats (
                profile_name TEXT NOT NULL,
                template_id TEXT NOT NULL,
                alpha REAL NOT NULL DEFAULT 2.0,
                beta REAL NOT NULL DEFAULT 2.0,
                last_updated TEXT NOT NULL,
                PRIMARY KEY (profile_name, template_id)
            );

            CREATE TABLE IF NOT EXISTS llm_cache (
                cache_key TEXT PRIMARY KEY,
                model TEXT NOT NULL,
                prompt_hash TEXT NOT NULL,
                response_text TEXT NOT NULL,
                done_reason TEXT NOT NULL,
                schema_ok INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS runs (
                run_id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                profile_name TEXT DEFAULT '',
                model TEXT DEFAULT '',
                num_ctx INTEGER DEFAULT 4096,
                provider TEXT DEFAULT '',
                keywords_json TEXT DEFAULT '[]',
                metrics_json TEXT DEFAULT '{}'
            );
            """
        )

        # Additive column migrations for older schemas (v1-v4 -> v5)
        existing_cols = {row["name"] for row in self.conn.execute("PRAGMA table_info(jobs)").fetchall()}
        migrations: list[tuple[str, str]] = [
            ("depth", "INTEGER DEFAULT 0"),
            ("parent_url", "TEXT"),
            ("source_type", "TEXT DEFAULT 'web'"),
            ("published_at", "TEXT"),
            ("date_confidence", "TEXT DEFAULT ''"),
            ("etag", "TEXT DEFAULT ''"),
            ("last_modified", "TEXT DEFAULT ''"),
            ("fetched_at", "TEXT"),
            ("robots_decision", "TEXT DEFAULT ''"),
            ("meta_robots", "TEXT DEFAULT ''"),
            ("license_hint", "TEXT DEFAULT ''"),
            ("content_sha256", "TEXT DEFAULT ''"),
            ("content_zlib", "BLOB"),
            ("simhash", "TEXT DEFAULT ''"),
            ("rubric_json", "TEXT DEFAULT '{}'"),
            ("profile_name", "TEXT DEFAULT ''"),
            ("scorer_digest", "TEXT DEFAULT ''"),
            ("resolution_bucket", "TEXT DEFAULT 'ESCALATED_HUMAN'"),
            ("title_body_freshness_flag", "TEXT DEFAULT ''"),
            ("topic_half_life_profile", "TEXT DEFAULT 'general'"),
            ("ai_score", "REAL DEFAULT 0.0"),
            ("ai_reason", "TEXT DEFAULT ''"),
            ("summary", "TEXT DEFAULT ''"),
            ("injection_flags_json", "TEXT DEFAULT '[]'"),
            ("error_msg", "TEXT DEFAULT ''"),
            ("attempts", "INTEGER DEFAULT 0"),
            ("updated_at", "TEXT DEFAULT ''"),
        ]
        for col, ddl in migrations:
            if col not in existing_cols:
                self.conn.execute(f"ALTER TABLE jobs ADD COLUMN {col} {ddl};")

        self.conn.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
            CREATE INDEX IF NOT EXISTS idx_jobs_keyword ON jobs(keyword);
            CREATE INDEX IF NOT EXISTS idx_jobs_domain ON jobs(domain);
            CREATE INDEX IF NOT EXISTS idx_jobs_updated ON jobs(updated_at);
            CREATE INDEX IF NOT EXISTS idx_chunks_url ON chunks(url);
            CREATE INDEX IF NOT EXISTS idx_chunks_keyword ON chunks(keyword);
            CREATE INDEX IF NOT EXISTS idx_labels_kw_dom ON labels(keyword, domain);
            """
        )

    def verify_index_parity(self) -> dict[str, Any]:
        """Verify simhash_bands and chunks have zero orphan rows and match current job index state."""
        with self._lock:
            orphan_bands = int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM simhash_bands b LEFT JOIN jobs j ON j.url = b.url WHERE j.url IS NULL"
                ).fetchone()[0]
            )
            orphan_chunks = int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM chunks c LEFT JOIN jobs j ON j.url = c.url WHERE j.url IS NULL"
                ).fetchone()[0]
            )
            stale_chunk_vers = int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM chunks WHERE chunker_ver != ? OR tokenizer_ver != ?",
                    (CHUNKER_VER, TOKENIZER_VER),
                ).fetchone()[0]
            )
            jobs_with_simhash = int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM jobs WHERE simhash != '' AND status IN ('EXTRACTED','APPROVED','SIMILAR_TEMPLATE')"
                ).fetchone()[0]
            )
            indexed_urls = int(
                self.conn.execute("SELECT COUNT(DISTINCT url) FROM simhash_bands").fetchone()[0]
            )
            ok = (orphan_bands == 0 and orphan_chunks == 0 and indexed_urls >= jobs_with_simhash)
            return {
                "ok": ok,
                "orphan_bands": orphan_bands,
                "orphan_chunks": orphan_chunks,
                "stale_chunk_versions": stale_chunk_vers,
                "jobs_with_simhash": jobs_with_simhash,
                "indexed_simhash_urls": indexed_urls,
            }

    def checkpoint_wal(self, mode: str = "TRUNCATE") -> tuple[int, int, int]:
        """Run PASSIVE checkpoint during active runtime or TRUNCATE when idle/shutdown."""
        safe_mode = "PASSIVE" if str(mode).upper() == "PASSIVE" else "TRUNCATE"
        with self._lock:
            row = self.conn.execute(f"PRAGMA wal_checkpoint({safe_mode});").fetchone()
            return (int(row[0]), int(row[1]), int(row[2])) if row else (0, 0, 0)

    def close(self) -> None:
        writer = getattr(self, "_writer", None)
        if writer is not None:
            writer.close()
        with self._lock:
            try:
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error as exc:
                import logging
                logging.getLogger("hunter").debug("Close checkpoint failed: %s", exc)
            self.conn.close()

    def upsert_discovered(
        self,
        url: str,
        keyword: str,
        title: str = "",
        source_type: str = "web",
        depth: int = 0,
        parent_url: str | None = None,
        status: str = "DISCOVERED",
    ) -> bool:
        canon = canonicalize_url(url)
        if not canon:
            return False
        now_iso = utc_now_iso()
        with self._lock:
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO jobs (
                    url, url_hash, domain, keyword, depth, parent_url,
                    source_type, title, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (canon, url_sha256(canon), extract_domain(canon), keyword, int(depth), parent_url, source_type, title, status, now_iso),
            )
            self.conn.commit()
            return cur.rowcount > 0

    def get_job(self, url: str) -> sqlite3.Row | None:
        canon = canonicalize_url(url)
        with self._lock:
            return self.conn.execute("SELECT * FROM jobs WHERE url = ?", (canon,)).fetchone()

    def save_document_atomic(
        self,
        url: str,
        *,
        status: str,
        title: str = "",
        content: str = "",
        source_type: str = "web",
        published_at: str | None = None,
        date_confidence: str = "",
        etag: str = "",
        last_modified: str = "",
        robots_decision: str = "",
        meta_robots: str = "",
        license_hint: str = "",
        content_sha: str = "",
        simhash: str = "",
        scorer_digest: str = "",
        resolution_bucket: str = "",
        title_body_freshness_flag: str = "",
        topic_half_life_profile: str = "",
        injection_flags: list[str] | None = None,
        error_msg: str = "",
        chunks: list[dict[str, Any]] | None = None,
    ) -> None:
        """Persist job row, simhash_bands, and optional chunks atomically in ONE transaction via DBWriterThread."""
        canon = canonicalize_url(url)
        txt_col, blob_col = compress_content(content)
        now_iso = utc_now_iso()
        flags_json = json.dumps(injection_flags or [], ensure_ascii=False)
        bucket = resolution_bucket if resolution_bucket in RESOLUTION_BUCKETS else _infer_resolution_bucket(status)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE jobs SET
                    status=?, title=?, content=?, content_zlib=?, source_type=?,
                    published_at=?, date_confidence=?, etag=?, last_modified=?,
                    fetched_at=?, robots_decision=?, meta_robots=?, license_hint=?,
                    content_sha256=?, simhash=?, scorer_digest=?, resolution_bucket=?,
                    title_body_freshness_flag=?, topic_half_life_profile=?,
                    injection_flags_json=?, error_msg=?, updated_at=?
                WHERE url=?
                """,
                (
                    status, title, txt_col, blob_col, source_type,
                    published_at, date_confidence, etag, last_modified,
                    now_iso, robots_decision, meta_robots, license_hint,
                    content_sha, simhash, scorer_digest, bucket,
                    title_body_freshness_flag, topic_half_life_profile,
                    flags_json, error_msg, now_iso, canon,
                ),
            )
            row = conn.execute("SELECT keyword FROM jobs WHERE url=?", (canon,)).fetchone()
            kw = str(row["keyword"]) if row else ""

            conn.execute("DELETE FROM simhash_bands WHERE url = ?", (canon,))
            if simhash and status in ("EXTRACTED", "APPROVED", "SIMILAR_TEMPLATE"):
                for band_idx, band_val in simhash_bands(simhash):
                    conn.execute(
                        "INSERT OR REPLACE INTO simhash_bands (band_idx, band_val, keyword, url) VALUES (?, ?, ?, ?)",
                        (band_idx, band_val, kw, canon),
                    )

            if chunks is not None:
                conn.execute("DELETE FROM chunks WHERE url = ?", (canon,))
                for idx, ch in enumerate(chunks):
                    cid = str(ch.get("chunk_id") or f"{url_sha256(canon)[:12]}_{idx}")
                    conn.execute(
                        """
                        INSERT INTO chunks (
                            chunk_id, url, keyword, chunk_index, embed_text, body_text,
                            section_path, token_count, embed_blob, embed_model,
                            embed_digest, embed_dim, chunker_ver, tokenizer_ver, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            cid, canon, kw, idx,
                            str(ch.get("embed_text", "")),
                            str(ch.get("body_text", "")),
                            str(ch.get("section_path", "")),
                            int(ch.get("token_count", 0)),
                            ch.get("embed_blob"),
                            str(ch.get("embed_model", "")),
                            str(ch.get("embed_digest", "")),
                            int(ch.get("embed_dim", 0)),
                            str(ch.get("chunker_ver", CHUNKER_VER)),
                            str(ch.get("tokenizer_ver", TOKENIZER_VER)),
                            now_iso,
                        ),
                    )

        self.execute_write(_tx)

    # Backwards-compatible alias
    def save_extraction(self, url: str, **kwargs: Any) -> None:
        kwargs.pop("keyword", None)
        self.save_document_atomic(url, **kwargs)

    def find_simhash_candidates(self, keyword: str, simhash_hex: str, exclude_url: str = "") -> list[sqlite3.Row]:
        canon_excl = canonicalize_url(exclude_url) if exclude_url else ""
        bands = simhash_bands(simhash_hex)
        if not bands:
            return []
        clauses = " OR ".join("(b.band_idx=? AND b.band_val=?)" for _ in bands)
        params: list[Any] = [keyword, canon_excl]
        for b_idx, b_val in bands:
            params.extend([b_idx, b_val])
        with self._lock:
            return self.conn.execute(
                f"""
                SELECT DISTINCT j.*
                FROM simhash_bands b
                JOIN jobs j ON j.url = b.url
                WHERE b.keyword = ?
                  AND j.url != ?
                  AND j.status IN ('EXTRACTED', 'APPROVED', 'SIMILAR_TEMPLATE')
                  AND ({clauses})
                """,
                params,
            ).fetchall()

    def mark_status(self, url: str, status: str, error_msg: str = "", increment_attempts: bool = False) -> None:
        canon = canonicalize_url(url)
        now_iso = utc_now_iso()
        with self._lock:
            if increment_attempts:
                self.conn.execute(
                    "UPDATE jobs SET status=?, error_msg=?, attempts=attempts+1, updated_at=? WHERE url=?",
                    (status, error_msg, now_iso, canon),
                )
            else:
                self.conn.execute(
                    "UPDATE jobs SET status=?, error_msg=?, updated_at=? WHERE url=?",
                    (status, error_msg, now_iso, canon),
                )
            self.conn.commit()

    def set_manual_status(self, url: str, status: str) -> bool:
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status: {status}")
        canon = canonicalize_url(url)
        with self._lock:
            cur = self.conn.execute(
                "UPDATE jobs SET status=?, updated_at=? WHERE url=?",
                (status, utc_now_iso(), canon),
            )
            self.conn.commit()
            return cur.rowcount > 0

    def save_scoring(
        self,
        url: str,
        *,
        status: str,
        rubric: dict[str, Any],
        profile_name: str,
        ai_score: float,
        ai_reason: str,
        summary: str = "",
    ) -> None:
        canon = canonicalize_url(url)
        with self._lock:
            self.conn.execute(
                """
                UPDATE jobs SET
                    status=?, rubric_json=?, profile_name=?, ai_score=?,
                    ai_reason=?, summary=?, updated_at=?
                WHERE url=?
                """,
                (
                    status,
                    json.dumps(rubric, ensure_ascii=False),
                    profile_name,
                    float(ai_score),
                    ai_reason,
                    summary,
                    utc_now_iso(),
                    canon,
                ),
            )
            self.conn.commit()

    def rescore_all_with_profile(self, profile_name: str, score_threshold: float) -> int:
        updated = 0
        now_iso = utc_now_iso()
        with self._lock:
            rows = self.conn.execute(
                "SELECT url, rubric_json, status FROM jobs WHERE rubric_json IS NOT NULL AND rubric_json != '{}'"
            ).fetchall()
            for row in rows:
                try:
                    rubric = json.loads(row["rubric_json"] or "{}")
                except json.JSONDecodeError:
                    continue
                if not rubric:
                    continue
                new_score = compute_weighted_score(rubric, profile_name)
                new_status = row["status"]
                if row["status"] in ("APPROVED", "REJECTED"):
                    new_status = "APPROVED" if new_score >= score_threshold else "REJECTED"
                self.conn.execute(
                    "UPDATE jobs SET profile_name=?, ai_score=?, status=?, updated_at=? WHERE url=?",
                    (profile_name, new_score, new_status, now_iso, row["url"]),
                )
                updated += 1
            self.conn.commit()
        return updated

    def recover_stale_jobs(self, max_age_seconds: int = STALE_LEASE_SECONDS) -> int:
        from datetime import datetime, timedelta, timezone

        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)).isoformat(timespec="seconds")
        now_iso = utc_now_iso()
        with self._lock:
            c1 = self.conn.execute(
                "UPDATE jobs SET status='DISCOVERED', updated_at=? WHERE status='EXTRACTING' AND updated_at < ?",
                (now_iso, cutoff),
            ).rowcount
            c2 = self.conn.execute(
                "UPDATE jobs SET status='EXTRACTED', updated_at=? WHERE status='SCORING' AND updated_at < ?",
                (now_iso, cutoff),
            ).rowcount
            self.conn.commit()
            return int(c1 + c2)

    def purge_url(self, url: str) -> int:
        canon = canonicalize_url(url)
        with self._lock:
            try:
                self.conn.execute("BEGIN IMMEDIATE;")
                self.conn.execute("DELETE FROM simhash_bands WHERE url = ?", (canon,))
                self.conn.execute("DELETE FROM chunks WHERE url = ?", (canon,))
                self.conn.execute("DELETE FROM labels WHERE url = ?", (canon,))
                cur = self.conn.execute("DELETE FROM jobs WHERE url = ?", (canon,))
                self.conn.execute("COMMIT;")
                return int(cur.rowcount)
            except Exception:
                self.conn.execute("ROLLBACK;")
                raise

    def purge_domain(self, domain: str) -> dict[str, Any]:
        """Cascade delete domain across jobs/chunks/simhash_bands/labels/llm_cache and report affected exports."""
        dom = (domain or "").strip().lower().rstrip(".")
        if dom.startswith("www."):
            dom = dom[4:]
        if not dom:
            return {"deleted_jobs": 0, "deleted_cache": 0, "affected_exports": []}

        with self._lock:
            urls = [
                row["url"]
                for row in self.conn.execute(
                    "SELECT url FROM jobs WHERE domain = ? OR domain LIKE ?",
                    (dom, f"%.{dom}"),
                ).fetchall()
            ]
            deleted_jobs = 0
            deleted_cache = 0
            try:
                self.conn.execute("BEGIN IMMEDIATE;")
                if urls:
                    ph = ",".join("?" for _ in urls)
                    self.conn.execute(f"DELETE FROM simhash_bands WHERE url IN ({ph})", urls)
                    self.conn.execute(f"DELETE FROM chunks WHERE url IN ({ph})", urls)
                    self.conn.execute(f"DELETE FROM labels WHERE url IN ({ph})", urls)
                    deleted_jobs = int(self.conn.execute(f"DELETE FROM jobs WHERE url IN ({ph})", urls).rowcount)
                deleted_cache = int(
                    self.conn.execute(
                        "DELETE FROM llm_cache WHERE response_text LIKE ? OR cache_key LIKE ?",
                        (f"%{dom}%", f"%{dom}%"),
                    ).rowcount
                )
                self.conn.execute("COMMIT;")
            except Exception:
                self.conn.execute("ROLLBACK;")
                raise

        affected_exports: list[str] = []
        if self.exports_dir.exists():
            for entry in self.exports_dir.iterdir():
                if not entry.is_file() or entry.suffix.lower() not in (".md", ".json", ".txt", ".csv"):
                    continue
                try:
                    if dom in entry.read_text(encoding="utf-8", errors="ignore").lower():
                        affected_exports.append(str(entry))
                except OSError:
                    continue
        return {
            "domain": dom,
            "deleted_jobs": deleted_jobs,
            "deleted_cache": deleted_cache,
            "affected_exports": affected_exports,
        }

    def apply_ttl_cleanup(self, ttl_days: int) -> int:
        if ttl_days <= 0:
            return 0
        from datetime import datetime, timedelta, timezone

        cutoff = (datetime.now(timezone.utc) - timedelta(days=ttl_days)).isoformat(timespec="seconds")
        with self._lock:
            cur = self.conn.execute(
                """
                UPDATE jobs SET content=NULL, content_zlib=NULL
                WHERE fetched_at IS NOT NULL AND fetched_at < ?
                  AND (content IS NOT NULL OR content_zlib IS NOT NULL)
                """,
                (cutoff,),
            )
            self.conn.commit()
            return int(cur.rowcount)

    def get_domain_line_counts(self, domain: str, limit_pages: int = 12) -> dict[str, int]:
        counts: dict[str, int] = {}
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT content, content_zlib FROM jobs
                WHERE domain = ? AND (content IS NOT NULL OR content_zlib IS NOT NULL)
                ORDER BY updated_at DESC LIMIT ?
                """,
                (domain, limit_pages),
            ).fetchall()
        for row in rows:
            seen_in_page = {ln.strip() for ln in read_content(row).splitlines() if len(ln.strip()) >= 12}
            for ln in seen_in_page:
                counts[ln] = counts.get(ln, 0) + 1
        return counts

    def fetch_pending_jobs(self, keywords: list[str] | None = None, include_failed: bool = False) -> list[sqlite3.Row]:
        statuses = ["DISCOVERED"] + (["FAILED"] if include_failed else [])
        ph = ",".join("?" for _ in statuses)
        params: list[Any] = list(statuses)
        query = f"SELECT * FROM jobs WHERE status IN ({ph})"
        if keywords:
            kw_ph = ",".join("?" for _ in keywords)
            query += f" AND keyword IN ({kw_ph})"
            params.extend(keywords)
        query += " ORDER BY depth ASC, updated_at ASC"
        with self._lock:
            return self.conn.execute(query, params).fetchall()

    def query_jobs(self, keyword: str = "", status: str = "", limit: int = 500) -> list[sqlite3.Row]:
        clauses: list[str] = []
        params: list[Any] = []
        if keyword:
            clauses.append("keyword LIKE ?")
            params.append(f"%{keyword}%")
        if status and status != "ALL":
            clauses.append("status = ?")
            params.append(status)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        with self._lock:
            return self.conn.execute(
                f"SELECT * FROM jobs {where} ORDER BY ai_score DESC, updated_at DESC LIMIT ?",
                params,
            ).fetchall()

    def get_approved_for_keyword(self, keyword: str, limit: int = 50) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(
                """
                SELECT * FROM jobs
                WHERE keyword = ? AND status IN ('APPROVED', 'SIMILAR_TEMPLATE')
                  AND (content IS NOT NULL OR content_zlib IS NOT NULL)
                ORDER BY ai_score DESC, COALESCE(published_at, '') DESC, updated_at DESC
                LIMIT ?
                """,
                (keyword, int(limit)),
            ).fetchall()

    def get_status_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self.conn.execute("SELECT status, COUNT(*) AS cnt FROM jobs GROUP BY status").fetchall()
            return {str(r["status"]): int(r["cnt"]) for r in rows}

    def start_run(self, profile_name: str, model: str, num_ctx: int, provider: str, keywords: list[str]) -> int:
        with self._lock:
            cur = self.conn.execute(
                """
                INSERT INTO runs (started_at, profile_name, model, num_ctx, provider, keywords_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (utc_now_iso(), profile_name, model, int(num_ctx), provider, json.dumps(keywords, ensure_ascii=False)),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def finish_run(self, run_id: int, metrics: dict[str, Any]) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE runs SET finished_at=?, metrics_json=? WHERE run_id=?",
                (utc_now_iso(), json.dumps(metrics, ensure_ascii=False), int(run_id)),
            )
            self.conn.commit()

    def export_to_csv(self, output_path: Path | str, keyword: str = "", status: str = "") -> Path:
        rows = self.query_jobs(keyword=keyword, status=status, limit=10000)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "url", "domain", "keyword", "depth", "source_type", "status",
                "ai_score", "profile_name", "title", "published_at", "date_confidence",
                "license_hint", "meta_robots", "ai_reason", "error_msg",
            ]
        )
        for r in rows:
            writer.writerow(
                [
                    sanitize_csv_cell(r["url"]),
                    sanitize_csv_cell(r["domain"]),
                    sanitize_csv_cell(r["keyword"]),
                    sanitize_csv_cell(r["depth"]),
                    sanitize_csv_cell(r["source_type"]),
                    sanitize_csv_cell(r["status"]),
                    sanitize_csv_cell(r["ai_score"]),
                    sanitize_csv_cell(r["profile_name"]),
                    sanitize_csv_cell(r["title"]),
                    sanitize_csv_cell(r["published_at"] or ""),
                    sanitize_csv_cell(r["date_confidence"] or ""),
                    sanitize_csv_cell(r["license_hint"] or ""),
                    sanitize_csv_cell(r["meta_robots"] or ""),
                    sanitize_csv_cell(r["ai_reason"] or ""),
                    sanitize_csv_cell(r["error_msg"] or ""),
                ]
            )
        return atomic_write_text(output_path, buf.getvalue(), encoding="utf-8-sig")
