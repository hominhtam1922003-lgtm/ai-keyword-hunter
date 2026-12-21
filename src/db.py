"""SQLite WAL database with sqlite3.backup(), verify_index_parity(), single-tx writes, zlib, llm_cache, and cascade purge."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import queue
import shutil
import sqlite3
import threading
import time
import uuid
import zlib
from pathlib import Path
from typing import Any, Callable

from src.config import (
    BACKUPS_DIR,
    CHUNKER_VER,
    DB_PATH,
    EXPORTS_DIR,
    ORIGINALS_DIR,
    RESOLUTION_BUCKETS,
    STALE_LEASE_SECONDS,
    TOKENIZER_VER,
    ZLIB_THRESHOLD_CHARS,
    compute_weighted_score,
)
from src.io_utils import atomic_write_text, utc_now_iso
from src.security import sanitize_csv_cell
from src.text_utils import (
    canonicalize_url,
    compute_simhash64,
    content_sha256,
    dual_layer_similarity,
    extract_domain,
    normalize_nfc,
    simhash_bands,
    simhash_hamming_distance,
    url_sha256,
)

SCHEMA_VERSION = 8

# Multi-format primary variant priority: DOCX > PDF text > Web HTML > PDF scan
FORMAT_PRIORITY: dict[str, int] = {
    "docx": 4,
    "pdf": 3,
    "web": 2,
    "html": 2,
    "md": 2,
    "txt": 2,
    "suspect_pdf_text": 1,
    "scanned_pdf": 1,
}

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
        originals_dir: Path | str | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        is_default = self.db_path.resolve() == DB_PATH.resolve()
        self.backups_dir = Path(backups_dir) if backups_dir is not None else (
            BACKUPS_DIR if is_default else self.db_path.parent / "backups"
        )
        self.exports_dir = Path(exports_dir) if exports_dir is not None else (
            EXPORTS_DIR if is_default else self.db_path.parent / "exports"
        )
        self.originals_dir = Path(originals_dir) if originals_dir is not None else (
            ORIGINALS_DIR if is_default else self.db_path.parent / "originals"
        )
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self.originals_dir.mkdir(parents=True, exist_ok=True)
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
                topic_group TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                doc_id TEXT DEFAULT '',
                local_file_path TEXT DEFAULT '',
                file_ext TEXT DEFAULT '',
                file_size INTEGER DEFAULT 0,
                file_sha256 TEXT DEFAULT '',
                page_count INTEGER DEFAULT 0,
                variant_group_id TEXT DEFAULT '',
                is_primary_variant INTEGER DEFAULT 1,
                has_omml_math INTEGER DEFAULT 0,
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

            CREATE TABLE IF NOT EXISTS drafts (
                draft_id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT 'Bản thảo mới',
                org_name TEXT DEFAULT '',
                logo_path TEXT DEFAULT '',
                watermark_text TEXT DEFAULT '',
                custom_remove_terms_json TEXT DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS draft_items (
                item_id TEXT PRIMARY KEY,
                draft_id TEXT NOT NULL,
                position INTEGER NOT NULL DEFAULT 0,
                source_doc_id TEXT DEFAULT '',
                source_page INTEGER DEFAULT 0,
                shared_context_id TEXT DEFAULT '',
                shared_context_text TEXT DEFAULT '',
                question_type TEXT DEFAULT 'ESSAY',
                question_text TEXT NOT NULL DEFAULT '',
                options_json TEXT DEFAULT '[]',
                image_paths_json TEXT DEFAULT '[]',
                answer_key TEXT DEFAULT '',
                solution_text TEXT DEFAULT '',
                ai_status TEXT DEFAULT 'CLEAN_0_AI',
                edited_text TEXT DEFAULT '',
                updated_at TEXT NOT NULL,
                FOREIGN KEY (draft_id) REFERENCES drafts(draft_id) ON DELETE CASCADE
            );
            """
        )

        # Additive column migrations for older schemas (v1-v7 -> v8)
        existing_cols = {row["name"] for row in self.conn.execute("PRAGMA table_info(jobs)").fetchall()}
        migrations: list[tuple[str, str]] = [
            ("topic_group", "TEXT DEFAULT ''"),
            ("subject", "TEXT DEFAULT ''"),
            ("doc_id", "TEXT DEFAULT ''"),
            ("local_file_path", "TEXT DEFAULT ''"),
            ("file_ext", "TEXT DEFAULT ''"),
            ("file_size", "INTEGER DEFAULT 0"),
            ("file_sha256", "TEXT DEFAULT ''"),
            ("page_count", "INTEGER DEFAULT 0"),
            ("variant_group_id", "TEXT DEFAULT ''"),
            ("is_primary_variant", "INTEGER DEFAULT 1"),
            ("has_omml_math", "INTEGER DEFAULT 0"),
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
            CREATE INDEX IF NOT EXISTS idx_jobs_topic_group ON jobs(topic_group);
            CREATE INDEX IF NOT EXISTS idx_jobs_subject ON jobs(subject);
            CREATE INDEX IF NOT EXISTS idx_jobs_doc_id ON jobs(doc_id);
            CREATE INDEX IF NOT EXISTS idx_jobs_file_sha256 ON jobs(file_sha256);
            CREATE INDEX IF NOT EXISTS idx_jobs_variant_group ON jobs(variant_group_id);
            CREATE INDEX IF NOT EXISTS idx_jobs_domain ON jobs(domain);
            CREATE INDEX IF NOT EXISTS idx_jobs_updated ON jobs(updated_at);
            CREATE INDEX IF NOT EXISTS idx_chunks_url ON chunks(url);
            CREATE INDEX IF NOT EXISTS idx_chunks_keyword ON chunks(keyword);
            CREATE INDEX IF NOT EXISTS idx_labels_kw_dom ON labels(keyword, domain);
            CREATE INDEX IF NOT EXISTS idx_draft_items_draft ON draft_items(draft_id, position);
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
        topic_group: str = "",
    ) -> bool:
        canon = canonicalize_url(url)
        if not canon:
            return False
        now_iso = utc_now_iso()
        tg = (topic_group or "").strip() or keyword
        with self._lock:
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO jobs (
                    url, url_hash, domain, keyword, topic_group, depth, parent_url,
                    source_type, title, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (canon, url_sha256(canon), extract_domain(canon), keyword, tg, int(depth), parent_url, source_type, title, status, now_iso),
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

    def find_by_file_sha256(self, file_sha256: str) -> sqlite3.Row | None:
        if not file_sha256:
            return None
        rows = self.query_readonly("SELECT * FROM jobs WHERE file_sha256 = ? LIMIT 1", (file_sha256,))
        return rows[0] if rows else None

    def _format_rank(self, source_type: str, file_ext: str) -> int:
        ext = (file_ext or "").lower().lstrip(".")
        if ext in FORMAT_PRIORITY:
            return FORMAT_PRIORITY[ext]
        return FORMAT_PRIORITY.get((source_type or "").lower(), 2)

    def save_vault_original(
        self,
        url: str,
        *,
        raw_bytes: bytes,
        file_ext: str,
        text_content: str,
        source_type: str = "web",
        title: str = "",
        keyword: str = "",
        topic_group: str = "",
        subject: str = "",
        page_count: int = 0,
        has_omml_math: bool = False,
        status: str = "EXTRACTED",
        published_at: str | None = None,
        date_confidence: str = "",
        etag: str = "",
        last_modified: str = "",
        robots_decision: str = "",
        meta_robots: str = "",
        license_hint: str = "",
    ) -> dict[str, Any]:
        """Persist physical file to ./data/originals/ with 2-layer Multi-Format Vault Dedupe.

        Layer 1: Exact file_sha256 -> skips duplicate binary write.
        Layer 2: Similar text across formats -> shares variant_group_id and elects primary
                 strictly by priority DOCX > PDF text > Web HTML > PDF scan.
        """
        canon = canonicalize_url(url) or url
        ext = (file_ext or "html").lower().lstrip(".")
        f_sha = hashlib.sha256(raw_bytes).hexdigest()

        # Layer 1: Exact binary dedupe
        existing_bin = self.find_by_file_sha256(f_sha)
        if existing_bin is not None and str(existing_bin["url"]) != canon:
            return {
                "duplicate_binary": True,
                "doc_id": str(existing_bin["doc_id"]),
                "existing_url": str(existing_bin["url"]),
                "local_file_path": str(existing_bin["local_file_path"]),
                "variant_group_id": str(existing_bin["variant_group_id"]),
            }

        existing_job = self.get_job(canon)
        doc_id = (str(existing_job["doc_id"]) if (existing_job and existing_job["doc_id"]) else f"doc_{uuid.uuid4().hex[:10]}")
        self.originals_dir.mkdir(parents=True, exist_ok=True)
        local_path = self.originals_dir / f"{doc_id}.{ext}"
        tmp_path = self.originals_dir / f".{doc_id}.{ext}.tmp"
        tmp_path.write_bytes(raw_bytes)
        tmp_path.replace(local_path)

        if ext == "html" and text_content:
            atomic_write_text(self.originals_dir / f"{doc_id}_text.md", text_content, encoding="utf-8")

        sh_hex = compute_simhash64(text_content) if text_content else ""
        c_sha = content_sha256(text_content) if text_content else ""

        # Layer 2: Multi-format content variant grouping (DOCX > PDF text > Web > PDF scan)
        variant_group_id = f"vg_{doc_id}"
        is_primary = 1
        demote_urls: list[str] = []
        my_rank = self._format_rank(source_type, ext)

        if text_content and len(text_content) >= 120:
            group_key = topic_group or keyword
            candidates = self.query_readonly(
                """
                SELECT url, doc_id, source_type, file_ext, variant_group_id, is_primary_variant,
                       simhash, content, content_zlib
                FROM jobs
                WHERE url != ? AND (topic_group = ? OR keyword = ?)
                  AND (content IS NOT NULL OR content_zlib IS NOT NULL)
                LIMIT 150
                """,
                (canon, group_key, keyword or group_key),
            )
            for cand in candidates:
                cand_sh = str(cand["simhash"] or "")
                if sh_hex and cand_sh and simhash_hamming_distance(sh_hex, cand_sh) > 12:
                    continue
                cand_txt = read_content(cand)
                if not cand_txt:
                    continue
                if dual_layer_similarity(text_content, cand_txt) >= 0.78:
                    vg = str(cand["variant_group_id"] or f"vg_{cand['doc_id'] or uuid.uuid4().hex[:8]}")
                    variant_group_id = vg
                    cand_rank = self._format_rank(str(cand["source_type"]), str(cand["file_ext"]))
                    if my_rank > cand_rank:
                        is_primary = 1
                        demote_urls.append(str(cand["url"]))
                    else:
                        is_primary = 0
                    break

        now_iso = utc_now_iso()
        txt_col, blob_col = compress_content(text_content)
        bucket = _infer_resolution_bucket(status)
        kw_val = keyword or topic_group or "manual"
        tg_val = topic_group or kw_val

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT OR IGNORE INTO jobs (
                    url, url_hash, domain, keyword, topic_group, subject, doc_id,
                    source_type, title, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (canon, url_sha256(canon), extract_domain(canon) or "local", kw_val, tg_val, subject, doc_id, source_type, title, status, now_iso),
            )
            conn.execute(
                """
                UPDATE jobs SET
                    status=?, title=?, content=?, content_zlib=?, source_type=?,
                    topic_group=?, subject=?, doc_id=?, local_file_path=?, file_ext=?,
                    file_size=?, file_sha256=?, page_count=?, variant_group_id=?,
                    is_primary_variant=?, has_omml_math=?, published_at=?, date_confidence=?,
                    etag=?, last_modified=?, fetched_at=?, robots_decision=?, meta_robots=?,
                    license_hint=?, content_sha256=?, simhash=?, resolution_bucket=?, updated_at=?
                WHERE url=?
                """,
                (
                    status, title, txt_col, blob_col, source_type,
                    tg_val, subject, doc_id, str(local_path), ext,
                    len(raw_bytes), f_sha, int(page_count), variant_group_id,
                    int(is_primary), int(bool(has_omml_math)), published_at, date_confidence,
                    etag, last_modified, now_iso, robots_decision, meta_robots,
                    license_hint, c_sha, sh_hex, bucket, now_iso, canon,
                ),
            )
            for dem_url in demote_urls:
                conn.execute(
                    "UPDATE jobs SET variant_group_id=?, is_primary_variant=0, updated_at=? WHERE url=?",
                    (variant_group_id, now_iso, dem_url),
                )
            conn.execute("DELETE FROM simhash_bands WHERE url = ?", (canon,))
            if sh_hex and status in ("EXTRACTED", "APPROVED", "SIMILAR_TEMPLATE"):
                for b_idx, b_val in simhash_bands(sh_hex):
                    conn.execute(
                        "INSERT OR REPLACE INTO simhash_bands (band_idx, band_val, keyword, url) VALUES (?, ?, ?, ?)",
                        (b_idx, b_val, kw_val, canon),
                    )

        self.execute_write(_tx)
        return {
            "duplicate_binary": False,
            "doc_id": doc_id,
            "local_file_path": str(local_path),
            "file_ext": ext,
            "file_size": len(raw_bytes),
            "file_sha256": f_sha,
            "variant_group_id": variant_group_id,
            "is_primary_variant": bool(is_primary),
        }

    def import_local_file(
        self,
        file_path: Path | str,
        *,
        topic_group: str = "Nhập thủ công",
        subject: str = "",
    ) -> dict[str, Any]:
        """Import a local .pdf / .docx / .txt / .md file into ./data/originals/ and SQLite vault."""
        src = Path(file_path)
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Không tìm thấy tệp: {src}")
        ext = src.suffix.lower().lstrip(".")
        if ext not in ("pdf", "docx", "txt", "md"):
            raise ValueError(f"Định dạng không hỗ trợ: .{ext} (chỉ hỗ trợ .pdf, .docx, .txt, .md)")

        raw_bytes = src.read_bytes()
        text_content = ""
        page_count = 0
        has_omml = False
        source_type = ext

        if ext == "pdf":
            import pymupdf

            doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
            try:
                page_count = len(doc)
                text_content = normalize_nfc("\n\n".join(doc[i].get_text() for i in range(min(page_count, 50)))).strip()
                source_type = "scanned_pdf" if len(text_content) < 80 and page_count > 0 else "pdf"
            finally:
                doc.close()
        elif ext == "docx":
            from src.docx_parser import parse_docx_bytes

            parsed = parse_docx_bytes(raw_bytes)
            has_omml = bool(parsed.get("has_omml_math", False))
            text_content = str(parsed.get("text") or "")
            page_count = int(parsed.get("page_count", 1))
            source_type = "docx"
        else:
            text_content = normalize_nfc(raw_bytes.decode("utf-8", errors="replace")).strip()
            page_count = 1
            source_type = ext

        pseudo_url = f"https://local.import/{hashlib.sha256(str(src.resolve()).encode('utf-8')).hexdigest()[:16]}/{src.name}"
        return self.save_vault_original(
            pseudo_url,
            raw_bytes=raw_bytes,
            file_ext=ext,
            text_content=text_content,
            source_type=source_type,
            title=src.stem,
            keyword=topic_group,
            topic_group=topic_group,
            subject=subject,
            page_count=page_count,
            has_omml_math=has_omml,
            status="EXTRACTED",
        )

    def delete_document_with_files(self, url_or_doc_id: str) -> dict[str, Any]:
        """Synchronously remove document from DB, ./data/originals/ file, _text.md, and _media/ folder."""
        rows = self.query_readonly(
            "SELECT url, doc_id, local_file_path FROM jobs WHERE url = ? OR doc_id = ? LIMIT 1",
            (canonicalize_url(url_or_doc_id) or url_or_doc_id, url_or_doc_id),
        )
        if not rows:
            return {"deleted": False, "removed_files": []}
        row = rows[0]
        url = str(row["url"])
        doc_id = str(row["doc_id"] or "")
        local_p = str(row["local_file_path"] or "")

        removed_files: list[str] = []
        if local_p:
            p = Path(local_p)
            if p.exists():
                p.unlink(missing_ok=True)
                removed_files.append(str(p))
        if doc_id:
            txt_md = self.originals_dir / f"{doc_id}_text.md"
            if txt_md.exists():
                txt_md.unlink(missing_ok=True)
                removed_files.append(str(txt_md))
            media_dir = self.originals_dir / f"{doc_id}_media"
            if media_dir.exists() and media_dir.is_dir():
                shutil.rmtree(media_dir, ignore_errors=True)
                removed_files.append(str(media_dir))
            for q_img in self.originals_dir.glob(f"{doc_id}_q*.png"):
                q_img.unlink(missing_ok=True)
                removed_files.append(str(q_img))

        self.purge_url(url)
        return {"deleted": True, "url": url, "doc_id": doc_id, "removed_files": removed_files}

    # ------------------------------------------------------------------ Vault & Drafts CRUD
    def list_vault_documents(
        self,
        *,
        topic_group: str = "",
        subject: str = "",
        file_ext: str = "",
        title_search: str = "",
        limit: int = 500,
    ) -> list[sqlite3.Row]:
        clauses: list[str] = ["(local_file_path != '' OR content IS NOT NULL OR content_zlib IS NOT NULL)"]
        params: list[Any] = []
        if topic_group and topic_group != "Tất cả":
            clauses.append("(topic_group = ? OR keyword = ?)")
            params.extend([topic_group, topic_group])
        if subject and subject != "Tất cả":
            clauses.append("subject = ?")
            params.append(subject)
        if file_ext and file_ext != "Tất cả":
            clauses.append("LOWER(file_ext) = ?")
            params.append(file_ext.lower().lstrip("."))
        if title_search:
            clauses.append("(title LIKE ? OR url LIKE ? OR keyword LIKE ?)")
            like = f"%{title_search}%"
            params.extend([like, like, like])
        where = "WHERE " + " AND ".join(clauses)
        params.append(int(limit))
        return self.query_readonly(
            f"SELECT * FROM jobs {where} ORDER BY is_primary_variant DESC, updated_at DESC LIMIT ?",
            params,
        )

    def create_draft(
        self,
        title: str = "Bộ đề mới",
        org_name: str = "",
        logo_path: str = "",
        watermark_text: str = "",
        custom_remove_terms: list[str] | None = None,
    ) -> str:
        draft_id = f"draft_{uuid.uuid4().hex[:10]}"
        now_iso = utc_now_iso()
        terms_json = json.dumps(custom_remove_terms or [], ensure_ascii=False)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO drafts (draft_id, title, org_name, logo_path, watermark_text, custom_remove_terms_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (draft_id, title, org_name, logo_path, watermark_text, terms_json, now_iso, now_iso),
            )

        self.execute_write(_tx)
        return draft_id

    def list_drafts(self) -> list[sqlite3.Row]:
        return self.query_readonly("SELECT * FROM drafts ORDER BY updated_at DESC")

    def get_draft(self, draft_id: str) -> sqlite3.Row | None:
        rows = self.query_readonly("SELECT * FROM drafts WHERE draft_id = ?", (draft_id,))
        return rows[0] if rows else None

    def update_draft_meta(
        self,
        draft_id: str,
        *,
        title: str,
        org_name: str = "",
        logo_path: str = "",
        watermark_text: str = "",
        custom_remove_terms: list[str] | None = None,
    ) -> None:
        terms_json = json.dumps(custom_remove_terms or [], ensure_ascii=False)
        now_iso = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                UPDATE drafts SET title=?, org_name=?, logo_path=?, watermark_text=?,
                    custom_remove_terms_json=?, updated_at=? WHERE draft_id=?
                """,
                (title, org_name, logo_path, watermark_text, terms_json, now_iso, draft_id),
            )

        self.execute_write(_tx)

    def add_draft_item(
        self,
        draft_id: str,
        *,
        question_text: str,
        options: list[str] | None = None,
        image_paths: list[str] | None = None,
        answer_key: str = "",
        solution_text: str = "",
        question_type: str = "ESSAY",
        source_doc_id: str = "",
        source_page: int = 0,
        shared_context_id: str = "",
        shared_context_text: str = "",
        ai_status: str = "CLEAN_0_AI",
        edited_text: str = "",
    ) -> str:
        item_id = f"itm_{uuid.uuid4().hex[:10]}"
        now_iso = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> None:
            row = conn.execute("SELECT COALESCE(MAX(position), -1) + 1 FROM draft_items WHERE draft_id=?", (draft_id,)).fetchone()
            pos = int(row[0]) if row else 0
            conn.execute(
                """
                INSERT INTO draft_items (
                    item_id, draft_id, position, source_doc_id, source_page,
                    shared_context_id, shared_context_text, question_type, question_text,
                    options_json, image_paths_json, answer_key, solution_text,
                    ai_status, edited_text, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item_id, draft_id, pos, source_doc_id, int(source_page),
                    shared_context_id, shared_context_text, question_type, question_text,
                    json.dumps(options or [], ensure_ascii=False),
                    json.dumps(image_paths or [], ensure_ascii=False),
                    answer_key, solution_text, ai_status, edited_text or question_text, now_iso,
                ),
            )
            conn.execute("UPDATE drafts SET updated_at=? WHERE draft_id=?", (now_iso, draft_id))

        self.execute_write(_tx)
        return item_id

    def list_draft_items(self, draft_id: str) -> list[sqlite3.Row]:
        return self.query_readonly(
            "SELECT * FROM draft_items WHERE draft_id = ? ORDER BY position ASC, item_id ASC",
            (draft_id,),
        )

    def update_draft_item(
        self,
        item_id: str,
        *,
        edited_text: str | None = None,
        answer_key: str | None = None,
        solution_text: str | None = None,
        ai_status: str | None = None,
    ) -> None:
        sets: list[str] = ["updated_at=?"]
        params: list[Any] = [utc_now_iso()]
        if edited_text is not None:
            sets.append("edited_text=?")
            params.append(edited_text)
        if answer_key is not None:
            sets.append("answer_key=?")
            params.append(answer_key)
        if solution_text is not None:
            sets.append("solution_text=?")
            params.append(solution_text)
        if ai_status is not None:
            sets.append("ai_status=?")
            params.append(ai_status)
        params.append(item_id)

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(f"UPDATE draft_items SET {', '.join(sets)} WHERE item_id=?", params)

        self.execute_write(_tx)

    def update_draft_items_batch(self, updates: list[dict[str, Any]]) -> int:
        """Update N draft items in ONE single SQLite transaction (<20ms for 3,000 items)."""
        if not updates:
            return 0
        now_iso = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> int:
            cnt = 0
            for u in updates:
                iid = str(u.get("item_id") or "")
                if not iid:
                    continue
                conn.execute(
                    """
                    UPDATE draft_items
                    SET edited_text=?, question_type=?, options_json=?, answer_key=?, solution_text=?, ai_status=?, updated_at=?
                    WHERE item_id=?
                    """,
                    (
                        str(u.get("edited_text") or ""),
                        str(u.get("question_type") or "ESSAY"),
                        str(u.get("options_json") or "[]"),
                        str(u.get("answer_key") or ""),
                        str(u.get("solution_text") or ""),
                        str(u.get("ai_status") or "CLEAN_0_AI"),
                        now_iso,
                        iid,
                    ),
                )
                cnt += 1
            return cnt

        return int(self.execute_write(_tx))

    def move_draft_item(self, draft_id: str, item_id: str, delta: int) -> None:
        items = list(self.list_draft_items(draft_id))
        ids = [str(r["item_id"]) for r in items]
        if item_id not in ids:
            return
        idx = ids.index(item_id)
        nxt = idx + delta
        if not (0 <= nxt < len(ids)):
            return
        ids[idx], ids[nxt] = ids[nxt], ids[idx]
        now_iso = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> None:
            for pos, iid in enumerate(ids):
                conn.execute("UPDATE draft_items SET position=?, updated_at=? WHERE item_id=?", (pos, now_iso, iid))

        self.execute_write(_tx)

    def delete_draft_item(self, item_id: str) -> None:
        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute("DELETE FROM draft_items WHERE item_id=?", (item_id,))

        self.execute_write(_tx)

    def delete_draft_items_batch(self, item_ids: list[str]) -> int:
        """Delete multiple draft items in ONE single SQLite transaction."""
        ids = [str(i) for i in item_ids if i]
        if not ids:
            return 0

        def _tx(conn: sqlite3.Connection) -> int:
            ph = ",".join("?" for _ in ids)
            cur = conn.execute(f"DELETE FROM draft_items WHERE item_id IN ({ph})", ids)
            return int(cur.rowcount)

        return int(self.execute_write(_tx))

    def clear_draft(self, draft_id: str) -> int:
        """Remove all items from a draft in ONE transaction."""
        def _tx(conn: sqlite3.Connection) -> int:
            cur = conn.execute("DELETE FROM draft_items WHERE draft_id=?", (draft_id,))
            return int(cur.rowcount)

        return int(self.execute_write(_tx))

    def add_draft_items_batch(
        self,
        draft_id: str,
        items: list[dict[str, Any]],
        *,
        dedupe_exact: bool = True,
    ) -> tuple[int, int]:
        """Insert N draft items in ONE single SQLite transaction, skipping exact duplicates.

        Returns (inserted_count, skipped_duplicates).
        """
        import re as _re

        if not items:
            return 0, 0
        now_iso = utc_now_iso()

        def _norm_key(t: str) -> str:
            return _re.sub(r"\s+", " ", normalize_nfc(t or "").strip().lower())

        def _tx(conn: sqlite3.Connection) -> tuple[int, int]:
            existing_keys: set[str] = set()
            if dedupe_exact:
                for r in conn.execute("SELECT question_text, edited_text FROM draft_items WHERE draft_id=?", (draft_id,)).fetchall():
                    existing_keys.add(_norm_key(str(r["edited_text"] or r["question_text"] or "")))
            row = conn.execute("SELECT COALESCE(MAX(position), -1) + 1 FROM draft_items WHERE draft_id=?", (draft_id,)).fetchone()
            pos = int(row[0]) if row else 0
            inserted = 0
            skipped = 0
            for it in items:
                q_txt = str(it.get("question_text") or "").strip()
                if not q_txt:
                    continue
                key = _norm_key(q_txt)
                if dedupe_exact and key in existing_keys:
                    skipped += 1
                    continue
                existing_keys.add(key)
                item_id = f"itm_{uuid.uuid4().hex[:10]}"
                conn.execute(
                    """
                    INSERT INTO draft_items (
                        item_id, draft_id, position, source_doc_id, source_page,
                        shared_context_id, shared_context_text, question_type, question_text,
                        options_json, image_paths_json, answer_key, solution_text,
                        ai_status, edited_text, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item_id, draft_id, pos,
                        str(it.get("source_doc_id") or ""),
                        int(it.get("source_page") or 0),
                        str(it.get("shared_context_id") or ""),
                        str(it.get("shared_context_text") or ""),
                        str(it.get("question_type") or "ESSAY"),
                        q_txt,
                        json.dumps(it.get("options") or [], ensure_ascii=False),
                        json.dumps(it.get("image_paths") or [], ensure_ascii=False),
                        str(it.get("answer_key") or ""),
                        str(it.get("solution_text") or ""),
                        str(it.get("ai_status") or "CLEAN_0_AI"),
                        str(it.get("edited_text") or q_txt),
                        now_iso,
                    ),
                )
                pos += 1
                inserted += 1
            conn.execute("UPDATE drafts SET updated_at=? WHERE draft_id=?", (now_iso, draft_id))
            return inserted, skipped

        return self.execute_write(_tx)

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

    def list_approved_topics(self) -> list[tuple[str, int]]:
        """Return [(topic_group_or_keyword, count)] for all groups having APPROVED/SIMILAR_TEMPLATE docs."""
        rows = self.query_readonly(
            """
            SELECT COALESCE(NULLIF(topic_group, ''), keyword) AS grp, COUNT(*) AS cnt
            FROM jobs
            WHERE status IN ('APPROVED', 'SIMILAR_TEMPLATE')
              AND (content IS NOT NULL OR content_zlib IS NOT NULL)
            GROUP BY grp
            ORDER BY cnt DESC, grp ASC
            """
        )
        return [(str(r["grp"]), int(r["cnt"])) for r in rows if r["grp"]]

    def get_approved_for_topic(self, topic_group: str = "", limit: int = 200) -> list[sqlite3.Row]:
        """Return approved rows across all topics (if empty) or scoped to one topic_group/keyword."""
        if not topic_group:
            return self.query_readonly(
                """
                SELECT * FROM jobs
                WHERE status IN ('APPROVED', 'SIMILAR_TEMPLATE')
                  AND (content IS NOT NULL OR content_zlib IS NOT NULL)
                ORDER BY ai_score DESC, COALESCE(published_at, '') DESC, updated_at DESC
                LIMIT ?
                """,
                (int(limit),),
            )
        return self.query_readonly(
            """
            SELECT * FROM jobs
            WHERE (topic_group = ? OR keyword = ?)
              AND status IN ('APPROVED', 'SIMILAR_TEMPLATE')
              AND (content IS NOT NULL OR content_zlib IS NOT NULL)
            ORDER BY ai_score DESC, COALESCE(published_at, '') DESC, updated_at DESC
            LIMIT ?
            """,
            (topic_group, topic_group, int(limit)),
        )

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
