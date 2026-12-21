"""Entry point for AI Keyword Hunter v19.0."""

from __future__ import annotations

import argparse
import json
import multiprocessing
import sys
import traceback
from pathlib import Path
from typing import Any


def _install_excepthook(gui_mode: bool) -> None:
    def _hook(exc_type: type[BaseException], exc_value: BaseException, exc_tb: Any) -> None:
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        try:
            from src.config import LOG_FILE, setup_logging

            setup_logging(LOG_FILE).critical("Unhandled exception:\n%s", tb_text)
        except Exception:
            pass
        if gui_mode:
            try:
                import tkinter as tk
                from tkinter import messagebox

                root = tk.Tk()
                root.withdraw()
                messagebox.showerror("AI Keyword Hunter — Lỗi nghiêm trọng", str(exc_value))
                root.destroy()
            except Exception:
                pass
        sys.__excepthook__(exc_type, exc_value, exc_tb)

    sys.excepthook = _hook


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AI Keyword Hunter v19.0")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-test suite")
    parser.add_argument("--self-test-out", type=str, default="", help="Write self-test JSON report to path")
    parser.add_argument("--replay-filter", action="store_true", help="Re-evaluate DB rows offline against current thresholds")
    parser.add_argument("--db-path", type=str, default="", help="Optional custom SQLite DB path for --replay-filter")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    is_cli = bool(args.self_test or args.replay_filter)
    _install_excepthook(gui_mode=not is_cli)

    if args.self_test:
        from src.self_test import format_self_test_summary, run_self_test

        ok, report = run_self_test(output_path=args.self_test_out or None)
        print(format_self_test_summary(report))
        return 0 if ok else 1

    if args.replay_filter:
        from src.config import DB_PATH, load_settings
        from src.db import HunterDB
        from src.hunter import replay_filter

        settings = load_settings()
        target_db = Path(args.db_path) if args.db_path else DB_PATH
        db = HunterDB(target_db)
        try:
            summary = replay_filter(
                db,
                cosine_threshold=float(settings["duplicate_cosine_threshold"]),
                containment_threshold=float(settings["containment_threshold"]),
                simhash_max_hamming=int(settings["simhash_max_hamming"]),
                entity_diff_jaccard_max=float(settings["entity_diff_jaccard_max"]),
            )
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        finally:
            db.close()
        return 0

    from src.app_gui import launch_gui

    launch_gui()
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
