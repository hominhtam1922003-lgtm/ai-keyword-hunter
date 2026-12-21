"""CustomTkinter Dark Mode desktop GUI for AI Keyword Hunter v19.0."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox
from typing import Any

import customtkinter as ctk

from src.ai_client import OllamaClient
from src.config import (
    APP_NAME,
    APP_VERSION,
    DATA_DIR,
    EXPORTS_DIR,
    IPC_DIR,
    LOG_FILE,
    NUM_CTX_OPTIONS,
    SCORING_PROFILES,
    load_settings,
    normalize_domain_list,
    save_settings,
    setup_logging,
)
from src.db import HunterDB, read_content
from src.hunter import HunterPipeline
from src.io_utils import atomic_write_json, cleanup_stale_files

EXPORT_TEMPLATE_LABELS = {
    "Markdown SEO": "markdown_seo",
    "Quiz JSON": "study_quiz_json",
    "Video Script": "short_video_script",
}


class HunterApp(ctk.CTk):
    """Main desktop window with configuration sidebar and 3-tab operational workspace."""

    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1280x820")
        self.minsize(1060, 680)

        self.logger = setup_logging(LOG_FILE)
        cleanup_stale_files(IPC_DIR, max_age_seconds=600)
        self.settings = load_settings()
        self.db = HunterDB()
        self.pipeline: HunterPipeline | None = None
        self.worker_thread: threading.Thread | None = None
        self._selected_url: str = ""
        self._closing = False

        self._build_layout()
        self._load_settings_into_ui()
        self._refresh_stats()
        self._refresh_review_list()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ Layout
    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=0, minsize=350)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_tabs()

    def _build_sidebar(self) -> None:
        sb = ctk.CTkScrollableFrame(self, width=350, corner_radius=0)
        sb.grid(row=0, column=0, sticky="nsew", padx=(0, 6), pady=0)
        sb.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            sb, text=f"{APP_NAME} v{APP_VERSION}", font=ctk.CTkFont(size=18, weight="bold")
        ).pack(anchor="w", padx=12, pady=(12, 4))

        ctk.CTkLabel(sb, text="Từ khóa / URL / RSS (mỗi dòng 1 mục):").pack(anchor="w", padx=12, pady=(8, 2))
        self.txt_inputs = ctk.CTkTextbox(sb, height=110)
        self.txt_inputs.pack(fill="x", padx=12, pady=(0, 8))

        ctk.CTkLabel(sb, text="Chế độ tìm kiếm:").pack(anchor="w", padx=12, pady=(4, 2))
        self.opt_mode = ctk.CTkOptionMenu(sb, values=["Web", "PDF", "Cả hai"])
        self.opt_mode.pack(fill="x", padx=12, pady=(0, 6))

        ctk.CTkLabel(sb, text="Scoring Profile:").pack(anchor="w", padx=12, pady=(4, 2))
        self.opt_profile = ctk.CTkOptionMenu(sb, values=list(SCORING_PROFILES.keys()))
        self.opt_profile.pack(fill="x", padx=12, pady=(0, 6))

        ctk.CTkLabel(sb, text="Search Provider:").pack(anchor="w", padx=12, pady=(4, 2))
        self.opt_provider = ctk.CTkOptionMenu(sb, values=["DDGS", "SearXNG"])
        self.opt_provider.pack(fill="x", padx=12, pady=(0, 6))

        ctk.CTkLabel(sb, text="URL SearXNG (nếu dùng SearXNG):").pack(anchor="w", padx=12, pady=(4, 2))
        self.ent_searxng = ctk.CTkEntry(sb, placeholder_text="https://searx.example.com")
        self.ent_searxng.pack(fill="x", padx=12, pady=(0, 6))

        ctk.CTkLabel(sb, text="Ollama Model:").pack(anchor="w", padx=12, pady=(4, 2))
        self.ent_model = ctk.CTkEntry(sb, placeholder_text="qwen2.5:7b")
        self.ent_model.pack(fill="x", padx=12, pady=(0, 6))

        ctk.CTkLabel(sb, text="Ngữ cảnh num_ctx:").pack(anchor="w", padx=12, pady=(4, 2))
        self.opt_ctx = ctk.CTkOptionMenu(sb, values=[str(x) for x in NUM_CTX_OPTIONS])
        self.opt_ctx.pack(fill="x", padx=12, pady=(0, 6))

        row_nums = ctk.CTkFrame(sb, fg_color="transparent")
        row_nums.pack(fill="x", padx=12, pady=(2, 6))
        row_nums.grid_columnconfigure((0, 1, 2), weight=1)

        ctk.CTkLabel(row_nums, text="Ngưỡng điểm").grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(row_nums, text="max_age_days").grid(row=0, column=1, sticky="w", padx=4)
        ctk.CTkLabel(row_nums, text="TTL (ngày)").grid(row=0, column=2, sticky="w")

        self.ent_threshold = ctk.CTkEntry(row_nums, width=90)
        self.ent_threshold.grid(row=1, column=0, sticky="ew", padx=(0, 4))
        self.ent_max_age = ctk.CTkEntry(row_nums, width=90)
        self.ent_max_age.grid(row=1, column=1, sticky="ew", padx=4)
        self.ent_ttl = ctk.CTkEntry(row_nums, width=90)
        self.ent_ttl.grid(row=1, column=2, sticky="ew", padx=(4, 0))

        self.chk_query_exp = ctk.CTkCheckBox(sb, text="Query Expansion (tối đa +2 biến thể)")
        self.chk_query_exp.pack(anchor="w", padx=12, pady=(6, 4))
        self.chk_robots = ctk.CTkCheckBox(sb, text="Tôn trọng robots.txt")
        self.chk_robots.pack(anchor="w", padx=12, pady=(2, 8))

        ctk.CTkButton(sb, text="Kiểm tra Ollama", command=self._on_check_ollama).pack(fill="x", padx=12, pady=3)
        ctk.CTkButton(sb, text="Benchmark nhanh model", command=self._on_benchmark_model).pack(fill="x", padx=12, pady=3)
        ctk.CTkButton(sb, text="Tính lại điểm Profile", command=self._on_rescore_profile).pack(fill="x", padx=12, pady=(3, 12))

    def _build_tabs(self) -> None:
        self.tabview = ctk.CTkTabview(self)
        self.tabview.grid(row=0, column=1, sticky="nsew", padx=(0, 10), pady=8)

        self.tab_monitor = self.tabview.add("Giám sát & Log")
        self.tab_review = self.tabview.add("Duyệt Dữ Liệu")
        self.tab_policy = self.tabview.add("Nguồn & Chính sách")

        self._build_monitor_tab()
        self._build_review_tab()
        self._build_policy_tab()

    def _build_monitor_tab(self) -> None:
        tab = self.tab_monitor
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(3, weight=1)

        ctrl = ctk.CTkFrame(tab)
        ctrl.grid(row=0, column=0, sticky="ew", padx=8, pady=(6, 4))
        ctk.CTkButton(ctrl, text="Bắt đầu quét", fg_color="#1f7a3e", command=self._on_start).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(ctrl, text="Tiếp tục/Thử lại", command=self._on_resume_retry).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(ctrl, text="Dừng an toàn", fg_color="#9e2a2b", command=self._on_stop).pack(side="left", padx=4, pady=6)

        exp = ctk.CTkFrame(tab)
        exp.grid(row=1, column=0, sticky="ew", padx=8, pady=4)
        self.opt_export_tpl = ctk.CTkOptionMenu(exp, values=list(EXPORT_TEMPLATE_LABELS.keys()), width=140)
        self.opt_export_tpl.pack(side="left", padx=4, pady=6)
        ctk.CTkButton(exp, text="Xuất từ Evidence / Tổng hợp", command=self._on_export_evidence).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(exp, text="Xuất CSV", width=90, command=self._on_export_csv).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(exp, text="Xuất báo cáo chẩn đoán", command=self._on_export_diagnostics).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(exp, text="Mở Exports", width=100, command=self._on_open_exports).pack(side="left", padx=4, pady=6)

        prog = ctk.CTkFrame(tab)
        prog.grid(row=2, column=0, sticky="ew", padx=8, pady=4)
        prog.grid_columnconfigure(0, weight=1)
        self.progress = ctk.CTkProgressBar(prog)
        self.progress.set(0.0)
        self.progress.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 4))
        self.lbl_stats = ctk.CTkLabel(prog, text="Sẵn sàng.", anchor="w", justify="left")
        self.lbl_stats.grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 6))

        self.txt_log = ctk.CTkTextbox(tab, font=ctk.CTkFont(family="Consolas", size=12))
        self.txt_log.grid(row=3, column=0, sticky="nsew", padx=8, pady=(4, 8))

    def _build_review_tab(self) -> None:
        tab = self.tab_review
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        flt = ctk.CTkFrame(tab)
        flt.grid(row=0, column=0, sticky="ew", padx=8, pady=6)
        self.ent_filter_kw = ctk.CTkEntry(flt, placeholder_text="Lọc từ khóa...", width=200)
        self.ent_filter_kw.pack(side="left", padx=4, pady=6)
        self.opt_filter_status = ctk.CTkOptionMenu(
            flt,
            values=[
                "ALL", "APPROVED", "REJECTED", "EXTRACTED", "SIMILAR_TEMPLATE",
                "DUPLICATE_CONTENT", "HUB_PAGE", "SHOP_SPAM", "ACCESS_WALL",
                "SCANNED_PDF", "LOW_QUALITY", "BLOCKED_SECURITY", "TOO_OLD", "FAILED",
            ],
            width=165,
        )
        self.opt_filter_status.pack(side="left", padx=4, pady=6)
        ctk.CTkButton(flt, text="Lọc", width=70, command=self._refresh_review_list).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(flt, text="Approve", width=80, fg_color="#1f7a3e", command=lambda: self._manual_override("APPROVED")).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(flt, text="Reject", width=80, fg_color="#9c6615", command=lambda: self._manual_override("REJECTED")).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(flt, text="Xóa Domain", width=100, fg_color="#9e2a2b", command=self._purge_selected_domain).pack(side="left", padx=4, pady=6)

        list_frame = ctk.CTkFrame(tab)
        list_frame.grid(row=1, column=0, sticky="nsew", padx=8, pady=4)
        list_frame.grid_columnconfigure(0, weight=1)
        list_frame.grid_rowconfigure(0, weight=1)
        self.lst_jobs = tk.Listbox(
            list_frame,
            bg="#1d1e22",
            fg="#e6e6e6",
            selectbackground="#2b5b84",
            font=("Consolas", 10),
        )
        self.lst_jobs.grid(row=0, column=0, sticky="nsew")
        self.lst_jobs.bind("<<ListboxSelect>>", self._on_select_job)
        self._review_rows: list[Any] = []

        self.txt_preview = ctk.CTkTextbox(tab, font=ctk.CTkFont(family="Consolas", size=11))
        self.txt_preview.grid(row=2, column=0, sticky="nsew", padx=8, pady=(4, 8))

    def _build_policy_tab(self) -> None:
        tab = self.tab_policy
        tab.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(tab, text="blocked_domains (mỗi dòng 1 domain):").pack(anchor="w", padx=12, pady=(12, 2))
        self.txt_blocked = ctk.CTkTextbox(tab, height=110)
        self.txt_blocked.pack(fill="x", padx=12, pady=(0, 8))

        ctk.CTkLabel(tab, text="allowed_domains (để trống = không giới hạn):").pack(anchor="w", padx=12, pady=(4, 2))
        self.txt_allowed = ctk.CTkTextbox(tab, height=90)
        self.txt_allowed.pack(fill="x", padx=12, pady=(0, 8))

        ctk.CTkLabel(tab, text="trusted_suffixes (ưu tiên khi chọn nguồn Reduce):").pack(anchor="w", padx=12, pady=(4, 2))
        self.txt_trusted = ctk.CTkTextbox(tab, height=90)
        self.txt_trusted.pack(fill="x", padx=12, pady=(0, 8))

        self.chk_strict_ssrf = ctk.CTkCheckBox(
            tab,
            text="Bật strict_ssrf_pinning (khuyến nghị BẬT; chỉ tắt khi dùng proxy nội bộ)",
            command=self._on_ssrf_toggle_warn,
        )
        self.chk_strict_ssrf.pack(anchor="w", padx=12, pady=(6, 4))

        self.lbl_ssrf_warn = ctk.CTkLabel(tab, text="", text_color="#ff9f1c", anchor="w")
        self.lbl_ssrf_warn.pack(anchor="w", padx=12, pady=(0, 8))

        ctk.CTkButton(tab, text="Lưu cấu hình & Chính sách", command=self._save_ui_settings).pack(anchor="w", padx=12, pady=8)

    # ---------------------------------------------------------------- Settings sync
    def _load_settings_into_ui(self) -> None:
        s = self.settings
        self.opt_mode.set(str(s.get("search_mode", "Cả hai")))
        self.opt_profile.set(str(s.get("profile", "Tổng quát")))
        self.opt_provider.set(str(s.get("provider", "DDGS")))
        self.ent_searxng.insert(0, str(s.get("searxng_url", "")))
        self.ent_model.insert(0, str(s.get("model", "qwen2.5:7b")))
        self.opt_ctx.set(str(s.get("num_ctx", 4096)))
        self.ent_threshold.insert(0, str(s.get("score_threshold", 65.0)))
        self.ent_max_age.insert(0, str(s.get("max_age_days", 0)))
        self.ent_ttl.insert(0, str(s.get("content_ttl_days", 30)))

        if s.get("query_expansion"):
            self.chk_query_exp.select()
        if s.get("respect_robots", True):
            self.chk_robots.select()
        if s.get("strict_ssrf_pinning", True):
            self.chk_strict_ssrf.select()
        self._on_ssrf_toggle_warn()

        self.txt_blocked.insert("1.0", "\n".join(s.get("blocked_domains", [])))
        self.txt_allowed.insert("1.0", "\n".join(s.get("allowed_domains", [])))
        self.txt_trusted.insert("1.0", "\n".join(s.get("trusted_suffixes", [])))

    def _collect_settings_from_ui(self) -> dict[str, Any]:
        s = dict(self.settings)
        s["search_mode"] = self.opt_mode.get()
        s["profile"] = self.opt_profile.get()
        s["provider"] = self.opt_provider.get()
        s["searxng_url"] = self.ent_searxng.get().strip()
        s["model"] = self.ent_model.get().strip() or "qwen2.5:7b"
        s["num_ctx"] = int(self.opt_ctx.get())
        s["score_threshold"] = float(self.ent_threshold.get() or 65.0)
        s["max_age_days"] = int(self.ent_max_age.get() or 0)
        s["content_ttl_days"] = int(self.ent_ttl.get() or 30)
        s["query_expansion"] = bool(self.chk_query_exp.get())
        s["respect_robots"] = bool(self.chk_robots.get())
        s["strict_ssrf_pinning"] = bool(self.chk_strict_ssrf.get())
        s["blocked_domains"] = normalize_domain_list(self.txt_blocked.get("1.0", "end"))
        s["allowed_domains"] = normalize_domain_list(self.txt_allowed.get("1.0", "end"))
        s["trusted_suffixes"] = normalize_domain_list(self.txt_trusted.get("1.0", "end"))
        return s

    def _save_ui_settings(self) -> None:
        try:
            self.settings = self._collect_settings_from_ui()
            save_settings(self.settings)
            self._append_log("Đã lưu settings.json thành công.")
        except Exception as exc:
            messagebox.showerror("Lỗi cấu hình", str(exc))

    def _on_ssrf_toggle_warn(self) -> None:
        if bool(self.chk_strict_ssrf.get()):
            self.lbl_ssrf_warn.configure(text="")
        else:
            self.lbl_ssrf_warn.configure(
                text="CẢNH BÁO: Đang tắt DNS-pinned SSRF guard — chỉ dùng khi bạn tự cấu hình proxy nội bộ tin cậy."
            )

    # ---------------------------------------------------------------- Logging & UI thread helpers
    def _append_log(self, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}\n"

        def _do() -> None:
            if not self._closing:
                self.txt_log.insert("end", line)
                self.txt_log.see("end")

        self.after(0, _do)

    def _refresh_stats(self) -> None:
        counts = self.db.get_status_counts()
        summary = " | ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "Chưa có dữ liệu"
        self.lbl_stats.configure(text=summary)

    def _parse_inputs(self) -> tuple[list[str], list[str], list[str]]:
        raw_lines = [ln.strip() for ln in self.txt_inputs.get("1.0", "end").splitlines() if ln.strip()]
        keywords: list[str] = []
        manual_urls: list[str] = []
        rss_feeds: list[str] = []
        for ln in raw_lines:
            low = ln.lower()
            if low.startswith(("http://", "https://")):
                if any(tok in low for tok in ("rss", "atom", ".xml", "/feed")):
                    rss_feeds.append(ln)
                else:
                    manual_urls.append(ln)
            else:
                keywords.append(ln)
        return keywords, manual_urls, rss_feeds

    # ---------------------------------------------------------------- Actions
    def _run_bg(self, target: Any) -> None:
        if self.worker_thread and self.worker_thread.is_alive():
            self._append_log("Đang có tác vụ nền chạy, vui lòng đợi hoặc bấm Dừng an toàn.")
            return
        self.worker_thread = threading.Thread(target=target, daemon=True)
        self.worker_thread.start()

    def _on_check_ollama(self) -> None:
        self._save_ui_settings()

        def _job() -> None:
            cli = OllamaClient(
                base_url=self.settings["ollama_base_url"],
                model=self.settings["model"],
                num_ctx=self.settings["num_ctx"],
            )
            res = cli.check_ollama()
            if res.get("ok"):
                self._append_log(
                    f"Ollama OK | Models: {', '.join(res.get('models', [])) or '(trống)'} | "
                    f"Đã có {self.settings['model']}: {res.get('has_selected_model')}"
                )
            else:
                self._append_log(f"Ollama lỗi: {res.get('error')}")

        self._run_bg(_job)

    def _on_benchmark_model(self) -> None:
        self._save_ui_settings()

        def _job() -> None:
            cli = OllamaClient(
                base_url=self.settings["ollama_base_url"],
                model=self.settings["model"],
                num_ctx=self.settings["num_ctx"],
                chars_per_token_ema=self.settings["chars_per_token_ema"],
            )
            self._append_log(f"Đang benchmark {cli.model} (num_ctx={cli.num_ctx})...")
            res = cli.benchmark_model()
            spill = "CẢNH BÁO TRÀN CPU!" if res.get("cpu_spill") else "OK GPU"
            self._append_log(
                f"Benchmark: ok={res.get('ok')} | tok/s={res.get('tok_per_sec')} | "
                f"json_valid={res.get('json_valid')} | {spill}"
            )
            if res.get("error"):
                self._append_log(f"Chi tiết lỗi: {res['error']}")

        self._run_bg(_job)

    def _on_rescore_profile(self) -> None:
        self._save_ui_settings()
        updated = self.db.rescore_all_with_profile(
            self.settings["profile"], self.settings["score_threshold"]
        )
        self._append_log(f"Đã tính lại điểm cho {updated} bản ghi theo profile '{self.settings['profile']}'.")
        self._refresh_stats()
        self._refresh_review_list()

    def _start_pipeline(self, resume_only: bool, include_failed: bool) -> None:
        self._save_ui_settings()
        keywords, manual_urls, rss_feeds = self._parse_inputs()
        if not resume_only and not (keywords or manual_urls or rss_feeds):
            messagebox.showwarning("Thiếu đầu vào", "Nhập ít nhất 1 từ khóa, URL hoặc RSS feed.")
            return

        def _progress(ratio: float, stats: dict[str, Any]) -> None:
            self.after(
                0,
                lambda: (
                    self.progress.set(ratio),
                    self.lbl_stats.configure(
                        text=(
                            f"Tiến độ {stats.get('processed',0)}/{stats.get('total',0)} | "
                            f"APPROVED={stats.get('approved',0)} | REJECTED={stats.get('rejected',0)} | "
                            f"WALL={stats.get('access_wall',0)} | HUB={stats.get('hub_page',0)}(+{stats.get('hub_harvest_count',0)}) | "
                            f"DUP={stats.get('duplicate',0)} | TMPL={stats.get('similar_template',0)}"
                        )
                    ),
                ),
            )

        def _job() -> None:
            self.pipeline = HunterPipeline(
                self.db,
                self.settings,
                log_fn=self._append_log,
                progress_fn=_progress,
            )
            try:
                tel = self.pipeline.run_session(
                    keywords=keywords,
                    manual_urls=manual_urls,
                    rss_feeds=rss_feeds,
                    resume_only=resume_only,
                    include_failed=include_failed,
                )
                self._append_log(
                    f"Hoàn tất phiên #{tel['run_id']} ({tel['duration_s']}s) | "
                    f"avg={tel['avg_tok_per_sec']} tok/s | CPU-spill={tel['cpu_spill_count']}"
                )
            except Exception as exc:
                self._append_log(f"Lỗi phiên chạy: {exc}")
            finally:
                self.pipeline = None
                self.after(0, lambda: (self._refresh_stats(), self._refresh_review_list()))

        self._run_bg(_job)

    def _on_start(self) -> None:
        self._start_pipeline(resume_only=False, include_failed=False)

    def _on_resume_retry(self) -> None:
        self._start_pipeline(resume_only=True, include_failed=True)

    def _on_stop(self) -> None:
        if self.pipeline is not None:
            self.pipeline.stop()
            self._append_log("Đã gửi tín hiệu dừng an toàn...")

    def _on_export_evidence(self) -> None:
        self._save_ui_settings()
        keywords, _u, _r = self._parse_inputs()
        kw = keywords[0] if keywords else self.ent_filter_kw.get().strip()
        if not kw:
            messagebox.showwarning("Thiếu từ khóa", "Nhập từ khóa cần tổng hợp ở ô Từ khóa.")
            return
        tpl_key = EXPORT_TEMPLATE_LABELS.get(self.opt_export_tpl.get(), "markdown_seo")

        def _job() -> None:
            rows = self.db.get_approved_for_keyword(kw)
            if not rows:
                self._append_log(f"Không có bài APPROVED/SIMILAR_TEMPLATE cho từ khóa '{kw}'.")
                return
            articles = []
            for r in rows:
                d = dict(r)
                d["content"] = read_content(r)
                articles.append(d)
            cli = OllamaClient(
                base_url=self.settings["ollama_base_url"],
                model=self.settings["model"],
                num_ctx=self.settings["num_ctx"],
                chars_per_token_ema=self.settings["chars_per_token_ema"],
            )
            try:
                self._append_log(f"Đang dựng evidence_cards cho '{kw}' ({len(articles)} bài ứng viên)...")
                evidence_data, sources_map, ev_path = cli.build_evidence_cards(
                    kw,
                    articles,
                    profile_name=self.settings["profile"],
                    settings=self.settings,
                    exports_dir=EXPORTS_DIR,
                )
                self._append_log(f"Đã lưu evidence: {ev_path.name}")
                out_path, audit = cli.export_from_evidence(
                    kw, evidence_data, sources_map, template_name=tpl_key, exports_dir=EXPORTS_DIR
                )
                self._append_log(f"Đã xuất ({tpl_key}): {out_path} | audit={json.dumps(audit, ensure_ascii=False)}")
            except Exception as exc:
                self._append_log(f"Lỗi xuất tổng hợp: {exc}")
            finally:
                cli.unload_model()

        self._run_bg(_job)

    def _on_export_csv(self) -> None:
        out_path = EXPORTS_DIR / f"hunter_export_{int(time.time())}.csv"
        self.db.export_to_csv(out_path)
        self._append_log(f"Đã xuất CSV: {out_path}")

    def _on_export_diagnostics(self) -> None:
        diag = {
            "app": f"{APP_NAME} v{APP_VERSION}",
            "platform": platform.platform(),
            "python": sys.version,
            "data_dir": str(DATA_DIR),
            "status_counts": self.db.get_status_counts(),
            "settings": self.settings,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        out_path = EXPORTS_DIR / f"diagnostics_{int(time.time())}.json"
        atomic_write_json(out_path, diag)
        self._append_log(f"Đã xuất chẩn đoán: {out_path}")

    def _on_open_exports(self) -> None:
        EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            if sys.platform == "win32":
                os.startfile(str(EXPORTS_DIR))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(EXPORTS_DIR)])
            else:
                subprocess.Popen(["xdg-open", str(EXPORTS_DIR)])
        except Exception as exc:
            self._append_log(f"Không mở được thư mục exports: {exc}")

    # ---------------------------------------------------------------- Review tab
    def _refresh_review_list(self) -> None:
        kw = self.ent_filter_kw.get().strip()
        st = self.opt_filter_status.get()
        rows = self.db.query_jobs(keyword=kw, status=st, limit=300)
        self._review_rows = rows
        self.lst_jobs.delete(0, "end")
        for r in rows:
            flags = json.loads(r["injection_flags_json"] or "[]")
            flag_tag = " [!INJ]" if flags else ""
            line = f"[{r['status']:<17}] {float(r['ai_score']):5.1f} | {r['domain']:<22} | {r['keyword'][:18]:<18} | {r['url']}{flag_tag}"
            self.lst_jobs.insert("end", line)

    def _on_select_job(self, _evt: Any = None) -> None:
        sel = self.lst_jobs.curselection()
        if not sel:
            return
        idx = sel[0]
        if idx >= len(self._review_rows):
            return
        row = self._review_rows[idx]
        self._selected_url = str(row["url"])
        flags = json.loads(row["injection_flags_json"] or "[]")
        header = (
            f"URL: {row['url']}\n"
            f"Status: {row['status']} | Score: {row['ai_score']} | Depth: {row['depth']} | Type: {row['source_type']}\n"
            f"Published: {row['published_at'] or 'n/a'} | meta_robots: {row['meta_robots'] or 'n/a'}\n"
            f"license_hint: {row['license_hint'] or 'none'} | injection_flags: {flags or 'none'}\n"
            f"Reason/Error: {row['ai_reason'] or row['error_msg'] or 'none'}\n"
            f"{'=' * 80}\n"
        )
        body = read_content(row)[:12000]
        self.txt_preview.delete("1.0", "end")
        self.txt_preview.insert("1.0", header + body)

    def _manual_override(self, status: str) -> None:
        if not self._selected_url:
            return
        self.db.set_manual_status(self._selected_url, status)
        self._append_log(f"Cập nhật thủ công {status}: {self._selected_url}")
        self._refresh_stats()
        self._refresh_review_list()

    def _purge_selected_domain(self) -> None:
        if not self._selected_url:
            return
        row = self.db.get_job(self._selected_url)
        if not row:
            return
        domain = str(row["domain"])
        if not messagebox.askyesno("Xác nhận xóa Domain", f"Xóa toàn bộ dữ liệu và simhash của domain '{domain}'?"):
            return
        res = self.db.purge_domain(domain)
        self._selected_url = ""
        affected = len(res.get("affected_exports", []))
        self._append_log(
            f"Đã xóa domain '{domain}' ({res['deleted_jobs']} jobs, {res['deleted_cache']} cache, {affected} export liên quan)."
        )
        self.txt_preview.delete("1.0", "end")
        self._refresh_stats()
        self._refresh_review_list()

    # ---------------------------------------------------------------- Shutdown
    def _on_close(self) -> None:
        self._closing = True
        if self.pipeline is not None:
            self.pipeline.stop()
        if self.worker_thread and self.worker_thread.is_alive():
            self.worker_thread.join(timeout=3.0)
        try:
            OllamaClient(
                base_url=self.settings.get("ollama_base_url", "http://localhost:11434"),
                model=self.settings.get("model", "qwen2.5:7b"),
            ).unload_model()
        except Exception:
            pass
        try:
            self.db.checkpoint_wal()
            self.db.close()
        except Exception:
            pass
        self.destroy()


def launch_gui() -> None:
    app = HunterApp()
    app.mainloop()
