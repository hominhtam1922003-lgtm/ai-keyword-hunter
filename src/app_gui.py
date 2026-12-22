"""AI Keyword Hunter Studio v59.0 — Zero-Lag, 100% Standalone (No Ollama Required) 4-Tab Desktop GUI."""

from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from collections import OrderedDict, deque
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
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
    ORIGINALS_DIR,
    load_settings,
    normalize_domain_list,
    normalize_score_threshold,
    save_settings,
    setup_logging,
)
from src.db import HunterDB, read_content
from src.debrander import debrand_pdf_pages, debrand_text
from src.docx_parser import parse_docx_bytes
from src.exam_compiler import EXAM_PRESETS, compile_structured_exam, detect_bank_subjects
from src.exam_splitter import crop_pdf_question_images, parse_page_range, split_exam_questions
from src.hunter import HunterPipeline
from src.io_utils import cleanup_stale_files, safe_windows_slug
from src.keyword_researcher import EXAM_SUBJECTS, infer_subject_from_text, research_keywords
from src.security import redact_secrets
from src.studio_editor import (
    EDIT_MODES,
    batch_clean_draft_items,
    edit_draft_item,
    find_duplicate_draft_items,
    sample_exam_from_bank,
)
from src.studio_exporters import export_studio_docx, export_studio_markdown_and_json, export_studio_pdf

_PDF_LRU_MAX = 5
_LOG_MAX_LINES = 300


def _open_with_os(path: Path | str) -> None:
    target = str(path)
    if sys.platform == "win32":
        os.startfile(target)  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", target])
    else:
        subprocess.Popen(["xdg-open", target])


class HunterApp(ctk.CTk):
    """Zero-lag 4-tab Studio UI using 250ms memory-snapshot UI tick and native ttk.Treeview."""

    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1360x860")
        self.minsize(1100, 700)

        self.logger = setup_logging(LOG_FILE)
        cleanup_stale_files(IPC_DIR, max_age_seconds=600)
        self.settings = load_settings()
        self.db = HunterDB()
        self.pipeline: HunterPipeline | None = None
        self.worker_thread: threading.Thread | None = None
        self._closing = False

        # Lock-free / minimal-lock memory state polled by ONE 250ms UI timer (zero self.after flood!)
        self._log_queue: deque[str] = deque(maxlen=_LOG_MAX_LINES)
        self._log_lines_displayed: int = 0
        self._live_lock = threading.Lock()
        self._live_ratio: float = 0.0
        self._live_status_text: str = "Sẵn sàng (chế độ độc lập — không cần Ollama)."
        self._live_dirty: bool = False
        self._kw_progress_text: str = "Từ khóa 0/0"

        # Workspace state
        self._active_topic_group: str = ""
        self._vault_rows_by_iid: dict[str, Any] = {}
        self._current_vault_row: Any = None
        self._pdf_lru: OrderedDict[tuple[str, int, int], Any] = OrderedDict()
        self._pdf_page_num: int = 1
        self._pdf_total_pages: int = 1
        self._pdf_render_seq: int = 0
        self._current_draft_id: str = ""
        self._draft_items_cache: list[Any] = []
        self._draft_item_by_iid: dict[str, Any] = {}
        self._last_exported_path: str = ""

        self._ensure_default_draft()
        self._style_treeview()
        self._build_tabs()
        self._load_settings_into_ui()
        self._refresh_vault_list()
        self._refresh_draft_ui()
        self.after(250, self._ui_tick)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _ensure_default_draft(self) -> None:
        drafts = self.db.list_drafts()
        if drafts:
            self._current_draft_id = str(drafts[0]["draft_id"])
        else:
            self._current_draft_id = self.db.create_draft(title="Bộ đề ôn tập mới")

    def _style_treeview(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            "Studio.Treeview",
            background="#1d1e22",
            foreground="#e6e6e6",
            fieldbackground="#1d1e22",
            rowheight=26,
            borderwidth=0,
            font=("Segoe UI", 10),
        )
        style.configure(
            "Studio.Treeview.Heading",
            background="#2b2d34",
            foreground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
        )
        style.map("Studio.Treeview", background=[("selected", "#2b5b84")])

    # ------------------------------------------------------------------ Layout
    def _build_tabs(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.tabview = ctk.CTkTabview(self)
        self.tabview.grid(row=0, column=0, sticky="nsew", padx=8, pady=6)

        self.tab1 = self.tabview.add("Tìm & Tải Kho")
        self.tab2 = self.tabview.add("Kho Tài Liệu Gốc")
        self.tab3 = self.tabview.add("Soạn & Xuất Tài Liệu")
        self.tab4 = self.tabview.add("Cài đặt & Chẩn đoán")

        self._build_tab1_discover()
        self._build_tab2_vault()
        self._build_tab3_studio()
        self._build_tab4_settings()

    # ------------------------------------------------------------------ TAB 1: Tìm & Tải Kho
    def _build_tab1_discover(self) -> None:
        t = self.tab1
        t.grid_columnconfigure(0, weight=0, minsize=395)
        t.grid_columnconfigure(1, weight=1)
        t.grid_rowconfigure(0, weight=1)

        left = ctk.CTkScrollableFrame(t, width=395)
        left.grid(row=0, column=0, sticky="nsew", padx=(4, 6), pady=4)

        ctk.CTkLabel(left, text="Chủ đề gốc / Từ khóa / URL / RSS (mỗi dòng 1 mục):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=8, pady=(8, 2))
        self.txt_inputs = ctk.CTkTextbox(left, height=130)
        self.txt_inputs.pack(fill="x", padx=8, pady=(0, 6))

        # Smart keyword research row (subject filter + tier + count)
        r_subj = ctk.CTkFrame(left, fg_color="transparent")
        r_subj.pack(fill="x", padx=8, pady=(0, 4))
        ctk.CTkLabel(r_subj, text="Môn:").pack(side="left", padx=(0, 4))
        self.opt_research_subject = ctk.CTkOptionMenu(r_subj, values=["Tất cả môn"] + list(EXAM_SUBJECTS), width=120)
        self.opt_research_subject.pack(side="left", padx=(0, 4))
        self.opt_tier = ctk.CTkOptionMenu(r_subj, values=["Nhanh (Core)", "Đầy đủ (SGK)"], width=115)
        self.opt_tier.set("Nhanh (Core)")
        self.opt_tier.pack(side="left", padx=(0, 4))
        self.opt_research_limit = ctk.CTkOptionMenu(r_subj, values=["25", "50", "100", "Tất cả"], width=74)
        self.opt_research_limit.set("25")
        self.opt_research_limit.pack(side="left")

        ctk.CTkButton(left, text="Tự sinh từ khóa thông minh (0ms)", fg_color="#2b5b84", command=self._on_research_keywords).pack(fill="x", padx=8, pady=(0, 6))

        self.chk_prefer_assets = ctk.CTkCheckBox(left, text="Ưu tiên tải PDF/DOCX gốc (Asset Resolver)")
        self.chk_prefer_assets.pack(anchor="w", padx=8, pady=2)
        self.chk_strict_topic_guard = ctk.CTkCheckBox(left, text="Lọc cứng đúng lớp / học kì / tiếng Việt")
        self.chk_strict_topic_guard.select()
        self.chk_strict_topic_guard.pack(anchor="w", padx=8, pady=2)

        r_mode = ctk.CTkFrame(left, fg_color="transparent")
        r_mode.pack(fill="x", padx=8, pady=(6, 4))
        ctk.CTkLabel(r_mode, text="Loại:").pack(side="left", padx=(0, 4))
        self.opt_mode = ctk.CTkOptionMenu(r_mode, values=["Cả hai", "PDF", "Web"], width=95)
        self.opt_mode.pack(side="left", padx=(0, 6))
        ctk.CTkLabel(r_mode, text="Nguồn:").pack(side="left", padx=(0, 4))
        self.opt_provider = ctk.CTkOptionMenu(r_mode, values=["DDGS", "SearXNG"], width=100)
        self.opt_provider.pack(side="left")

        ctk.CTkButton(left, text="Nhập file từ máy (.pdf / .docx / .txt / .md)", command=self._on_import_local_files).pack(fill="x", padx=8, pady=(8, 6))
        ctk.CTkLabel(
            left,
            text="Chạy 100% độc lập (không cần Ollama): chấm điểm\ntự động 0ms + tải 6 luồng nhẹ CPU/RAM, không đơ UI.",
            text_color="#9aa5b1",
            justify="left",
            font=ctk.CTkFont(size=11),
        ).pack(anchor="w", padx=8, pady=(4, 8))

        # Right panel: controls + progress + ring-buffer log
        right = ctk.CTkFrame(t)
        right.grid(row=0, column=1, sticky="nsew", padx=(0, 4), pady=4)
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(2, weight=1)

        bar = ctk.CTkFrame(right)
        bar.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ctk.CTkButton(bar, text="Bắt đầu tải", fg_color="#1f7a3e", command=self._on_start).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(bar, text="Tiếp tục / Thử lại", command=self._on_resume_retry).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(bar, text="Dừng an toàn", fg_color="#9e2a2b", command=self._on_stop).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(bar, text="Xuất CSV", width=84, command=self._on_export_csv).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(bar, text="Mở Kho gốc", width=95, command=lambda: _open_with_os(ORIGINALS_DIR)).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(bar, text="Mở Exports", width=95, command=lambda: _open_with_os(EXPORTS_DIR)).pack(side="left", padx=4, pady=6)

        prog = ctk.CTkFrame(right)
        prog.grid(row=1, column=0, sticky="ew", padx=6, pady=4)
        prog.grid_columnconfigure(0, weight=1)
        self.progress = ctk.CTkProgressBar(prog)
        self.progress.set(0.0)
        self.progress.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 4))
        self.lbl_stats = ctk.CTkLabel(prog, text=self._live_status_text, anchor="w", justify="left")
        self.lbl_stats.grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 6))

        self.txt_log = ctk.CTkTextbox(right, font=ctk.CTkFont(family="Consolas", size=12))
        self.txt_log.grid(row=2, column=0, sticky="nsew", padx=6, pady=(4, 6))

    # ------------------------------------------------------------------ TAB 2: Kho Tài Liệu Gốc (Fast Treeview + Split Viewer)
    def _build_tab2_vault(self) -> None:
        t = self.tab2
        t.grid_columnconfigure(0, weight=0, minsize=500)
        t.grid_columnconfigure(1, weight=1)
        t.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(t, width=500)
        left.grid(row=0, column=0, sticky="nsew", padx=(4, 6), pady=4)
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(2, weight=1)

        flt = ctk.CTkFrame(left)
        flt.grid(row=0, column=0, sticky="ew", padx=6, pady=(6, 4))
        self.opt_v_subject = ctk.CTkOptionMenu(flt, values=["Tất cả"] + list(EXAM_SUBJECTS), width=105)
        self.opt_v_subject.pack(side="left", padx=3, pady=4)
        self.opt_v_ext = ctk.CTkOptionMenu(flt, values=["Tất cả", "pdf", "docx", "html", "txt", "md"], width=82)
        self.opt_v_ext.pack(side="left", padx=3, pady=4)
        self.ent_v_search = ctk.CTkEntry(flt, placeholder_text="Tìm tiêu đề/chủ đề...")
        self.ent_v_search.pack(side="left", fill="x", expand=True, padx=3, pady=4)
        ctk.CTkButton(flt, text="Lọc", width=52, command=self._refresh_vault_list).pack(side="left", padx=3, pady=4)

        act = ctk.CTkFrame(left)
        act.grid(row=1, column=0, sticky="ew", padx=6, pady=2)
        ctk.CTkButton(act, text="Chọn tất cả", width=88, command=self._vault_select_all).pack(side="left", padx=3, pady=4)
        ctk.CTkButton(act, text="+ Đưa đã chọn vào Giỏ", fg_color="#1f7a3e", command=self._vault_add_checked_to_draft).pack(side="left", padx=3, pady=4)
        ctk.CTkButton(act, text="Xóa đã chọn", width=90, fg_color="#9e2a2b", command=self._vault_delete_selected).pack(side="left", padx=3, pady=4)

        tree_frame = ctk.CTkFrame(left)
        tree_frame.grid(row=2, column=0, sticky="nsew", padx=6, pady=(4, 6))
        tree_frame.grid_columnconfigure(0, weight=1)
        tree_frame.grid_rowconfigure(0, weight=1)

        cols = ("ext", "score", "subj", "title")
        self.tree_vault = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="extended", style="Studio.Treeview")
        self.tree_vault.heading("ext", text="Loại")
        self.tree_vault.heading("score", text="Điểm")
        self.tree_vault.heading("subj", text="Môn")
        self.tree_vault.heading("title", text="Tiêu đề / Nguồn")
        self.tree_vault.column("ext", width=58, anchor="center", stretch=False)
        self.tree_vault.column("score", width=52, anchor="center", stretch=False)
        self.tree_vault.column("subj", width=78, anchor="w", stretch=False)
        self.tree_vault.column("title", width=290, anchor="w", stretch=True)
        ysb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree_vault.yview)
        self.tree_vault.configure(yscrollcommand=ysb.set)
        self.tree_vault.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        self.tree_vault.bind("<<TreeviewSelect>>", self._on_tree_vault_select)

        # Right side: Lazy PDF Viewer (LRU=5) + Zoom + Split GDPT 2018
        right = ctk.CTkFrame(t)
        right.grid(row=0, column=1, sticky="nsew", padx=(0, 4), pady=4)
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(2, weight=1)

        vbar = ctk.CTkFrame(right)
        vbar.grid(row=0, column=0, sticky="ew", padx=6, pady=(6, 4))
        ctk.CTkButton(vbar, text="◀", width=36, command=lambda: self._pdf_step_page(-1)).pack(side="left", padx=2, pady=4)
        self.lbl_pdf_page = ctk.CTkLabel(vbar, text="Trang 0/0", width=85)
        self.lbl_pdf_page.pack(side="left", padx=2)
        ctk.CTkButton(vbar, text="▶", width=36, command=lambda: self._pdf_step_page(1)).pack(side="left", padx=2, pady=4)
        self.opt_pdf_zoom = ctk.CTkOptionMenu(vbar, values=["100%", "150%", "200%"], width=82, command=lambda _v: self._render_current_vault_doc())
        self.opt_pdf_zoom.pack(side="left", padx=4, pady=4)
        self.opt_view_mode = ctk.CTkOptionMenu(vbar, values=["Ảnh trang gốc", "Văn bản thô"], width=122, command=lambda _v: self._render_current_vault_doc())
        self.opt_view_mode.pack(side="left", padx=4, pady=4)
        ctk.CTkButton(vbar, text="Mở phần mềm gốc", width=128, command=self._vault_open_native).pack(side="left", padx=4, pady=4)

        sbar = ctk.CTkFrame(right)
        sbar.grid(row=1, column=0, sticky="ew", padx=6, pady=2)
        ctk.CTkLabel(sbar, text="Dải trang:").pack(side="left", padx=(6, 2))
        self.ent_page_range = ctk.CTkEntry(sbar, placeholder_text="VD: 1-4, 7", width=110)
        self.ent_page_range.pack(side="left", padx=4, pady=4)
        ctk.CTkButton(sbar, text="Tách thành từng Câu (GDPT 2018)", fg_color="#2b5b84", command=self._on_split_questions_dialog).pack(side="left", padx=4, pady=4)
        ctk.CTkButton(sbar, text="+ Đưa nguyên bài vào Giỏ", fg_color="#1f7a3e", command=self._vault_add_current_whole).pack(side="left", padx=4, pady=4)

        self.viewer_container = ctk.CTkScrollableFrame(right)
        self.viewer_container.grid(row=2, column=0, sticky="nsew", padx=6, pady=(4, 6))
        self.lbl_pdf_canvas = ctk.CTkLabel(self.viewer_container, text="Chọn 1 tài liệu ở bảng bên trái để xem trước (Ctrl/Shift chọn nhiều).", anchor="nw", justify="left")
        self.lbl_pdf_canvas.pack(fill="both", expand=True, padx=6, pady=6)
        self.txt_vault_raw = ctk.CTkTextbox(self.viewer_container, height=480, font=ctk.CTkFont(family="Consolas", size=11))

    # ------------------------------------------------------------------ TAB 3: Soạn & Xuất Tài Liệu
    def _build_tab3_studio(self) -> None:
        t = self.tab3
        t.grid_columnconfigure(0, weight=1)
        t.grid_columnconfigure(1, weight=1)
        t.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(t)
        top.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        ctk.CTkLabel(top, text="Dự án:").pack(side="left", padx=(6, 4))
        self.opt_draft = ctk.CTkOptionMenu(top, values=["Bộ đề ôn tập mới"], width=230, command=self._on_switch_draft)
        self.opt_draft.pack(side="left", padx=4, pady=6)
        ctk.CTkButton(top, text="+ Dự án mới", width=100, command=self._on_new_draft).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(top, text="Quét trùng câu (≥0.85)", width=155, fg_color="#9c6615", command=self._on_dedupe_draft).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(top, text="Xuất PDF (A4)", fg_color="#1f7a3e", width=110, command=self._on_export_studio_pdf).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(top, text="Xuất Word (.docx)", fg_color="#2b5b84", width=130, command=self._on_export_studio_docx).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(top, text="Xuất MD/JSON", width=105, command=self._on_export_studio_md_json).pack(side="left", padx=4, pady=6)
        ctk.CTkButton(top, text="Mở file vừa xuất", width=120, command=self._on_open_last_export).pack(side="left", padx=4, pady=6)

        left = ctk.CTkFrame(t)
        left.grid(row=1, column=0, sticky="nsew", padx=(6, 4), pady=(0, 6))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(2, weight=1)

        ibar = ctk.CTkFrame(left)
        ibar.grid(row=0, column=0, sticky="ew", padx=6, pady=(4, 2))
        ctk.CTkButton(ibar, text="▲", width=32, command=lambda: self._move_selected_draft_item(-1)).pack(side="left", padx=2, pady=4)
        ctk.CTkButton(ibar, text="▼", width=32, command=lambda: self._move_selected_draft_item(1)).pack(side="left", padx=2, pady=4)
        ctk.CTkButton(ibar, text="Xóa chọn", width=76, fg_color="#9e2a2b", command=self._delete_selected_draft_item).pack(side="left", padx=2, pady=4)
        ctk.CTkButton(ibar, text="Xóa sạch", width=74, fg_color="#6e1d1e", command=self._clear_current_draft).pack(side="left", padx=2, pady=4)
        ctk.CTkButton(ibar, text="Chuẩn hóa & Lọc rác cả Giỏ", width=185, fg_color="#2563eb", command=self._on_batch_clean_draft).pack(side="left", padx=3, pady=4)
        ctk.CTkButton(ibar, text="Tự tổng hợp Đề Chuẩn...", width=185, fg_color="#0f766e", command=self._on_open_exam_builder_dialog).pack(side="left", padx=3, pady=4)

        fbar = ctk.CTkFrame(left, fg_color="transparent")
        fbar.grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 2))
        self.lbl_draft_summary = ctk.CTkLabel(fbar, text="Giỏ: 0 câu", anchor="w", text_color="#9aa5b1")
        self.lbl_draft_summary.pack(side="left", fill="x", expand=True)
        self.opt_draft_filter = ctk.CTkOptionMenu(
            fbar,
            values=["Hiện: Tất cả", "Chỉ Có Đáp Án", "Chỉ Trắc Nghiệm", "Chỉ Tự Luận"],
            width=145,
            command=lambda _v: self._populate_draft_tree(),
        )
        self.opt_draft_filter.set("Hiện: Tất cả")
        self.opt_draft_filter.pack(side="right", padx=(4, 0))

        d_tree_f = ctk.CTkFrame(left)
        d_tree_f.grid(row=2, column=0, sticky="nsew", padx=6, pady=(2, 6))
        d_tree_f.grid_columnconfigure(0, weight=1)
        d_tree_f.grid_rowconfigure(0, weight=1)
        d_cols = ("stt", "qtype", "ans", "text")
        self.tree_draft = ttk.Treeview(d_tree_f, columns=d_cols, show="headings", selectmode="extended", style="Studio.Treeview")
        self.tree_draft.heading("stt", text="Câu")
        self.tree_draft.heading("qtype", text="Loại")
        self.tree_draft.heading("ans", text="ĐA")
        self.tree_draft.heading("text", text="Nội dung câu hỏi")
        self.tree_draft.column("stt", width=48, anchor="center", stretch=False)
        self.tree_draft.column("qtype", width=86, anchor="center", stretch=False)
        self.tree_draft.column("ans", width=46, anchor="center", stretch=False)
        self.tree_draft.column("text", width=360, anchor="w", stretch=True)
        d_ysb = ttk.Scrollbar(d_tree_f, orient="vertical", command=self.tree_draft.yview)
        self.tree_draft.configure(yscrollcommand=d_ysb.set)
        self.tree_draft.grid(row=0, column=0, sticky="nsew")
        d_ysb.grid(row=0, column=1, sticky="ns")
        self.tree_draft.bind("<<TreeviewSelect>>", self._on_select_draft_item)

        right = ctk.CTkScrollableFrame(t)
        right.grid(row=1, column=1, sticky="nsew", padx=(4, 6), pady=(0, 6))

        ctk.CTkLabel(right, text="Thương hiệu ấn phẩm:", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=8, pady=(6, 2))

        def _brand_row(lbl: str, placeholder: str) -> ctk.CTkEntry:
            rf = ctk.CTkFrame(right, fg_color="transparent")
            rf.pack(fill="x", padx=8, pady=2)
            ctk.CTkLabel(rf, text=lbl, width=96, anchor="w").pack(side="left", padx=(0, 4))
            ent = ctk.CTkEntry(rf, placeholder_text=placeholder)
            ent.pack(side="left", fill="x", expand=True)
            return ent

        self.ent_brand_title = _brand_row("Tiêu đề bộ đề:", "VD: BỘ ĐỀ ÔN THI THPT LỚP 12...")
        self.ent_brand_org = _brand_row("Thương hiệu:", "VD: Ôn Cùng Yubao...")
        self.ent_brand_wm = _brand_row("Watermark 45°:", "Chữ mờ chéo giữa trang (tùy chọn)...")
        r_logo = ctk.CTkFrame(right, fg_color="transparent")
        r_logo.pack(fill="x", padx=8, pady=2)
        ctk.CTkLabel(r_logo, text="Logo (.png):", width=96, anchor="w").pack(side="left", padx=(0, 4))
        self.ent_brand_logo = ctk.CTkEntry(r_logo, placeholder_text="Đường dẫn Logo (.png/.jpg)...")
        self.ent_brand_logo.pack(side="left", fill="x", expand=True, padx=(0, 4))
        ctk.CTkButton(r_logo, text="Chọn Logo", width=80, command=self._pick_logo).pack(side="left")
        self.ent_remove_terms = _brand_row("Xóa nguồn cũ:", "vietjack, vndoc, loigiaihay, tuyensinh247...")

        r_saveb = ctk.CTkFrame(right, fg_color="transparent")
        r_saveb.pack(fill="x", padx=8, pady=(4, 6))
        ctk.CTkButton(r_saveb, text="Lưu thương hiệu", width=120, command=self._save_draft_branding).pack(side="left", padx=(0, 4))
        ctk.CTkButton(r_saveb, text="Tẩy nguồn cả Giỏ", width=125, fg_color="#9a5b13", command=self._debrand_all_draft_items).pack(side="left", padx=(0, 4))
        ctk.CTkButton(r_saveb, text="Xem Diff", width=80, command=self._preview_debrand_diff).pack(side="left")

        ctk.CTkLabel(right, text="Nội dung câu đang chọn (sửa trực tiếp & lưu):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=8, pady=(6, 2))
        self.txt_item_edit = ctk.CTkTextbox(right, height=200, font=ctk.CTkFont(family="Consolas", size=11))
        self.txt_item_edit.pack(fill="x", padx=8, pady=2)
        r_ans = ctk.CTkFrame(right, fg_color="transparent")
        r_ans.pack(fill="x", padx=8, pady=4)
        ctk.CTkLabel(r_ans, text="Đáp án:").pack(side="left", padx=(0, 4))
        self.ent_item_ans = ctk.CTkEntry(r_ans, width=100)
        self.ent_item_ans.pack(side="left", padx=(0, 8))
        ctk.CTkButton(r_ans, text="Lưu sửa câu này", fg_color="#1f7a3e", command=self._save_selected_draft_item).pack(side="left")

        ctk.CTkLabel(right, text="Lời giải chi tiết / Diff kiểm tra:").pack(anchor="w", padx=8, pady=(4, 2))
        self.txt_item_sol = ctk.CTkTextbox(right, height=130, font=ctk.CTkFont(family="Consolas", size=11))
        self.txt_item_sol.pack(fill="x", padx=8, pady=(2, 8))

    # ------------------------------------------------------------------ TAB 4: Cài đặt & Chẩn đoán
    def _build_tab4_settings(self) -> None:
        t = ctk.CTkScrollableFrame(self.tab4)
        t.pack(fill="both", expand=True, padx=6, pady=6)

        ctk.CTkLabel(t, text="Chấm điểm cục bộ (0ms, không cần Ollama) & Bộ lọc mạng:", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(8, 4))
        r1 = ctk.CTkFrame(t, fg_color="transparent")
        r1.pack(fill="x", padx=10, pady=2)
        ctk.CTkLabel(r1, text="Ngưỡng duyệt (1-10):").pack(side="left", padx=(0, 4))
        self.ent_threshold = ctk.CTkEntry(r1, width=64)
        self.ent_threshold.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(r1, text="max_age_days:").pack(side="left", padx=(4, 4))
        self.ent_max_age = ctk.CTkEntry(r1, width=64)
        self.ent_max_age.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(r1, text="TTL (ngày):").pack(side="left", padx=(4, 4))
        self.ent_ttl = ctk.CTkEntry(r1, width=64)
        self.ent_ttl.pack(side="left", padx=(0, 8))
        self.ent_searxng = ctk.CTkEntry(r1, placeholder_text="URL SearXNG (nếu dùng SearXNG)", width=250)
        self.ent_searxng.pack(side="left", padx=(0, 6))
        ctk.CTkButton(r1, text="Export chẩn đoán ẩn danh", width=180, command=self._on_export_diagnostics).pack(side="left")

        self.chk_robots = ctk.CTkCheckBox(t, text="Tôn trọng robots.txt (Tắt mặc định để tải được file PDF công khai trên toanmath/vndoc)")
        self.chk_robots.pack(anchor="w", padx=10, pady=(8, 2))
        self.chk_strict_ssrf = ctk.CTkCheckBox(
            t,
            text="Bật Strict IP Pinning (Tắt = Standard Safe Mode khuyên dùng cho VPN/Proxy/NAT64)",
            command=self._on_ssrf_toggle_warn,
        )
        self.chk_strict_ssrf.pack(anchor="w", padx=10, pady=(2, 2))
        self.lbl_ssrf_warn = ctk.CTkLabel(t, text="", text_color="#ff9f1c", anchor="w")
        self.lbl_ssrf_warn.pack(anchor="w", padx=10, pady=(0, 6))

        ctk.CTkLabel(t, text="blocked_domains (mỗi dòng 1 domain — đã chặn sẵn trang paywall/Cloudflare rác):").pack(anchor="w", padx=10, pady=(4, 2))
        self.txt_blocked = ctk.CTkTextbox(t, height=90)
        self.txt_blocked.pack(fill="x", padx=10, pady=(0, 6))

        ctk.CTkLabel(t, text="allowed_domains (trống = không giới hạn):").pack(anchor="w", padx=10, pady=(2, 2))
        self.txt_allowed = ctk.CTkTextbox(t, height=65)
        self.txt_allowed.pack(fill="x", padx=10, pady=(0, 6))

        ctk.CTkLabel(t, text="trusted_suffixes (cộng điểm uy tín khi chấm cục bộ):").pack(anchor="w", padx=10, pady=(2, 2))
        self.txt_trusted = ctk.CTkTextbox(t, height=65)
        self.txt_trusted.pack(fill="x", padx=10, pady=(0, 8))

        # Optional Ollama section (OFF by default)
        ctk.CTkLabel(t, text="Ollama (Tùy chọn nâng cao — bỏ qua hoàn toàn nếu máy không cài Ollama):", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(6, 2))
        r_ol = ctk.CTkFrame(t, fg_color="transparent")
        r_ol.pack(fill="x", padx=10, pady=2)
        self.chk_use_ollama = ctk.CTkCheckBox(r_ol, text="Dùng Ollama chấm điểm AI")
        self.chk_use_ollama.pack(side="left", padx=(0, 8))
        self.ent_model = ctk.CTkEntry(r_ol, placeholder_text="qwen2.5:7b", width=150)
        self.ent_model.pack(side="left", padx=(0, 6))
        self.opt_ctx = ctk.CTkOptionMenu(r_ol, values=[str(x) for x in NUM_CTX_OPTIONS], width=85)
        self.opt_ctx.pack(side="left", padx=(0, 6))
        ctk.CTkButton(r_ol, text="Kiểm tra Ollama", width=120, command=self._on_check_ollama).pack(side="left", padx=4)

        ctk.CTkButton(t, text="Lưu cấu hình & Chính sách", fg_color="#1f7a3e", command=self._save_ui_settings).pack(anchor="w", padx=10, pady=(10, 10))

    # ------------------------------------------------------------------ Settings Sync
    def _load_settings_into_ui(self) -> None:
        s = self.settings
        self.opt_mode.set(str(s.get("search_mode", "Cả hai")))
        self.opt_provider.set(str(s.get("provider", "DDGS")))
        self.ent_searxng.insert(0, str(s.get("searxng_url", "")))
        self.ent_model.insert(0, str(s.get("model", "qwen2.5:7b")))
        self.opt_ctx.set(str(s.get("num_ctx", 4096)))
        self.ent_threshold.insert(0, str(s.get("score_threshold", 6.5)))
        self.ent_max_age.insert(0, str(s.get("max_age_days", 0)))
        self.ent_ttl.insert(0, str(s.get("content_ttl_days", 30)))

        if s.get("prefer_assets", True):
            self.chk_prefer_assets.select()
        if s.get("respect_robots", False):
            self.chk_robots.select()
        if s.get("strict_ssrf_pinning", False):
            self.chk_strict_ssrf.select()
        if s.get("use_ollama_scoring", False):
            self.chk_use_ollama.select()
        self._on_ssrf_toggle_warn()

        self.txt_blocked.insert("1.0", "\n".join(s.get("blocked_domains", [])))
        self.txt_allowed.insert("1.0", "\n".join(s.get("allowed_domains", [])))
        self.txt_trusted.insert("1.0", "\n".join(s.get("trusted_suffixes", [])))

    def _collect_settings_from_ui(self) -> dict[str, Any]:
        s = dict(self.settings)
        s["search_mode"] = self.opt_mode.get()
        s["provider"] = self.opt_provider.get()
        s["searxng_url"] = self.ent_searxng.get().strip()
        s["model"] = self.ent_model.get().strip() or "qwen2.5:7b"
        s["num_ctx"] = int(self.opt_ctx.get())
        s["score_threshold"] = normalize_score_threshold(self.ent_threshold.get() or 6.5)
        s["max_age_days"] = int(self.ent_max_age.get() or 0)
        s["content_ttl_days"] = int(self.ent_ttl.get() or 30)
        s["prefer_assets"] = bool(self.chk_prefer_assets.get())
        s["respect_robots"] = bool(self.chk_robots.get())
        s["strict_ssrf_pinning"] = bool(self.chk_strict_ssrf.get())
        s["use_ollama_scoring"] = bool(self.chk_use_ollama.get())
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
            self.lbl_ssrf_warn.configure(text="Strict IP Pinning ON (tắt nếu VPN/AdGuard DNS trả fake-IP 198.18.x.x).")
        else:
            self.lbl_ssrf_warn.configure(text="Standard Safe Mode: chặn localhost/private/metadata/cổng lạ/gzip-bomb; DNS & TLS xử lý mượt.")

    # ------------------------------------------------------------------ Single 250ms UI Tick (Zero Freeze)
    def _append_log(self, msg: str) -> None:
        self._log_queue.append(f"[{time.strftime('%H:%M:%S')}] {msg}\n")

    def _set_live_status(self, ratio: float | None, text: str) -> None:
        with self._live_lock:
            if ratio is not None:
                self._live_ratio = max(0.0, min(1.0, float(ratio)))
            self._live_status_text = text
            self._live_dirty = True

    def _ui_tick(self) -> None:
        if self._closing:
            return
        if self._log_queue:
            chunk = []
            while self._log_queue and len(chunk) < 25:
                chunk.append(self._log_queue.popleft())
            self.txt_log.insert("end", "".join(chunk))
            self._log_lines_displayed += len(chunk)
            if self._log_lines_displayed > _LOG_MAX_LINES:
                excess = self._log_lines_displayed - _LOG_MAX_LINES
                self.txt_log.delete("1.0", f"{excess + 1}.0")
                self._log_lines_displayed = _LOG_MAX_LINES
            self.txt_log.see("end")

        with self._live_lock:
            dirty = self._live_dirty
            ratio = self._live_ratio
            txt = self._live_status_text
            self._live_dirty = False
        if dirty:
            self.progress.set(ratio)
            self.lbl_stats.configure(text=txt)

        self.after(250, self._ui_tick)

    def _run_bg(self, target: Any) -> None:
        if self.worker_thread and self.worker_thread.is_alive():
            self._append_log("Đang có tác vụ nền chạy, vui lòng đợi hoặc bấm Dừng an toàn.")
            return
        self.worker_thread = threading.Thread(target=target, daemon=True)
        self.worker_thread.start()

    # ------------------------------------------------------------------ TAB 1 Actions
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

    def _on_research_keywords(self) -> None:
        self._save_ui_settings()
        raw_lines = [ln.strip() for ln in self.txt_inputs.get("1.0", "end").splitlines() if ln.strip() and not ln.strip().lower().startswith(("http://", "https://"))]
        if not raw_lines:
            messagebox.showwarning("Thiếu chủ đề gốc", "Nhập 1 chủ đề gốc (VD: 'ôn thi học kì 1 lớp 10' hoặc 'ôn thi tốt nghiệp THPT lớp 12').")
            return
        root_topic = raw_lines[0]
        subj_pick = self.opt_research_subject.get()
        selected_subjects = None if subj_pick == "Tất cả môn" else [subj_pick]
        tier = "core" if self.opt_tier.get() == "Nhanh (Core)" else "all"
        lim_s = self.opt_research_limit.get()
        max_count = None if lim_s == "Tất cả" else int(lim_s)

        kws, meta = research_keywords(
            root_topic,
            tier=tier,
            selected_subjects=selected_subjects,
            max_count=max_count,
            use_ollama=False,
        )
        self._active_topic_group = root_topic
        grp_s = ", ".join(f"{k}:{v}" for k, v in list((meta.get("groups") or {}).items())[:12])
        self._append_log(f"[Từ khóa thông minh] '{root_topic}' -> {len(kws)} từ khóa sạch ({grp_s})")
        self.txt_inputs.delete("1.0", "end")
        self.txt_inputs.insert("1.0", "\n".join(kws))
        self._kw_progress_text = f"Từ khóa 0/{len(kws)}"
        self._set_live_status(0.0, f"{self._kw_progress_text} | Sẵn sàng bấm Bắt đầu tải.")

    def _on_import_local_files(self) -> None:
        paths = filedialog.askopenfilenames(
            title="Chọn tài liệu gốc (.pdf, .docx, .txt, .md)",
            filetypes=[("Tài liệu hỗ trợ", "*.pdf *.docx *.txt *.md"), ("Tất cả", "*.*")],
        )
        if not paths:
            return
        topic_group = self._active_topic_group or "Nhập thủ công"
        imp_ok = dups = 0
        for p in paths:
            try:
                res = self.db.import_local_file(p, topic_group=topic_group, subject=infer_subject_from_text(Path(p).stem))
                if res.get("duplicate_binary"):
                    dups += 1
                else:
                    imp_ok += 1
            except Exception as exc:
                self._append_log(f"[Nhập file] Lỗi {Path(p).name}: {exc}")
        self._append_log(f"[Nhập file] Đã nhập {imp_ok} tệp vào ./data/originals/ (bỏ qua {dups} trùng SHA-256).")
        self._refresh_vault_list()

    def _start_pipeline(self, resume_only: bool, include_failed: bool) -> None:
        self._save_ui_settings()
        keywords, manual_urls, rss_feeds = self._parse_inputs()
        if not resume_only and not (keywords or manual_urls or rss_feeds):
            messagebox.showwarning("Thiếu đầu vào", "Nhập ít nhất 1 chủ đề/từ khóa, URL hoặc RSS.")
            return

        # 100% standalone by default — only use Ollama if user explicitly enabled it in Tab 4
        skip_ai = not bool(self.settings.get("use_ollama_scoring", False))
        if not skip_ai:
            chk = OllamaClient(self.settings["ollama_base_url"], self.settings["model"], self.settings["num_ctx"]).check_ollama(timeout=2)
            if not chk.get("ok"):
                skip_ai = True
                self._append_log("Ollama chưa bật -> tự chuyển sang chấm điểm cục bộ 0ms.")

        max_per_kw = 4 if len(keywords) >= 40 else 6
        topic_group = self._active_topic_group or (keywords[0] if keywords else "manual")
        strict_guard = bool(self.chk_strict_topic_guard.get())
        self._kw_progress_text = f"Từ khóa 0/{len(keywords)}"
        self._set_live_status(0.0, f"{self._kw_progress_text} | Đang tìm & tải song song 6 luồng siêu nhẹ...")

        def _kw_prog(idx: int, total: int, _kw: str) -> None:
            # Memory-only update — zero SQLite query on UI thread!
            self._kw_progress_text = f"Từ khóa {idx}/{total}"

        def _prog(ratio: float, st: dict[str, Any]) -> None:
            # Memory-only update — polled gently at 250ms by _ui_tick()
            text = (
                f"{self._kw_progress_text} | {st.get('urls_per_min', 0.0):.0f} URL/phút | "
                f"Đạt:{st.get('approved',0)} · PDF:{st.get('pdf_count',0)} · DOCX:{st.get('docx_count',0)} · "
                f"Web:{st.get('web_count',0)} | Lỗi:{st.get('failed',0)+st.get('security_blocked',0)} | "
                f"Asset+{st.get('asset_harvest_count',0)}"
            )
            self._set_live_status(ratio, text)

        def _job() -> None:
            self.pipeline = HunterPipeline(self.db, self.settings, log_fn=self._append_log, progress_fn=_prog)
            try:
                tel = self.pipeline.run_session(
                    keywords=keywords,
                    manual_urls=manual_urls,
                    rss_feeds=rss_feeds,
                    max_results_per_kw=max_per_kw,
                    resume_only=resume_only,
                    include_failed=include_failed,
                    skip_ai_scoring=skip_ai,
                    topic_group=topic_group,
                    strict_topic_guard_enabled=strict_guard,
                    keyword_progress_fn=_kw_prog,
                )
                self._append_log(
                    f"Hoàn tất phiên #{tel['run_id']} ({tel['duration_s']}s, {tel.get('urls_per_min', 0)} URL/phút) | mới={tel['discovered_new']}"
                )
            except Exception as exc:
                self._append_log(f"Lỗi phiên chạy: {type(exc).__name__}: {exc}")
            finally:
                self.pipeline = None
                self.after(0, self._refresh_vault_list)

        self._run_bg(_job)

    def _on_start(self) -> None:
        self._start_pipeline(False, False)

    def _on_resume_retry(self) -> None:
        self._start_pipeline(True, True)

    def _on_stop(self) -> None:
        if self.pipeline is not None:
            self.pipeline.stop()
            self._append_log("Đã gửi tín hiệu dừng an toàn...")

    def _on_export_csv(self) -> None:
        out = EXPORTS_DIR / f"hunter_vault_{int(time.time())}.csv"
        self.db.export_to_csv(out)
        self._append_log(f"Đã xuất CSV: {out}")

    # ------------------------------------------------------------------ TAB 2: Fast Treeview Vault & Split Viewer
    def _refresh_vault_list(self) -> None:
        for item in self.tree_vault.get_children():
            self.tree_vault.delete(item)
        self._vault_rows_by_iid.clear()
        rows = self.db.list_vault_documents(
            subject=self.opt_v_subject.get(),
            file_ext=self.opt_v_ext.get(),
            title_search=self.ent_v_search.get().strip(),
            limit=500,
        )
        for idx, row in enumerate(rows):
            iid = f"r_{idx}"
            self._vault_rows_by_iid[iid] = row
            ext = (str(row["file_ext"] or row["source_type"] or "web")).upper()
            score = f"{float(row['ai_score'] or 0.0):.1f}"
            subj = str(row["subject"] or "—")
            pri = "★ " if int(row["is_primary_variant"] or 0) else ""
            title = f"{pri}{str(row['title'] or row['url'])[:80]}"
            self.tree_vault.insert("", "end", iid=iid, values=(ext, score, subj, title))

    def _vault_select_all(self) -> None:
        all_ids = self.tree_vault.get_children()
        if len(self.tree_vault.selection()) == len(all_ids):
            self.tree_vault.selection_remove(all_ids)
        else:
            self.tree_vault.selection_set(all_ids)

    def _on_tree_vault_select(self, _evt: Any = None) -> None:
        sel = self.tree_vault.selection()
        if not sel:
            return
        row = self._vault_rows_by_iid.get(sel[0])
        if row is not None:
            self._current_vault_row = row
            self._pdf_page_num = 1
            self._pdf_total_pages = max(1, int(row["page_count"] or 1))
            self._render_current_vault_doc()

    def _pdf_step_page(self, delta: int) -> None:
        if self._current_vault_row is None:
            return
        nxt = max(1, min(self._pdf_total_pages, self._pdf_page_num + delta))
        if nxt != self._pdf_page_num:
            self._pdf_page_num = nxt
            self._render_current_vault_doc()

    def _render_current_vault_doc(self) -> None:
        row = self._current_vault_row
        if row is None:
            return
        local_path = str(row["local_file_path"] or "")
        ext = str(row["file_ext"] or "").lower()
        mode = self.opt_view_mode.get()

        if mode == "Ảnh trang gốc" and ext == "pdf" and local_path and Path(local_path).exists():
            self.txt_vault_raw.pack_forget()
            self.lbl_pdf_canvas.pack(fill="both", expand=True, padx=6, pady=6)
            zoom_pct = int(self.opt_pdf_zoom.get().replace("%", "") or "100")
            cache_key = (local_path, self._pdf_page_num, zoom_pct)
            if cache_key in self._pdf_lru:
                self._pdf_lru.move_to_end(cache_key)
                self.lbl_pdf_page.configure(text=f"Trang {self._pdf_page_num}/{self._pdf_total_pages}")
                self.lbl_pdf_canvas.configure(image=self._pdf_lru[cache_key], text="")
                return

            # Render PDF page off the UI thread so flipping pages never stutters
            self._pdf_render_seq += 1
            seq = self._pdf_render_seq
            page_req = self._pdf_page_num
            self.lbl_pdf_canvas.configure(image=None, text=f"Đang render trang {page_req}...")

            def _render_bg() -> None:
                try:
                    import pymupdf
                    from PIL import Image as PILImage

                    doc = pymupdf.open(local_path)
                    try:
                        total_p = max(1, len(doc))
                        p_idx = min(page_req, total_p) - 1
                        scale = zoom_pct / 100.0
                        pix = doc[p_idx].get_pixmap(matrix=pymupdf.Matrix(scale, scale), alpha=False)
                        pil_img = PILImage.frombytes("RGB", [pix.width, pix.height], pix.samples)
                        w, h = pix.width, pix.height
                    finally:
                        doc.close()
                except Exception as exc:
                    self.after(0, lambda: self.lbl_pdf_canvas.configure(image=None, text=f"Lỗi render PDF: {exc}") if seq == self._pdf_render_seq else None)
                    return

                def _apply() -> None:
                    if self._closing or seq != self._pdf_render_seq:
                        return
                    ctk_img = ctk.CTkImage(light_image=pil_img, dark_image=pil_img, size=(w, h))
                    self._pdf_lru[cache_key] = ctk_img
                    while len(self._pdf_lru) > _PDF_LRU_MAX:
                        self._pdf_lru.popitem(last=False)
                    self._pdf_total_pages = total_p
                    self._pdf_page_num = p_idx + 1
                    self.lbl_pdf_page.configure(text=f"Trang {self._pdf_page_num}/{self._pdf_total_pages}")
                    self.lbl_pdf_canvas.configure(image=ctk_img, text="")

                self.after(0, _apply)

            threading.Thread(target=_render_bg, daemon=True).start()
            return

        self.lbl_pdf_canvas.pack_forget()
        self.txt_vault_raw.pack(fill="both", expand=True, padx=6, pady=6)
        self.lbl_pdf_page.configure(text=f"{ext.upper() or 'WEB'} ({self._pdf_total_pages} tr)")
        body = read_content(row)
        if not body and ext == "docx" and local_path and Path(local_path).exists():
            try:
                body = parse_docx_bytes(Path(local_path).read_bytes())["text"]
            except Exception as exc:
                body = f"Lỗi đọc DOCX: {exc}"
        meta_hdr = (
            f"Tiêu đề: {row['title']}\nURL: {row['url']}\n"
            f"Tệp gốc: {local_path or '(chưa lưu file vật lý)'}\n"
            f"Điểm cục bộ: {row['ai_score']} ({row['ai_reason']}) | Môn: {row['subject'] or 'n/a'} | OMML Math: {bool(row['has_omml_math'])}\n"
            f"{'=' * 72}\n"
        )
        self.txt_vault_raw.delete("1.0", "end")
        self.txt_vault_raw.insert("1.0", meta_hdr + body[:24000])

    def _vault_open_native(self) -> None:
        if self._current_vault_row is None:
            return
        lp = str(self._current_vault_row["local_file_path"] or "")
        if lp and Path(lp).exists():
            _open_with_os(lp)
        else:
            messagebox.showinfo("Chưa có tệp vật lý", "Tài liệu này chưa có tệp gốc trong ./data/originals/.")

    def _vault_delete_selected(self) -> None:
        sel = self.tree_vault.selection()
        rows = [self._vault_rows_by_iid[i] for i in sel if i in self._vault_rows_by_iid]
        if not rows:
            return
        if not messagebox.askyesno("Xóa khỏi Kho", f"Xóa vĩnh viễn {len(rows)} tài liệu (gồm cả tệp gốc & ảnh trích)?"):
            return
        for r in rows:
            self.db.delete_document_with_files(str(r["url"]))
        self._current_vault_row = None
        self._append_log(f"[Kho] Đã xóa {len(rows)} tài liệu khỏi DB & ./data/originals/.")
        self._refresh_vault_list()

    def _vault_add_checked_to_draft(self) -> None:
        sel = self.tree_vault.selection()
        rows = [dict(self._vault_rows_by_iid[i]) for i in sel if i in self._vault_rows_by_iid]
        if not rows:
            messagebox.showinfo("Chưa chọn", "Chọn ít nhất 1 dòng trong bảng (dùng Ctrl/Shift để chọn nhiều).")
            return
        page_spec = self.ent_page_range.get().strip()
        draft_id = self._current_draft_id
        self._set_live_status(None, f"Đang tách câu & nạp {len(rows)} tài liệu vào Giỏ (chạy nền)...")

        def _job() -> None:
            batch = self._collect_rows_for_draft(rows, page_spec)
            inserted, skipped = self.db.add_draft_items_batch(draft_id, batch, dedupe_exact=True)
            self._append_log(f"[Giỏ Soạn Thảo] Nạp xong {inserted} câu mới (tự bỏ {skipped} câu trùng) từ {len(rows)} tài liệu.")
            self._set_live_status(None, f"Đã nạp {inserted} câu vào Giỏ (bỏ {skipped} trùng).")
            self.after(0, self._refresh_draft_ui)

        threading.Thread(target=_job, daemon=True).start()

    def _vault_add_current_whole(self) -> None:
        if self._current_vault_row is None:
            return
        row = dict(self._current_vault_row)
        page_spec = self.ent_page_range.get().strip()
        draft_id = self._current_draft_id

        def _job() -> None:
            batch = self._collect_rows_for_draft([row], page_spec)
            inserted, skipped = self.db.add_draft_items_batch(draft_id, batch, dedupe_exact=True)
            self._append_log(f"[Giỏ Soạn Thảo] Đã nạp {inserted} câu (bỏ {skipped} trùng) từ tài liệu đang xem.")
            self.after(0, self._refresh_draft_ui)

        threading.Thread(target=_job, daemon=True).start()

    def _collect_rows_for_draft(self, rows: list[dict[str, Any]], page_spec: str) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []
        for row in rows:
            text = self._extract_selected_pages_text(row, page_spec=page_spec)
            units = split_exam_questions(text)
            doc_id = str(row.get("doc_id") or "")
            lp = str(row.get("local_file_path") or "")
            if units and str(row.get("file_ext") or "").lower() == "pdf" and lp and Path(lp).exists():
                pages = parse_page_range(page_spec, max(1, int(row.get("page_count") or 1)))
                crop_pdf_question_images(lp, units, doc_id=doc_id or "pdf", out_dir=ORIGINALS_DIR, page_numbers=pages)
            if units:
                for u in units:
                    batch.append(
                        {
                            "question_text": u.question_text,
                            "options": u.options,
                            "image_paths": u.image_paths,
                            "answer_key": u.answer_key,
                            "solution_text": u.solution_text,
                            "question_type": u.question_type,
                            "source_doc_id": doc_id,
                            "source_page": u.source_page,
                            "shared_context_id": u.shared_context_id,
                            "shared_context_text": u.shared_context_text,
                        }
                    )
            elif text.strip():
                batch.append({"question_text": text.strip()[:8000], "question_type": "ESSAY", "source_doc_id": doc_id})
        return batch

    def _extract_selected_pages_text(self, row: Any, page_spec: str = "") -> str:
        lp = str(row["local_file_path"] or "")
        ext = str(row["file_ext"] or "").lower()
        if ext == "pdf" and lp and Path(lp).exists():
            pages = parse_page_range(page_spec, max(1, int(row["page_count"] or 1)))
            cleaned, _rm = debrand_pdf_pages(lp, page_numbers=pages)
            return cleaned
        return read_content(row)

    def _on_split_questions_dialog(self) -> None:
        row = self._current_vault_row
        if row is None:
            messagebox.showinfo("Chưa chọn tài liệu", "Chọn 1 tài liệu ở bảng bên trái trước khi tách câu.")
            return
        row_d = dict(row)
        page_spec = self.ent_page_range.get().strip()

        def _prep() -> None:
            text = self._extract_selected_pages_text(row_d, page_spec=page_spec)
            units = split_exam_questions(text)
            doc_id = str(row_d.get("doc_id") or "doc")
            lp = str(row_d.get("local_file_path") or "")
            if units and str(row_d.get("file_ext") or "").lower() == "pdf" and lp and Path(lp).exists():
                pages = parse_page_range(page_spec, max(1, int(row_d.get("page_count") or 1)))
                crop_pdf_question_images(lp, units, doc_id=doc_id, out_dir=ORIGINALS_DIR, page_numbers=pages)
            self.after(0, lambda: self._open_split_picker_window(units, doc_id))

        threading.Thread(target=_prep, daemon=True).start()

    def _open_split_picker_window(self, units: list[Any], doc_id: str) -> None:
        if not units:
            messagebox.showinfo("Không thấy cấu trúc Câu 1..N", "Tài liệu không khớp mẫu 'Câu 1.' — dùng nút '+ Đưa nguyên bài vào Giỏ'.")
            return

        win = ctk.CTkToplevel(self)
        win.title(f"Chọn câu hỏi đã tách ({len(units)} câu) — GDPT 2018")
        win.geometry("820x560")
        win.grab_set()

        tf = ctk.CTkFrame(win)
        tf.pack(fill="both", expand=True, padx=10, pady=8)
        tf.grid_columnconfigure(0, weight=1)
        tf.grid_rowconfigure(0, weight=1)
        tree = ttk.Treeview(tf, columns=("num", "type", "ans", "img", "txt"), show="headings", selectmode="extended", style="Studio.Treeview")
        for col, lbl, w in (("num", "Câu", 50), ("type", "Loại", 95), ("ans", "ĐA", 50), ("img", "Ảnh", 46), ("txt", "Nội dung", 540)):
            tree.heading(col, text=lbl)
            tree.column(col, width=w, anchor="center" if col != "txt" else "w", stretch=(col == "txt"))
        sb = ttk.Scrollbar(tf, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")

        unit_by_iid: dict[str, Any] = {}
        all_iids: list[str] = []
        for idx, u in enumerate(units):
            iid = f"q_{idx}"
            unit_by_iid[iid] = u
            all_iids.append(iid)
            tree.insert("", "end", iid=iid, values=(u.orig_number, u.question_type, u.answer_key or "—", len(u.image_paths), u.question_text.replace("\n", " ")[:110]))
        tree.selection_set(all_iids)

        def _commit() -> None:
            chosen = [unit_by_iid[i] for i in tree.selection() if i in unit_by_iid]
            win.destroy()
            if not chosen:
                return
            draft_id = self._current_draft_id

            def _bg() -> None:
                batch = [
                    {
                        "question_text": u.question_text,
                        "options": u.options,
                        "image_paths": u.image_paths,
                        "answer_key": u.answer_key,
                        "solution_text": u.solution_text,
                        "question_type": u.question_type,
                        "source_doc_id": doc_id,
                        "source_page": u.source_page,
                        "shared_context_id": u.shared_context_id,
                        "shared_context_text": u.shared_context_text,
                    }
                    for u in chosen
                ]
                ins, sk = self.db.add_draft_items_batch(draft_id, batch, dedupe_exact=True)
                self._append_log(f"[Tách Câu] Đã nạp {ins} câu vào Giỏ (bỏ {sk} câu trùng).")
                self.after(0, self._refresh_draft_ui)

            threading.Thread(target=_bg, daemon=True).start()

        ctk.CTkButton(win, text="+ Đưa các câu đang chọn vào Giỏ Soạn Thảo (Ctrl/Shift chọn bớt)", fg_color="#1f7a3e", command=_commit).pack(pady=(0, 10))

    # ------------------------------------------------------------------ TAB 3: Studio Drafts & Exports
    def _refresh_draft_ui(self) -> None:
        drafts = self.db.list_drafts()
        if not drafts:
            self._ensure_default_draft()
            drafts = self.db.list_drafts()
        labels = [f"{r['title']} ({r['draft_id']})" for r in drafts]
        self._draft_id_by_label = {f"{r['title']} ({r['draft_id']})": str(r["draft_id"]) for r in drafts}
        self.opt_draft.configure(values=labels)
        cur_label = next((lb for lb, did in self._draft_id_by_label.items() if did == self._current_draft_id), labels[0])
        self.opt_draft.set(cur_label)
        self._current_draft_id = self._draft_id_by_label[cur_label]

        meta = self.db.get_draft(self._current_draft_id)
        if meta:
            for ent, key in (
                (self.ent_brand_title, "title"),
                (self.ent_brand_org, "org_name"),
                (self.ent_brand_wm, "watermark_text"),
                (self.ent_brand_logo, "logo_path"),
            ):
                ent.delete(0, "end")
                ent.insert(0, str(meta[key] or ""))
            terms = json.loads(meta["custom_remove_terms_json"] or "[]")
            self.ent_remove_terms.delete(0, "end")
            self.ent_remove_terms.insert(0, ", ".join(terms))

        self._draft_items_cache = list(self.db.list_draft_items(self._current_draft_id))
        self._populate_draft_tree()

    def _populate_draft_tree(self) -> None:
        for item_id in self.tree_draft.get_children():
            self.tree_draft.delete(item_id)
        self._draft_item_by_iid.clear()
        flt = self.opt_draft_filter.get() if hasattr(self, "opt_draft_filter") else "Hiện: Tất cả"
        mcq_cnt = ans_cnt = shown_cnt = 0
        for idx, it in enumerate(self._draft_items_cache, start=1):
            qtype = str(it["question_type"] or "ESSAY")
            ans = str(it["answer_key"] or "—")
            if qtype in ("MCQ_4", "TRUE_FALSE_4"):
                mcq_cnt += 1
            if ans != "—":
                ans_cnt += 1
            if flt == "Chỉ Có Đáp Án" and ans == "—":
                continue
            if flt == "Chỉ Trắc Nghiệm" and qtype not in ("MCQ_4", "TRUE_FALSE_4"):
                continue
            if flt == "Chỉ Tự Luận" and qtype in ("MCQ_4", "TRUE_FALSE_4"):
                continue
            iid = f"d_{idx}"
            self._draft_item_by_iid[iid] = it
            txt = (str(it["edited_text"] or it["question_text"] or "")).replace("\n", " ")[:95]
            self.tree_draft.insert("", "end", iid=iid, values=(idx, qtype, ans, txt))
            shown_cnt += 1
        self.lbl_draft_summary.configure(
            text=f"Giỏ: {len(self._draft_items_cache)} câu (hiện {shown_cnt}) | Trắc nghiệm: {mcq_cnt} | Có đáp án: {ans_cnt}"
        )

    def _on_switch_draft(self, label: str) -> None:
        self._current_draft_id = self._draft_id_by_label.get(label, self._current_draft_id)
        self._refresh_draft_ui()

    def _on_new_draft(self) -> None:
        title = self.ent_brand_title.get().strip() or f"Bộ đề {time.strftime('%Y-%m-%d %H:%M')}"
        self._current_draft_id = self.db.create_draft(title=title)
        self._refresh_draft_ui()

    def _pick_logo(self) -> None:
        p = filedialog.askopenfilename(title="Chọn Logo", filetypes=[("Ảnh", "*.png *.jpg *.jpeg")])
        if p:
            self.ent_brand_logo.delete(0, "end")
            self.ent_brand_logo.insert(0, p)

    def _save_draft_branding(self) -> dict[str, Any]:
        terms = [x.strip() for x in self.ent_remove_terms.get().split(",") if x.strip()]
        self.db.update_draft_meta(
            self._current_draft_id,
            title=self.ent_brand_title.get().strip() or "Tài Liệu Ôn Tập",
            org_name=self.ent_brand_org.get().strip(),
            logo_path=self.ent_brand_logo.get().strip(),
            watermark_text=self.ent_brand_wm.get().strip(),
            custom_remove_terms=terms,
        )
        self._refresh_draft_ui()
        return dict(self.db.get_draft(self._current_draft_id) or {})

    def _selected_draft_item(self) -> Any:
        sel = self.tree_draft.selection()
        if not sel:
            return None
        return self._draft_item_by_iid.get(sel[0])

    def _on_select_draft_item(self, _evt: Any = None) -> None:
        it = self._selected_draft_item()
        if it is None:
            return
        self.txt_item_edit.delete("1.0", "end")
        self.txt_item_edit.insert("1.0", str(it["edited_text"] or it["question_text"] or ""))
        self.ent_item_ans.delete(0, "end")
        self.ent_item_ans.insert(0, str(it["answer_key"] or ""))
        self.txt_item_sol.delete("1.0", "end")
        self.txt_item_sol.insert("1.0", str(it["solution_text"] or ""))

    def _save_selected_draft_item(self) -> None:
        it = self._selected_draft_item()
        if it is None:
            return
        self.db.update_draft_item(
            str(it["item_id"]),
            edited_text=self.txt_item_edit.get("1.0", "end").strip(),
            answer_key=self.ent_item_ans.get().strip(),
            solution_text=self.txt_item_sol.get("1.0", "end").strip(),
        )
        self._refresh_draft_ui()

    def _move_selected_draft_item(self, delta: int) -> None:
        it = self._selected_draft_item()
        if it is None:
            return
        self.db.move_draft_item(self._current_draft_id, str(it["item_id"]), delta)
        self._refresh_draft_ui()

    def _delete_selected_draft_item(self) -> None:
        sel = self.tree_draft.selection()
        ids = [str(self._draft_item_by_iid[i]["item_id"]) for i in sel if i in self._draft_item_by_iid]
        if not ids:
            return
        self.db.delete_draft_items_batch(ids)
        self._refresh_draft_ui()

    def _clear_current_draft(self) -> None:
        if not self._draft_items_cache:
            return
        if not messagebox.askyesno("Xóa sạch Giỏ", f"Xóa toàn bộ {len(self._draft_items_cache)} câu trong dự án hiện tại?"):
            return
        self.db.clear_draft(self._current_draft_id)
        self._refresh_draft_ui()

    def _on_dedupe_draft(self) -> None:
        snapshot = [dict(r) for r in self._draft_items_cache]
        if len(snapshot) < 2:
            messagebox.showinfo("Quét trùng câu", "Giỏ có ít hơn 2 câu.")
            return

        def _bg() -> None:
            t0 = time.perf_counter()
            pairs = find_duplicate_draft_items(snapshot, threshold=0.85)
            ms = (time.perf_counter() - t0) * 1000.0

            def _ask() -> None:
                if not pairs:
                    messagebox.showinfo("Quét trùng câu", f"Không phát hiện câu trùng ({ms:.0f}ms).")
                    return
                msg = "\n".join(f"• Câu {p['pos_a']} ↔ Câu {p['pos_b']} (Cosine={p['similarity']:.2f})" for p in pairs[:15])
                if messagebox.askyesno("Phát hiện câu trùng", f"Tìm thấy {len(pairs)} cặp trùng trong {ms:.0f}ms:\n{msg}\n\nXóa nhanh tất cả câu bị lặp phía sau?"):
                    to_del = list({p["item_b_id"] for p in pairs})
                    self.db.delete_draft_items_batch(to_del)
                    self._append_log(f"[Giỏ] Đã xóa {len(to_del)} câu trùng lặp.")
                    self._refresh_draft_ui()

            self.after(0, _ask)

        threading.Thread(target=_bg, daemon=True).start()

    def _preview_debrand_diff(self) -> None:
        terms = [x.strip() for x in self.ent_remove_terms.get().split(",") if x.strip()]
        removed_all: list[str] = []
        for it in self._draft_items_cache:
            _clean, rm = debrand_text(str(it["edited_text"] or it["question_text"] or ""), custom_terms=terms)
            removed_all.extend(rm)
            sol = str(it["solution_text"] or "")
            if sol:
                _cs, rms = debrand_text(sol, custom_terms=terms)
                removed_all.extend(rms)
        self.txt_item_sol.delete("1.0", "end")
        if removed_all:
            self.txt_item_sol.insert("1.0", f"Tìm thấy {len(removed_all)} dòng/từ khóa nguồn cũ sẽ bị xóa:\n- " + "\n- ".join(removed_all[:40]))
        else:
            self.txt_item_sol.insert("1.0", "Không phát hiện dòng rác/thương hiệu cũ nào trong giỏ hiện tại.")

    def _debrand_all_draft_items(self) -> None:
        self._save_draft_branding()
        terms = [x.strip() for x in self.ent_remove_terms.get().split(",") if x.strip()]
        snapshot = [dict(r) for r in self._draft_items_cache]
        if not snapshot:
            return
        self.lbl_draft_summary.configure(text=f"Đang tẩy nguồn cũ trên {len(snapshot)} câu...")

        def _bg() -> None:
            changed = 0
            total_rm = 0
            for it in snapshot:
                q0 = str(it.get("edited_text") or it.get("question_text") or "")
                s0 = str(it.get("solution_text") or "")
                q1, rm_q = debrand_text(q0, custom_terms=terms)
                s1, rm_s = debrand_text(s0, custom_terms=terms) if s0 else ("", [])
                if q1 != q0 or s1 != s0:
                    self.db.update_draft_item(str(it["item_id"]), edited_text=q1, solution_text=s1)
                    changed += 1
                    total_rm += len(rm_q) + len(rm_s)
            self._append_log(f"[Tẩy nguồn] Đã làm sạch {changed}/{len(snapshot)} câu (gỡ {total_rm} mục thương hiệu cũ).")
            self.after(0, lambda: (self._refresh_draft_ui(), messagebox.showinfo("Tẩy nguồn hoàn tất", f"Đã làm sạch {changed} câu, gỡ {total_rm} dòng/từ khóa nguồn cũ.")))

        threading.Thread(target=_bg, daemon=True).start()

    def _on_batch_clean_draft(self) -> None:
        """One-click 0% AI cleaner across the entire Draft: unescape markdown, drop matrix/rubric junk, recover MCQ+QA, dedupe."""
        snapshot = [dict(r) for r in self._draft_items_cache]
        if not snapshot:
            messagebox.showinfo("Giỏ trống", "Chưa có câu nào trong Giỏ.")
            return
        self._save_draft_branding()
        terms = [x.strip() for x in self.ent_remove_terms.get().split(",") if x.strip()]
        drop_missing_fig = messagebox.askyesno(
            "Chuẩn hóa & Lọc rác cả Giỏ",
            f"Sẽ chạy làm sạch tự động (0% AI) trên toàn bộ {len(snapshot)} câu:\n"
            "• Gỡ rác Markdown (\\[Nhận biết\\], \\[Vận dụng\\]...), tẩy tên nguồn cũ\n"
            "• Xóa bảng Ma trận đặc tả / Thang điểm / dòng rác\n"
            "• Tự phục hồi Trắc nghiệm (A/B/C/D) & Đáp án inline\n"
            "• Xóa tự động câu bị trùng lặp (≥0.85)\n\n"
            "Bạn có muốn XÓA LUÔN các câu 'Dựa vào hình/bảng...' không có ảnh đính kèm?",
        )
        self.lbl_draft_summary.configure(text=f"Đang chuẩn hóa & lọc rác {len(snapshot)} câu chạy nền...")

        def _bg() -> None:
            t0 = time.perf_counter()
            res = batch_clean_draft_items(
                snapshot,
                custom_remove_terms=terms,
                drop_junk=True,
                drop_missing_figure=drop_missing_fig,
                dedupe_threshold=0.85,
            )
            if res["delete_ids"]:
                self.db.delete_draft_items_batch(res["delete_ids"])
            if res["updates"]:
                self.db.update_draft_items_batch(res["updates"])
            ms = (time.perf_counter() - t0) * 1000.0
            st = res["stats"]
            summary = (
                f"Hoàn tất trong {ms:.0f}ms ({st['total_in']} → còn {st['kept']} câu sạch):\n"
                f"• Xóa ma trận/thang điểm/rác: {st['junk_removed']}\n"
                f"• Xóa câu thiếu hình ảnh: {st['missing_fig_removed']}\n"
                f"• Xóa câu trùng lặp: {st['dup_removed']}\n"
                f"• Phục hồi Trắc nghiệm MCQ: +{st['mcq_recovered']}\n"
                f"• Phục hồi Đáp án inline: +{st['ans_recovered']}"
            )
            self._append_log(f"[Chuẩn hóa Giỏ] {st['total_in']} -> {st['kept']} câu sạch ({ms:.0f}ms)")
            self.after(0, lambda: (self._refresh_draft_ui(), messagebox.showinfo("Đã chuẩn hóa xong!", summary)))

        threading.Thread(target=_bg, daemon=True).start()

    def _on_open_exam_builder_dialog(self) -> None:
        """Smart Auto-Compiler modal: automatically unpack, sanitize, score, pick by subject & GDPT 2018 structure."""
        snapshot = [dict(r) for r in self._draft_items_cache]
        if not snapshot:
            messagebox.showinfo("Giỏ trống", "Cần có câu hỏi/tài liệu trong Giỏ trước khi tự tổng hợp đề chuẩn.")
            return
        meta = self._save_draft_branding()
        terms = [x.strip() for x in self.ent_remove_terms.get().split(",") if x.strip()]

        # Build source_doc_id -> subject map from SQLite jobs table
        doc_subj_map: dict[str, str] = {}
        try:
            for r in self.db.query_readonly("SELECT doc_id, subject FROM jobs WHERE doc_id != ''"):
                if r["subject"]:
                    doc_subj_map[str(r["doc_id"])] = str(r["subject"])
        except Exception:
            pass
        subj_list = detect_bank_subjects(snapshot, doc_subj_map)
        subj_choices = ["Tự chọn môn nhiều câu nhất (AUTO)", "Tổng hợp nhiều môn"] + [f"{s} ({n} câu)" for s, n in subj_list if n >= 3]

        win = ctk.CTkToplevel(self)
        win.title("Thuật Toán Tự Tổng Hợp Bộ Đề Ôn Chuẩn GDPT 2018 (0% AI)")
        win.geometry("560x430")
        win.transient(self)
        win.grab_set()

        ctk.CTkLabel(
            win,
            text=f"Kho thô hiện tại: {len(snapshot)} mục — thuật toán tự loại rác/ma trận/lỗi font □, chấm điểm chất lượng câu và dựng 1 bộ đề chuẩn:",
            font=ctk.CTkFont(weight="bold"),
            wraplength=520,
        ).pack(anchor="w", padx=14, pady=(12, 8))

        r_name = ctk.CTkFrame(win, fg_color="transparent")
        r_name.pack(fill="x", padx=14, pady=4)
        ctk.CTkLabel(r_name, text="Tên bộ đề mới:", width=115, anchor="w").pack(side="left")
        ent_name = ctk.CTkEntry(r_name)
        org_lbl = str(meta.get("org_name") or "").strip()
        ent_name.insert(0, f"ĐỀ ÔN THI CHUẨN GDPT 2018 — {org_lbl}" if org_lbl else "ĐỀ ÔN THI CHUẨN GDPT 2018")
        ent_name.pack(side="left", fill="x", expand=True)

        r_subj = ctk.CTkFrame(win, fg_color="transparent")
        r_subj.pack(fill="x", padx=14, pady=4)
        ctk.CTkLabel(r_subj, text="Chọn môn học:", width=115, anchor="w").pack(side="left")
        opt_subj = ctk.CTkOptionMenu(r_subj, values=subj_choices, width=380)
        opt_subj.set(subj_choices[0])
        opt_subj.pack(side="left", fill="x", expand=True)

        preset_labels = [v["label"] for v in EXAM_PRESETS.values()]
        preset_key_by_label = {v["label"]: k for k, v in EXAM_PRESETS.items()}
        r_pre = ctk.CTkFrame(win, fg_color="transparent")
        r_pre.pack(fill="x", padx=14, pady=4)
        ctk.CTkLabel(r_pre, text="Cấu trúc đề:", width=115, anchor="w").pack(side="left")
        opt_preset = ctk.CTkOptionMenu(r_pre, values=preset_labels, width=380)
        opt_preset.set(preset_labels[0])
        opt_preset.pack(side="left", fill="x", expand=True)

        v_req_ans = ctk.BooleanVar(value=False)
        v_no_fig = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(win, text="BẮT BUỘC câu phải có Đáp án (nếu tắt sẽ tự ưu tiên câu có đáp án lên trước)", variable=v_req_ans).pack(anchor="w", padx=16, pady=(8, 4))
        ctk.CTkCheckBox(win, text="Tự loại câu thiếu hình vẽ ('Dựa vào hình...', 'Quan sát bảng...') & công thức lỗi font □", variable=v_no_fig).pack(anchor="w", padx=16, pady=4)

        ctk.CTkLabel(
            win,
            text="Thuật toán tự động: (1) Tách lại các bài gom nguyên trang -> (2) Xóa bảng ma trận/thang điểm & công thức lỗi □ -> (3) Khử trùng -> (4) Phân PHẦN I (TN) / PHẦN II (Đúng-Sai) / PHẦN III (Tự luận) theo độ khó tăng dần.",
            text_color="#9aa5b1",
            wraplength=520,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(8, 6))

        def _build() -> None:
            preset_key = preset_key_by_label.get(opt_preset.get(), "GDPT_2018_CHUAN")
            raw_subj = opt_subj.get()
            if raw_subj.startswith("Tự chọn"):
                subj_filter = "AUTO"
            elif raw_subj == "Tổng hợp nhiều môn":
                subj_filter = "Tổng hợp nhiều môn"
            else:
                subj_filter = raw_subj.split(" (", 1)[0].strip()
            new_title = ent_name.get().strip() or "ĐỀ ÔN THI CHUẨN GDPT 2018"
            win.destroy()
            self.lbl_draft_summary.configure(text=f"Đang chạy thuật toán tổng hợp từ {len(snapshot)} mục...")

            def _bg() -> None:
                t0 = time.perf_counter()
                compiled = compile_structured_exam(
                    snapshot,
                    preset_key=preset_key,
                    subject_filter=subj_filter,
                    doc_subject_map=doc_subj_map,
                    custom_remove_terms=terms,
                    require_answer=bool(v_req_ans.get()),
                    drop_missing_figure=bool(v_no_fig.get()),
                )
                picked = compiled["items"]
                st = compiled["stats"]
                ms = (time.perf_counter() - t0) * 1000.0
                if not picked:
                    self.after(0, lambda: (self._refresh_draft_ui(), messagebox.showwarning("Không đủ câu sạch", "Không đủ câu sạch khớp điều kiện — thử bỏ tick 'Bắt buộc có đáp án' hoặc chọn 'Tổng hợp nhiều môn'.")))
                    return
                final_title = new_title
                if compiled["subject"] and compiled["subject"] != "Tổng hợp" and compiled["subject"].lower() not in final_title.lower():
                    final_title = f"{final_title} — MÔN {compiled['subject'].upper()}"
                new_did = self.db.create_draft(
                    title=final_title,
                    org_name=str(meta.get("org_name") or ""),
                    logo_path=str(meta.get("logo_path") or ""),
                    watermark_text=str(meta.get("watermark_text") or ""),
                    custom_remove_terms=terms,
                )
                batch_rows = [
                    {
                        "source_doc_id": str(it.get("source_doc_id") or ""),
                        "source_page": int(it.get("source_page") or 0),
                        "shared_context_id": str(it.get("shared_context_id") or ""),
                        "shared_context_text": str(it.get("shared_context_text") or ""),
                        "question_type": str(it.get("question_type") or "MCQ_4"),
                        "question_text": str(it.get("edited_text") or it.get("question_text") or ""),
                        "options": json.loads(it["options_json"]) if isinstance(it.get("options_json"), str) else (it.get("options") or []),
                        "image_paths": json.loads(it["image_paths_json"]) if isinstance(it.get("image_paths_json"), str) else (it.get("image_paths") or []),
                        "answer_key": str(it.get("answer_key") or ""),
                        "solution_text": str(it.get("solution_text") or ""),
                    }
                    for it in picked
                ]
                ins, _sk = self.db.add_draft_items_batch(new_did, batch_rows, dedupe_exact=False)
                self._current_draft_id = new_did
                msg = (
                    f"Tổng hợp xong trong {ms:.0f}ms → Dự án mới '{final_title}':\n"
                    f"• Tổng câu đề chuẩn: {ins} câu (TN: {st['selected_mcq']} | Đúng/Sai: {st['selected_tf']} | Tự luận: {st['selected_short_essay']})\n"
                    f"• Có đáp án: {st['with_answer']} câu | Có lời giải: {st['with_solution']} câu\n"
                    f"• Đã loại rác/ma trận/lỗi font □: {st['rejected_junk_or_broken']} mục | Khử trùng: {st['deduped_removed']}\n\n"
                    "Bấm ngay 'Xuất PDF (A4)' hoặc 'Xuất Word (.docx)' để xuất bản sạch đẹp!"
                )
                self._append_log(f"[Tự tổng hợp] '{final_title}': {ins} câu sạch (loại {st['rejected_junk_or_broken']} rác/lỗi font, {ms:.0f}ms)")
                self.after(0, lambda: (self._refresh_draft_ui(), messagebox.showinfo("Tổng hợp Bộ Đề Chuẩn thành công!", msg)))

            threading.Thread(target=_bg, daemon=True).start()

        ctk.CTkButton(win, text="Chạy Thuật Toán Tự Tổng Hợp & Tạo Bộ Đề Chuẩn", fg_color="#1f7a3e", height=38, command=_build).pack(fill="x", padx=16, pady=(10, 12))

    def _on_export_studio_pdf(self) -> None:
        if not self._draft_items_cache:
            messagebox.showwarning("Giỏ trống", "Hãy thêm ít nhất 1 câu/tài liệu từ Kho vào Giỏ trước khi xuất.")
            return
        if len(self._draft_items_cache) > 150:
            if messagebox.askyesno(
                "Giỏ đang chứa kho thô quá lớn",
                f"Giỏ hiện có {len(self._draft_items_cache)} mục thô — xuất thẳng sẽ tạo file hàng trăm trang lẫn bảng ma trận/rác.\n\n"
                "Mở 'Tự tổng hợp Đề Chuẩn' để thuật toán tự lọc rác và dựng 1 bộ đề 28–50 câu sạch đẹp trước khi xuất? (Khuyên dùng)",
            ):
                self._on_open_exam_builder_dialog()
                return
        meta = self._save_draft_branding()
        items = [dict(r) for r in self._draft_items_cache]
        slug = safe_windows_slug(str(meta.get("title") or "tai_lieu"))
        out = EXPORTS_DIR / f"{slug}.pdf"
        self.lbl_draft_summary.configure(text=f"Đang xuất PDF A4 ({len(items)} câu) chạy nền...")

        def _bg() -> None:
            try:
                res = export_studio_pdf(meta, items, out)
                self._last_exported_path = res["path"]
                self._append_log(f"[Xuất PDF A4] {out.name} | {res['question_count']} câu | glyph_ok={res['glyph_check']['ok']}")
                self.after(0, lambda: (self._refresh_draft_ui(), messagebox.showinfo("Xuất PDF thành công", f"Đã xuất {res['question_count']} câu ra:\n{out}")))
            except Exception as exc:
                self.after(0, lambda: (self._refresh_draft_ui(), messagebox.showerror("Lỗi xuất PDF", str(exc))))

        threading.Thread(target=_bg, daemon=True).start()

    def _on_export_studio_docx(self) -> None:
        if not self._draft_items_cache:
            messagebox.showwarning("Giỏ trống", "Hãy thêm ít nhất 1 câu/tài liệu từ Kho vào Giỏ trước khi xuất.")
            return
        if len(self._draft_items_cache) > 150:
            if messagebox.askyesno(
                "Giỏ đang chứa kho thô quá lớn",
                f"Giỏ hiện có {len(self._draft_items_cache)} mục thô — xuất thẳng sẽ tạo file Word quá nặng và lẫn rác.\n\n"
                "Mở 'Tự tổng hợp Đề Chuẩn' để thuật toán tự lọc rác và dựng 1 bộ đề 28–50 câu sạch đẹp trước khi xuất?",
            ):
                self._on_open_exam_builder_dialog()
                return
        meta = self._save_draft_branding()
        items = [dict(r) for r in self._draft_items_cache]
        slug = safe_windows_slug(str(meta.get("title") or "tai_lieu"))
        out = EXPORTS_DIR / f"{slug}.docx"
        self.lbl_draft_summary.configure(text=f"Đang xuất Word .docx ({len(items)} câu) chạy nền...")

        def _bg() -> None:
            try:
                res = export_studio_docx(meta, items, out)
                self._last_exported_path = res["path"]
                self._append_log(f"[Xuất Word] {out.name} | {res['question_count']} câu")
                self.after(0, lambda: (self._refresh_draft_ui(), messagebox.showinfo("Xuất Word thành công", f"Đã xuất {res['question_count']} câu ra:\n{out}")))
            except Exception as exc:
                self.after(0, lambda: (self._refresh_draft_ui(), messagebox.showerror("Lỗi xuất Word", str(exc))))

        threading.Thread(target=_bg, daemon=True).start()

    def _on_export_studio_md_json(self) -> None:
        if not self._draft_items_cache:
            messagebox.showwarning("Giỏ trống", "Giỏ Soạn Thảo đang trống.")
            return
        meta = self._save_draft_branding()
        items = [dict(r) for r in self._draft_items_cache]

        def _bg() -> None:
            res = export_studio_markdown_and_json(meta, items, EXPORTS_DIR)
            self._last_exported_path = res["md_path"]
            self._append_log(f"[Xuất MD/JSON] {Path(res['md_path']).name} + {Path(res['json_path']).name}")
            self.after(0, lambda: messagebox.showinfo("Xuất MD/JSON thành công", f"{res['md_path']}\n{res['json_path']}"))

        threading.Thread(target=_bg, daemon=True).start()

    def _on_open_last_export(self) -> None:
        if self._last_exported_path and Path(self._last_exported_path).exists():
            _open_with_os(self._last_exported_path)
        else:
            _open_with_os(EXPORTS_DIR)

    # ------------------------------------------------------------------ TAB 4: Diagnostics & Optional Ollama
    def _on_check_ollama(self) -> None:
        self._save_ui_settings()

        def _job() -> None:
            res = OllamaClient(self.settings["ollama_base_url"], self.settings["model"], self.settings["num_ctx"]).check_ollama(timeout=3)
            self._append_log(f"[Ollama] ok={res.get('ok')} | models={res.get('models')} | err={res.get('error', '')}")

        self._run_bg(_job)

    def _on_export_diagnostics(self) -> None:
        user_home = str(Path.home())
        hostname = socket.gethostname()
        raw_diag = json.dumps(
            {
                "app": f"{APP_NAME} v{APP_VERSION}",
                "platform": platform.platform(),
                "python": sys.version,
                "data_dir": str(DATA_DIR),
                "status_counts": self.db.get_status_counts(),
                "settings": self.settings,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            },
            ensure_ascii=False,
            indent=2,
        )
        anon = redact_secrets(raw_diag).replace(user_home, "<USER_HOME>").replace(hostname, "<HOST>")
        out = EXPORTS_DIR / f"diagnostics_anon_{int(time.time())}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(anon, encoding="utf-8")
        self._append_log(f"[Chẩn đoán ẩn danh] Đã lưu: {out}")

    # ------------------------------------------------------------------ Graceful Shutdown
    def _on_close(self) -> None:
        self._closing = True
        if self.pipeline is not None:
            self.pipeline.stop()
        if self.worker_thread and self.worker_thread.is_alive():
            self.worker_thread.join(timeout=2.0)
        try:
            self.db.checkpoint_wal("TRUNCATE")
            self.db.close()
        except Exception as exc:
            self.logger.debug("DB close warning: %s", exc)
        self.destroy()


def launch_gui() -> None:
    app = HunterApp()
    app.mainloop()
