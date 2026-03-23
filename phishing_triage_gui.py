#!/usr/bin/env python3
"""Desktop GUI for the phishing triage pipeline."""

from __future__ import annotations

import os
import threading
import tkinter as tk
import tkinter.font as tkfont
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext

from phishing_triage_pipeline import TriageReport, generate_triage_report, render_report


APP_BG = "#ece6db"
SURFACE = "#f8f4ec"
CARD_BG = "#fffdf8"
HERO_BG = "#0f2f3a"
HERO_ALT = "#174b5a"
INK = "#15242b"
MUTED = "#6c7b84"
LINE = "#d8cfbf"
SOFT_LINE = "#ebe2d2"
TEAL = "#1d6b6d"
TEAL_DARK = "#124f57"
GOLD = "#b67a2d"
GOLD_SOFT = "#f3e2c6"
RED = "#9f3b2f"
RED_SOFT = "#f8ddd7"
GREEN = "#276749"
GREEN_SOFT = "#ddeedf"
SLATE = "#334e68"
REPORT_BG = "#fdfcf8"
REPORT_BORDER = "#d7d1c4"


class PhishingTriageApp:
    """Tkinter desktop interface for phishing triage workflows."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Phishing Triage Pipeline")
        self.root.geometry("1320x860")
        self.root.minsize(1120, 760)
        self.root.configure(bg=APP_BG)

        self.font_ui = self._pick_font("Avenir Next", "Avenir", "Helvetica")
        self.font_serif = self._pick_font("Baskerville", "Georgia", "Times")
        self.font_mono = self._pick_font("Menlo", "Monaco", "Courier New")

        self.file_var = tk.StringVar()
        self.vt_var = tk.StringVar(value=os.getenv("VT_API_KEY", ""))
        self.urlscan_var = tk.StringVar(value=os.getenv("URLSCAN_API_KEY", ""))
        self.status_var = tk.StringVar(
            value="Ready. Select an email file to begin."
        )
        self.case_name_var = tk.StringVar(value="No case loaded")
        self.file_hint_var = tk.StringVar(value="Select a .eml file from disk.")
        self.sender_var = tk.StringVar(value="Waiting for analysis")
        self.return_path_var = tk.StringVar(value="Waiting for analysis")
        self.source_var = tk.StringVar(value="-")
        self.urls_var = tk.StringVar(value="0")
        self.attachments_var = tk.StringVar(value="0")
        self.malicious_var = tk.StringVar(value="0")
        self.risk_var = tk.StringVar(value="No verdict yet")
        self.vt_state_var = tk.StringVar()
        self.urlscan_state_var = tk.StringVar()
        self.file_state_var = tk.StringVar(value="No file selected")
        self.latest_report_text = (
            "No report yet.\n\nChoose an email file and click Analyze Email to begin."
        )
        self.is_running = False

        self.key_status_labels: list[tk.Label] = []
        self.summary_value_labels: dict[str, tk.Label] = {}
        self.risk_badge: tk.Label | None = None
        self.report_text: scrolledtext.ScrolledText | None = None
        self.analyze_button: tk.Button | None = None
        self.copy_button: tk.Button | None = None
        self.save_button: tk.Button | None = None

        self._build_layout()
        self._bind_variable_traces()
        self._load_sample_path()
        self._refresh_input_status()

    def _pick_font(self, *preferred: str) -> str:
        available = set(tkfont.families())
        for family in preferred:
            if family in available:
                return family
        return "TkDefaultFont"

    def _bind_variable_traces(self) -> None:
        self.file_var.trace_add("write", lambda *_: self._refresh_input_status())
        self.vt_var.trace_add("write", lambda *_: self._refresh_input_status())
        self.urlscan_var.trace_add("write", lambda *_: self._refresh_input_status())

    def _build_layout(self) -> None:
        shell = tk.Frame(self.root, bg=APP_BG)
        shell.pack(fill="both", expand=True, padx=24, pady=22)
        shell.grid_columnconfigure(0, weight=1)
        shell.grid_rowconfigure(2, weight=1)

        self._build_hero(shell)
        self._build_main(shell)
        self._build_footer(shell)

    def _build_hero(self, parent: tk.Frame) -> None:
        hero = tk.Frame(parent, bg=HERO_BG, highlightthickness=1, highlightbackground=HERO_ALT)
        hero.grid(row=0, column=0, sticky="ew", pady=(0, 18))
        hero.grid_columnconfigure(0, weight=1)
        hero.grid_columnconfigure(1, weight=0)

        accent_top = tk.Frame(hero, bg=GOLD, height=4)
        accent_top.grid(row=0, column=0, columnspan=2, sticky="ew")

        left = tk.Frame(hero, bg=HERO_BG)
        left.grid(row=1, column=0, sticky="nsew", padx=24, pady=24)

        tk.Label(
            left,
            text="EMAIL TRIAGE",
            bg=HERO_BG,
            fg="#b3d5d8",
            font=(self.font_ui, 11, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            left,
            text="Phishing Triage Pipeline",
            bg=HERO_BG,
            fg="#f5efe2",
            font=(self.font_serif, 28, "bold"),
            anchor="w",
        ).pack(anchor="w", pady=(8, 4))
        tk.Label(
            left,
            text=(
                "Load a suspicious .eml file, enrich the extracted artifacts, and review the "
                "report in one place."
            ),
            bg=HERO_BG,
            fg="#d6e3e7",
            font=(self.font_ui, 12),
            justify="left",
            wraplength=720,
            anchor="w",
        ).pack(anchor="w")

        badge_row = tk.Frame(left, bg=HERO_BG)
        badge_row.pack(anchor="w", pady=(18, 0))
        for text in ("URL Defanging", "VirusTotal v3", "Urlscan Enrichment", "Attachment SHA256"):
            self._make_pill(
                badge_row,
                text=text,
                bg=HERO_ALT,
                fg="#ecf7f8",
                border=HERO_ALT,
                pad_x=12,
                pad_y=6,
            ).pack(side="left", padx=(0, 10))

        right = tk.Frame(hero, bg=HERO_BG)
        right.grid(row=1, column=1, sticky="ne", padx=(0, 24), pady=24)

        spotlight = tk.Frame(
            right,
            bg="#133742",
            highlightthickness=1,
            highlightbackground="#2d5d69",
            padx=18,
            pady=16,
        )
        spotlight.pack(anchor="e")
        tk.Label(
            spotlight,
            text="Current Case",
            bg="#133742",
            fg="#a2c9cd",
            font=(self.font_ui, 10, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            spotlight,
            textvariable=self.case_name_var,
            bg="#133742",
            fg="#f7f2e8",
            font=(self.font_ui, 16, "bold"),
            wraplength=250,
            justify="left",
            anchor="w",
        ).pack(anchor="w", pady=(8, 4))
        tk.Label(
            spotlight,
            textvariable=self.file_hint_var,
            bg="#133742",
            fg="#c6d7db",
            font=(self.font_ui, 10),
            wraplength=260,
            justify="left",
            anchor="w",
        ).pack(anchor="w")

    def _build_main(self, parent: tk.Frame) -> None:
        content = tk.Frame(parent, bg=APP_BG)
        content.grid(row=2, column=0, sticky="nsew")
        content.grid_columnconfigure(0, weight=0, minsize=360)
        content.grid_columnconfigure(1, weight=1)
        content.grid_rowconfigure(0, weight=1)

        self._build_sidebar(content)
        self._build_workspace(content)

    def _build_sidebar(self, parent: tk.Frame) -> None:
        sidebar = tk.Frame(parent, bg=APP_BG)
        sidebar.grid(row=0, column=0, sticky="nsw", padx=(0, 20))
        sidebar.grid_columnconfigure(0, weight=1)

        intake = self._create_card(
            sidebar,
            "Case Intake",
            "Choose an email file and optional enrichment keys.",
        )
        intake.grid(row=0, column=0, sticky="ew", pady=(0, 16))

        self._create_field_label(intake, "Email file").grid(row=2, column=0, sticky="w")
        file_entry = tk.Entry(
            intake,
            textvariable=self.file_var,
            bg=CARD_BG,
            fg=INK,
            insertbackground=INK,
            relief="flat",
            highlightthickness=1,
            highlightbackground=LINE,
            highlightcolor=TEAL,
            font=(self.font_ui, 11),
        )
        file_entry.grid(row=3, column=0, sticky="ew", pady=(8, 10))

        browse_row = tk.Frame(intake, bg=CARD_BG)
        browse_row.grid(row=4, column=0, sticky="ew")
        browse_row.grid_columnconfigure(0, weight=1)
        browse_row.grid_columnconfigure(1, weight=1)
        self._make_button(browse_row, "Browse", self._browse_file, variant="secondary").grid(
            row=0, column=0, sticky="ew", padx=(0, 8)
        )
        self._make_button(browse_row, "Use Sample", self._load_sample_path, variant="secondary").grid(
            row=0, column=1, sticky="ew"
        )

        self._create_divider(intake).grid(row=5, column=0, sticky="ew", pady=16)

        self._create_field_label(intake, "VirusTotal API key").grid(row=6, column=0, sticky="w")
        vt_entry = tk.Entry(
            intake,
            textvariable=self.vt_var,
            show="*",
            bg=CARD_BG,
            fg=INK,
            insertbackground=INK,
            relief="flat",
            highlightthickness=1,
            highlightbackground=LINE,
            highlightcolor=TEAL,
            font=(self.font_ui, 11),
        )
        vt_entry.grid(row=7, column=0, sticky="ew", pady=(8, 12))

        self._create_field_label(intake, "Urlscan API key").grid(row=8, column=0, sticky="w")
        urlscan_entry = tk.Entry(
            intake,
            textvariable=self.urlscan_var,
            show="*",
            bg=CARD_BG,
            fg=INK,
            insertbackground=INK,
            relief="flat",
            highlightthickness=1,
            highlightbackground=LINE,
            highlightcolor=TEAL,
            font=(self.font_ui, 11),
        )
        urlscan_entry.grid(row=9, column=0, sticky="ew", pady=(8, 14))

        tk.Label(
            intake,
            text="Blank fields will fall back to the matching environment variables.",
            bg=CARD_BG,
            fg=MUTED,
            font=(self.font_ui, 10),
            justify="left",
            wraplength=300,
        ).grid(row=10, column=0, sticky="w")

        self.analyze_button = self._make_button(
            intake, "Analyze Email", self._start_analysis, variant="primary", height=2
        )
        self.analyze_button.grid(row=11, column=0, sticky="ew", pady=(18, 0))

        status_card = self._create_card(
            sidebar,
            "Readiness",
            "Check the file path and enrichment keys before analysis.",
        )
        status_card.grid(row=1, column=0, sticky="ew", pady=(0, 16))

        self._build_status_row(status_card, "File", self.file_state_var, row=2)
        self._build_status_row(status_card, "VirusTotal", self.vt_state_var, row=3)
        self._build_status_row(status_card, "Urlscan", self.urlscan_state_var, row=4)

        pipeline_card = self._create_card(
            sidebar,
            "Pipeline Stages",
            "Summary of the analysis flow.",
        )
        pipeline_card.grid(row=2, column=0, sticky="ew")

        steps = [
            ("1", "Parse email headers and body"),
            ("2", "Extract URLs and attachments"),
            ("3", "Hash attachments with SHA256"),
            ("4", "Enrich with VirusTotal and Urlscan"),
            ("5", "Defang output and render SOC report"),
        ]
        for index, (number, label) in enumerate(steps, start=2):
            step_row = tk.Frame(pipeline_card, bg=CARD_BG)
            step_row.grid(row=index, column=0, sticky="ew", pady=(0, 10))
            chip = tk.Label(
                step_row,
                text=number,
                bg=GOLD_SOFT,
                fg=GOLD,
                font=(self.font_ui, 10, "bold"),
                width=3,
                pady=4,
            )
            chip.pack(side="left", padx=(0, 12))
            tk.Label(
                step_row,
                text=label,
                bg=CARD_BG,
                fg=INK,
                font=(self.font_ui, 10),
                anchor="w",
                justify="left",
                wraplength=250,
            ).pack(side="left", fill="x", expand=True)

    def _build_workspace(self, parent: tk.Frame) -> None:
        workspace = tk.Frame(parent, bg=APP_BG)
        workspace.grid(row=0, column=1, sticky="nsew")
        workspace.grid_columnconfigure(0, weight=1)
        workspace.grid_rowconfigure(1, weight=1)

        self._build_snapshot(workspace)
        self._build_report_surface(workspace)

    def _build_snapshot(self, parent: tk.Frame) -> None:
        snapshot = tk.Frame(parent, bg=APP_BG)
        snapshot.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        snapshot.grid_columnconfigure(0, weight=1)
        snapshot.grid_columnconfigure(1, weight=0)
        snapshot.grid_columnconfigure(2, weight=0)
        snapshot.grid_columnconfigure(3, weight=0)

        identity = tk.Frame(
            snapshot,
            bg=CARD_BG,
            highlightthickness=1,
            highlightbackground=LINE,
            padx=18,
            pady=16,
        )
        identity.grid(row=0, column=0, sticky="nsew", padx=(0, 14))

        tk.Label(
            identity,
            text="Case Snapshot",
            bg=CARD_BG,
            fg=TEAL,
            font=(self.font_ui, 11, "bold"),
        ).pack(anchor="w")

        info_grid = tk.Frame(identity, bg=CARD_BG)
        info_grid.pack(fill="both", expand=True, pady=(12, 0))
        info_grid.grid_columnconfigure(1, weight=1)

        self._make_info_row(info_grid, "Sender", self.sender_var, 0)
        self._make_info_row(info_grid, "Return-Path", self.return_path_var, 1)
        self._make_info_row(info_grid, "Source", self.source_var, 2)

        stat_config = [
            ("URLs", self.urls_var, GOLD_SOFT, GOLD),
            ("Attachments", self.attachments_var, "#dde8f3", SLATE),
            ("Malicious Hits", self.malicious_var, RED_SOFT, RED),
        ]
        for index, (title, variable, bg, fg) in enumerate(stat_config, start=1):
            card = tk.Frame(
                snapshot,
                bg=bg,
                highlightthickness=1,
                highlightbackground=LINE,
                padx=16,
                pady=14,
                width=150,
            )
            card.grid(row=0, column=index, sticky="nsew", padx=(0, 14) if index < 3 else 0)
            card.grid_propagate(False)
            tk.Label(
                card,
                text=title,
                bg=bg,
                fg=fg,
                font=(self.font_ui, 10, "bold"),
            ).pack(anchor="w")
            value_label = tk.Label(
                card,
                textvariable=variable,
                bg=bg,
                fg=INK,
                font=(self.font_serif, 28, "bold"),
            )
            value_label.pack(anchor="w", pady=(18, 2))
            self.summary_value_labels[title] = value_label

        risk_card = tk.Frame(
            snapshot,
            bg=CARD_BG,
            highlightthickness=1,
            highlightbackground=LINE,
            padx=18,
            pady=16,
            width=220,
        )
        risk_card.grid(row=0, column=4, sticky="nsew")
        risk_card.grid_propagate(False)
        tk.Label(
            risk_card,
            text="Risk Posture",
            bg=CARD_BG,
            fg=TEAL,
            font=(self.font_ui, 11, "bold"),
        ).pack(anchor="w")
        self.risk_badge = self._make_pill(
            risk_card,
            textvariable=self.risk_var,
            bg=GREEN_SOFT,
            fg=GREEN,
            border=GREEN_SOFT,
            pad_x=14,
            pad_y=8,
            font=(self.font_ui, 11, "bold"),
        )
        self.risk_badge.pack(anchor="w", pady=(18, 0))

    def _build_report_surface(self, parent: tk.Frame) -> None:
        report_surface = tk.Frame(
            parent,
            bg=CARD_BG,
            highlightthickness=1,
            highlightbackground=LINE,
        )
        report_surface.grid(row=1, column=0, sticky="nsew")
        report_surface.grid_columnconfigure(0, weight=1)
        report_surface.grid_rowconfigure(1, weight=1)

        top = tk.Frame(report_surface, bg=CARD_BG)
        top.grid(row=0, column=0, sticky="ew", padx=18, pady=(16, 12))
        top.grid_columnconfigure(0, weight=1)

        label_col = tk.Frame(top, bg=CARD_BG)
        label_col.grid(row=0, column=0, sticky="w")

        tk.Label(
            label_col,
            text="SOC Triage Report",
            bg=CARD_BG,
            fg=INK,
            font=(self.font_serif, 22, "bold"),
        ).pack(anchor="w")
        tk.Label(
            label_col,
            text="Structured output with defanged URLs for safer review.",
            bg=CARD_BG,
            fg=MUTED,
            font=(self.font_ui, 11),
        ).pack(anchor="w", pady=(4, 0))

        action_row = tk.Frame(top, bg=CARD_BG)
        action_row.grid(row=0, column=1, sticky="e")

        self.copy_button = self._make_button(
            action_row, "Copy Report", self._copy_report, variant="secondary"
        )
        self.copy_button.pack(side="left", padx=(0, 10))
        self.save_button = self._make_button(
            action_row, "Export TXT", self._save_report, variant="secondary"
        )
        self.save_button.pack(side="left")

        editor_shell = tk.Frame(
            report_surface,
            bg=REPORT_BG,
            highlightthickness=1,
            highlightbackground=REPORT_BORDER,
        )
        editor_shell.grid(row=1, column=0, sticky="nsew", padx=18, pady=(0, 18))
        editor_shell.grid_columnconfigure(0, weight=1)
        editor_shell.grid_rowconfigure(0, weight=1)

        self.report_text = scrolledtext.ScrolledText(
            editor_shell,
            wrap="word",
            font=(self.font_mono, 12),
            bg=REPORT_BG,
            fg=INK,
            insertbackground=INK,
            relief="flat",
            borderwidth=0,
            padx=20,
            pady=18,
            selectbackground="#d7e8ef",
            selectforeground=INK,
        )
        self.report_text.grid(row=0, column=0, sticky="nsew")
        self._write_report(self.latest_report_text)

    def _build_footer(self, parent: tk.Frame) -> None:
        footer = tk.Frame(parent, bg=APP_BG)
        footer.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        footer.grid_columnconfigure(1, weight=1)

        self.status_dot = tk.Canvas(
            footer,
            width=14,
            height=14,
            bg=APP_BG,
            highlightthickness=0,
            bd=0,
        )
        self.status_dot.grid(row=0, column=0, sticky="w")
        self._paint_status_dot(GREEN)

        tk.Label(
            footer,
            textvariable=self.status_var,
            bg=APP_BG,
            fg=SLATE,
            font=(self.font_ui, 10, "bold"),
        ).grid(row=0, column=1, sticky="w", padx=(8, 0))

    def _create_card(self, parent: tk.Frame, title: str, subtitle: str) -> tk.Frame:
        card = tk.Frame(
            parent,
            bg=CARD_BG,
            highlightthickness=1,
            highlightbackground=LINE,
            padx=18,
            pady=16,
        )
        card.grid_columnconfigure(0, weight=1)
        tk.Label(
            card,
            text=title,
            bg=CARD_BG,
            fg=INK,
            font=(self.font_ui, 13, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="w")
        tk.Label(
            card,
            text=subtitle,
            bg=CARD_BG,
            fg=MUTED,
            font=(self.font_ui, 10),
            justify="left",
            wraplength=300,
            anchor="w",
        ).grid(row=1, column=0, sticky="w", pady=(4, 0))
        return card

    def _create_field_label(self, parent: tk.Frame, text: str) -> tk.Label:
        return tk.Label(
            parent,
            text=text,
            bg=CARD_BG,
            fg=TEAL,
            font=(self.font_ui, 10, "bold"),
            anchor="w",
        )

    def _build_status_row(
        self, parent: tk.Frame, label: str, variable: tk.StringVar, row: int
    ) -> None:
        row_frame = tk.Frame(parent, bg=CARD_BG)
        row_frame.grid(row=row, column=0, sticky="ew", pady=(12 if row == 2 else 10, 0))
        row_frame.grid_columnconfigure(1, weight=1)

        tk.Label(
            row_frame,
            text=label,
            bg=CARD_BG,
            fg=INK,
            font=(self.font_ui, 10, "bold"),
        ).grid(row=0, column=0, sticky="w")

        badge = self._make_pill(
            row_frame,
            textvariable=variable,
            bg=GOLD_SOFT,
            fg=GOLD,
            border=GOLD_SOFT,
            pad_x=12,
            pad_y=5,
            font=(self.font_ui, 10, "bold"),
        )
        badge.grid(row=0, column=1, sticky="e")
        self.key_status_labels.append(badge)

    def _make_info_row(
        self, parent: tk.Frame, title: str, variable: tk.StringVar, row: int
    ) -> None:
        tk.Label(
            parent,
            text=title,
            bg=CARD_BG,
            fg=MUTED,
            font=(self.font_ui, 10, "bold"),
        ).grid(row=row, column=0, sticky="nw", pady=(0, 10))
        tk.Label(
            parent,
            textvariable=variable,
            bg=CARD_BG,
            fg=INK,
            font=(self.font_ui, 11),
            justify="left",
            anchor="w",
            wraplength=430,
        ).grid(row=row, column=1, sticky="w", padx=(14, 0), pady=(0, 10))

    def _create_divider(self, parent: tk.Frame) -> tk.Frame:
        return tk.Frame(parent, bg=SOFT_LINE, height=1)

    def _make_button(
        self,
        parent: tk.Widget,
        text: str,
        command,
        variant: str,
        height: int = 1,
    ) -> tk.Button:
        if variant == "primary":
            return tk.Button(
                parent,
                text=text,
                command=command,
                bg=TEAL,
                fg="white",
                activebackground=TEAL_DARK,
                activeforeground="white",
                relief="flat",
                bd=0,
                cursor="hand2",
                font=(self.font_ui, 11, "bold"),
                padx=18,
                pady=12,
                height=height,
            )
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg="#efe8db",
            fg=INK,
            activebackground="#e6dcc9",
            activeforeground=INK,
            relief="flat",
            bd=0,
            cursor="hand2",
            font=(self.font_ui, 10, "bold"),
            padx=14,
            pady=10,
            height=height,
        )

    def _make_pill(
        self,
        parent: tk.Widget,
        text: str | None = None,
        textvariable: tk.StringVar | None = None,
        bg: str = GOLD_SOFT,
        fg: str = GOLD,
        border: str = GOLD_SOFT,
        pad_x: int = 10,
        pad_y: int = 4,
        font: tuple[str, int, str] | tuple[str, int] = ("Helvetica", 10, "bold"),
    ) -> tk.Label:
        return tk.Label(
            parent,
            text=text,
            textvariable=textvariable,
            bg=bg,
            fg=fg,
            font=font,
            padx=pad_x,
            pady=pad_y,
            highlightthickness=1,
            highlightbackground=border,
        )

    def _paint_status_dot(self, color: str) -> None:
        self.status_dot.delete("all")
        self.status_dot.create_oval(2, 2, 12, 12, fill=color, outline=color)

    def _refresh_input_status(self) -> None:
        file_text = self.file_var.get().strip()
        if not file_text:
            self.file_state_var.set("No file selected")
            self.case_name_var.set("No case loaded")
            self.file_hint_var.set("Select a .eml file from disk.")
        else:
            path = Path(file_text).expanduser()
            self.case_name_var.set(path.name)
            self.file_hint_var.set(str(path))
            if path.exists():
                self.file_state_var.set("Ready")
            else:
                self.file_state_var.set("Path missing")

        self.vt_state_var.set(self._key_state(self.vt_var.get().strip(), "VT_API_KEY"))
        self.urlscan_state_var.set(
            self._key_state(self.urlscan_var.get().strip(), "URLSCAN_API_KEY")
        )

        self._sync_badges()

    def _key_state(self, value: str, env_name: str) -> str:
        if value:
            return "Loaded"
        if os.getenv(env_name):
            return "Env fallback"
        return "Missing"

    def _sync_badges(self) -> None:
        badge_map = {
            self.file_state_var.get(): (
                GREEN_SOFT if self.file_state_var.get() == "Ready" else GOLD_SOFT,
                GREEN if self.file_state_var.get() == "Ready" else GOLD,
            ),
            "Loaded": (GREEN_SOFT, GREEN),
            "Env fallback": (GOLD_SOFT, GOLD),
            "Missing": (RED_SOFT, RED),
            "Path missing": (RED_SOFT, RED),
            "No file selected": (GOLD_SOFT, GOLD),
        }

        for label, state in zip(
            self.key_status_labels,
            (
                self.file_state_var.get(),
                self.vt_state_var.get(),
                self.urlscan_state_var.get(),
            ),
        ):
            bg, fg = badge_map.get(state, (GOLD_SOFT, GOLD))
            label.configure(bg=bg, fg=fg, highlightbackground=bg)

    def _browse_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select an email file",
            filetypes=[("Email files", "*.eml"), ("All files", "*.*")],
        )
        if selected:
            self.file_var.set(selected)

    def _load_sample_path(self) -> None:
        sample_path = Path(__file__).with_name("sample_phishing.eml")
        if sample_path.exists():
            self.file_var.set(str(sample_path.resolve()))

    def _start_analysis(self) -> None:
        if self.is_running:
            return

        file_text = self.file_var.get().strip()
        if not file_text:
            messagebox.showerror("Missing file", "Choose a .eml file before analyzing.")
            return

        eml_path = Path(file_text).expanduser()
        if not eml_path.exists():
            messagebox.showerror("File not found", f"File does not exist:\n{eml_path}")
            return

        vt_api_key = self.vt_var.get().strip() or None
        urlscan_api_key = self.urlscan_var.get().strip() or None

        self._set_running(True)
        self.status_var.set("Running analysis and collecting enrichment data...")
        self._paint_status_dot(GOLD)
        self._write_report(
            "Working...\n\nParsing the email, hashing attachments, and querying enrichment services."
        )

        worker = threading.Thread(
            target=self._run_analysis,
            args=(eml_path, vt_api_key, urlscan_api_key),
            daemon=True,
        )
        worker.start()

    def _run_analysis(
        self, eml_path: Path, vt_api_key: str | None, urlscan_api_key: str | None
    ) -> None:
        try:
            report = generate_triage_report(
                eml_path.resolve(),
                vt_api_key=vt_api_key,
                urlscan_api_key=urlscan_api_key,
            )
        except Exception as exc:  # noqa: BLE001
            self.root.after(0, lambda: self._handle_error(exc))
            return

        self.root.after(0, lambda: self._handle_success(report))

    def _handle_success(self, report: TriageReport) -> None:
        self.sender_var.set(report.from_address)
        self.return_path_var.set(report.return_path)
        self.source_var.set(report.eml_path.name)
        self.urls_var.set(str(len(report.urls)))
        self.attachments_var.set(str(len(report.attachments)))
        self.malicious_var.set(str(report.malicious_count))
        self.risk_var.set(self._risk_label(report.malicious_count))
        self._sync_risk_badge(report.malicious_count)
        self.latest_report_text = render_report(report)
        self._write_report(self.latest_report_text)
        self.status_var.set(f"Analysis complete for {report.eml_path.name}.")
        self._paint_status_dot(GREEN)
        self._set_running(False)

    def _handle_error(self, exc: Exception) -> None:
        self._set_running(False)
        self.status_var.set("Analysis failed. Review the error and try again.")
        self._paint_status_dot(RED)
        messagebox.showerror("Analysis failed", str(exc))
        self.latest_report_text = f"Analysis failed.\n\n{exc}"
        self._write_report(self.latest_report_text)

    def _risk_label(self, malicious_count: int) -> str:
        if malicious_count >= 3:
            return "High confidence malicious"
        if malicious_count >= 1:
            return "Review immediately"
        return "No malicious hits"

    def _sync_risk_badge(self, malicious_count: int) -> None:
        if self.risk_badge is None:
            return
        if malicious_count >= 3:
            bg, fg = RED_SOFT, RED
        elif malicious_count >= 1:
            bg, fg = GOLD_SOFT, GOLD
        else:
            bg, fg = GREEN_SOFT, GREEN
        self.risk_badge.configure(bg=bg, fg=fg, highlightbackground=bg)

    def _set_running(self, value: bool) -> None:
        self.is_running = value
        state = "disabled" if value else "normal"
        if self.analyze_button is not None:
            self.analyze_button.configure(state=state)
        if self.copy_button is not None:
            self.copy_button.configure(state=state)
        if self.save_button is not None:
            self.save_button.configure(state=state)

    def _write_report(self, content: str) -> None:
        if self.report_text is None:
            return
        self.report_text.configure(state="normal")
        self.report_text.delete("1.0", "end")
        self.report_text.insert("1.0", content)
        self.report_text.configure(state="disabled")

    def _copy_report(self) -> None:
        if not self.latest_report_text.strip():
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.latest_report_text)
        self.status_var.set("Report copied to clipboard.")
        self._paint_status_dot(TEAL)

    def _save_report(self) -> None:
        if not self.latest_report_text.strip():
            return

        suggested = "soc_triage_report.txt"
        if self.file_var.get().strip():
            suggested = f"{Path(self.file_var.get().strip()).stem}_triage_report.txt"

        save_path = filedialog.asksaveasfilename(
            title="Export report",
            defaultextension=".txt",
            initialfile=suggested,
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if not save_path:
            return

        Path(save_path).write_text(self.latest_report_text, encoding="utf-8")
        self.status_var.set(f"Report exported to {Path(save_path).name}.")
        self._paint_status_dot(TEAL)


def main() -> None:
    root = tk.Tk()
    PhishingTriageApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
