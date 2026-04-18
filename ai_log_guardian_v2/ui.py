
from __future__ import annotations

import copy
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from .analyzer import HybridAIAnalyzer
from .config import DEFAULT_CONFIG, load_config, save_config
from .generator import SyntheticLogGenerator
from .models import DetectionMetrics, Event, Incident, UserBehaviorProfile
from .reporting import (
    build_report_text,
    export_events_csv,
    export_events_json,
    export_incidents_csv,
    export_incidents_json,
    export_profiles_json,
)
from .utils import DATE_FMT, str_to_dt


APP_TITLE = "AI анализ журналов событий"


class ScrollableFrame(ttk.Frame):
    def __init__(self, parent, *, background: str = "#eef3f8"):
        super().__init__(parent)
        self.canvas = tk.Canvas(self, highlightthickness=0, bg=background, bd=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.window_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")

        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")

        self.inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self.canvas.bind("<Enter>", self._bind_mousewheel)
        self.canvas.bind("<Leave>", self._unbind_mousewheel)
        self.inner.bind("<Enter>", self._bind_mousewheel)
        self.inner.bind("<Leave>", self._unbind_mousewheel)

    def _on_inner_configure(self, _event=None):
        bbox = self.canvas.bbox("all")
        if bbox:
            self.canvas.configure(scrollregion=bbox)

    def _on_canvas_configure(self, event):
        self.canvas.itemconfigure(self.window_id, width=event.width)

    def _bind_mousewheel(self, _event=None):
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)
        self.canvas.bind_all("<Button-4>", self._on_mousewheel)
        self.canvas.bind_all("<Button-5>", self._on_mousewheel)

    def _unbind_mousewheel(self, _event=None):
        self.canvas.unbind_all("<MouseWheel>")
        self.canvas.unbind_all("<Button-4>")
        self.canvas.unbind_all("<Button-5>")

    def _on_mousewheel(self, event):
        if getattr(event, "num", None) == 4:
            self.canvas.yview_scroll(-1, "units")
            return
        if getattr(event, "num", None) == 5:
            self.canvas.yview_scroll(1, "units")
            return
        delta = int(-1 * (event.delta / 120)) if getattr(event, "delta", 0) else 0
        if delta:
            self.canvas.yview_scroll(delta, "units")


class AIAnalyzerProApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self._init_window_geometry()

        self.config_data = copy.deepcopy(DEFAULT_CONFIG)
        self.generator = SyntheticLogGenerator(seed=self.config_data["generator"]["seed"])
        self.analyzer = HybridAIAnalyzer(self.config_data)

        self.raw_events: list[Event] = []
        self.events: list[Event] = []
        self.incidents: list[Incident] = []
        self.users = []
        self.profiles: dict[str, UserBehaviorProfile] = {}
        self.metrics: DetectionMetrics | None = None
        self.mode_comparison: list[DetectionMetrics] = []
        self.attack_registry: dict[str, list[str]] = {}
        self.filtered_events: list[Event] = []
        self.filtered_incidents: list[Incident] = []

        self._build_style()
        self._build_ui()
        self._reset_from_config()
        self.generate_dataset()

    def _init_window_geometry(self):
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        width = max(1080, min(1580, screen_w - 80))
        height = max(760, min(980, screen_h - 90))
        self.geometry(f"{width}x{height}")
        self.minsize(min(screen_w, 980), min(screen_h, 700))
        self.ui_scale = max(0.82, min(1.0, min(width / 1580, height / 980)))
        self.compact_ui = height < 900 or screen_h < 950

    def _build_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        bg = "#eef3f8"
        scale = getattr(self, "ui_scale", 1.0)
        base_font = max(9, int(10 * scale))
        mono_font = max(8, int(9 * scale))
        header_font = max(16, int(19 * scale))
        card_value_font = max(18, int(22 * scale))
        self.configure(bg=bg)
        style.configure("TFrame", background=bg)
        style.configure("TLabelframe", background=bg)
        style.configure("TLabelframe.Label", background=bg, font=("Segoe UI", base_font, "bold"))
        style.configure("Header.TLabel", background=bg, font=("Segoe UI", header_font, "bold"), foreground="#123b63")
        style.configure("SubHeader.TLabel", background=bg, font=("Segoe UI", base_font), foreground="#4a627c")
        style.configure("CardTitle.TLabel", background="white", font=("Segoe UI", base_font), foreground="#4d647d")
        style.configure("CardValue.TLabel", background="white", font=("Segoe UI", card_value_font, "bold"), foreground="#123b63")
        style.configure("Treeview", rowheight=max(22, int(26 * scale)), font=("Consolas", mono_font))
        style.configure("Treeview.Heading", font=("Segoe UI", base_font, "bold"))
        style.map("Treeview", background=[("selected", "#d7ebff")], foreground=[("selected", "black")])
        style.configure("Accent.TButton", font=("Segoe UI", base_font, "bold"))
        style.configure("TNotebook.Tab", padding=(max(8, int(12 * scale)), max(6, int(8 * scale))))


    def _build_ui(self):
        top = ttk.Frame(self)
        top.pack(fill="x", padx=12, pady=(10 if not self.compact_ui else 8, 4))
        ttk.Label(top, text=APP_TITLE, style="Header.TLabel").pack(anchor="w")
        ttk.Label(
            top,
            text=(
                "Генерация реалистичных журналов, поведенческий профиль пользователей, "
                "инциденты с привязкой к событиям, метрики качества и отчёт для научной статьи."
            ),
            style="SubHeader.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self.tab_dashboard = ttk.Frame(self.notebook)
        self.tab_logs = ttk.Frame(self.notebook)
        self.tab_incidents = ttk.Frame(self.notebook)
        self.tab_profiles = ttk.Frame(self.notebook)
        self.tab_report = ttk.Frame(self.notebook)
        self.tab_settings = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_dashboard, text="Панель и генератор")
        self.notebook.add(self.tab_logs, text="Журнал событий")
        self.notebook.add(self.tab_incidents, text="Инциденты")
        self.notebook.add(self.tab_profiles, text="Профили")
        self.notebook.add(self.tab_report, text="Метрики и отчёт")
        self.notebook.add(self.tab_settings, text="Настройки")

        self._build_dashboard_tab()
        self._build_logs_tab()
        self._build_incidents_tab()
        self._build_profiles_tab()
        self._build_report_tab()
        self._build_settings_tab()

    def _card(self, parent, title, variable):
        frame = tk.Frame(parent, bg="white", bd=1, relief="solid")
        ttk.Label(frame, text=title, style="CardTitle.TLabel").pack(anchor="w", padx=12, pady=(10, 2))
        ttk.Label(frame, textvariable=variable, style="CardValue.TLabel").pack(anchor="w", padx=12, pady=(0, 12))
        return frame

    def _build_dashboard_tab(self):
        cards = ttk.Frame(self.tab_dashboard)
        cards.pack(fill="x", padx=6, pady=6)
        self.total_events_var = tk.StringVar(value="0")
        self.suspicious_var = tk.StringVar(value="0")
        self.incidents_var = tk.StringVar(value="0")
        self.tp_var = tk.StringVar(value="0")
        self.fp_var = tk.StringVar(value="0")
        self.f1_var = tk.StringVar(value="0.000")
        for idx, (title, var) in enumerate([
            ("Всего событий", self.total_events_var),
            ("Подозрительных", self.suspicious_var),
            ("Инцидентов", self.incidents_var),
            ("TP", self.tp_var),
            ("FP", self.fp_var),
            ("F1", self.f1_var),
        ]):
            card = self._card(cards, title, var)
            card.grid(row=0, column=idx, sticky="nsew", padx=4, pady=4)
            cards.columnconfigure(idx, weight=1)

        body = ttk.Panedwindow(self.tab_dashboard, orient="horizontal")
        body.pack(fill="both", expand=True, padx=6, pady=6)

        left_outer = ttk.LabelFrame(body, text="Управление набором данных")
        right = ttk.Frame(body)
        body.add(left_outer, weight=0)
        body.add(right, weight=1)

        left_scroll = ScrollableFrame(left_outer)
        left_scroll.pack(fill="both", expand=True, padx=2, pady=2)
        left = left_scroll.inner

        self.mode_var = tk.StringVar(value="hybrid")
        self.user_count_var = tk.IntVar(value=28)
        self.days_var = tk.IntVar(value=7)
        self.normal_events_var = tk.IntVar(value=520)
        self.seed_var = tk.StringVar(value="42")

        scenario_cfg = self.config_data["generator"]["scenarios"]
        self.scenario_vars = {
            key: tk.BooleanVar(value=value)
            for key, value in scenario_cfg.items()
        }

        row = 0
        ttk.Label(
            left,
            text="Панель автоматически масштабируется под экран. Если блок управления не помещается по высоте, используйте прокрутку колёсиком мыши.",
            wraplength=320,
            justify="left",
        ).grid(row=row, column=0, columnspan=2, sticky="ew", padx=8, pady=(8, 4))
        row += 1

        ttk.Label(left, text="Режим анализа").grid(row=row, column=0, sticky="w", padx=8, pady=(6, 2))
        mode_combo = ttk.Combobox(left, textvariable=self.mode_var, values=["rules", "behavior", "hybrid"], state="readonly", width=26)
        mode_combo.grid(row=row, column=1, sticky="ew", padx=8, pady=(6, 2))
        row += 1

        for label, var in [
            ("Число пользователей", self.user_count_var),
            ("Глубина, дней", self.days_var),
            ("Нормальных событий", self.normal_events_var),
        ]:
            ttk.Label(left, text=label).grid(row=row, column=0, sticky="w", padx=8, pady=2)
            ttk.Entry(left, textvariable=var, width=14).grid(row=row, column=1, sticky="ew", padx=8, pady=2)
            row += 1

        ttk.Label(left, text="Seed").grid(row=row, column=0, sticky="w", padx=8, pady=2)
        ttk.Entry(left, textvariable=self.seed_var, width=14).grid(row=row, column=1, sticky="ew", padx=8, pady=2)
        row += 1

        ttk.Separator(left, orient="horizontal").grid(row=row, column=0, columnspan=2, sticky="ew", padx=8, pady=(8, 8))
        row += 1

        ttk.Label(left, text="Сценарии атак").grid(row=row, column=0, columnspan=2, sticky="w", padx=8, pady=(0, 4))
        row += 1
        labels = {
            "brute_force": "Brute force",
            "password_spraying": "Password spraying",
            "impossible_travel": "Impossible travel",
            "blocked_account": "Blocked account",
            "stealth_attack": "Stealth attack",
            "service_account_abuse": "Service account abuse",
            "credential_stuffing": "Credential stuffing",
        }
        for key, var in self.scenario_vars.items():
            ttk.Checkbutton(left, text=labels.get(key, key), variable=var).grid(row=row, column=0, columnspan=2, sticky="w", padx=8, pady=1)
            row += 1

        ttk.Separator(left, orient="horizontal").grid(row=row, column=0, columnspan=2, sticky="ew", padx=8, pady=(8, 8))
        row += 1

        buttons = [
            ("Сгенерировать и проанализировать", self.generate_dataset, "Accent.TButton"),
            ("Сравнить режимы", self.compare_modes, "TButton"),
            ("Импорт CSV/JSON", self.import_events, "TButton"),
            ("Экспорт всех событий", lambda: self.export_events(all_events=True), "TButton"),
            ("Экспорт видимых событий", lambda: self.export_events(all_events=False), "TButton"),
            ("Экспорт инцидентов", self.export_incidents, "TButton"),
            ("Сохранить профили", self.export_profiles, "TButton"),
            ("Обновить отчёт", self.refresh_report, "TButton"),
        ]
        for index, (label, callback, style_name) in enumerate(buttons):
            current_row = row + index // 2
            current_col = index % 2
            ttk.Button(left, text=label, command=callback, style=style_name).grid(
                row=current_row,
                column=current_col,
                sticky="ew",
                padx=8,
                pady=4,
            )
        row += (len(buttons) + 1) // 2

        left.columnconfigure(0, weight=1)
        left.columnconfigure(1, weight=1)

        charts_top = ttk.Frame(right)
        charts_top.pack(fill="both", expand=True)
        chart_frame_1 = ttk.LabelFrame(charts_top, text="Распределение уровней риска")
        chart_frame_1.pack(side="left", fill="both", expand=True, padx=(0, 6))
        chart_frame_2 = ttk.LabelFrame(charts_top, text="Пользователи с наибольшим риском")
        chart_frame_2.pack(side="left", fill="both", expand=True, padx=(6, 0))
        self.severity_canvas = tk.Canvas(chart_frame_1, bg="white", highlightthickness=0)
        self.severity_canvas.pack(fill="both", expand=True, padx=4, pady=4)
        self.user_risk_canvas = tk.Canvas(chart_frame_2, bg="white", highlightthickness=0)
        self.user_risk_canvas.pack(fill="both", expand=True, padx=4, pady=4)

        bottom = ttk.LabelFrame(right, text="Краткий аналитический срез")
        bottom.pack(fill="both", expand=True, pady=(8, 0))
        text_height = 10 if self.compact_ui else 12
        self.dashboard_text = ScrolledText(bottom, height=text_height, wrap="word", font=("Consolas", max(9, int(10 * self.ui_scale))))
        self.dashboard_text.pack(fill="both", expand=True, padx=6, pady=6)

    def _build_logs_tab(self):
        top = ttk.LabelFrame(self.tab_logs, text="Фильтры")
        top.pack(fill="x", padx=8, pady=8)

        self.search_var = tk.StringVar()
        self.severity_filter_var = tk.StringVar(value="ALL")
        self.role_filter_var = tk.StringVar(value="ALL")
        self.outcome_filter_var = tk.StringVar(value="ALL")
        self.date_from_var = tk.StringVar()
        self.date_to_var = tk.StringVar()
        self.only_suspicious_var = tk.BooleanVar(value=False)

        widgets = [
            ("Поиск", ttk.Entry(top, textvariable=self.search_var, width=22)),
            ("Severity", ttk.Combobox(top, textvariable=self.severity_filter_var, values=["ALL", "INFO", "MEDIUM", "HIGH", "CRITICAL"], state="readonly", width=12)),
            ("Роль", ttk.Combobox(top, textvariable=self.role_filter_var, values=["ALL", "Администратор", "Оператор", "Пользователь", "Сервисная учётная запись"], state="readonly", width=24)),
            ("Исход", ttk.Combobox(top, textvariable=self.outcome_filter_var, values=["ALL", "SUCCESS", "FAILURE"], state="readonly", width=12)),
            ("Дата с", ttk.Entry(top, textvariable=self.date_from_var, width=19)),
            ("Дата по", ttk.Entry(top, textvariable=self.date_to_var, width=19)),
        ]
        for idx, (label, widget) in enumerate(widgets):
            ttk.Label(top, text=label).grid(row=0, column=idx * 2, sticky="w", padx=6, pady=6)
            widget.grid(row=0, column=idx * 2 + 1, sticky="ew", padx=6, pady=6)
        ttk.Checkbutton(top, text="Только подозрительные", variable=self.only_suspicious_var).grid(row=0, column=len(widgets) * 2, sticky="w", padx=8)
        ttk.Button(top, text="Применить", command=self.apply_event_filters).grid(row=0, column=len(widgets) * 2 + 1, sticky="ew", padx=8)
        for idx in range(len(widgets) * 2 + 2):
            top.columnconfigure(idx, weight=1 if idx % 2 == 1 else 0)

        body = ttk.Frame(self.tab_logs)
        body.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        left = ttk.Frame(body)
        left.pack(side="left", fill="both", expand=True)
        right = ttk.LabelFrame(body, text="Детали события и explainability")
        right.pack(side="left", fill="both", expand=False, padx=(8, 0))

        columns = ("timestamp", "username", "role", "country", "device", "event_type", "outcome", "score", "severity", "attack_type")
        self.events_tree = ttk.Treeview(left, columns=columns, show="headings", height=25)
        headers = {
            "timestamp": "Время",
            "username": "Пользователь",
            "role": "Роль",
            "country": "Страна",
            "device": "Устройство",
            "event_type": "Тип",
            "outcome": "Исход",
            "score": "Score",
            "severity": "Severity",
            "attack_type": "Ground truth",
        }
        widths = {"timestamp": 145, "username": 120, "role": 170, "country": 80, "device": 135, "event_type": 120, "outcome": 78, "score": 70, "severity": 88, "attack_type": 130}
        for key in columns:
            self.events_tree.heading(key, text=headers[key])
            self.events_tree.column(key, width=widths[key], anchor="center")
        self.events_tree.pack(side="left", fill="both", expand=True)
        yscroll = ttk.Scrollbar(left, orient="vertical", command=self.events_tree.yview)
        self.events_tree.configure(yscrollcommand=yscroll.set)
        yscroll.pack(side="right", fill="y")
        self.events_tree.bind("<<TreeviewSelect>>", self.on_event_select)

        detail_width = 46 if self.compact_ui else 58
        self.event_detail_text = ScrolledText(right, width=detail_width, wrap="word", font=("Consolas", max(9, int(10 * self.ui_scale))))
        self.event_detail_text.pack(fill="both", expand=True, padx=6, pady=6)

    def _build_incidents_tab(self):
        body = ttk.Frame(self.tab_incidents)
        body.pack(fill="both", expand=True, padx=8, pady=8)

        left = ttk.Frame(body)
        left.pack(side="left", fill="both", expand=True)
        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        self.incidents_tree = ttk.Treeview(
            left,
            columns=("id", "type", "severity", "confidence", "start", "end", "events", "truth"),
            show="headings",
            height=12,
        )
        headings = {
            "id": "ID",
            "type": "Тип инцидента",
            "severity": "Severity",
            "confidence": "Confidence",
            "start": "Начало",
            "end": "Конец",
            "events": "Событий",
            "truth": "Ground truth",
        }
        widths = {"id": 90, "type": 230, "severity": 90, "confidence": 90, "start": 145, "end": 145, "events": 78, "truth": 130}
        for key in self.incidents_tree["columns"]:
            self.incidents_tree.heading(key, text=headings[key])
            self.incidents_tree.column(key, width=widths[key], anchor="center")
        self.incidents_tree.pack(fill="both", expand=True)
        self.incidents_tree.bind("<<TreeviewSelect>>", self.on_incident_select)

        bottom_left = ttk.LabelFrame(left, text="Описание инцидента")
        bottom_left.pack(fill="both", expand=True, pady=(8, 0))
        self.incident_detail_text = ScrolledText(bottom_left, height=10, wrap="word", font=("Consolas", max(9, int(10 * self.ui_scale))))
        self.incident_detail_text.pack(fill="both", expand=True, padx=6, pady=6)

        evidence_frame = ttk.LabelFrame(right, text="Связанные события")
        evidence_frame.pack(fill="both", expand=True)

        self.incident_events_tree = ttk.Treeview(
            evidence_frame,
            columns=("event_id", "timestamp", "username", "ip", "score", "severity", "tags"),
            show="headings",
        )
        headings2 = {
            "event_id": "Event ID",
            "timestamp": "Время",
            "username": "Пользователь",
            "ip": "IP",
            "score": "Score",
            "severity": "Severity",
            "tags": "Теги",
        }
        widths2 = {"event_id": 100, "timestamp": 145, "username": 120, "ip": 120, "score": 70, "severity": 90, "tags": 320}
        for key in self.incident_events_tree["columns"]:
            self.incident_events_tree.heading(key, text=headings2[key])
            self.incident_events_tree.column(key, width=widths2[key], anchor="center")
        self.incident_events_tree.pack(fill="both", expand=True, padx=4, pady=4)

    def _build_profiles_tab(self):
        controls = ttk.LabelFrame(self.tab_profiles, text="Профиль пользователя")
        controls.pack(fill="x", padx=8, pady=8)
        self.profile_user_var = tk.StringVar()
        self.profile_combo = ttk.Combobox(controls, textvariable=self.profile_user_var, state="readonly", width=40)
        self.profile_combo.grid(row=0, column=0, sticky="w", padx=6, pady=6)
        self.profile_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_profile_view())
        ttk.Button(controls, text="Обновить профиль", command=self.refresh_profile_view).grid(row=0, column=1, padx=6, pady=6)

        body = ttk.Frame(self.tab_profiles)
        body.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        left = ttk.LabelFrame(body, text="Содержимое профиля")
        left.pack(side="left", fill="both", expand=True)
        right = ttk.LabelFrame(body, text="Аномалии пользователя")
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        self.profile_text = ScrolledText(left, wrap="word", font=("Consolas", max(9, int(10 * self.ui_scale))))
        self.profile_text.pack(fill="both", expand=True, padx=6, pady=6)

        self.profile_canvas = tk.Canvas(right, bg="white", highlightthickness=0, height=240)
        self.profile_canvas.pack(fill="x", padx=6, pady=6)

        self.profile_events_tree = ttk.Treeview(
            right,
            columns=("timestamp", "country", "device", "score", "severity", "desc"),
            show="headings",
            height=12,
        )
        for key, label, width in [
            ("timestamp", "Время", 145),
            ("country", "Страна", 70),
            ("device", "Устройство", 135),
            ("score", "Score", 70),
            ("severity", "Severity", 90),
            ("desc", "Описание", 330),
        ]:
            self.profile_events_tree.heading(key, text=label)
            self.profile_events_tree.column(key, width=width, anchor="center")
        self.profile_events_tree.pack(fill="both", expand=True, padx=6, pady=(0, 6))

    def _build_report_tab(self):
        top = ttk.Frame(self.tab_report)
        top.pack(fill="x", padx=8, pady=8)
        ttk.Button(top, text="Пересчитать сравнение режимов", command=self.compare_modes).pack(side="left", padx=4)
        ttk.Button(top, text="Сгенерировать отчёт", command=self.refresh_report).pack(side="left", padx=4)
        ttk.Button(top, text="Сохранить отчёт", command=self.save_report).pack(side="left", padx=4)

        body = ttk.Frame(self.tab_report)
        body.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        left = ttk.LabelFrame(body, text="Метрики по режимам")
        left.pack(side="left", fill="both", expand=True)
        right = ttk.LabelFrame(body, text="Текст отчёта")
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        self.metrics_tree = ttk.Treeview(
            left,
            columns=("mode", "precision", "recall", "accuracy", "f1", "fp_rate", "tp", "fp", "fn", "tn"),
            show="headings",
            height=10,
        )
        for key, label, width in [
            ("mode", "Режим", 160),
            ("precision", "Precision", 90),
            ("recall", "Recall", 90),
            ("accuracy", "Accuracy", 90),
            ("f1", "F1", 80),
            ("fp_rate", "FP rate", 80),
            ("tp", "TP", 60),
            ("fp", "FP", 60),
            ("fn", "FN", 60),
            ("tn", "TN", 60),
        ]:
            self.metrics_tree.heading(key, text=label)
            self.metrics_tree.column(key, width=width, anchor="center")
        self.metrics_tree.pack(fill="both", expand=True, padx=6, pady=6)

        self.report_text = ScrolledText(right, wrap="word", font=("Consolas", max(9, int(10 * self.ui_scale))))
        self.report_text.pack(fill="both", expand=True, padx=6, pady=6)

    def _build_settings_tab(self):
        top = ttk.Frame(self.tab_settings)
        top.pack(fill="x", padx=8, pady=8)
        ttk.Button(top, text="Применить JSON", command=self.apply_config_json).pack(side="left", padx=4)
        ttk.Button(top, text="Загрузить JSON", command=self.load_config_json).pack(side="left", padx=4)
        ttk.Button(top, text="Сохранить JSON", command=self.save_config_json).pack(side="left", padx=4)
        ttk.Button(top, text="Сбросить к default", command=self.reset_config_default).pack(side="left", padx=4)

        self.config_text = ScrolledText(self.tab_settings, wrap="word", font=("Consolas", max(9, int(10 * self.ui_scale))))
        self.config_text.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _reset_from_config(self):
        gen = self.config_data["generator"]
        self.user_count_var.set(gen["user_count"])
        self.days_var.set(gen["days"])
        self.normal_events_var.set(gen["normal_events"])
        self.seed_var.set(str(gen["seed"]))
        for key, value in gen["scenarios"].items():
            if key in self.scenario_vars:
                self.scenario_vars[key].set(value)
        self.config_text.delete("1.0", "end")
        self.config_text.insert("1.0", json.dumps(self.config_data, ensure_ascii=False, indent=2))

    def _sync_config_from_inputs(self):
        self.config_data["generator"]["user_count"] = int(self.user_count_var.get())
        self.config_data["generator"]["days"] = int(self.days_var.get())
        self.config_data["generator"]["normal_events"] = int(self.normal_events_var.get())
        self.config_data["generator"]["seed"] = int(self.seed_var.get())
        for key, var in self.scenario_vars.items():
            self.config_data["generator"]["scenarios"][key] = bool(var.get())
        self.analyzer.update_config(self.config_data)

    def generate_dataset(self):
        try:
            self._sync_config_from_inputs()
            self.generator = SyntheticLogGenerator(seed=int(self.seed_var.get()))
            self.raw_events, self.users, self.attack_registry = self.generator.generate(
                user_count=int(self.user_count_var.get()),
                days=int(self.days_var.get()),
                normal_events=int(self.normal_events_var.get()),
                scenarios={key: var.get() for key, var in self.scenario_vars.items()},
            )
            self.run_analysis()
        except Exception as exc:
            messagebox.showerror("Ошибка", f"Не удалось сгенерировать набор данных:\n{exc}")

    def run_analysis(self):
        mode = self.mode_var.get()
        self.events, self.incidents, self.profiles, self.metrics = self.analyzer.analyze(self.raw_events, mode=mode)
        self.mode_comparison = self.analyzer.compare_modes(self.raw_events)
        self.apply_event_filters()
        self.refresh_dashboard()
        self.refresh_incidents_view()
        self.refresh_profile_users()
        self.refresh_report()

    def compare_modes(self):
        if not self.raw_events:
            return
        self.mode_comparison = self.analyzer.compare_modes(self.raw_events)
        self.refresh_metrics_view()
        self.refresh_report()
        self.notebook.select(self.tab_report)

    def apply_event_filters(self):
        events = list(self.events)
        search = self.search_var.get().strip().lower()
        severity = self.severity_filter_var.get()
        role = self.role_filter_var.get()
        outcome = self.outcome_filter_var.get()
        date_from = self.date_from_var.get().strip()
        date_to = self.date_to_var.get().strip()

        def date_ok(ev: Event) -> bool:
            ts = str_to_dt(ev.timestamp)
            if date_from:
                try:
                    if ts < str_to_dt(date_from):
                        return False
                except ValueError:
                    pass
            if date_to:
                try:
                    if ts > str_to_dt(date_to):
                        return False
                except ValueError:
                    pass
            return True

        filtered = []
        for event in events:
            hay = " ".join([event.username, event.source_ip, event.device, event.country, event.description]).lower()
            if search and search not in hay:
                continue
            if severity != "ALL" and event.severity != severity:
                continue
            if role != "ALL" and event.role != role:
                continue
            if outcome != "ALL" and event.outcome != outcome:
                continue
            if self.only_suspicious_var.get() and not event.predicted_suspicious:
                continue
            if not date_ok(event):
                continue
            filtered.append(event)
        self.filtered_events = filtered
        self.refresh_events_view()

    def refresh_events_view(self):
        for item in self.events_tree.get_children():
            self.events_tree.delete(item)
        for event in self.filtered_events:
            self.events_tree.insert(
                "",
                "end",
                iid=event.event_id,
                values=(
                    event.timestamp,
                    event.username,
                    event.role,
                    event.country,
                    event.device,
                    event.event_type,
                    event.outcome,
                    f"{event.final_score:.1f}",
                    event.severity,
                    event.attack_type or "—",
                ),
                tags=(event.severity,),
            )
        self.events_tree.tag_configure("HIGH", background="#fff1cc")
        self.events_tree.tag_configure("CRITICAL", background="#ffd8d8")
        self.events_tree.tag_configure("MEDIUM", background="#eef8ff")

    def on_event_select(self, _event=None):
        selection = self.events_tree.selection()
        if not selection:
            return
        event_id = selection[0]
        event = next((item for item in self.events if item.event_id == event_id), None)
        if not event:
            return
        lines = [
            f"Event ID: {event.event_id}",
            f"Время: {event.timestamp}",
            f"Пользователь: {event.username} ({event.role})",
            f"IP / страна / город: {event.source_ip} | {event.country} | {event.city}",
            f"Устройство: {event.device}",
            f"Тип / исход: {event.event_type} / {event.outcome}",
            f"Метод аутентификации: {event.auth_method}",
            f"Ground truth: {'attack' if event.is_attack else 'normal'} | {event.attack_type or '—'} | scenario={event.scenario_id or '—'}",
            f"Итоговый score: {event.final_score:.1f} | severity={event.severity}",
            f"Score by mode: rules={event.mode_scores.get('rules', 0):.1f}, behavior={event.mode_scores.get('behavior', 0):.1f}, hybrid={event.mode_scores.get('hybrid', 0):.1f}",
            "",
            "Компоненты риска:",
        ]
        for name, value in event.score_components.items():
            lines.append(f"  - {name}: {value:.1f}")
        lines.append("")
        lines.append("Причины:")
        for reason in event.reasons:
            lines.append(f"  - {reason}")
        lines.append("")
        lines.append("Теги:")
        lines.append("  " + ", ".join(event.evidence_tags))
        lines.append("")
        lines.append("Описание:")
        lines.append(event.description)
        self.event_detail_text.delete("1.0", "end")
        self.event_detail_text.insert("1.0", "\n".join(lines))

    def refresh_incidents_view(self):
        for item in self.incidents_tree.get_children():
            self.incidents_tree.delete(item)
        self.filtered_incidents = list(self.incidents)
        for incident in self.filtered_incidents:
            self.incidents_tree.insert(
                "",
                "end",
                iid=incident.incident_id,
                values=(
                    incident.incident_id,
                    incident.incident_type,
                    incident.severity,
                    f"{incident.confidence:.1f}",
                    incident.start_time,
                    incident.end_time,
                    len(incident.event_ids),
                    incident.attack_type_truth or "—",
                ),
                tags=(incident.severity,),
            )
        self.incidents_tree.tag_configure("HIGH", background="#fff1cc")
        self.incidents_tree.tag_configure("CRITICAL", background="#ffd8d8")
        self.incidents_tree.tag_configure("MEDIUM", background="#eef8ff")
        if self.incidents:
            self.incidents_tree.selection_set(self.incidents_tree.get_children()[0])
            self.on_incident_select()

    def on_incident_select(self, _event=None):
        selection = self.incidents_tree.selection()
        if not selection:
            return
        inc_id = selection[0]
        incident = next((item for item in self.incidents if item.incident_id == inc_id), None)
        if not incident:
            return
        lines = [
            f"Incident ID: {incident.incident_id}",
            f"Тип: {incident.incident_type}",
            f"Severity: {incident.severity}",
            f"Confidence: {incident.confidence:.1f}",
            f"Время: {incident.start_time} — {incident.end_time}",
            f"Detection mode: {incident.detection_mode}",
            f"Ground truth type: {incident.attack_type_truth or '—'}",
            f"Сущности: {', '.join(incident.entities)}",
            "",
            "Сводка:",
            incident.summary,
            "",
            "Связанные события:",
            ", ".join(incident.event_ids),
        ]
        self.incident_detail_text.delete("1.0", "end")
        self.incident_detail_text.insert("1.0", "\n".join(lines))

        for item in self.incident_events_tree.get_children():
            self.incident_events_tree.delete(item)
        related = [event for event in self.events if event.event_id in set(incident.event_ids)]
        related.sort(key=lambda e: e.timestamp)
        for event in related:
            self.incident_events_tree.insert(
                "",
                "end",
                values=(
                    event.event_id,
                    event.timestamp,
                    event.username,
                    event.source_ip,
                    f"{event.final_score:.1f}",
                    event.severity,
                    ", ".join(event.evidence_tags[:4]),
                ),
            )

    def refresh_profile_users(self):
        usernames = sorted(self.profiles)
        self.profile_combo["values"] = usernames
        if usernames:
            self.profile_user_var.set(usernames[0])
            self.refresh_profile_view()

    def refresh_profile_view(self):
        username = self.profile_user_var.get()
        self.profile_text.delete("1.0", "end")
        for item in self.profile_events_tree.get_children():
            self.profile_events_tree.delete(item)
        self.profile_canvas.delete("all")
        if not username or username not in self.profiles:
            return
        profile = self.profiles[username]
        self.profile_text.insert("1.0", "\n".join(profile.to_lines()))
        user_events = [event for event in self.events if event.username == username and event.predicted_suspicious]
        user_events.sort(key=lambda e: e.final_score, reverse=True)
        for event in user_events[:20]:
            self.profile_events_tree.insert(
                "",
                "end",
                values=(event.timestamp, event.country, event.device, f"{event.final_score:.1f}", event.severity, event.description),
            )
        self._draw_histogram(
            self.profile_canvas,
            profile.hour_histogram,
            title=f"Гистограмма типичных часов входа для {username}",
            x_label="Час",
        )

    def refresh_dashboard(self):
        self.total_events_var.set(str(len(self.events)))
        suspicious = [event for event in self.events if event.predicted_suspicious]
        self.suspicious_var.set(str(len(suspicious)))
        self.incidents_var.set(str(len(self.incidents)))
        if self.metrics:
            self.tp_var.set(str(self.metrics.tp))
            self.fp_var.set(str(self.metrics.fp))
            self.f1_var.set(f"{self.metrics.f1:.3f}")
        self._draw_bar_chart(
            self.severity_canvas,
            Counter(event.severity for event in self.events),
            title="Severity",
        )
        user_scores = defaultdict(float)
        for event in self.events:
            user_scores[event.username] += event.final_score
        top_users = dict(sorted(user_scores.items(), key=lambda item: item[1], reverse=True)[:8])
        self._draw_bar_chart(self.user_risk_canvas, top_users, title="Top risk users")

        summary_lines = [
            f"Текущий режим: {self.mode_var.get()}",
            f"Событий в наборе: {len(self.events)}",
            f"Подозрительных: {len(suspicious)}",
            f"Инцидентов: {len(self.incidents)}",
            "",
            "Распределение ground truth атак:",
        ]
        truth_counter = Counter(event.attack_type for event in self.events if event.is_attack)
        if truth_counter:
            for key, count in truth_counter.items():
                summary_lines.append(f"  - {key}: {count}")
        else:
            summary_lines.append("  - Нет размеченных атак (например, импортированный внешний лог).")
        summary_lines.append("")
        summary_lines.append("Самые частые explainability-теги:")
        explain_counter = Counter(tag for event in suspicious for tag in event.evidence_tags)
        for key, count in explain_counter.most_common(8):
            summary_lines.append(f"  - {key}: {count}")
        if self.metrics:
            summary_lines.extend([
                "",
                "Ключевые метрики:",
                f"  - Precision={self.metrics.precision:.3f}",
                f"  - Recall={self.metrics.recall:.3f}",
                f"  - Accuracy={self.metrics.accuracy:.3f}",
                f"  - F1={self.metrics.f1:.3f}",
                f"  - FP rate={self.metrics.false_positive_rate:.3f}",
            ])
        self.dashboard_text.delete("1.0", "end")
        self.dashboard_text.insert("1.0", "\n".join(summary_lines))

    def refresh_metrics_view(self):
        for item in self.metrics_tree.get_children():
            self.metrics_tree.delete(item)
        for metric in self.mode_comparison:
            self.metrics_tree.insert(
                "",
                "end",
                values=(
                    metric.mode,
                    f"{metric.precision:.3f}",
                    f"{metric.recall:.3f}",
                    f"{metric.accuracy:.3f}",
                    f"{metric.f1:.3f}",
                    f"{metric.false_positive_rate:.3f}",
                    metric.tp,
                    metric.fp,
                    metric.fn,
                    metric.tn,
                ),
            )

    def refresh_report(self):
        if not self.metrics:
            return
        self.refresh_metrics_view()
        report = build_report_text(
            self.events,
            self.incidents,
            self.metrics,
            self.mode_comparison,
            self.profiles,
        )
        self.report_text.delete("1.0", "end")
        self.report_text.insert("1.0", report)

    def _draw_bar_chart(self, canvas: tk.Canvas, data: dict, title: str = ""):
        canvas.update_idletasks()
        w = max(canvas.winfo_width(), 320)
        h = max(canvas.winfo_height(), 220)
        canvas.delete("all")
        canvas.create_text(w / 2, 16, text=title, font=("Segoe UI", 11, "bold"), fill="#123b63")
        if not data:
            canvas.create_text(w / 2, h / 2, text="Нет данных", font=("Segoe UI", 12), fill="#666")
            return
        items = list(data.items())
        max_val = max(value for _label, value in items) or 1
        left_pad, right_pad, top_pad, bottom_pad = 40, 20, 30, 40
        chart_w = w - left_pad - right_pad
        chart_h = h - top_pad - bottom_pad
        bar_w = max(18, chart_w / max(len(items), 1) * 0.6)
        gap = chart_w / max(len(items), 1)
        for idx, (label, value) in enumerate(items):
            x0 = left_pad + idx * gap + (gap - bar_w) / 2
            x1 = x0 + bar_w
            bar_h = (value / max_val) * (chart_h - 10)
            y1 = top_pad + chart_h
            y0 = y1 - bar_h
            fill = "#71a6d2" if idx % 2 == 0 else "#a4c7e5"
            canvas.create_rectangle(x0, y0, x1, y1, fill=fill, outline="#467099")
            canvas.create_text((x0 + x1) / 2, y0 - 10, text=str(round(value, 1) if isinstance(value, float) else value), font=("Segoe UI", 9))
            canvas.create_text((x0 + x1) / 2, y1 + 12, text=str(label), font=("Segoe UI", 8), angle=0)

    def _draw_histogram(self, canvas: tk.Canvas, data: dict[int, int], title: str, x_label: str = ""):
        normalized = {str(k): v for k, v in sorted(data.items())}
        self._draw_bar_chart(canvas, normalized, title=title)

    def export_events(self, all_events: bool = True):
        events = self.events if all_events else self.filtered_events
        if not events:
            messagebox.showinfo("Экспорт", "Нет событий для экспорта.")
            return
        path = filedialog.asksaveasfilename(
            title="Сохранить события",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("JSON", "*.json")],
        )
        if not path:
            return
        target = Path(path)
        if target.suffix.lower() == ".json":
            export_events_json(events, target)
        else:
            export_events_csv(events, target)
        messagebox.showinfo("Экспорт", f"Сохранено: {target}")

    def export_incidents(self):
        if not self.incidents:
            messagebox.showinfo("Экспорт", "Нет инцидентов для экспорта.")
            return
        path = filedialog.asksaveasfilename(
            title="Сохранить инциденты",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("JSON", "*.json")],
        )
        if not path:
            return
        target = Path(path)
        if target.suffix.lower() == ".json":
            export_incidents_json(self.incidents, target)
        else:
            export_incidents_csv(self.incidents, target)
        messagebox.showinfo("Экспорт", f"Сохранено: {target}")

    def export_profiles(self):
        if not self.profiles:
            messagebox.showinfo("Экспорт", "Нет профилей для экспорта.")
            return
        path = filedialog.asksaveasfilename(
            title="Сохранить профили",
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
        )
        if not path:
            return
        target = export_profiles_json(self.profiles, path)
        messagebox.showinfo("Экспорт", f"Сохранено: {target}")

    def save_report(self):
        report = self.report_text.get("1.0", "end").strip()
        if not report:
            return
        path = filedialog.asksaveasfilename(
            title="Сохранить отчёт",
            defaultextension=".txt",
            filetypes=[("TXT", "*.txt")],
        )
        if not path:
            return
        Path(path).write_text(report, encoding="utf-8")
        messagebox.showinfo("Отчёт", f"Сохранено: {path}")

    def import_events(self):
        path = filedialog.askopenfilename(
            title="Импорт событий",
            filetypes=[("CSV/JSON", "*.csv *.json"), ("CSV", "*.csv"), ("JSON", "*.json")],
        )
        if not path:
            return
        try:
            imported: list[Event] = []
            target = Path(path)
            if target.suffix.lower() == ".json":
                payload = json.loads(target.read_text(encoding="utf-8"))
            else:
                with target.open("r", encoding="utf-8-sig", newline="") as handle:
                    payload = list(csv.DictReader(handle))

            for row in payload:
                reasons = row.get("reasons", "")
                evidence_tags = row.get("evidence_tags", "")
                mode_scores = row.get("mode_scores", {})
                score_components = row.get("score_components", {})
                if isinstance(mode_scores, str):
                    try:
                        mode_scores = json.loads(mode_scores)
                    except Exception:
                        mode_scores = {}
                if isinstance(score_components, str):
                    try:
                        score_components = json.loads(score_components)
                    except Exception:
                        score_components = {}
                event = Event(
                    event_id=row.get("event_id", f"IMPORTED-{len(imported)+1:05d}"),
                    timestamp=row.get("timestamp"),
                    username=row.get("username", "unknown"),
                    role=row.get("role", "Пользователь"),
                    source_ip=row.get("source_ip", "0.0.0.0"),
                    country=row.get("country", "RU"),
                    city=row.get("city", row.get("country", "RU")),
                    device=row.get("device", "Imported-Device"),
                    event_type=row.get("event_type", "LOGIN_SUCCESS"),
                    outcome=row.get("outcome", "SUCCESS"),
                    auth_method=row.get("auth_method", "PASSWORD"),
                    description=row.get("description", "Импортированное событие"),
                    is_attack=str(row.get("is_attack", "False")).lower() in {"true", "1", "yes"},
                    attack_type=row.get("attack_type", ""),
                    scenario_id=row.get("scenario_id", ""),
                    source_kind="imported",
                    final_score=float(row.get("final_score", 0) or 0),
                    severity=row.get("severity", "INFO"),
                    predicted_suspicious=str(row.get("predicted_suspicious", "False")).lower() in {"true", "1", "yes"},
                    mode_scores=mode_scores if isinstance(mode_scores, dict) else {},
                    score_components=score_components if isinstance(score_components, dict) else {},
                    reasons=[item.strip() for item in str(reasons).split("|") if item.strip()],
                    evidence_tags=[item.strip() for item in str(evidence_tags).split("|") if item.strip()],
                )
                imported.append(event)
            self.raw_events = imported
            self.run_analysis()
            messagebox.showinfo("Импорт", f"Импортировано событий: {len(imported)}")
        except Exception as exc:
            messagebox.showerror("Импорт", f"Не удалось импортировать лог:\n{exc}")

    def apply_config_json(self):
        try:
            data = json.loads(self.config_text.get("1.0", "end"))
            self.config_data = data
            self._reset_from_config()
            self.analyzer.update_config(self.config_data)
            messagebox.showinfo("Настройки", "Конфигурация применена.")
        except Exception as exc:
            messagebox.showerror("Настройки", f"Некорректный JSON конфигурации:\n{exc}")

    def load_config_json(self):
        path = filedialog.askopenfilename(title="Загрузить конфигурацию", filetypes=[("JSON", "*.json")])
        if not path:
            return
        self.config_data = load_config(path)
        self._reset_from_config()
        self.analyzer.update_config(self.config_data)

    def save_config_json(self):
        path = filedialog.asksaveasfilename(title="Сохранить конфигурацию", defaultextension=".json", filetypes=[("JSON", "*.json")])
        if not path:
            return
        try:
            data = json.loads(self.config_text.get("1.0", "end"))
            save_config(data, path)
            messagebox.showinfo("Настройки", f"Конфигурация сохранена: {path}")
        except Exception as exc:
            messagebox.showerror("Настройки", f"Не удалось сохранить конфигурацию:\n{exc}")

    def reset_config_default(self):
        self.config_data = copy.deepcopy(DEFAULT_CONFIG)
        self._reset_from_config()
        self.analyzer.update_config(self.config_data)
        messagebox.showinfo("Настройки", "Загружены настройки по умолчанию.")
