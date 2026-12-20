"""yuzu: desktop app for the AI-guided sandbox."""
from __future__ import annotations

import json
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from sandbox import (
    DockerSandbox,
    ExecResult,
    GuidedRunner,
    HistoryItem,
    NetworkProfile,
    Risk,
    SandboxConfig,
    SandboxError,
    Step,
    classify_risk,
    docker_status,
    image_exists,
)
from sandbox.docker_backend import NO_WINDOW, _docker

from . import theme as T
from .ai import CC_INSTALL_HINT, MODES, AIError, ClaudeCodeProposer, ClaudeProposer, find_claude_cli
from .templates import TEMPLATES, fill
from .settings import Settings, app_dir

APP_NAME = "yuzu"
VERSION = "0.2.0"
RISK_STYLE = {  # text colour, background
    Risk.LOW: (T.GREEN, T.GREEN_BG),
    Risk.MEDIUM: (T.ORANGE, T.ORANGE_BG),
    Risk.HIGH: (T.RED, T.RED_BG),
}
MODE_LABELS = {"General": "general", "Pentest": "pentest", "Debug": "debug", "Build": "build",
               "Analyse file": "analyse"}
LAB_TARGETS = {
    # name: (image, port, description)
    "juiceshop": ("bkimminich/juice-shop", 3000, "OWASP Juice Shop (modern web app, lots of bugs)"),
    "dvwa": ("vulnerables/web-dvwa", 80, "DVWA (classic PHP web vulns; login admin / password)"),
}


def resource(rel: str) -> Path:
    """Path to a bundled file, both from source and inside the PyInstaller .exe."""
    base = getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent)
    return Path(base) / rel


def _popen(args: list[str]) -> subprocess.Popen:
    return subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace", bufsize=1, **NO_WINDOW)


# ---------------- small styled widgets ----------------

def ghost_button(master, text, command, width=110, **kw):
    kw.setdefault("height", 30)
    return ctk.CTkButton(master, text=text, command=command, width=width,
                         fg_color=T.SURFACE, hover_color=T.SURFACE_2, border_width=1,
                         border_color=T.BORDER, text_color=T.TEXT, **kw)


def primary_button(master, text, command, width=110, **kw):
    kw.setdefault("height", 30)
    kw.setdefault("font", T.font(12, "bold"))
    return ctk.CTkButton(master, text=text, command=command, width=width, **kw)


def set_primary(btn, enabled: bool):
    """Primary buttons are yellow only when they can be pressed."""
    if enabled:
        btn.configure(state="normal", fg_color=T.ACCENT, hover_color=T.ACCENT_HOVER, text_color=T.ON_ACCENT,
                      border_width=0)
    else:
        btn.configure(state="disabled", fg_color=T.SURFACE, hover_color=T.SURFACE, text_color_disabled=T.FAINT,
                      border_width=1, border_color=T.BORDER)


def section_label(master, text):
    return ctk.CTkLabel(master, text=f"// {text}", font=T.font(11), text_color=T.DIM, anchor="w")


def hline(master, **grid):
    f = ctk.CTkFrame(master, height=1, corner_radius=0, fg_color=T.BORDER)
    return f


class SettingsDialog(ctk.CTkToplevel):
    def __init__(self, app: "App"):
        super().__init__(app)
        self.app = app
        self.title("yuzu · settings")
        self.geometry("580x660")
        self.resizable(False, False)
        self.transient(app)
        s = app.settings
        self.grid_columnconfigure(1, weight=1)
        self.vars: dict[str, tk.Variable] = {}
        ctk.CTkLabel(self, text="settings", font=T.font(16, "bold"), anchor="w").grid(
            row=0, column=0, columnspan=2, padx=20, pady=(18, 6), sticky="w")

        def row(r, label, key, value, show=None, hint=None):
            ctk.CTkLabel(self, text=label, anchor="w", text_color=T.MUTED).grid(
                row=r, column=0, padx=(20, 10), pady=(10, 0), sticky="w")
            var = tk.StringVar(value=str(value))
            ctk.CTkEntry(self, textvariable=var, show=show, height=30).grid(
                row=r, column=1, padx=(0, 20), pady=(10, 0), sticky="ew")
            if hint:
                ctk.CTkLabel(self, text=hint, text_color=T.FAINT, font=T.font(10), anchor="w").grid(
                    row=r + 1, column=1, padx=(0, 20), sticky="w")
            self.vars[key] = var

        ctk.CTkLabel(self, text="ai via", anchor="w", text_color=T.MUTED).grid(
            row=1, column=0, padx=(20, 10), pady=(10, 0), sticky="w")
        self.backend_var = tk.StringVar(value="claude code login" if s.ai_backend == "claude_code" else "api key")
        ctk.CTkSegmentedButton(self, values=["claude code login", "api key"], variable=self.backend_var).grid(
            row=1, column=1, padx=(0, 20), pady=(10, 0), sticky="ew")
        cli = find_claude_cli()
        ctk.CTkLabel(self, text=("claude code found · uses your pro/max plan" if cli else
                                 "claude code not found · see the readme to install it"),
                     text_color=T.GREEN if cli else T.ORANGE, font=T.font(10), anchor="w").grid(
            row=2, column=1, padx=(0, 20), sticky="w")
        row(3, "claude code model", "cc_model", s.cc_model, hint="sonnet · opus · haiku")
        row(5, "api key", "api_key", s.api_key, show="•", hint="only for 'api key' · encrypted with dpapi")
        row(7, "api model", "model", s.model, hint="claude-sonnet-5-5 · claude-opus-5-5 · claude-haiku-5-5")
        row(9, "image", "image", s.image)
        row(10, "memory", "memory", s.memory)
        row(11, "cpus", "cpus", s.cpus)
        row(12, "timeout (s)", "timeout_s", s.timeout_s)
        row(13, "audit folder", "audit_dir", s.audit_dir or str(s.audit_path))
        self.net_raw = tk.BooleanVar(value=s.allow_net_raw)
        ctk.CTkSwitch(self, text="allow raw sockets (nmap syn scans, ping)", variable=self.net_raw).grid(
            row=14, column=0, columnspan=2, padx=20, pady=16, sticky="w")
        self.test_label = ctk.CTkLabel(self, text="", font=T.font(10), text_color=T.MUTED, anchor="w")
        self.test_label.grid(row=15, column=0, columnspan=2, padx=20, sticky="w")
        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.grid(row=16, column=0, columnspan=2, padx=20, pady=8, sticky="e")
        ghost_button(btns, "test connection", self.test_connection, width=130).pack(side="left", padx=6)
        ghost_button(btns, "cancel", self.destroy, width=80).pack(side="left", padx=6)
        primary_button(btns, "save", self.save, width=80).pack(side="left")
        self.after(100, self.grab_set)

    def test_connection(self):
        from .ai import test_connection as run_test
        backend = "claude_code" if self.backend_var.get() == "claude code login" else "api"
        self.test_label.configure(text="testing… (makes one small AI call)", text_color=T.MUTED)

        def work():
            ok, msg = run_test(backend, api_key=self.vars["api_key"].get().strip(),
                               model=self.vars["model"].get().strip() or "claude-sonnet-5-5",
                               cc_model=self.vars["cc_model"].get().strip() or "sonnet")
            self.app.ui(self.test_label.configure, text=("● " if ok else "✕ ") + msg,
                        text_color=T.GREEN if ok else T.RED)
        threading.Thread(target=work, daemon=True).start()

    def save(self):
        s = self.app.settings
        try:
            s.cpus = float(self.vars["cpus"].get())
            s.timeout_s = max(5, int(self.vars["timeout_s"].get()))
        except ValueError:
            messagebox.showerror("yuzu", "cpus and timeout must be numbers.", parent=self)
            return
        if not re.fullmatch(r"\d+[kmg]?", self.vars["memory"].get().strip().lower()):
            messagebox.showerror("yuzu", "memory looks like 2g or 512m.", parent=self)
            return
        s.ai_backend = "claude_code" if self.backend_var.get() == "claude code login" else "api"
        s.cc_model = self.vars["cc_model"].get().strip() or "sonnet"
        s.api_key = self.vars["api_key"].get().strip()
        s.model = self.vars["model"].get().strip()
        s.image = self.vars["image"].get().strip()
        s.memory = self.vars["memory"].get().strip().lower()
        s.audit_dir = self.vars["audit_dir"].get().strip()
        s.allow_net_raw = bool(self.net_raw.get())
        s.save()
        self.app.log_line("settings saved.", "info")
        self.app._refresh_statusbar()
        self.destroy()


class App(ctk.CTk):
    def __init__(self):
        T.apply_theme(resource("assets/fonts"), app_dir())
        super().__init__()
        T.fix_font_family(self)
        self.dnd_ok = self._enable_dnd()
        self.title("yuzu")
        self.geometry("1400x880")
        self.minsize(1120, 720)
        try:
            if sys.platform == "win32":
                self.iconbitmap(str(resource("assets/yuzu.ico")))
            else:
                self._icon = tk.PhotoImage(file=str(resource("assets/yuzu.png")))
                self.iconphoto(True, self._icon)
        except tk.TclError:
            pass

        self.settings = Settings.load()
        self.sandbox: DockerSandbox | None = None
        self.runner: GuidedRunner | None = None
        self.proposer: ClaudeProposer | None = None
        self.ai_thread: threading.Thread | None = None
        self.audit_file: Path | None = None
        self.ui_queue: queue.Queue = queue.Queue()
        self._decision_event = threading.Event()
        self._decision = None
        self._stop_ai = False
        self._pending: Step | None = None

        self._build_ui()
        self._register_drop()
        if self.dnd_ok:
            self.drop_hint.configure(text="…or drag files anywhere onto the window")
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(50, self._drain_queue)
        self.bg(self._startup_checks)
        self.log_line(f"yuzu {VERSION} · ai-guided sandbox", "ai")
        self.log_line("start a sandbox, pick a mode, give the ai a goal.", "info")
        if self.settings.ai_backend == "claude_code" and not find_claude_cli():
            self.log_line("ai uses your claude code login, but claude code isn't installed yet. "
                          + CC_INSTALL_HINT, "warn")
        elif self.settings.ai_backend == "api" and not self.settings.api_key:
            self.log_line("no api key yet: open settings to add one, or switch to your claude code login.", "warn")
        if self.settings.show_setup:
            self.after(400, self.open_setup)

    # ======================= threading helpers =======================

    def ui(self, fn, *args, **kwargs):
        """Run fn on the UI thread."""
        self.ui_queue.put((fn, args, kwargs))

    def _drain_queue(self):
        try:
            while True:
                fn, args, kwargs = self.ui_queue.get_nowait()
                try:
                    fn(*args, **kwargs)
                except Exception as e:  # one bad update must not kill the UI loop
                    self.log_line(f"ui error: {e}", "err")
        except queue.Empty:
            pass
        self.after(50, self._drain_queue)

    def bg(self, fn, *args):
        def wrapper():
            try:
                fn(*args)
            except Exception as e:  # show every background failure in the terminal
                self.ui(self.log_line, f"error: {e}", "err")
        threading.Thread(target=wrapper, daemon=True).start()

    # ======================= drag and drop =======================

    def _enable_dnd(self) -> bool:
        """Load tkdnd into this Tk and mix in the drop methods. Returns False if unavailable."""
        try:
            from tkinterdnd2 import TkinterDnD
            self.TkdndVersion = TkinterDnD._require(self)
            # borrow DnDWrapper's instance methods onto this window
            for name in ("drop_target_register", "dnd_bind"):
                setattr(self, name, TkinterDnD.DnDWrapper.__dict__[name].__get__(self))
            return True
        except Exception:
            return False

    def _register_drop(self):
        if not self.dnd_ok:
            return
        try:
            from tkinterdnd2 import DND_FILES
            self.drop_target_register(DND_FILES)
            self.dnd_bind("<<Drop>>", self._on_drop)
        except Exception:
            self.dnd_ok = False

    def _on_drop(self, event):
        if not self.sandbox:
            self.log_line("start a sandbox before dropping files.", "warn")
            return
        paths = [Path(p) for p in self.tk.splitlist(event.data) if Path(p).exists()]
        if paths:
            self.bg(self._copy_in, paths)

    # ======================= dialogs =======================

    def open_settings(self):
        SettingsDialog(self)

    def open_setup(self):
        from .setup_guide import SetupDialog
        SetupDialog(self)

    def open_guide(self):
        from .setup_guide import GuideDialog
        GuideDialog(self)

    def build_image_now(self):
        """Build the toolbox image without starting a sandbox (used by the checklist)."""
        if not self._check_docker():
            self.log_line("start docker first.", "warn")
            return
        if image_exists(self.settings.image):
            self.log_line(f"{self.settings.image} is already built.", "info")
            return
        self.start_btn.configure(state="disabled")
        self.bg(self._build_image, self.settings.image)

    # ======================= UI layout =======================

    def _build_ui(self):
        self.grid_columnconfigure(2, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # ---------------- top bar ----------------
        top = ctk.CTkFrame(self, corner_radius=0, fg_color=T.PANEL, height=52)
        top.grid(row=0, column=0, columnspan=3, sticky="ew")
        top.grid_propagate(False)
        top.grid_columnconfigure(3, weight=1)
        brand = ctk.CTkFrame(top, fg_color="transparent")
        brand.grid(row=0, column=0, padx=(16, 18), pady=10, sticky="w")
        ctk.CTkLabel(brand, text="●", text_color=T.ACCENT, font=T.font(16)).pack(side="left")
        ctk.CTkLabel(brand, text="yuzu", font=T.font(17, "bold")).pack(side="left", padx=(6, 6))
        ctk.CTkLabel(brand, text=f"v{VERSION}", text_color=T.FAINT, font=T.font(11)).pack(side="left", pady=(3, 0))

        self.docker_label = ctk.CTkLabel(top, text="○ docker …", text_color=T.DIM, font=T.font(11),
                                         fg_color=T.SURFACE, corner_radius=6, height=26, cursor="hand2")
        self.docker_label.grid(row=0, column=1, padx=4)
        self.docker_label.bind("<Button-1>", lambda e: self.bg(self._check_docker))
        self.sbx_label = ctk.CTkLabel(top, text="○ sandbox stopped", text_color=T.DIM, font=T.font(11),
                                      fg_color=T.SURFACE, corner_radius=6, height=26)
        self.sbx_label.grid(row=0, column=2, padx=4)

        right = ctk.CTkFrame(top, fg_color="transparent")
        right.grid(row=0, column=4, padx=(0, 14), sticky="e")
        ctk.CTkLabel(right, text="net", text_color=T.DIM, font=T.font(11)).pack(side="left", padx=(0, 6))
        self.network_var = tk.StringVar(value="none")
        self.network_menu = ctk.CTkOptionMenu(right, values=["none", "lab", "open"], variable=self.network_var,
                                              width=86, height=30, command=self._network_changed,
                                              dropdown_font=T.font(12))
        self.network_menu.pack(side="left", padx=(0, 8))
        self.start_btn = primary_button(right, "▶ start sandbox", self.toggle_sandbox, width=150)
        self.start_btn.pack(side="left", padx=(0, 8))
        ghost_button(right, "setup", self.open_setup, width=70).pack(side="left", padx=(0, 6))
        ghost_button(right, "guide", self.open_guide, width=70).pack(side="left", padx=(0, 6))
        ghost_button(right, "settings", self.open_settings, width=90).pack(side="left")
        hline(self).grid(row=1, column=0, columnspan=3, sticky="ew")

        # ---------------- sidebar ----------------
        side = ctk.CTkScrollableFrame(self, width=440, corner_radius=0, fg_color=T.PANEL)
        side.grid(row=2, column=0, sticky="nsew")
        side.grid_columnconfigure(0, weight=1)
        ctk.CTkFrame(self, width=1, corner_radius=0, fg_color=T.BORDER).grid(row=2, column=1, sticky="ns")
        pad = {"padx": 16}
        r = 0

        def sec(text, top=18):
            nonlocal r
            section_label(side, text).grid(row=r, column=0, sticky="ew", pady=(top, 6), **pad)
            r += 1

        sec("mode", 14)
        tabs = ctk.CTkFrame(side, fg_color=T.SURFACE, corner_radius=8, border_width=1, border_color=T.BORDER)
        tabs.grid(row=r, column=0, sticky="ew", **pad)
        r += 1
        self.mode_var = tk.StringVar(value="General")
        self.mode_buttons: dict[str, ctk.CTkButton] = {}
        for i, (key, label) in enumerate(MODE_LABELS.items()):
            tabs.grid_columnconfigure(i, weight=1)
            b = ctk.CTkButton(tabs, text=label, height=28, width=60, corner_radius=6,
                              command=lambda k=key: self._mode_changed(k))
            b.grid(row=0, column=i, padx=3, pady=3, sticky="ew")
            self.mode_buttons[key] = b

        self.scope_title = section_label(side, "scope · only these hosts may be touched")
        self.scope_title.grid(row=r, column=0, sticky="ew", pady=(14, 6), **pad)
        r += 1
        self.scope_box = ctk.CTkTextbox(side, height=58, font=T.font(12))
        self.scope_box.grid(row=r, column=0, sticky="ew", **pad)
        r += 1
        lab = ctk.CTkFrame(side, fg_color="transparent")
        lab.grid(row=r, column=0, sticky="ew", pady=(8, 0), **pad)
        r += 1
        self.target_var = tk.StringVar(value=list(LAB_TARGETS)[0])
        ctk.CTkOptionMenu(lab, values=list(LAB_TARGETS), variable=self.target_var, width=130, height=30,
                          dropdown_font=T.font(12)).pack(side="left")
        ghost_button(lab, "launch lab target", self.launch_target, width=160).pack(side="left", padx=8)

        sec("goal")
        self.template_row = ctk.CTkFrame(side, fg_color="transparent")
        self.template_row.grid(row=r, column=0, sticky="ew", padx=12)
        r += 1
        self.goal_box = ctk.CTkTextbox(side, height=84, wrap="word", font=T.font(12))
        self.goal_box.grid(row=r, column=0, sticky="ew", **pad)
        r += 1
        goal_btns = ctk.CTkFrame(side, fg_color="transparent")
        goal_btns.grid(row=r, column=0, sticky="ew", pady=8, **pad)
        r += 1
        self.ai_btn = primary_button(goal_btns, "start ai", self.start_ai, width=100)
        self.ai_btn.pack(side="left")
        self.stop_ai_btn = ghost_button(goal_btns, "stop", self.stop_ai, width=70, state="disabled")
        self.stop_ai_btn.pack(side="left", padx=8)
        self.auto_var = tk.BooleanVar(value=False)
        ctk.CTkSwitch(goal_btns, text="auto-run low risk", variable=self.auto_var, font=T.font(11),
                      command=self._auto_changed, switch_width=34, switch_height=18).pack(side="left", padx=6)

        sec("next command")
        card = ctk.CTkFrame(side, fg_color=T.SURFACE, corner_radius=8, border_width=1, border_color=T.BORDER)
        card.grid(row=r, column=0, sticky="ew", **pad)
        card.grid_columnconfigure(0, weight=1)
        self.card = card
        r += 1
        self.status_label = ctk.CTkLabel(card, text="› waiting for a goal", anchor="w", text_color=T.DIM,
                                         font=T.font(11))
        self.status_label.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 0))
        self.why_label = ctk.CTkLabel(card, text="", anchor="w", justify="left", wraplength=370,
                                      text_color=T.TEXT, font=T.font(12))
        self.why_label.grid(row=1, column=0, sticky="ew", padx=12, pady=(4, 6))
        self.cmd_var = tk.StringVar()
        self.cmd_entry = ctk.CTkEntry(card, textvariable=self.cmd_var, font=T.font(13), height=34,
                                      fg_color=T.BG, border_color=T.BORDER_HI, text_color=T.ACCENT)
        self.cmd_entry.grid(row=2, column=0, sticky="ew", padx=12)
        self.cmd_entry.bind("<Return>", lambda e: self.decide("run"))
        self.cmd_entry.bind("<Escape>", lambda e: self.decide("skip"))
        self.risk_label = ctk.CTkLabel(card, text="", anchor="w", corner_radius=4, font=T.font(11), height=22)
        self.risk_label.grid(row=3, column=0, sticky="w", padx=12, pady=8)
        btns = ctk.CTkFrame(card, fg_color="transparent")
        btns.grid(row=4, column=0, sticky="ew", padx=12, pady=(0, 12))
        self.run_btn = primary_button(btns, "run  ⏎", lambda: self.decide("run"), width=100)
        self.run_btn.pack(side="left")
        set_primary(self.run_btn, False)
        self.skip_btn = ghost_button(btns, "skip  esc", lambda: self.decide("skip"), width=100, state="disabled")
        self.skip_btn.pack(side="left", padx=8)

        sec("message the ai")
        self.note_entry = note = ctk.CTkEntry(side, height=32,
                            placeholder_text="steer it, answer it, ask a follow-up…")
        note.grid(row=r, column=0, sticky="ew", **pad)
        note.bind("<Return>", lambda e: self.send_note())
        r += 1

        sec("files")
        files = ctk.CTkFrame(side, fg_color="transparent")
        files.grid(row=r, column=0, sticky="ew", **pad)
        r += 1
        for text, cmd in [("+ files", self.add_files), ("+ folder", self.add_folder), ("export…", self.export_file)]:
            ghost_button(files, text, cmd, width=100).pack(side="left", padx=(0, 8))
        self.drop_hint = ctk.CTkLabel(side, text="", text_color=T.FAINT, font=T.font(10), anchor="w")
        self.drop_hint.grid(row=r, column=0, sticky="ew", padx=12)
        r += 1

        sec("snapshots")
        snaps = ctk.CTkFrame(side, fg_color="transparent")
        snaps.grid(row=r, column=0, sticky="ew", pady=(0, 18), **pad)
        r += 1
        ghost_button(snaps, "snapshot", self.take_snapshot, width=100).pack(side="left")
        self.snap_var = tk.StringVar(value="clean image")
        self.snap_menu = ctk.CTkOptionMenu(snaps, values=["clean image"], variable=self.snap_var, width=130,
                                           height=30, dropdown_font=T.font(12))
        self.snap_menu.pack(side="left", padx=8)
        ghost_button(snaps, "rewind", self.rewind, width=80).pack(side="left")

        # ---------------- terminal ----------------
        term = ctk.CTkFrame(self, corner_radius=0, fg_color=T.BG)
        term.grid(row=2, column=2, sticky="nsew")
        term.grid_rowconfigure(1, weight=1)
        term.grid_columnconfigure(0, weight=1)
        head = ctk.CTkFrame(term, fg_color="transparent", height=36)
        head.grid(row=0, column=0, sticky="ew", padx=16, pady=(10, 0))
        section_label(head, "terminal").pack(side="left")
        self.term_session = ctk.CTkLabel(head, text="", text_color=T.FAINT, font=T.font(11))
        self.term_session.pack(side="left", padx=10)
        ghost_button(head, "clear", self.clear_terminal, width=60, height=24, font=T.font(11)).pack(side="right")
        ghost_button(head, "report", self.save_report, width=70, height=24, font=T.font(11)).pack(
            side="right", padx=6)
        self.term = ctk.CTkTextbox(term, font=T.font(13), fg_color=T.BG, border_width=0,
                                   text_color=T.TEXT, wrap="char")
        self.term.grid(row=1, column=0, sticky="nsew", padx=10, pady=(4, 0))
        for tag, colour in {"cmd": T.ACCENT, "err": T.RED, "info": T.DIM, "warn": T.ORANGE,
                            "ai": T.GREEN, "dim": T.FAINT, "you": T.MUTED}.items():
            self.term.tag_config(tag, foreground=colour)
        self.term.configure(state="disabled")

        manual = ctk.CTkFrame(term, fg_color=T.SURFACE, corner_radius=8, border_width=1, border_color=T.BORDER)
        manual.grid(row=2, column=0, sticky="ew", padx=16, pady=12)
        manual.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(manual, text="›", font=T.font(16, "bold"), text_color=T.ACCENT).grid(row=0, column=0,
                                                                                         padx=(12, 6))
        self.manual_entry = m = ctk.CTkEntry(manual, font=T.font(13), height=34, border_width=0,
                         fg_color=T.SURFACE, placeholder_text="type your own command · enter to run")
        m.grid(row=0, column=1, sticky="ew", padx=(0, 8), pady=4)
        m.bind("<Return>", lambda e: self.run_manual())

        # ---------------- status bar ----------------
        hline(self).grid(row=3, column=0, columnspan=3, sticky="ew")
        bar = ctk.CTkFrame(self, corner_radius=0, fg_color=T.PANEL, height=26)
        bar.grid(row=4, column=0, columnspan=3, sticky="ew")
        self.status_left = ctk.CTkLabel(bar, text="", text_color=T.FAINT, font=T.font(10), height=24)
        self.status_left.pack(side="left", padx=14)
        self.status_right = ctk.CTkLabel(bar, text="", text_color=T.FAINT, font=T.font(10), height=24)
        self.status_right.pack(side="right", padx=14)
        self._refresh_statusbar()
        self._mode_changed(self.mode_var.get())

    def _refresh_statusbar(self):
        s = self.settings
        if s.ai_backend == "claude_code":
            ai = f"ai claude code ({s.cc_model})" + ("" if find_claude_cli() else " · not installed")
        else:
            ai = f"ai api {s.model} · " + ("key set" if s.api_key else "no api key")
        self.status_left.configure(text=f"{ai} · image {s.image}")
        audit = str(self.audit_file) if self.audit_file else str(s.audit_path)
        self.status_right.configure(text=f"audit → {audit}")

    # ======================= terminal =======================

    def log_line(self, text: str, tag: str | None = None):
        self.term.configure(state="normal")
        self.term.insert("end", text.rstrip("\n") + "\n", tag or ())
        if int(self.term.index("end-1c").split(".")[0]) > 6000:
            self.term.delete("1.0", "1000.0")
        self.term.see("end")
        self.term.configure(state="disabled")

    def clear_terminal(self):
        self.term.configure(state="normal")
        self.term.delete("1.0", "end")
        self.term.configure(state="disabled")

    def show_result(self, step: Step, result: ExecResult, who: str = "ai"):
        self.term.configure(state="normal")
        self.term.insert("end", "\n" + ("ai  › " if who == "ai" else "you › "), "ai" if who == "ai" else "you")
        self.term.insert("end", step.command + "\n", "cmd")
        self.term.configure(state="disabled")
        if result.stdout:
            self.log_line(result.stdout)
        if result.stderr:
            self.log_line(result.stderr, "err")
        extra = " · timed out" if result.timed_out else ""
        extra += " · output truncated" if result.truncated else ""
        self.log_line(f"  exit {result.exit_code} · {result.duration_s}s{extra}", "dim")

    # ======================= audit =======================

    def audit(self, **entry):
        if not self.audit_file:
            return
        entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        entry["session"] = self.sandbox.session_id if self.sandbox else None
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def save_report(self):
        if not self.audit_file or not self.audit_file.exists():
            messagebox.showinfo(APP_NAME, "No session yet. Start a sandbox and run something first.")
            return
        from .report import build_report
        try:
            md = build_report(self.audit_file)
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Couldn't build the report: {e}")
            return
        default = f"yuzu-report-{self.sandbox.session_id if self.sandbox else 'session'}.md"
        dest = filedialog.asksaveasfilename(title="Save session report", defaultextension=".md",
                                            initialfile=default, filetypes=[("Markdown", "*.md"), ("All", "*.*")])
        if dest:
            Path(dest).write_text(md, encoding="utf-8")
            self.log_line(f"report saved → {dest}", "ai")

    # ======================= docker / sandbox =======================

    def _startup_checks(self):
        if not self._check_docker():
            return
        # sandboxes are disposable: anything left over from a crash gets removed
        out = _docker("ps", "-a", "--filter", "label=yuzu.session", "--format",
                      '{{.ID}} {{.Label "yuzu.session"}}', check=False).stdout.decode().split("\n")
        current = self.sandbox.session_id if self.sandbox else None
        ids = [line.split()[0] for line in out if line.strip() and line.split()[-1] != current]
        if ids:
            _docker("rm", "-f", *ids, check=False)
            self.ui(self.log_line, f"removed {len(ids)} leftover sandbox(es) from a previous run.", "info")

    def _check_docker(self):
        ok, msg = docker_status()
        self.ui(self.docker_label.configure, text=("● " if ok else "✕ ") + msg.lower(),
                text_color=T.GREEN if ok else T.RED)
        return ok

    def _network_changed(self, value):
        if value == "open":
            self.log_line("net open: the sandbox gets full internet. use lab for anything aimed at targets.", "warn")
        elif value == "lab":
            self.log_line("net lab: only containers on the isolated yuzu-lab network are reachable.", "info")

    def _mode_changed(self, mode):
        self.mode_var.set(mode)
        for key, b in self.mode_buttons.items():
            if key == mode:
                b.configure(fg_color=T.ACCENT, hover_color=T.ACCENT_HOVER, text_color=T.ON_ACCENT,
                            font=T.font(12, "bold"))
            else:
                b.configure(fg_color=T.SURFACE, hover_color=T.SURFACE_2, text_color=T.MUTED, font=T.font(12))
        pentest = mode == "Pentest"
        self.scope_box.configure(state="normal" if pentest else "disabled",
                                 text_color=T.TEXT if pentest else T.FAINT,
                                 fg_color=T.SURFACE if pentest else T.PANEL)
        self.scope_title.configure(text_color=T.DIM if pentest else T.FAINT)
        self._rebuild_templates(mode)

    def _rebuild_templates(self, mode):
        for w in self.template_row.winfo_children():
            w.destroy()
        ctk.CTkLabel(self.template_row, text="templates:", text_color=T.FAINT,
                     font=T.font(10)).pack(side="left", padx=(0, 4), pady=(0, 4))
        for label, prompt in TEMPLATES.get(mode, []):
            ctk.CTkButton(self.template_row, text=label, height=22, width=0,
                          font=T.font(10), corner_radius=5, fg_color=T.SURFACE_2,
                          hover_color=T.BORDER_HI, text_color=T.MUTED,
                          command=lambda p=prompt: self._apply_template(p)).pack(
                side="left", padx=2, pady=(0, 4))

    def _apply_template(self, prompt):
        current = self.goal_box.get("1.0", "end").strip()
        filled = fill(prompt, self.scope_box.get("1.0", "end"))
        if current and current != filled:
            if not messagebox.askyesno(APP_NAME, "Replace what's in the goal box with this template?"):
                return
        self.goal_box.delete("1.0", "end")
        self.goal_box.insert("1.0", filled)

    def _set_running(self, running: bool):
        if running:
            self.start_btn.configure(state="normal", text="■ stop sandbox", fg_color=T.RED_BG,
                                     hover_color="#4a1a1d", text_color=T.RED)
        else:
            self.start_btn.configure(state="normal", text="▶ start sandbox", fg_color=T.ACCENT,
                                     hover_color=T.ACCENT_HOVER, text_color=T.ON_ACCENT)
        self.network_menu.configure(state="disabled" if running else "normal")
        if running and self.sandbox:
            net = self.sandbox.config.network.value
            self.sbx_label.configure(text=f"● sandbox {self.sandbox.session_id} · net {net}", text_color=T.GREEN)
            self.term_session.configure(text=f"session {self.sandbox.session_id}")
        else:
            self.sbx_label.configure(text="○ sandbox stopped", text_color=T.DIM)
            self.term_session.configure(text="")
            self.snap_menu.configure(values=["clean image"])
            self.snap_var.set("clean image")
        self._refresh_statusbar()

    def toggle_sandbox(self):
        if self.sandbox:
            if self.ai_thread and self.ai_thread.is_alive():
                self.stop_ai()
            if not messagebox.askyesno(APP_NAME, "Stop the sandbox? Its files and snapshots will be deleted.\n"
                                                 "Export anything you want to keep first."):
                return
            set_primary(self.start_btn, False)
            self.bg(self._stop_sandbox)
            return
        set_primary(self.start_btn, False)
        self.bg(self._start_sandbox)

    def _start_sandbox(self):
        if not self._check_docker():
            self.ui(set_primary, self.start_btn, True)
            self.ui(self.log_line, "docker isn't ready. Start Docker Desktop, then click the Docker status.", "err")
            return
        s = self.settings
        if not image_exists(s.image):
            self.ui(self._offer_build_image)
            return
        net = NetworkProfile(self.network_var.get())
        caps = ("NET_RAW",) if s.allow_net_raw and net is not NetworkProfile.NONE else ()
        cfg = SandboxConfig(image=s.image, network=net, memory=s.memory, cpus=s.cpus, extra_caps=caps)
        self.ui(self.log_line, f"starting sandbox ({s.image}, network {net.value})…", "info")
        sbx = DockerSandbox(cfg)
        try:
            sbx.start()
        except SandboxError as e:
            sbx.destroy()
            self.ui(set_primary, self.start_btn, True)
            raise e
        self.sandbox = sbx
        self.audit_file = s.audit_path / f"session-{time.strftime('%Y%m%d-%H%M%S')}-{sbx.session_id}.jsonl"
        self.audit(event="sandbox_start", image=s.image, network=net.value, caps=list(caps))
        who = sbx.exec("id -un; uname -r").stdout.split()
        self.ui(self._set_running, True)
        self.ui(self.log_line, f"sandbox ready · user {who[0] if who else '?'} · "
                               f"kernel {who[1] if len(who) > 1 else '?'} · net {net.value}", "ai")

    def _stop_sandbox(self):
        if self.sandbox:
            self.audit(event="sandbox_stop")
        sbx, self.sandbox = self.sandbox, None
        if sbx:
            sbx.destroy()
        self.runner = self.proposer = None
        self.ui(self._set_running, False)
        self.ui(self.log_line, "sandbox stopped and deleted.", "info")

    def _offer_build_image(self):
        set_primary(self.start_btn, True)
        image = self.settings.image
        if not messagebox.askyesno(
                APP_NAME,
                f"The sandbox image '{image}' isn't built yet.\n\n"
                "Build it now from the bundled Kali toolbox Dockerfile? This downloads about 2–3 GB "
                "and usually takes 10–20 minutes. You can keep using the app meanwhile."):
            return
        set_primary(self.start_btn, False)
        self.bg(self._build_image, image)

    def _build_image(self, image: str):
        ctx = resource("images/kali-lite")
        self.ui(self.log_line, f"building {image} from {ctx} …", "info")
        proc = _popen(["docker", "build", "--progress=plain", "-t", image, str(ctx)])
        for line in proc.stdout:
            self.ui(self.log_line, line, "dim")
        code = proc.wait()
        self.ui(set_primary, self.start_btn, True)
        if code == 0:
            self.ui(self.log_line, f"built {image}. Click Start sandbox.", "ai")
        else:
            self.ui(self.log_line, f"image build failed (exit {code}). See the output above.", "err")

    def launch_target(self):
        if not self._require_sandbox():
            return
        if self.sandbox.config.network is not NetworkProfile.LAB:
            messagebox.showinfo(APP_NAME, "Lab targets live on the isolated lab network.\n"
                                          "Stop the sandbox, set Network to 'lab', and start it again.")
            return
        self.bg(self._launch_target, self.target_var.get())

    def _launch_target(self, name: str):
        image, port, desc = LAB_TARGETS[name]
        container = f"yuzu-target-{name}"
        if _docker("ps", "-q", "--filter", f"name=^{container}$", check=False).stdout.strip():
            self.ui(self.log_line, f"{name} is already running at http://{name}:{port}", "info")
        else:
            self.ui(self.log_line, f"pulling {image} ({desc})…", "info")
            proc = _popen(["docker", "pull", image])
            for line in proc.stdout:
                if "Pull complete" in line or "Status" in line or "Error" in line:
                    self.ui(self.log_line, line, "dim")
            if proc.wait() != 0:
                raise SandboxError(f"couldn't pull {image}")
            _docker("rm", "-f", container, check=False)
            _docker("run", "-d", "--name", container, "--hostname", name, "--network",
                    self.sandbox.config.lab_network_name, "--network-alias", name,
                    "--label", "yuzu.target=1", "--memory", "1g", image)
            self.audit(event="lab_target", name=name, image=image)
            self.ui(self.log_line, f"lab target up: http://{name}:{port} (reachable only from the sandbox).", "ai")

        def add_scope():
            if self.mode_var.get() != "Pentest":
                self.mode_var.set("Pentest")
                self._mode_changed("Pentest")
            current = self.scope_box.get("1.0", "end").strip().splitlines()
            if name not in current:
                self.scope_box.insert("end", ("\n" if current else "") + name)
        self.ui(add_scope)

    def _require_sandbox(self) -> bool:
        if not self.sandbox:
            messagebox.showinfo(APP_NAME, "Start the sandbox first.")
            return False
        return True

    # ======================= files & snapshots =======================

    def add_files(self):
        if not self._require_sandbox():
            return
        paths = filedialog.askopenfilenames(title="Copy files into the sandbox")
        if paths:
            self.bg(self._copy_in, [Path(p) for p in paths])

    def add_folder(self):
        if not self._require_sandbox():
            return
        path = filedialog.askdirectory(title="Copy a folder into the sandbox")
        if path:
            self.bg(self._copy_in, [Path(path)])

    def _copy_in(self, paths: list[Path]):
        for p in paths:
            inside = self.sandbox.copy_in(p)
            self.audit(event="copy_in", host_path=str(p), sandbox_path=inside)
            self.ui(self.log_line, f"copied {p.name} → {inside}", "info")
            if self.proposer:
                self.proposer.add_note(len(self.runner.history) if self.runner else 0,
                                       f"I copied {p.name} into the sandbox at {inside}.")

    def export_file(self):
        if not self._require_sandbox():
            return
        dialog = ctk.CTkInputDialog(title="Export from sandbox", text="Path inside the sandbox (e.g. /work/report.md):")
        src = (dialog.get_input() or "").strip()
        if not src:
            return
        dest = filedialog.askdirectory(title="Save to which folder on your PC?")
        if not dest:
            return
        self.bg(self._copy_out, src, Path(dest))

    def _copy_out(self, src: str, dest: Path):
        out = self.sandbox.copy_out(src, dest)
        self.audit(event="copy_out", sandbox_path=src, host_path=str(out))
        self.ui(self.log_line, f"exported {src} → {out}  (treat it as untrusted: it came from the sandbox)", "warn")

    def take_snapshot(self):
        if not self._require_sandbox():
            return
        name = (ctk.CTkInputDialog(title="Snapshot", text="Snapshot name:").get_input() or "").strip().lower()
        if not name:
            return
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,40}", name):
            messagebox.showerror(APP_NAME, "Use letters, digits, dots, dashes or underscores.")
            return
        self.bg(self._snapshot, name)

    def _snapshot(self, name: str):
        self.sandbox.snapshot(name)
        self.audit(event="snapshot", name=name)
        values = ["clean image", *self.sandbox.snapshots]
        self.ui(self.snap_menu.configure, values=values)
        self.ui(self.snap_var.set, name)
        self.ui(self.log_line, f"snapshot '{name}' saved.", "info")

    def rewind(self):
        if not self._require_sandbox():
            return
        target = self.snap_var.get()
        label = "the clean image" if target == "clean image" else f"snapshot '{target}'"
        if messagebox.askyesno(APP_NAME, f"Rewind the sandbox to {label}? Changes since then are lost."):
            self.bg(self._rewind, None if target == "clean image" else target)

    def _rewind(self, snap):
        self.sandbox.reset(snap)
        self.audit(event="rewind", snapshot=snap or "clean")
        self.ui(self.log_line, f"rewound to {snap or 'the clean image'}.", "info")
        if self.proposer:
            self.proposer.add_note(len(self.runner.history) if self.runner else 0,
                                   f"I rewound the sandbox to {snap or 'a clean state'}; earlier changes are gone.")

    # ======================= manual commands =======================

    def run_manual(self):
        cmd = self.manual_entry.get().strip()
        if not cmd or not self._require_sandbox():
            return
        self.manual_entry.delete(0, "end")
        self.bg(self._run_manual, cmd)

    def _run_manual(self, cmd: str):
        result = self.sandbox.exec(cmd, timeout_s=self.settings.timeout_s)
        risk, _ = classify_risk(cmd)
        self.audit(event="manual_exec", command=cmd, risk=risk.value, exit_code=result.exit_code,
                   duration_s=result.duration_s, stdout_head=result.stdout[:2000], stderr_head=result.stderr[:2000])
        self.ui(self.show_result, Step(cmd, "typed by you"), result, "you")
        if self.proposer and self.runner:
            self.runner.history.append(HistoryItem(Step(cmd, "typed by the operator"), "run", result))

    # ======================= AI session =======================

    def start_ai(self, continue_with: str | None = None):
        if not self._require_sandbox():
            return
        if self.ai_thread and self.ai_thread.is_alive():
            messagebox.showinfo(APP_NAME, "The AI is already working. Use 'Message the AI' to steer it.")
            return
        s = self.settings
        if s.ai_backend == "claude_code" and not find_claude_cli():
            messagebox.showinfo(APP_NAME, "Claude Code isn't installed.\n\n" + CC_INSTALL_HINT)
            return
        if s.ai_backend == "api" and not s.api_key:
            messagebox.showinfo(APP_NAME, "Add an API key in settings, or switch 'ai via' to your claude code login.")
            SettingsDialog(self)
            return
        mode = self.mode_var.get()
        scope = self.scope_box.get("1.0", "end").strip() if mode == "Pentest" else ""

        if continue_with is not None and self.proposer and self.runner:
            self.proposer.add_note(len(self.runner.history), continue_with)
            self.proposer.finished_summary = None
            self.proposer.mode, self.proposer.scope = mode, scope
        else:
            goal = self.goal_box.get("1.0", "end").strip()
            if not goal:
                messagebox.showinfo(APP_NAME, "Type a goal first, e.g. 'Find out what this binary does'.")
                return
            if mode == "Pentest" and not scope:
                if not messagebox.askyesno(APP_NAME, "No pentest scope is set, so the AI won't touch any host.\n"
                                                     "Continue anyway?"):
                    return
            common = dict(goal=goal, mode=mode, network=self.sandbox.config.network, scope=scope,
                          timeout_s=s.timeout_s)
            if s.ai_backend == "claude_code":
                self.proposer = ClaudeCodeProposer(api_key="", cc_model=s.cc_model, **common)
            else:
                self.proposer = ClaudeProposer(api_key=s.api_key, model=s.model, **common)
            self.runner = GuidedRunner(
                sandbox=self.sandbox, proposer=_ThinkingProposer(self, self.proposer),
                audit_log=self.audit_file, confirm=self._gui_confirm,
                mode="auto" if self.auto_var.get() else "step", timeout_s=self.settings.timeout_s,
                on_result=lambda step, res: self.ui(self.show_result, step, res, "ai"))
            self.audit(event="ai_start", goal=goal, mode=mode, scope=scope, backend=s.ai_backend,
                       model=s.cc_model if s.ai_backend == "claude_code" else s.model)
            self.log_line(f"\n▶ goal · {MODE_LABELS.get(mode, mode)}\n  {goal}", "ai")

        self._stop_ai = False
        set_primary(self.ai_btn, False)
        self.stop_ai_btn.configure(state="normal")
        self.ai_thread = threading.Thread(target=self._ai_loop, daemon=True)
        self.ai_thread.start()

    def _ai_loop(self):
        try:
            self.runner.run(max_steps=100)
            summary = self.proposer.finished_summary if self.proposer else None
            if summary:
                self.audit(event="ai_finish", summary=summary)
                self.ui(self.log_line, f"\n✔ done\n  {summary}", "ai")
            elif self._stop_ai:
                self.ui(self.log_line, "ai stopped.", "info")
        except AIError as e:
            self.ui(self.log_line, f"ai error: {e}", "err")
        except Exception as e:
            self.ui(self.log_line, f"error: {e}", "err")
        finally:
            self.ui(self._ai_idle)

    def _ai_idle(self):
        set_primary(self.ai_btn, True)
        self.stop_ai_btn.configure(state="disabled")
        self._clear_proposal("idle · message the ai to continue, or set a new goal")

    def stop_ai(self):
        self._stop_ai = True
        self._decision = "quit"
        self._decision_event.set()
        if self.proposer and hasattr(self.proposer, "cancel"):
            self.proposer.cancel()  # kill an in-flight Claude Code call so stop is immediate
        self.status_label.configure(text="› stopping…")

    def _auto_changed(self):
        if self.runner:
            self.runner.mode = "auto" if self.auto_var.get() else "step"

    def send_note(self):
        text = self.note_entry.get().strip()
        if not text:
            return
        self.note_entry.delete(0, "end")
        self.log_line(f"\nyou › {text}", "you")
        if self.ai_thread and self.ai_thread.is_alive() and self.proposer and self.runner:
            self.proposer.add_note(len(self.runner.history), text)
            self.audit(event="note", text=text)
        elif self.proposer and self.runner:
            self.audit(event="note", text=text)
            self.start_ai(continue_with=text)
        else:
            self.goal_box.delete("1.0", "end")
            self.goal_box.insert("1.0", text)
            self.start_ai()

    # called on the AI thread: show the proposal, then wait for your decision
    def _gui_confirm(self, step: Step, risk: Risk, reasons: list[str]):
        if self._stop_ai:
            return "quit"
        self._decision_event.clear()
        self._decision = None
        self.ui(self._show_proposal, step, risk, reasons)
        self._decision_event.wait()
        decision = self._decision
        if decision == "run":
            edited = self.cmd_var.get().strip()
            if edited and edited != step.command:
                return ("edit", edited)
        return decision

    def _show_proposal(self, step: Step, risk: Risk, reasons: list[str]):
        self._pending = step
        self.status_label.configure(text="› the ai suggests", text_color=T.ACCENT)
        self.card.configure(border_color=T.BORDER_HI)
        self.why_label.configure(text=step.explanation)
        self.cmd_var.set(step.command)
        fg, bg = RISK_STYLE[risk]
        why = f" · {'; '.join(reasons)}" if reasons else ""
        self.risk_label.configure(text=f" ● {risk.value} risk{why} ", fg_color=bg, text_color=fg)
        set_primary(self.run_btn, True)
        self.skip_btn.configure(state="normal")
        self.cmd_entry.focus_set()
        self.cmd_entry.icursor("end")
        if risk is Risk.HIGH:
            self.card.configure(border_color=T.RED)
            self.bell()

    def _clear_proposal(self, status: str):
        self._pending = None
        self.status_label.configure(text=f"› {status}", text_color=T.DIM)
        self.card.configure(border_color=T.BORDER)
        self.why_label.configure(text="")
        self.cmd_var.set("")
        self.risk_label.configure(text="", fg_color="transparent")
        set_primary(self.run_btn, False)
        self.skip_btn.configure(state="disabled")

    def decide(self, decision: str):
        if self._pending is None:
            return
        self._decision = decision
        label = "running…" if decision == "run" else "skipped · asking for another step…"
        self._clear_proposal(label)
        self._decision_event.set()

    def set_thinking(self):
        self._clear_proposal("thinking…")

    # ======================= shutdown =======================

    def on_close(self):
        if self.sandbox and not messagebox.askyesno(
                APP_NAME, "Quit? The sandbox, its files and snapshots, and any lab targets will be deleted."):
            return
        self._stop_ai = True
        self._decision = "quit"
        self._decision_event.set()
        try:
            if self.sandbox:
                self.audit(event="sandbox_stop")
                self.sandbox.destroy()
            ids = _docker("ps", "-aq", "--filter", "label=yuzu.target=1", check=False).stdout.split()
            if ids:
                _docker("rm", "-f", *[i.decode() for i in ids], check=False)
        except Exception:
            pass
        self.destroy()


class _ThinkingProposer:
    """Wraps the real proposer to show 'Thinking…' while the API call runs."""

    def __init__(self, app: App, inner: ClaudeProposer):
        self.app, self.inner = app, inner

    def propose(self, history):
        if self.app._stop_ai:
            return None
        self.app.ui(self.app.set_thinking)
        return self.inner.propose(history)


def main():
    App().mainloop()
