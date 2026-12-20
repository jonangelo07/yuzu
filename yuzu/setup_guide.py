"""First-run setup checklist and the in-app guide."""
from __future__ import annotations

import threading
import webbrowser
import tkinter as tk

import customtkinter as ctk

from sandbox import docker_status, image_exists
from . import theme as T
from .ai import find_claude_cli, test_connection

DOCKER_URL = "https://www.docker.com/products/docker-desktop/"
CLAUDE_CODE_URL = "https://code.claude.com/docs/en/setup"
API_KEY_URL = "https://platform.claude.com"


class SetupDialog(ctk.CTkToplevel):
    """A checklist: Docker, AI backend, sign-in, toolbox image. Each row re-checks live."""

    def __init__(self, app):
        super().__init__(app)
        self.app = app
        self.title("yuzu · setup")
        self.geometry("620x560")
        self.resizable(False, False)
        self.transient(app)
        self.configure(fg_color=T.BG)

        ctk.CTkLabel(self, text="setup checklist", font=T.font(18, "bold")).pack(
            anchor="w", padx=24, pady=(20, 2))
        ctk.CTkLabel(self, text="Work top to bottom. Each row rechecks itself.",
                     text_color=T.MUTED, font=T.font(11)).pack(anchor="w", padx=24, pady=(0, 12))

        self.rows_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.rows_frame.pack(fill="both", expand=True, padx=16)

        bottom = ctk.CTkFrame(self, fg_color="transparent")
        bottom.pack(fill="x", padx=24, pady=14)
        self.dont_show = tk.BooleanVar(value=not app.settings.show_setup)
        ctk.CTkCheckBox(bottom, text="don't show this on startup", variable=self.dont_show,
                        font=T.font(11), command=self._toggle_show).pack(side="left")
        ctk.CTkButton(bottom, text="recheck all", command=self.refresh, width=110,
                      fg_color=T.SURFACE, hover_color=T.SURFACE_2, border_width=1,
                      border_color=T.BORDER, text_color=T.TEXT).pack(side="right")

        self.rows: dict[str, dict] = {}
        for key, title in [("docker", "Docker Desktop is running"),
                           ("ai", "AI backend is set up"),
                           ("conn", "AI responds (sign-in / key works)"),
                           ("image", "Toolbox image is built")]:
            self._make_row(key, title)
        self.after(120, self.grab_set)
        self.refresh()

    def _toggle_show(self):
        self.app.settings.show_setup = not self.dont_show.get()
        self.app.settings.save()

    def _make_row(self, key, title):
        row = ctk.CTkFrame(self.rows_frame, fg_color=T.PANEL, corner_radius=8)
        row.pack(fill="x", pady=5)
        row.grid_columnconfigure(1, weight=1)
        icon = ctk.CTkLabel(row, text="○", font=T.font(16), text_color=T.DIM, width=30)
        icon.grid(row=0, column=0, padx=(12, 4), pady=10)
        ctk.CTkLabel(row, text=title, font=T.font(12), anchor="w").grid(row=0, column=1, sticky="w")
        detail = ctk.CTkLabel(row, text="checking…", font=T.font(10), text_color=T.MUTED, anchor="w")
        detail.grid(row=1, column=1, sticky="w", pady=(0, 8))
        btn = ctk.CTkButton(row, text="", width=120, height=28, font=T.font(11),
                            fg_color=T.ACCENT, text_color=T.ON_ACCENT, hover_color=T.ACCENT_HOVER)
        btn.grid(row=0, column=2, rowspan=2, padx=12)
        btn.grid_remove()
        self.rows[key] = {"icon": icon, "detail": detail, "btn": btn}

    def _set(self, key, ok, detail, action=None, action_label=""):
        r = self.rows[key]
        r["icon"].configure(text="●" if ok else "✕", text_color=T.GREEN if ok else T.RED)
        r["detail"].configure(text=detail, text_color=T.MUTED if ok else T.ORANGE)
        if action and not ok:
            r["btn"].configure(text=action_label, command=action)
            r["btn"].grid()
        else:
            r["btn"].grid_remove()

    def refresh(self):
        for r in self.rows.values():
            r["icon"].configure(text="○", text_color=T.DIM)
            r["detail"].configure(text="checking…", text_color=T.MUTED)
            r["btn"].grid_remove()
        threading.Thread(target=self._run_checks, daemon=True).start()

    def _run_checks(self):
        ui = self.app.ui
        s = self.app.settings

        ok, msg = docker_status()
        ui(self._set, "docker", ok, msg, lambda: webbrowser.open(DOCKER_URL), "get docker")

        if s.ai_backend == "claude_code":
            has = find_claude_cli() is not None
            ui(self._set, "ai", has,
               "Claude Code found; uses your Pro/Max plan." if has else "Claude Code not installed.",
               lambda: webbrowser.open(CLAUDE_CODE_URL), "install guide")
        else:
            has = bool(s.api_key)
            ui(self._set, "ai", has,
               f"API key set ({s.model})." if has else "No API key.",
               self.app.open_settings, "open settings")

        if has:
            ui(self._set_checking, "conn", "testing… (this makes one small AI call)")
            ok2, msg2 = test_connection(s.ai_backend, api_key=s.api_key, model=s.model, cc_model=s.cc_model)
            ui(self._set, "conn", ok2, msg2, self.app.open_settings, "open settings")
        else:
            ui(self._set, "conn", False, "Set up the AI backend first.")

        built = image_exists(s.image)
        ui(self._set, "image", built,
           f"{s.image} is built." if built else "Not built yet. yuzu builds it on first sandbox start.",
           self.app.build_image_now, "build now")

    def _set_checking(self, key, text):
        self.rows[key]["detail"].configure(text=text, text_color=T.MUTED)


GUIDE_SECTIONS = [
    ("What yuzu is",
     "yuzu runs a throwaway Linux sandbox and lets Claude drive it one command at a time. "
     "You give a goal; Claude proposes a command with an explanation and a risk level; you "
     "press Enter to run it (or edit it, or skip it). Nothing runs until you approve it."),
    ("Modes",
     "general: anything.\n"
     "pentest: recon and testing against hosts you put in the scope box. Comes with practice "
     "targets (Juice Shop, DVWA).\n"
     "debug: drop in your own files; Claude runs them, reads errors and fixes them.\n"
     "build: write and run code from scratch.\n"
     "analyse: inspect a suspicious file statically. It never runs the file."),
    ("Templates",
     "Under the goal box are ready-made prompts for the current mode. Click one to fill the "
     "goal. In pentest mode they fill in the first host from your scope automatically."),
    ("Network",
     "Set this before starting the sandbox:\n"
     "none: no network at all.\n"
     "lab: only the isolated lab network, where your practice targets live. No internet.\n"
     "open: full internet (for installing packages). Don't aim this at targets."),
    ("Approving commands",
     "Each command shows a risk colour. Enter runs it, Esc skips it, and you can edit it first. "
     "'auto-run low risk' runs only the safe ones by itself; medium and high always ask you. "
     "Risk is rated by both built-in rules and the AI, and the higher of the two wins."),
    ("Files and snapshots",
     "Drag files onto the window, or use + files / + folder, to copy them into /work. "
     "'export' saves something from the sandbox back to your PC. 'snapshot' saves the sandbox "
     "state; 'rewind' returns to a snapshot or the clean image."),
    ("Practice pentest",
     "Set net to lab, start the sandbox, click 'launch lab target', pick a template, and start "
     "the AI. Only ever test systems you own or have written permission to test."),
    ("Safety",
     "The sandbox runs unprivileged, with no sudo and strict limits. It shares the host kernel, "
     "so don't run real malware in it; use 'analyse' for suspicious files. Command output is "
     "sent to Claude, so don't use yuzu on data you can't share."),
]


class GuideDialog(ctk.CTkToplevel):
    def __init__(self, app):
        super().__init__(app)
        self.title("yuzu · guide")
        self.geometry("640x620")
        self.transient(app)
        self.configure(fg_color=T.BG)
        ctk.CTkLabel(self, text="guide", font=T.font(18, "bold")).pack(anchor="w", padx=24, pady=(20, 8))
        body = ctk.CTkScrollableFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        for title, text in GUIDE_SECTIONS:
            card = ctk.CTkFrame(body, fg_color=T.PANEL, corner_radius=8)
            card.pack(fill="x", pady=6)
            ctk.CTkLabel(card, text=f"// {title}", font=T.font(13, "bold"), text_color=T.ACCENT,
                         anchor="w").pack(anchor="w", padx=14, pady=(10, 2))
            ctk.CTkLabel(card, text=text, font=T.font(11), text_color=T.TEXT, anchor="w",
                         justify="left", wraplength=560).pack(anchor="w", padx=14, pady=(0, 12))
        self.after(120, self.grab_set)
