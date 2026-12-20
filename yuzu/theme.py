"""yuzu's look: near-black, monospace everywhere, one yuzu-yellow accent.

Call apply_theme() before creating the window, then fix_font_family(root)
once the window exists.
"""
from __future__ import annotations

import json
import sys
import tkinter.font as tkfont
from pathlib import Path

import customtkinter as ctk

# ---- palette ----
BG = "#09090b"          # window, terminal
PANEL = "#0f0f11"       # sidebar, top bar
SURFACE = "#16161a"     # inputs, cards
SURFACE_2 = "#1d1d22"   # hover, menus
BORDER = "#26262b"
BORDER_HI = "#3a3a42"
TEXT = "#e4e4e7"
MUTED = "#a1a1aa"
DIM = "#71717a"
FAINT = "#4b4b53"
ACCENT = "#f5d547"       # yuzu yellow
ACCENT_HOVER = "#e3c331"
ACCENT_DIM = "#3b3414"   # subtle yellow tint for selections
ON_ACCENT = "#0b0b0c"
GREEN = "#86efac"
ORANGE = "#fdba74"
RED = "#fca5a5"
RED_BG = "#3a1416"
ORANGE_BG = "#3a2410"
GREEN_BG = "#11291a"

FONT_FAMILY = "JetBrains Mono NL"
FALLBACK_FAMILIES = ("Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Menlo", "Courier New")
FONT_FILES = ("JetBrainsMonoNL-Regular.ttf", "JetBrainsMonoNL-SemiBold.ttf", "JetBrainsMonoNL-Bold.ttf")

_font_loaded = False


def _pair(c: str) -> list[str]:
    return [c, c]  # same colour in light and dark mode: yuzu is dark only


def theme_dict(family: str) -> dict:
    font = {"family": family, "size": 12, "weight": "normal"}
    return {
        "CTk": {"fg_color": _pair(BG)},
        "CTkToplevel": {"fg_color": _pair(BG)},
        "CTkFrame": {"corner_radius": 6, "border_width": 0, "fg_color": _pair(PANEL),
                     "top_fg_color": _pair(SURFACE), "border_color": _pair(BORDER)},
        "CTkButton": {"corner_radius": 6, "border_width": 0, "fg_color": _pair(ACCENT),
                      "hover_color": _pair(ACCENT_HOVER), "border_color": _pair(BORDER),
                      "text_color": _pair(ON_ACCENT), "text_color_disabled": _pair(FAINT)},
        "CTkLabel": {"corner_radius": 0, "border_width": 0, "fg_color": "transparent",
                     "border_color": _pair(BORDER), "text_color": _pair(TEXT)},
        "CTkEntry": {"corner_radius": 6, "border_width": 1, "fg_color": _pair(SURFACE),
                     "border_color": _pair(BORDER), "text_color": _pair(TEXT),
                     "placeholder_text_color": _pair(FAINT)},
        "CTkCheckBox": {"corner_radius": 4, "border_width": 1, "fg_color": _pair(ACCENT),
                        "border_color": _pair(BORDER_HI), "hover_color": _pair(ACCENT_HOVER),
                        "checkmark_color": _pair(ON_ACCENT), "text_color": _pair(MUTED),
                        "text_color_disabled": _pair(FAINT)},
        "CTkSwitch": {"corner_radius": 1000, "border_width": 3, "button_length": 0,
                      "fg_color": _pair(SURFACE_2), "progress_color": _pair(ACCENT),
                      "button_color": _pair(TEXT), "button_hover_color": _pair("#ffffff"),
                      "text_color": _pair(MUTED), "text_color_disabled": _pair(FAINT)},
        "CTkRadioButton": {"corner_radius": 1000, "border_width_checked": 5, "border_width_unchecked": 2,
                           "fg_color": _pair(ACCENT), "border_color": _pair(BORDER_HI),
                           "hover_color": _pair(ACCENT_HOVER), "text_color": _pair(MUTED),
                           "text_color_disabled": _pair(FAINT)},
        "CTkProgressBar": {"corner_radius": 1000, "border_width": 0, "fg_color": _pair(SURFACE_2),
                           "progress_color": _pair(ACCENT), "border_color": _pair(BORDER)},
        "CTkSlider": {"corner_radius": 1000, "button_corner_radius": 1000, "border_width": 6,
                      "button_length": 0, "fg_color": _pair(SURFACE_2), "progress_color": _pair(ACCENT),
                      "button_color": _pair(TEXT), "button_hover_color": _pair("#ffffff")},
        "CTkOptionMenu": {"corner_radius": 6, "fg_color": _pair(SURFACE_2), "button_color": _pair(SURFACE_2),
                          "button_hover_color": _pair(BORDER_HI), "text_color": _pair(TEXT),
                          "text_color_disabled": _pair(FAINT)},
        "CTkComboBox": {"corner_radius": 6, "border_width": 1, "fg_color": _pair(SURFACE),
                        "border_color": _pair(BORDER), "button_color": _pair(BORDER),
                        "button_hover_color": _pair(BORDER_HI), "text_color": _pair(TEXT),
                        "text_color_disabled": _pair(FAINT)},
        "CTkScrollbar": {"corner_radius": 1000, "border_spacing": 4, "fg_color": "transparent",
                         "button_color": _pair(BORDER), "button_hover_color": _pair(BORDER_HI)},
        "CTkSegmentedButton": {"corner_radius": 6, "border_width": 2, "fg_color": _pair(SURFACE),
                               "selected_color": _pair(ACCENT_DIM), "selected_hover_color": _pair(ACCENT_DIM),
                               "unselected_color": _pair(SURFACE), "unselected_hover_color": _pair(SURFACE_2),
                               "text_color": _pair(TEXT), "text_color_disabled": _pair(FAINT)},
        "CTkTextbox": {"corner_radius": 6, "border_width": 1, "fg_color": _pair(SURFACE),
                       "border_color": _pair(BORDER), "text_color": _pair(TEXT),
                       "scrollbar_button_color": _pair(BORDER), "scrollbar_button_hover_color": _pair(BORDER_HI)},
        "CTkScrollableFrame": {"label_fg_color": _pair(SURFACE)},
        "DropdownMenu": {"fg_color": _pair(SURFACE_2), "hover_color": _pair(BORDER_HI), "text_color": _pair(TEXT)},
        "CTkFont": {"macOS": dict(font), "Windows": dict(font), "Linux": dict(font)},
    }


def apply_theme(fonts_dir: Path, cache_dir: Path) -> None:
    """Load the bundled font and install the yuzu theme. Call before creating the window."""
    global _font_loaded
    loaded = []
    for name in FONT_FILES:
        f = fonts_dir / name
        if f.is_file():
            loaded.append(ctk.FontManager.load_font(str(f)))
    _font_loaded = bool(loaded) and all(loaded)
    path = cache_dir / "yuzu-theme.json"
    path.write_text(json.dumps(theme_dict(FONT_FAMILY)), encoding="utf-8")
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme(str(path))


def fix_font_family(root) -> str:
    """After the window exists: fall back to a system monospace if the bundled font didn't load."""
    global FONT_FAMILY
    families = set(tkfont.families(root))
    # On Windows the bundled font is loaded privately, so it isn't listed, but it works.
    if FONT_FAMILY in families or (_font_loaded and sys.platform == "win32"):
        return FONT_FAMILY
    for fam in FALLBACK_FAMILIES:
        if fam in families:
            FONT_FAMILY = fam
            break
    for os_name in ("macOS", "Windows", "Linux"):
        ctk.ThemeManager.theme["CTkFont"][os_name]["family"] = FONT_FAMILY
    return FONT_FAMILY


def font(size: int = 12, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family=FONT_FAMILY, size=size, weight=weight)
