"""App settings in a JSON file. The API key is encrypted with Windows DPAPI.

DPAPI ties the encrypted key to your Windows user account: another user, or
the same file copied to another PC, can't decrypt it. On Linux/macOS (dev
builds) the file is written with owner-only permissions instead.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from .ai import DEFAULT_MODEL


def app_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    d = base / "yuzu"
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---------------- DPAPI (Windows) ----------------

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _ENTROPY = b"Yuzu.api_key.v1"
    _UI_FORBIDDEN = 0x1

    def _blob(data: bytes) -> _Blob:
        buf = ctypes.create_string_buffer(data, len(data))
        blob = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob._keepalive = buf  # the buffer must outlive the API call, or Windows reads freed memory
        return blob

    def _protect(data: bytes) -> bytes:
        out = _Blob()
        if not _crypt32.CryptProtectData(ctypes.byref(_blob(data)), None,
                                         ctypes.byref(_blob(_ENTROPY)), None, None,
                                         _UI_FORBIDDEN, ctypes.byref(out)):
            raise OSError("CryptProtectData failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))

    def _unprotect(data: bytes) -> bytes:
        out = _Blob()
        if not _crypt32.CryptUnprotectData(ctypes.byref(_blob(data)), None,
                                           ctypes.byref(_blob(_ENTROPY)), None, None,
                                           _UI_FORBIDDEN, ctypes.byref(out)):
            raise OSError("CryptUnprotectData failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))

    SCHEME = "dpapi"
else:
    def _protect(data: bytes) -> bytes:
        return data

    def _unprotect(data: bytes) -> bytes:
        return data

    SCHEME = "plain"


@dataclass
class Settings:
    ai_backend: str = "claude_code"  # "claude_code" (your Claude login) or "api" (API key)
    cc_model: str = "sonnet"         # Claude Code model alias: sonnet, opus or haiku
    model: str = DEFAULT_MODEL       # API model name
    image: str = "yuzu-toolbox:latest"
    memory: str = "2g"
    cpus: float = 2.0
    timeout_s: int = 120
    allow_net_raw: bool = True  # lets nmap do SYN scans; drop it if you don't need it
    audit_dir: str = ""
    api_key: str = ""  # held in memory; stored encrypted
    show_setup: bool = True  # show the setup checklist on startup until dismissed

    @property
    def audit_path(self) -> Path:
        return Path(self.audit_dir) if self.audit_dir else app_dir() / "audit"

    @classmethod
    def path(cls) -> Path:
        return app_dir() / "settings.json"

    @classmethod
    def load(cls) -> "Settings":
        s = cls()
        try:
            raw = json.loads(cls.path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return s
        known = {f.name for f in fields(cls)} - {"api_key"}
        for k, v in raw.items():
            if k in known:
                setattr(s, k, v)
        enc = raw.get("api_key_enc")
        if enc and raw.get("api_key_scheme") == SCHEME:
            try:
                s.api_key = _unprotect(base64.b64decode(enc)).decode()
            except (OSError, ValueError):
                s.api_key = ""  # e.g. copied from another account: ask again
        return s

    def save(self) -> None:
        data = asdict(self)
        key = data.pop("api_key")
        if key:
            data["api_key_enc"] = base64.b64encode(_protect(key.encode())).decode()
            data["api_key_scheme"] = SCHEME
        p = self.path()
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(tmp, 0o600)
        os.replace(tmp, p)
