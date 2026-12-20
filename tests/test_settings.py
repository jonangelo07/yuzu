import json
import sys

import pytest

from yuzu import settings as settings_mod
from yuzu.settings import Settings


@pytest.fixture(autouse=True)
def isolated_config(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))


def test_roundtrip():
    s = Settings(api_key="sk-ant-123", model="claude-haiku-5-5", cpus=1.5)
    s.save()
    loaded = Settings.load()
    assert (loaded.api_key, loaded.model, loaded.cpus) == ("sk-ant-123", "claude-haiku-5-5", 1.5)


def test_key_never_saved_under_plain_name():
    Settings(api_key="sk-ant-123").save()
    raw = json.loads(Settings.path().read_text())
    assert "api_key" not in raw and "api_key_enc" in raw


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI is Windows-only")
def test_key_is_encrypted_on_windows():
    Settings(api_key="sk-ant-123").save()
    text = Settings.path().read_text()
    assert "sk-ant-123" not in text
    assert json.loads(text)["api_key_scheme"] == "dpapi"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_file_is_owner_only_elsewhere():
    Settings(api_key="k").save()
    assert Settings.path().stat().st_mode & 0o777 == 0o600


def test_corrupt_file_gives_defaults():
    Settings.path().write_text("{not json")
    assert Settings.load().api_key == ""


def test_unknown_scheme_drops_key():
    Settings.path().write_text(json.dumps({"api_key_enc": "eA==", "api_key_scheme": "other"}))
    assert Settings.load().api_key == ""
