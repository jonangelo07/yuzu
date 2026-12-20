import json

from yuzu.report import build_report
from yuzu.templates import TEMPLATES, fill, first_target


def test_every_mode_has_templates():
    for mode in ["General", "Pentest", "Debug", "Build", "Analyse file"]:
        assert TEMPLATES[mode], f"{mode} has no templates"
        for label, prompt in TEMPLATES[mode]:
            assert label and prompt


def test_fill_uses_first_scope_host():
    assert first_target("juiceshop\n10.0.0.5") == "juiceshop"
    assert first_target("  \n  10.0.0.9  ") == "10.0.0.9"
    assert first_target("") == "the target"
    assert "juiceshop" in fill("Scan {target} now", "juiceshop\ndvwa")
    assert "the target" in fill("Scan {target}", "")


def test_report_covers_a_session(tmp_path):
    log = tmp_path / "s.jsonl"
    rows = [
        {"event": "sandbox_start", "image": "yuzu-toolbox:latest", "network": "lab", "session": "abc", "ts": "t0"},
        {"event": "lab_target", "name": "juiceshop", "image": "bkimminich/juice-shop", "session": "abc", "ts": "t1"},
        {"event": "ai_start", "goal": "Recon juiceshop", "mode": "Pentest", "scope": "juiceshop", "session": "abc", "ts": "t2"},
        {"event": "exec", "command": "nmap -sV juiceshop", "explanation": "Find services.", "risk": "medium",
         "exit_code": 0, "session": "abc", "ts": "t3"},
        {"event": "skip", "proposed": "rm -rf /work", "risk": "high", "session": "abc", "ts": "t4"},
        {"event": "manual_exec", "command": "whoami", "exit_code": 0, "session": "abc", "ts": "t5"},
        {"event": "note", "text": "focus on the API", "session": "abc", "ts": "t6"},
        {"event": "ai_finish", "summary": "Port 3000 open; it's Juice Shop.", "session": "abc", "ts": "t7"},
    ]
    log.write_text("\n".join(json.dumps(r) for r in rows))
    md = build_report(log)
    assert "# yuzu session report" in md
    assert "`abc`" in md
    assert "Recon juiceshop" in md
    assert "nmap -sV juiceshop" in md and "medium risk" in md
    assert "~~`rm -rf /work`~~" in md and "skipped" in md
    assert "whoami" in md and "typed by you" in md
    assert "Port 3000 open" in md
    assert "juiceshop" in md


def test_report_ignores_bad_lines(tmp_path):
    log = tmp_path / "s.jsonl"
    log.write_text('{"event":"sandbox_start","session":"x"}\nnot json\n\n')
    assert "yuzu session report" in build_report(log)
