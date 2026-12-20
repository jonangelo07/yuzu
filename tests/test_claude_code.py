"""Claude Code backend, tested against a fake `claude` program (no account needed)."""
import json
import os
import stat
import sys
import textwrap

import pytest

from sandbox import ExecResult, HistoryItem, Step
from yuzu.ai import AIError, ClaudeCodeProposer, _extract_json

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="fake CLI is a POSIX script")


@pytest.fixture
def fake_cli(tmp_path, monkeypatch):
    """Writes a fake `claude` that records how it was called and replies with REPLY."""
    record = tmp_path / "call.json"
    script = tmp_path / "claude"

    def make(reply_text: str, is_error: bool = False):
        script.write_text(textwrap.dedent(f"""\
            #!{sys.executable}
            import json, os, sys
            json.dump({{"args": sys.argv[1:], "stdin": sys.stdin.read(), "cwd": os.getcwd(),
                       "cwd_files": os.listdir("."),
                       "has_api_key": "ANTHROPIC_API_KEY" in os.environ}}, open({str(record)!r}, "w"))
            print(json.dumps({{"type": "result", "subtype": "success", "is_error": {is_error!r},
                              "result": {reply_text!r}}}))
            """))
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        return str(script)

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-should-not-be-passed")
    make.record = record
    return make


def proposer(cli, **kw):
    return ClaudeCodeProposer(api_key="", goal="find the bug in app.py", cli=cli, **kw)


def test_locked_down_call_and_proposal(fake_cli):
    cli = fake_cli(json.dumps({"action": "propose", "command": "python3 app.py", "explanation": "Run it.",
                               "risk": "medium"}))
    step = proposer(cli, mode="Debug", cc_model="haiku").propose([])
    assert step == Step("python3 app.py", "Run it.", declared_risk="medium")

    call = json.loads(fake_cli.record.read_text())
    args = call["args"]
    assert args[:3] == ["-p", "--output-format", "json"]
    assert args[args.index("--tools") + 1] == ""          # no tools at all
    assert "--strict-mcp-config" in args                   # no MCP servers
    assert "--no-session-persistence" in args
    assert args[args.index("--model") + 1] == "haiku"
    assert call["has_api_key"] is False                    # uses the subscription login
    assert call["cwd_files"] == []                         # runs in an empty folder
    assert "find the bug in app.py" in call["stdin"]
    assert "Mode: Debug" in call["stdin"]
    assert '"action": "propose"' in call["stdin"]
    assert '"risk": "low|medium|high"' in call["stdin"]


def test_finish(fake_cli):
    p = proposer(fake_cli(json.dumps({"action": "finish", "summary": "No bugs."})))
    assert p.propose([]) is None and p.finished_summary == "No bugs."


def test_history_is_sent(fake_cli):
    cli = fake_cli(json.dumps({"action": "finish", "summary": "ok"}))
    proposer(cli).propose([HistoryItem(Step("id", "x"), "run", ExecResult("id", 0, "uid=1000\n", "", 0.1))])
    assert "uid=1000" in json.loads(fake_cli.record.read_text())["stdin"]


def test_not_signed_in_gives_clear_error(fake_cli):
    cli = fake_cli("Not logged in · Please run /login", is_error=True)
    with pytest.raises(AIError, match="isn't signed in"):
        proposer(cli).propose([])


def test_missing_cli():
    with pytest.raises(AIError, match="isn't installed"):
        proposer("/nonexistent/claude").propose([])


@pytest.mark.parametrize("text", [
    '{"action": "finish", "summary": "x"}',
    '```json\n{"action": "finish", "summary": "x"}\n```',
    'Sure! Here you go:\n{"action": "finish", "summary": "x"}\nHope that helps.',
])
def test_extract_json_variants(text):
    assert _extract_json(text) == {"action": "finish", "summary": "x"}


def test_extract_json_rejects_prose():
    with pytest.raises(AIError):
        _extract_json("I think you should run ls.")
