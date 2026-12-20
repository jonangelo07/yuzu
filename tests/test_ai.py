import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from sandbox import ExecResult, HistoryItem, NetworkProfile, Step
from yuzu.ai import AIError, ClaudeProposer


class FakeAPI:
    """A local stand-in for the Messages API that records requests."""

    def __init__(self):
        self.requests: list[dict] = []
        self.replies: list[tuple[int, dict]] = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                api.requests.append({"headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                code, reply = api.replies.pop(0)
                data = json.dumps(reply).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/v1/messages"

    def tool(self, name, **args):
        self.replies.append((200, {"content": [
            {"type": "text", "text": "thinking out loud"},
            {"type": "tool_use", "id": "t1", "name": name, "input": args}]}))


@pytest.fixture
def api():
    a = FakeAPI()
    yield a
    a.server.shutdown()


def make(api, **kw):
    return ClaudeProposer(api_key="sk-test", goal="find open ports on juiceshop", api_url=api.url, **kw)


def test_proposes_command_and_sends_correct_request(api):
    api.tool("propose_command", command="nmap -sV juiceshop", explanation="Find services.", risk="medium")
    p = make(api, mode="Pentest", scope="juiceshop", network=NetworkProfile.LAB)
    step = p.propose([])
    assert step == Step("nmap -sV juiceshop", "Find services.", declared_risk="medium")

    req = api.requests[0]
    assert req["headers"]["x-api-key"] == "sk-test"
    assert req["headers"]["anthropic-version"] == "2023-06-01"
    body = req["body"]
    assert body["tool_choice"] == {"type": "any"}
    assert {t["name"] for t in body["tools"]} == {"propose_command", "finish"}
    propose = next(t for t in body["tools"] if t["name"] == "propose_command")
    assert "risk" in propose["input_schema"]["required"]
    assert "juiceshop" in body["system"] and "ONLY hosts you may touch" in body["system"]
    assert "isolated lab network" in body["system"]
    assert "untrusted data" in body["system"]


def test_finish_returns_none_with_summary(api):
    api.tool("finish", summary="Port 3000 is open.")
    p = make(api)
    assert p.propose([]) is None
    assert p.finished_summary == "Port 3000 is open."


def test_transcript_includes_results_skips_and_notes(api):
    api.tool("propose_command", command="ls", explanation="x")
    p = make(api)
    history = [
        HistoryItem(Step("id", "who"), "run", ExecResult("id", 0, "uid=1000\n", "", 0.1)),
        HistoryItem(Step("rm -rf /", "bad"), "skip", None),
    ]
    p.add_note(2, "focus on the web app")
    p.propose(history)
    msg = api.requests[0]["body"]["messages"][0]["content"]
    assert "uid=1000" in msg
    assert "SKIPPED" in msg
    assert "Operator note: focus on the web app" in msg


def test_long_output_is_clipped(api):
    api.tool("propose_command", command="ls", explanation="x")
    p = make(api)
    big = "A" * 50_000 + "END"
    p.propose([HistoryItem(Step("cat big", "x"), "run", ExecResult("cat big", 0, big, "", 0.1))])
    msg = api.requests[0]["body"]["messages"][0]["content"]
    assert len(msg) < 10_000 and "characters cut" in msg and msg.rstrip().count("END") >= 1


def test_pentest_without_scope_tells_model_not_to_touch_hosts(api):
    api.tool("finish", summary="Need a scope.")
    p = make(api, mode="Pentest", scope="")
    p.propose([])
    assert "No scope has been given" in api.requests[0]["body"]["system"]


def test_bad_key_gives_helpful_error(api):
    api.replies.append((401, {"type": "error", "error": {"type": "authentication_error",
                                                         "message": "invalid x-api-key"}}))
    with pytest.raises(AIError, match="invalid x-api-key.*Settings"):
        make(api).propose([])


def test_missing_key():
    with pytest.raises(AIError, match="No API key"):
        ClaudeProposer(api_key="", goal="x").propose([])
