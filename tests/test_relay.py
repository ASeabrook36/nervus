"""src/nervus/target/nervus-relay (ADR-0038): a real MCP client talks to it over standard input and
output, and it talks to a real nervus over HTTPS, pinning nervus' root alone."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

from nervus.audit import AuditLog
from nervus.auth import Token
from nervus.config import Host, Settings
from nervus.server import build_server
from nervus.tls import generate_own_authority, root_cert_path

RELAY = Path(__file__).resolve().parents[1] / "src" / "nervus" / "target" / "nervus-relay"
TOKEN = "a-relayed-value-the-shape-of-a-token-0123456789"


def _working_pythons() -> list[str]:
    """Every working Python 3.9+ interpreter available here, including macOS' /usr/bin/python3."""
    found = [sys.executable]
    system = Path("/usr/bin/python3")
    if system.exists() and str(system) != sys.executable:
        check = subprocess.run(
            [str(system), "-c", "import sys, ssl, http.client, json; sys.exit(0 if sys.version_info >= (3, 9) else 1)"],
            capture_output=True, timeout=10,
        )
        if check.returncode == 0:
            found.append(str(system))
    return found


PYTHONS = _working_pythons()


class Nervus:
    """nervus over HTTPS on loopback, which a test can stop and start again at the same address."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.served, self.key = folder / "own.crt", folder / "own.key"
        generate_own_authority(self.served, self.key, ["127.0.0.1", "nervus.test"])
        self.root = root_cert_path(self.served)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"https://127.0.0.1:{self.port}/mcp"
        self.audit = folder / "audit.jsonl"
        self.switches = folder / "switches.yaml"
        self.switches.write_text("lockdown: false\ndisabled: []\n")
        self.requests = 0
        self.deletes = 0
        self.fault = None  # optional callable(method, path, headers, body) -> status | None
        self.start()

    def start(self):
        host = Host(name="testhost", address="127.0.0.1", os="test", role="the test's host",
                    agent_user="nobody", status="onboarded")
        settings = Settings(hosts={"testhost": host}, tokens_path=self.folder / "t",
                            known_hosts_path=self.folder / "k", ssh_key_path=self.folder / "s",
                            audit_log_path=self.audit, transfer_dir=self.folder,
                            bind_host="127.0.0.1", bind_port=0, switches_path=self.switches)
        tokens = {TOKEN: Token(id="relayed", client="antigravity", project="unscoped",
                               hosts=frozenset({"testhost"}))}
        app = build_server(settings=settings, tokens=tokens, audit=AuditLog(path=self.audit)).streamable_http_app()

        async def counted(scope, receive, send):
            if scope["type"] == "http":
                self.requests += 1
                if scope.get("method") == "DELETE":
                    self.deletes += 1
                if self.fault is not None:
                    chunks = []
                    while True:
                        event = await receive()
                        chunks.append(event.get("body", b""))
                        if not event.get("more_body"):
                            break
                    body = b"".join(chunks)
                    hdrs = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", ())}
                    status = self.fault(scope.get("method", ""), scope.get("path", ""), hdrs, body)
                    if status is not None:
                        await send({"type": "http.response.start", "status": status, "headers": []})
                        await send({"type": "http.response.body", "body": b""})
                        return
                    sent = False

                    async def replay():
                        nonlocal sent
                        if not sent:
                            sent = True
                            return {"type": "http.request", "body": body, "more_body": False}
                        return await receive()

                    await app(scope, replay, send)
                    return
            await app(scope, receive, send)

        self.server = uvicorn.Server(uvicorn.Config(
            counted, host="127.0.0.1", port=self.port, log_level="error", timeout_graceful_shutdown=1,
            ssl_certfile=str(self.served), ssl_keyfile=str(self.key)))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(500):
            if self.server.started:
                return
            time.sleep(0.01)
        raise AssertionError("nervus did not start")

    def stop(self):
        self.server.should_exit = True
        self.thread.join(timeout=15)
        assert not self.thread.is_alive()


@pytest.fixture
def nervus(tmp_path):
    n = Nervus(tmp_path)
    yield n
    n.stop()


def helper(folder: Path, value: str = TOKEN, fail: bool = False) -> Path:
    """A stand-in for nervus-headers, which counts how often it was run."""
    script = folder / "headers"
    says = ("echo 'nervus-headers: reading it was refused' >&2; exit 1" if fail
            else f"""printf '{{"Authorization": "Bearer {value}"}}\\n'""")
    script.write_text(f"#!/bin/sh\necho run >> '{folder}/runs'\n{says}\n")
    script.chmod(0o755)
    return script


def runs(folder: Path) -> int:
    log = folder / "runs"
    return len(log.read_text().splitlines()) if log.exists() else 0


def params(nervus, command: Path, root: Path | None = None, python: str | None = None) -> StdioServerParameters:
    return StdioServerParameters(command=python or PYTHONS[-1],
                                 args=[str(RELAY), nervus.url, "--cacert",
                                       str(root or nervus.root), "--", str(command)])


def listed(result) -> list[str]:
    return [h["name"] for h in json.loads(result.content[0].text)["hosts"]]


def test_relay_file_is_ascii_and_embeddable():
    """laptop.ps1 requires ASCII-only stdout from curl.exe (ADR-0032), and both laptop scripts embed
    nervus-relay inside heredoc / here-string delimiters."""
    text = RELAY.read_text(encoding="utf-8")
    assert text.isascii()
    assert "NERVUS_RELAY" not in text
    assert "\n'@" not in text and not text.startswith("'@")
    assert text.startswith("#!/usr/bin/env python3\n")


@pytest.mark.parametrize("python", PYTHONS)
@pytest.mark.parametrize("mode, speaks", [("legacy", "2025-11-25"), ("auto", "2026-07-28"),
                                          ("2026-07-28", "2026-07-28")])
async def test_a_real_client_calls_a_real_nervus_through_it(nervus, tmp_path, python, mode, speaks):
    with open(tmp_path / "stderr", "w+") as errors:
        async with Client(stdio_client(params(nervus, helper(tmp_path), python=python), errlog=errors),
                          mode=mode) as client:
            assert client.protocol_version == speaks
            names = [t.name for t in (await client.list_tools()).tools]
            assert {"hosts", "exec", "put", "get"} <= set(names)
            for _ in range(3):
                assert listed(await client.call_tool("hosts", {})) == ["testhost"]
        errors.seek(0)
        assert TOKEN not in errors.read()
    assert runs(tmp_path) == 1  # one read for as long as the relay runs
    records = [json.loads(line) for line in nervus.audit.read_text().splitlines()]
    assert [r["token_id"] for r in records if r.get("token_id")] != [] and TOKEN not in nervus.audit.read_text()
    assert {r["token_id"] for r in records if "token_id" in r} == {"relayed"}
    if mode == "legacy":
        assert nervus.deletes >= 1


async def test_calls_made_at_once_are_all_answered(nervus, tmp_path):
    async with Client(stdio_client(params(nervus, helper(tmp_path))), mode="legacy") as client:
        answers = await asyncio.gather(*[client.call_tool("hosts", {}) for _ in range(12)])
    assert [listed(a) for a in answers] == [["testhost"]] * 12 and runs(tmp_path) == 1


async def test_after_nervus_restarts_the_next_call_works_without_asking_again(nervus, tmp_path):
    async with Client(stdio_client(params(nervus, helper(tmp_path))), mode="legacy") as client:
        assert listed(await client.call_tool("hosts", {})) == ["testhost"]
        nervus.stop()
        nervus.start()
        assert listed(await client.call_tool("hosts", {})) == ["testhost"]
    assert runs(tmp_path) == 1


async def test_while_nervus_is_down_a_call_says_nothing_was_sent(nervus, tmp_path):
    async with Client(stdio_client(params(nervus, helper(tmp_path))), mode="legacy") as client:
        nervus.stop()
        with pytest.raises(Exception, match="nothing was sent"):
            await client.call_tool("hosts", {})
        nervus.start()
        assert listed(await client.call_tool("hosts", {})) == ["testhost"]


@pytest.mark.parametrize("python", PYTHONS)
async def test_failed_renewal_from_lockdown_recovers_once_unlocked(nervus, tmp_path, python):
    """If nervus restarts while locked down (or with the token switched off), the first call gets
    404 and _renew's initialize is refused. The relay must keep the old session id so the next call
    after unlocking gets 404 again and renews cleanly instead of sending sessionless HTTP 400 calls."""
    async with Client(stdio_client(params(nervus, helper(tmp_path), python=python)), mode="legacy") as client:
        assert listed(await client.call_tool("hosts", {})) == ["testhost"]
        nervus.stop()
        nervus.switches.write_text("lockdown: true\ndisabled: []\n")
        nervus.start()
        with pytest.raises(Exception, match="refused a new one"):
            await client.call_tool("hosts", {})
        nervus.switches.write_text("lockdown: false\ndisabled: []\n")
        assert listed(await client.call_tool("hosts", {})) == ["testhost"]
    assert runs(tmp_path) == 1


@pytest.mark.parametrize("fail_method, fail_status", [
    ("initialize", 503),
    ("notifications/initialized", 404),
])
async def test_failed_renewal_transient_fault_recovers_on_next_call(nervus, tmp_path, fail_method, fail_status):
    """A transient failure during _renew (either on initialize or on notifications/initialized) must
    not leave the relay wedged on subsequent calls once nervus answers normally again."""
    fired = False

    def fault(method, path, headers, body):
        nonlocal fired
        if not fired and method == "POST" and body:
            try:
                msg = json.loads(body)
            except ValueError:
                return None
            if msg.get("method") == fail_method:
                fired = True
                return fail_status
        return None

    async with Client(stdio_client(params(nervus, helper(tmp_path))), mode="legacy") as client:
        assert listed(await client.call_tool("hosts", {})) == ["testhost"]
        nervus.stop()
        nervus.fault = fault
        nervus.start()
        with pytest.raises(Exception):
            await client.call_tool("hosts", {})
        assert fired
        assert listed(await client.call_tool("hosts", {})) == ["testhost"]
    assert runs(tmp_path) == 1


def speak(nervus, command: Path, *messages: dict, root: Path | None = None) -> subprocess.CompletedProcess:
    p = params(nervus, command, root)
    return subprocess.run([p.command, *p.args], input="".join(json.dumps(m) + "\n" for m in messages),
                          capture_output=True, text=True, timeout=60)


def hello(n: int) -> dict:
    return {"jsonrpc": "2.0", "id": n, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "1"}}}


def test_a_refused_prompt_is_not_asked_again(nervus, tmp_path):
    done = speak(nervus, helper(tmp_path, fail=True), hello(1), hello(2))
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    assert [a["id"] for a in answers] == [1, 2]
    assert all("reading it was refused" in a["error"]["message"] for a in answers)
    assert runs(tmp_path) == 1 and nervus.requests == 0


def test_another_root_is_refused_before_anything_is_sent(nervus, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    generate_own_authority(other / "own.crt", other / "own.key", ["127.0.0.1", "nervus.test"])
    done = speak(nervus, helper(tmp_path), hello(1), root=root_cert_path(other / "own.crt"))
    answer = json.loads(done.stdout)
    assert "nothing was sent" in answer["error"]["message"] and "CERTIFICATE_VERIFY_FAILED" in answer["error"]["message"]
    assert nervus.requests == 0 and TOKEN not in done.stdout + done.stderr


def test_a_wrong_token_reaches_the_client_as_nervus_says_it(nervus, tmp_path):
    done = speak(nervus, helper(tmp_path, value="x" * 43), hello(1))
    assert "unauthorized" in json.loads(done.stdout)["error"]["message"]


@pytest.mark.parametrize("printed", ["not json " + TOKEN, '{"Authorisation": "' + TOKEN + '"}'])
def test_what_the_command_printed_is_never_shown(nervus, tmp_path, printed):
    script = tmp_path / "odd"
    script.write_text(f"#!/bin/sh\nprintf '%s' '{printed}'\n")
    script.chmod(0o755)
    done = speak(nervus, script, hello(1))
    assert "did not print an Authorization header" in done.stdout and TOKEN not in done.stdout + done.stderr


def test_plain_http_is_refused(nervus, tmp_path):
    done = subprocess.run([PYTHONS[-1], str(RELAY), "http://127.0.0.1:1/mcp", "--cacert", str(nervus.root),
                           "--", str(helper(tmp_path))], input="", capture_output=True, text=True, timeout=30)
    assert done.returncode == 1 and "not an https address" in done.stderr and runs(tmp_path) == 0


def test_invalid_json_returns_parse_error_without_stopping(nervus, tmp_path):
    p = params(nervus, helper(tmp_path))
    done = subprocess.run([p.command, *p.args], input="{not json\n" + json.dumps(hello(7)) + "\n",
                          capture_output=True, text=True, timeout=60)
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    assert len(answers) == 2
    assert answers[0]["error"]["code"] == -32700
    assert answers[1]["id"] == 7 and "result" in answers[1]
