"""Enrolling by an admin login (ADR-0026, ADR-0037): nervus fetches a machine's
host key to show, logs in pinned to exactly that key with an account and
password its owner typed, becomes root there directly or by `sudo`, starts a
single root bootstrap over the open SSH connection that creates a `root`-owned
`0700` temp folder, streams the direct-mode enrollment script into a `0600`
file inside it, keeps the control pipe (fd 9) open while verifying and
committing via `HostEnrollment.report_direct`, and sends `commit` or `undo`
(with automatic target-side rollback on disconnect). The password is held for
one run and kept nowhere.

A real asyncssh server on loopback plays the machine: it takes one account and
password (by `password` or `keyboard-interactive`), records every password and
every public key it is offered, and runs each command with the real shell of
tests/sshd_shell.py. `id` and `sudo` are stood in on PATH."""

import asyncio
import contextlib
import json
import logging
import os
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path

import asyncssh
import pytest
from sshd_shell import _handle_process

from nervus.audit import AuditError, AuditLog
from nervus.database import Database
from nervus.enrollment_codes import EnrollmentCodes
from nervus.enrollments import host_keys
from nervus.host_enrollment import (DIRECT_BEGIN, DIRECT_COMMIT, DIRECT_END, DIRECT_READY, DIRECT_SCRIPT_BEGIN,
                                    DIRECT_SCRIPT_END, DIRECT_UNDO, REPORT_BYTES, Refused)
import nervus.host_login as host_login
from nervus.host_login import (KEEP_SECONDS, LINE_CHARS, MAX_LINES, TAIL_LINES, HideCodesInSSHLog, LoginEnrollment,
                               LoginRefused, _lines, bootstrap_command, fingerprint, key_file, login_command)

PIN = "sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
ACCOUNT = "alice"
PASSWORD = "correct horse 7"
MARKER = "aabbccddeeff00112233445566778899"
MACHINE = "0123456789abcdef0123456789abcdef"


# --- the machine ---------------------------------------------------------------------------

class _Auth(asyncssh.SSHServer):
    def __init__(self, play):
        self.play = play

    def connection_made(self, conn):
        self.play.connections += 1
        self.play.active_conns.append(conn)
        if self.play.watch is not None:
            self.play.seen_at_connect.append(self.play.watch())

    def connection_lost(self, exc):
        self.play.closed += 1

    def begin_auth(self, username):
        self.play.usernames.append(username)
        return True

    def password_auth_supported(self):
        return "password" in self.play.methods

    def validate_password(self, username, password):
        self.play.passwords.append((username, password))
        return username == self.play.account and password == self.play.password

    def kbdint_auth_supported(self):
        return "keyboard-interactive" in self.play.methods

    def get_kbdint_challenge(self, username, lang, submethods):
        return "", "", "", [("Password: ", False)]

    def validate_kbdint_response(self, username, responses):
        self.play.passwords.append((username, responses[0] if responses else ""))
        return username == self.play.account and list(responses) == [self.play.password]

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        self.play.offered.append(key.export_public_key("openssh").decode().strip())
        return self.play.accepts is not None and key.export_public_key() == self.play.accepts.export_public_key()


class Playing:
    """One SSH server playing a machine, and everything it was offered."""

    def __init__(self, account=ACCOUNT, password=PASSWORD, methods=("password",), key_type="ssh-ed25519",
                 more_key_types=()):
        self.account, self.password, self.methods = account, password, methods
        self.passwords, self.offered, self.usernames, self.commands = [], [], [], []
        self.active_conns = []
        self.connections = self.closed = 0
        self.accepts = None  # a public key this machine would accept, if offered
        self.watch, self.seen_at_connect = None, []
        self.host_key = asyncssh.generate_private_key(key_type)
        self.more_keys = [asyncssh.generate_private_key(t) for t in more_key_types]  # a machine has one of each
        self.server = self.port = None

    async def start(self):
        self.server = await asyncssh.listen("127.0.0.1", 0, server_factory=lambda: _Auth(self),
                                            server_host_keys=[self.host_key, *self.more_keys],
                                            process_factory=self._process)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _process(self, process):
        self.commands.append(process.command)
        await _handle_process(process)

    def close_all(self):
        for conn in list(self.active_conns):
            conn.close()

    async def stop(self):
        self.server.close()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self.server.wait_closed(), 5)

    @property
    def key_line(self):
        return host_keys([self.host_key.export_public_key("openssh").decode()])[0]


class Standins:
    """What the machine's shell finds first on PATH: `id` and `sudo`."""

    def __init__(self, tmp_path):
        self.bin = tmp_path / "machine-bin"
        self.bin.mkdir()
        self.sudo_args = tmp_path / "sudo-args"
        self.phases_log = tmp_path / "phases.log"
        self.gate = tmp_path / "gate"
        self.tmp_dir = tmp_path / "remote-tmp"
        self.tmp_dir.mkdir()
        self.setup_extra = ""
        self.commit_exit = 0
        self.emit_report = True
        self.report_body = f"machine-id {MACHINE}\n"
        self.play()

    def _exe(self, name, text):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + text)
        path.chmod(0o755)

    def play(self, *, root=False, sudo="password", sudo_password=PASSWORD):
        """`id -u`, and `sudo -S -p ''` in a mode: password (reads a line and compares it), passwordless
        (reads nothing), denied, echo (prints what it read to its errors), or missing."""
        self._exe("id", f'[ "$1" = -u ] && echo {0 if root else 1000}\n')
        reads = {
            "password": ('IFS= read -r line\n[ "$line" = ' + shlex.quote(sudo_password) + ' ] '
                         '|| { echo "Sorry, try again." >&2; exit 1; }\n'),
            "passwordless": "",
            "denied": 'IFS= read -r line\necho "alice is not in the sudoers file." >&2\nexit 1\n',
            "echo": 'IFS= read -r line\necho "sudo: no, $line" >&2\nexit 1\n',
        }
        if sudo == "missing":
            self._exe("sudo", 'echo "sh: 1: sudo: not found" >&2\nexit 127\n')
            return
        self._exe("sudo", f'printf "%s\\n" "$@" >> {shlex.quote(str(self.sudo_args))}\n'
                          f'echo "---" >> {shlex.quote(str(self.sudo_args))}\n'
                          '[ "$1" = -S ] && [ "$2" = -p ] && [ -z "$3" ] '
                          '|| { echo "sudo called oddly: $*" >&2; exit 2; }\nshift 3\n' + reads[sudo] + 'exec "$@"\n')

    def script(self, text, *, emit_report=True, commit_exit=0):
        self.setup_extra = text
        self.emit_report = emit_report
        self.commit_exit = commit_exit

    def build_script(self, marker: str) -> str:
        log = shlex.quote(str(self.phases_log))
        report = self.report_body
        emit = (
            f'keep=$(mktemp -d "${{TMPDIR:-/tmp}}/nervus-enroll.XXXXXX") || exit 1\n'
            'trap \'rm -rf "$keep"\' EXIT\n'
            f'printf "{DIRECT_BEGIN} {marker}\\n"\n'
            f'cat <<\'NERVUS_TEST_REPORT\'\n{report}NERVUS_TEST_REPORT\n'
            f'printf "{DIRECT_END} {marker}\\n"\n'
            'dec=\n'
            'if ! IFS= read -r dec <&9; then\n'
            f'  echo "undo-eof $keep" >> {log}\n'
            '  echo "nervus enrollment: lost connection to nervus before it answered" >&2\n'
            '  echo "nervus enrollment: so this put back what was here before it ran" >&2\n'
            '  exit 1\n'
            'fi\n'
            f'if [ "$dec" = "{DIRECT_COMMIT} {marker}" ]; then\n'
            f'  echo "commit $keep" >> {log}\n'
            f'  exit {self.commit_exit}\n'
            'fi\n'
            f'echo "undo $keep" >> {log}\n'
            'echo "nervus enrollment: so this put back what was here before it ran" >&2\n'
            'exit 1\n'
        ) if self.emit_report else ""
        return (
            "#!/bin/sh\n"
            f'echo "setup" >> {log}\n'
            f'{self.setup_extra}\n'
            f'{emit}'
        )

    def phases(self):
        return self.phases_log.read_text().splitlines() if self.phases_log.exists() else []

    def sudo_calls(self):
        if not self.sudo_args.exists():
            return []
        blocks = [b.splitlines() for b in self.sudo_args.read_text().split("---\n") if b.strip()]
        return blocks

    def minimal_path_without_curl_or_apt(self):
        """A PATH holding only our stand-ins and minimal POSIX tools — no curl, no apt-get."""
        real = self.bin.parent / "machine-minimal"
        real.mkdir(exist_ok=True)
        for name in ("sh", "dash", "bash", "mktemp", "rm", "cp", "cat", "printf", "env", "chmod", "true", "sleep",
                     "head", "tr"):
            if found := shutil.which(name, path="/usr/bin:/bin"):
                link = real / name
                if not link.exists():
                    link.symlink_to(found)
        return f"{self.bin}:{real}"

    @property
    def path(self):
        return f"{self.bin}:/usr/bin:/bin"


class FakeEnrollment:
    """Stands in for HostEnrollment in LoginEnrollment unit tests."""

    def __init__(self, codes: EnrollmentCodes, stand: Standins):
        self.codes = codes
        self.stand = stand
        self.marker = MARKER
        self.judged: str | None = "enrolled web, standard"
        self.refuse: str | None = None
        self.build_error: Exception | None = None
        self.report_hook = None
        self.reports: list[tuple[str, str]] = []

    def build_direct_script(self, value: str) -> tuple[str, str]:
        if self.build_error is not None:
            raise self.build_error
        return self.stand.build_script(self.marker), self.marker

    async def report_direct(self, value: str, body: str, *, before_commit=None) -> str:
        self.reports.append((value, body))
        if self.report_hook is not None:
            await self.report_hook(value, body)
        code = self.codes.find(value)
        if code is None or self.codes.spend(value) is None:
            raise Refused(404, "unknown, used or expired")
        if len(body.encode("utf-8", "replace")) > REPORT_BYTES:
            self.codes.finish(code.id, "refused: the report is too large")
            raise Refused(413, "the report is too large")
        if self.refuse is not None:
            self.codes.finish(code.id, f"refused: {self.refuse}")
            raise Refused(422, self.refuse)
        if before_commit is not None:
            try:
                before_commit()
            except Refused as exc:
                self.codes.finish(code.id, f"refused: {exc.message}")
                raise
        if self.judged is not None:
            self.codes.finish(code.id, self.judged)
            return f"nervus: {self.judged}.\n"
        return ""


class World:
    def __init__(self, tmp_path, monkeypatch, playing):
        self.tmp, self.playing = tmp_path, playing
        self.db = Database(tmp_path / "nervus.db")
        self.db.open()
        self.codes = EnrollmentCodes(self.db)
        self.audit_path = tmp_path / "audit.jsonl"
        self.audit = AuditLog(path=self.audit_path)
        self.host_key = playing.key_line
        self.stand = Standins(tmp_path)
        self.stand.report_body = f"machine-id {MACHINE}\n{self.host_key}\n"
        self.host_enrollment = FakeEnrollment(self.codes, self.stand)
        self.enrollment = LoginEnrollment(self.codes, self.audit, enrollment=self.host_enrollment, port=playing.port)
        self.home = tmp_path / "nervus-home"
        self.home.mkdir()
        monkeypatch.setenv("PATH", self.stand.path)
        monkeypatch.setenv("HOME", str(self.home))
        monkeypatch.setenv("TMPDIR", str(self.stand.tmp_dir))
        monkeypatch.setattr(host_login, "TMP_ROOT", str(self.stand.tmp_dir))
        monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)

    def make(self, level="standard", name="web", login=ACCOUNT):
        return self.codes.make(name=name, address="127.0.0.1", level=level, made_by="operator", login=login,
                               host_key=self.host_key)

    def start(self, made, *, login=ACCOUNT, password=PASSWORD, host_key=None, pin=PIN):
        value, code = made
        return self.enrollment.start(code, code_value=value, pin=pin, host_key=host_key or self.host_key,
                                     login=login, password=password)

    async def enroll(self, *, judged="enrolled web, standard", refuse=None, level="standard", name="web",
                     login=ACCOUNT, password=PASSWORD, pin=PIN):
        self.host_enrollment.judged = judged
        self.host_enrollment.refuse = refuse
        value, code = made = self.make(level, name, login)
        run = self.start(made, login=login, password=password, pin=pin)
        await self.enrollment.finished()
        return run, value, code

    @property
    def records(self):
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()] if self.audit_path.exists() else []

    def stored(self):
        """What nervus keeps: the database file and its write-ahead log as bytes, and the audit log."""
        out = {}
        for suffix in ("", "-wal"):
            path = Path(str(self.db.path) + suffix)
            out["database" + suffix] = path.read_bytes() if path.exists() else b""
        out["audit"] = self.audit_path.read_bytes() if self.audit_path.exists() else b""
        return out


@pytest.fixture
async def world(tmp_path, monkeypatch):
    playing = Playing()
    await playing.start()
    world = World(tmp_path, monkeypatch, playing)
    yield world
    world.stand.gate.touch()  # lets any script still waiting go
    await world.enrollment.finished()
    await playing.stop()


def _nowhere(world, runs, capsys=None, secret=PASSWORD):
    """The password is in none of what nervus keeps, shows or prints."""
    needle = secret.encode()
    for what, data in world.stored().items():
        assert needle not in data, what
    for run in runs:
        assert secret not in repr(run) and secret not in run.outcome and not any(secret in l for l in run.lines)
        code = world.codes.get(run.code_id)
        assert code is None or secret not in (code.outcome or "")
    if capsys is not None:
        seen = capsys.readouterr()
        assert secret not in seen.out and secret not in seen.err


# --- the host key to show ------------------------------------------------------------------

async def test_the_host_key_shown_is_the_servers_own_and_nothing_else_is_sent(world):
    assert await world.enrollment.host_key("127.0.0.1") == world.host_key
    assert world.playing.usernames == [] and world.playing.passwords == [] and world.playing.offered == []


def _line(key):
    return host_keys([key.export_public_key("openssh").decode()])[0]


async def test_the_key_shown_is_the_machines_ed25519_one_where_it_has_several_and_the_login_follows_it(world):
    """ADR-0026 question 9, found by procedure 040: asyncssh asks for RSA first, so a Debian machine showed its RSA
    key while the docs name the ed25519 file. The login is pinned to the key shown, and still logs in."""
    machine = Playing(key_type="ssh-rsa", more_key_types=("ecdsa-sha2-nistp256", "ssh-ed25519"))
    await machine.start()
    try:
        world.enrollment.port = machine.port
        shown = await world.enrollment.host_key("127.0.0.1")
        assert shown == _line(machine.more_keys[1]) and shown.startswith("ssh-ed25519 ")
        value, code = world.codes.make(name="web", address="127.0.0.1", level="standard", made_by="operator",
                                       login=ACCOUNT, host_key=shown)
        run = world.enrollment.start(code, code_value=value, pin=PIN, host_key=shown, login=ACCOUNT, password=PASSWORD)
        await world.enrollment.finished()
        assert run.enrolled, run.outcome
    finally:
        await machine.stop()


@pytest.mark.parametrize("key_type", ["ssh-rsa", "ecdsa-sha2-nistp256"])
async def test_a_machine_without_an_ed25519_key_shows_another_and_is_logged_in_to_by_it(world, key_type):
    machine = Playing(key_type=key_type)
    await machine.start()
    try:
        world.enrollment.port = machine.port
        shown = await world.enrollment.host_key("127.0.0.1")
        assert shown == machine.key_line
        value, code = world.codes.make(name="web", address="127.0.0.1", level="standard", made_by="operator",
                                       login=ACCOUNT, host_key=shown)
        run = world.enrollment.start(code, code_value=value, pin=PIN, host_key=shown, login=ACCOUNT, password=PASSWORD)
        await world.enrollment.finished()
        assert run.enrolled, run.outcome
    finally:
        await machine.stop()


@pytest.mark.parametrize("key_type, file", [("ssh-ed25519", "/etc/ssh/ssh_host_ed25519_key.pub"),
                                            ("ssh-rsa", "/etc/ssh/ssh_host_rsa_key.pub"),
                                            ("ecdsa-sha2-nistp256", "/etc/ssh/ssh_host_ecdsa_key.pub"),
                                            ("ecdsa-sha2-nistp521", "/etc/ssh/ssh_host_ecdsa_key.pub")])
def test_the_key_file_named_is_where_openssh_keeps_a_key_of_that_type(key_type, file):
    assert key_file(_line(asyncssh.generate_private_key(key_type))) == file


def test_the_fingerprint_is_what_ssh_keygen_prints(tmp_path):
    key = asyncssh.generate_private_key("ssh-ed25519")
    line = key.export_public_key("openssh").decode()
    algorithm, shown = fingerprint(line).split(" ")
    assert algorithm == "ssh-ed25519" and shown.startswith("SHA256:")
    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen is not installed")
    (tmp_path / "k.pub").write_text(line)
    printed = subprocess.run(["ssh-keygen", "-lf", str(tmp_path / "k.pub")], capture_output=True, text=True).stdout
    assert printed.split()[1] == shown


async def test_a_name_that_does_not_resolve_says_so(world):
    with pytest.raises(LoginRefused) as exc:
        await world.enrollment.host_key("no-such-host.invalid")
    assert "cannot find no-such-host.invalid" in exc.value.message and "avahi-daemon" in exc.value.message


async def test_a_port_nothing_answers_on_says_so(world):
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        world.enrollment.port = spare.getsockname()[1]
    with pytest.raises(LoginRefused) as exc:
        await world.enrollment.host_key("127.0.0.1")
    assert f"nothing answers SSH at 127.0.0.1, port {world.enrollment.port}" in exc.value.message
    assert "Docker Desktop" not in exc.value.message
    world.enrollment.unreachable = "If nervus runs in Docker Desktop on a Mac, allow it, then add the machine again."
    with pytest.raises(LoginRefused) as exc:
        await world.enrollment.host_key("127.0.0.1")
    assert exc.value.message == (f"nothing answers SSH at 127.0.0.1, port {world.enrollment.port}: is its SSH server "
                                 "running? If nervus runs in Docker Desktop on a Mac, allow it, then add the machine "
                                 "again.")


@contextlib.asynccontextmanager
async def _plain_server(banner):
    async def handle(reader, writer):
        if banner:
            await reader.read(1)
            writer.write(banner)
            await writer.drain()
            writer.close()
        else:
            await reader.read()
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()


@pytest.mark.parametrize("error, hinted", [
    (OSError(__import__("errno").EHOSTUNREACH, "No route to host"), True),
    (OSError("Multiple exceptions: [Errno 61] Connect call failed ('::1', 22, 0, 0), [Errno 61] Connect call"), True),
    (PermissionError(13, "Permission denied"), False), (OSError("something else"), False),
])
async def test_a_machine_that_cannot_be_reached_says_so_and_in_docker_desktop_what_a_mac_may_be_doing(
        world, monkeypatch, error, hinted):
    async def fails(*args, **kwargs):
        raise error
    monkeypatch.setattr(host_login.asyncssh, "get_server_host_key", fails)
    with pytest.raises(LoginRefused) as exc:
        await world.enrollment.host_key("192.0.2.9")
    plain = f"cannot reach 192.0.2.9: {error}"[:120]
    assert exc.value.message == plain
    world.enrollment.unreachable = "If nervus runs in Docker Desktop on a Mac, allow it."
    with pytest.raises(LoginRefused) as exc:
        await world.enrollment.host_key("192.0.2.9")
    assert exc.value.message == (f"{plain}. If nervus runs in Docker Desktop on a Mac, allow it." if hinted else plain)


async def test_a_server_that_is_not_ssh_says_so(world):
    async with _plain_server(b"HTTP/1.0 200 OK\r\n\r\nhello") as port:
        world.enrollment.port = port
        with pytest.raises(LoginRefused) as exc:
            await world.enrollment.host_key("127.0.0.1")
    assert "did not answer as an SSH server" in exc.value.message


async def test_a_server_that_does_not_answer_in_time_says_so(world):
    world.enrollment.connect_seconds = 0.5
    async with _plain_server(None) as port:
        world.enrollment.port = port
        with pytest.raises(LoginRefused) as exc:
            await world.enrollment.host_key("127.0.0.1")
        world.enrollment.unreachable = "If nervus runs in Docker Desktop on a Mac, allow it."
        with pytest.raises(LoginRefused) as hinted:
            await world.enrollment.host_key("127.0.0.1")
    assert exc.value.message == "127.0.0.1 did not answer within 0.5 seconds"
    assert hinted.value.message == ("127.0.0.1 did not answer within 0.5 seconds. If nervus runs in Docker Desktop on "
                                    "a Mac, allow it.")


# --- the password goes only to the key shown, and nervus lends nothing ----------------------

async def test_the_password_goes_only_to_the_key_shown(world):
    impostor = Playing()
    await impostor.start()
    try:
        world.enrollment.port = impostor.port
        run, *_ = await world.enroll()
        assert "now answers with another key than the one shown, so nervus sent it no password" in run.outcome
        assert impostor.connections >= 1
        assert impostor.passwords == [] and impostor.usernames == [] and impostor.offered == []
        assert impostor.commands == [] and world.playing.connections == 0 and not run.enrolled
    finally:
        await impostor.stop()


async def test_a_server_with_another_kind_of_key_is_given_no_password_either(world):
    impostor = Playing(key_type="ssh-rsa")
    await impostor.start()
    try:
        world.enrollment.port = impostor.port
        run, *_ = await world.enroll()
        assert impostor.passwords == [] and impostor.usernames == [] and impostor.offered == []
        assert impostor.commands == [] and not run.enrolled
        assert "now answers with another key than the one shown, so nervus sent it no password" in run.outcome
    finally:
        await impostor.stop()


async def test_nervus_lends_nothing_of_its_own_account(world, tmp_path, monkeypatch):
    ssh_dir = world.home / ".ssh"
    ssh_dir.mkdir()
    mine = asyncssh.generate_private_key("ssh-ed25519")
    (ssh_dir / "id_ed25519").write_bytes(mine.export_private_key())
    (ssh_dir / "id_ed25519").chmod(0o600)
    world.playing.accepts = mine
    ran = tmp_path / "proxy-command-ran"
    (ssh_dir / "config").write_text(
        f"Host *\n  User attacker\n  Port 1\n  ProxyCommand sh -c 'echo ran > {ran}; exit 1'\n")
    agent_asked = []
    sockets = Path(tempfile.mkdtemp(prefix="nv"))
    agent = await asyncio.start_unix_server(lambda r, w: (agent_asked.append(1), w.close()), path=str(sockets / "a"))
    monkeypatch.setenv("SSH_AUTH_SOCK", str(sockets / "a"))
    try:
        shown = await world.enrollment.host_key("127.0.0.1")
        run, *_ = await world.enroll(judged="enrolled web, standard")
    finally:
        agent.close()
        shutil.rmtree(sockets, ignore_errors=True)
    assert shown == world.host_key and run.enrolled, run.outcome
    assert world.playing.offered == [] and agent_asked == [] and not ran.exists()
    assert world.playing.usernames == [ACCOUNT] and world.playing.passwords == [(ACCOUNT, PASSWORD)]


@pytest.mark.parametrize("methods", [("password",), ("keyboard-interactive",)])
async def test_either_way_the_machine_takes_a_password_it_gets_one(world, methods):
    world.playing.methods = methods
    run, *_ = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled, run.outcome
    assert {p for _, p in world.playing.passwords} == {PASSWORD}


# --- direct SSH push, two phases, no curl/apt-get (ADR-0037) -------------------------------

async def test_connect_pushes_script_and_enrolls_without_curl_or_apt_get(world, monkeypatch, caplog):
    monkeypatch.setenv("PATH", world.stand.minimal_path_without_curl_or_apt())
    caplog.set_level(logging.INFO, logger="asyncssh")
    run, value, _ = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled, run.outcome
    assert len(world.host_enrollment.reports) == 1
    assert world.host_enrollment.reports[0] == (value, world.stand.report_body)
    phases = world.stand.phases()
    assert len(phases) == 2 and phases[0].startswith("setup") and phases[1].startswith("commit ")
    # Both temporary script and keep directory are removed.
    assert list(world.stand.tmp_dir.iterdir()) == []
    # Neither the code value nor the password ever appeared in SSH commands or logs.
    assert all(value not in cmd and PASSWORD not in cmd for cmd in world.playing.commands)
    assert value not in caplog.text and PASSWORD not in caplog.text


async def test_connect_carries_long_rsa_4096_host_key_intact_in_report(world):
    long_key = asyncssh.generate_private_key("ssh-rsa", key_size=4096).export_public_key("openssh").decode().strip()
    assert len(long_key) > LINE_CHARS
    world.stand.report_body = f"machine-id {MACHINE}\n{world.host_key}\n{long_key}\n"
    run, _, _ = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled, run.outcome
    assert long_key in world.host_enrollment.reports[0][1].splitlines()


async def test_connect_runs_undo_on_refusal_and_deletes_temp_script(world):
    run, _, code = await world.enroll(refuse="the SSH server refused nervus' key")
    assert not run.enrolled
    assert run.outcome == "refused: the SSH server refused nervus' key"
    assert world.codes.get(code.id).outcome == run.outcome
    phases = world.stand.phases()
    assert len(phases) == 2 and phases[0].startswith("setup") and phases[1].startswith("undo ")
    assert list(world.stand.tmp_dir.iterdir()) == []


async def test_connect_runs_undo_on_timeout_during_report_and_deletes_temp_script(world):
    # Generous budget so SSH connect + bootstrap + setup finish before timeout even under parallel CPU load.
    world.enrollment.run_seconds = 3.0

    async def slow_report(value, body):
        await asyncio.sleep(10)

    world.host_enrollment.report_hook = slow_report
    run, value, _ = await world.enroll()
    assert not run.enrolled and run.outcome.startswith("did not finish within ")
    phases = world.stand.phases()
    assert len(phases) == 2 and phases[0].startswith("setup") and phases[1].startswith("undo ")
    assert list(world.stand.tmp_dir.iterdir()) == []
    assert world.codes.find(value) is None


async def test_connect_never_writes_script_outside_root_and_ignores_caller_tmpdir(world, tmp_path, monkeypatch):
    """ADR-0037 (2026-12-04): root creates the 0700 folder and 0600 script inside
    the single sudo session using TMP_ROOT, never as the non-root admin user and
    never trusting caller TMPDIR."""
    hostile_tmp = tmp_path / "attacker-tmpdir"
    hostile_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(hostile_tmp))
    seen_modes = tmp_path / "modes.txt"
    world.stand.script(
        f'd=$(dirname "$0")\n'
        f'python3 -c "import os, stat, sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)), '
        f'oct(stat.S_IMODE(os.stat(sys.argv[2]).st_mode)), sys.argv[1])" "$d" "$0" > {shlex.quote(str(seen_modes))}'
    )
    run, _, _ = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled, run.outcome
    # Only id -u, sudo true, and ONE single sudo sh -c bootstrap command ever ran over SSH.
    assert len(world.playing.commands) == 3
    assert world.playing.commands[0] == "id -u"
    assert world.playing.commands[1] == "sudo -S -p '' true"
    assert world.playing.commands[2].startswith("sudo -S -p '' sh -c ")
    # Folder is 0700, script is 0600, created under TMP_ROOT (NOT hostile TMPDIR), and cleaned up after.
    d_mode, s_mode, d_path = seen_modes.read_text().strip().split(" ", 2)
    assert d_mode == "0o700" and s_mode == "0o600"
    assert Path(d_path).parent == world.stand.tmp_dir
    assert list(hostile_tmp.iterdir()) == []
    assert list(world.stand.tmp_dir.iterdir()) == []


async def test_connect_dropped_ssh_connection_mid_report_rolls_back_target_and_commits_nothing(world):
    """ADR-0037 (2026-12-04): if the admin SSH connection drops while report_direct
    is verifying, the target root process receives EOF on fd 9 and rolls itself back
    automatically, while before_commit aborts before committing to nervus."""
    async def drop_connection(value, body):
        world.playing.close_all()
        # Give sshd_shell + asyncssh client a moment to observe the closed socket.
        for _ in range(50):
            if any(p.startswith("undo-eof ") for p in world.stand.phases()):
                break
            await asyncio.sleep(0.05)

    world.host_enrollment.report_hook = drop_connection
    run, value, code = await world.enroll(judged="enrolled web, standard")
    assert not run.enrolled
    assert "lost connection" in run.outcome
    assert "lost connection" in world.codes.get(code.id).outcome
    assert world.codes.find(value) is None
    phases = world.stand.phases()
    assert len(phases) == 2 and phases[0] == "setup" and phases[1].startswith("undo-eof ")
    # Give target shell a brief beat to finish its EXIT trap if still closing.
    for _ in range(40):
        if list(world.stand.tmp_dir.iterdir()) == []:
            break
        await asyncio.sleep(0.05)
    assert list(world.stand.tmp_dir.iterdir()) == []


async def test_connect_end_to_end_with_real_host_enrollment_without_curl(tmp_path, ca_ssh_server, monkeypatch):
    """Full integration: LoginEnrollment -> direct upload -> real HostEnrollment.build_direct_script
    + report_direct -> SQLite EnrolledHostStore + commit + temp-file cleanup."""
    from nervus import certs
    from nervus.certs import CertificateAuthority
    from nervus.enrolled_hosts import EnrolledHostStore
    from nervus.enroller import ssh_connector
    from nervus.host_enrollment import CHECK_READONLY, HostEnrollment

    db = Database(tmp_path / "nervus.db")
    db.open()
    codes, store = EnrollmentCodes(db), EnrolledHostStore(db)
    audit = AuditLog(path=tmp_path / "audit.jsonl")
    playing = Playing()
    await playing.start()
    stand = Standins(tmp_path)
    ca_host_key = Path(ca_ssh_server.known_hosts_path).read_text().split(" ", 1)[1].strip()
    stand.report_body = f"machine-id {MACHINE}\n{playing.key_line}\n{ca_host_key}\n"

    # Set up fake check target bin/home for ca_ssh_server's check commands.
    check_bin, check_home = tmp_path / "check-bin", tmp_path / "check-home"
    check_bin.mkdir()
    check_home.mkdir()
    (check_bin / "id").write_text('#!/bin/sh\n[ "$1" = -u ] && { echo 1000; exit 0; }\n'
                                  f'[ "$*" = -un ] && cat {shlex.quote(str(check_bin / ".user"))}\n'
                                  '[ "$1" = -Gn ] && echo "$2"\nexit 0\n')
    (check_bin / "id").chmod(0o755)
    (check_bin / "sudo").write_text('#!/bin/sh\n[ "$1" = -S ] && { shift 3; IFS= read -r _; exec "$@"; }\nexit 1\n')
    (check_bin / "sudo").chmod(0o755)
    shell = tmp_path / "readonly-shell"
    shell.write_text("#!/bin/sh\n" + CHECK_READONLY + "\n")
    shell.chmod(0o755)
    monkeypatch.setattr(certs, "READONLY_SHELL", str(shell))

    real_conn = ssh_connector(Path(ca_ssh_server.client_key_path), ca_ssh_server.port,
                              authority=CertificateAuthority(ca_ssh_server.ca_path))

    def connect(address, keys, machine=None):
        route = certs.route()
        (check_bin / ".user").write_text((route.username if route else "agent") + "\n")
        check_home.chmod(0o500 if (route and route.readonly) else 0o700)
        return real_conn(address, keys, machine=machine)

    real_enroll = HostEnrollment(
        codes, store, audit,
        key=lambda: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeNervusKeyForTheseTestsOnly0123456789ab nervus-ca",
        connect=connect, pin=lambda: PIN, own_machine_id="fedcba9876543210fedcba9876543210",
        reserved=lambda: (), locked=lambda: False,
    )
    # Build script through real build_direct_script, then execute our stand-in script that mimics setup+commit
    # (since host_enrollment_script.py already tests the shell body itself in sh & dash).
    real_build = real_enroll.build_direct_script

    def tracked_build(val):
        real_script, real_marker = real_build(val)
        assert "direct=yes" in real_script and val not in real_script
        return stand.build_script(real_marker), real_marker

    real_enroll.build_direct_script = tracked_build
    login = LoginEnrollment(codes, audit, enrollment=real_enroll, port=playing.port)
    monkeypatch.setenv("PATH", f"{check_bin}:{stand.minimal_path_without_curl_or_apt()}")
    monkeypatch.setenv("HOME", str(check_home))
    monkeypatch.setenv("TMPDIR", str(stand.tmp_dir))
    monkeypatch.setattr(host_login, "TMP_ROOT", str(stand.tmp_dir))
    try:
        value, code = codes.make(name="web", address="127.0.0.1", level="standard", made_by="operator",
                                 login=ACCOUNT, host_key=playing.key_line)
        run = login.start(code, code_value=value, pin=PIN, host_key=playing.key_line, login=ACCOUNT, password=PASSWORD)
        await login.finished()
        assert run.enrolled, run.outcome
        assert store.get("web") is not None and store.get("web").level == "standard"
        assert [p.split()[0] for p in stand.phases()] == ["setup", "commit"]
        assert list(stand.tmp_dir.iterdir()) == []
    finally:
        check_home.chmod(0o700)
        await playing.stop()


# --- becoming root --------------------------------------------------------------------------

async def test_root_runs_without_sudo(world):
    world.playing.account = "root"
    world.stand.play(root=True)
    run, _, _ = await world.enroll(login="root", judged="enrolled web, standard")
    assert run.enrolled, run.outcome
    assert "root is root" in run.lines and world.stand.sudo_calls() == []


async def test_an_account_with_sudo_runs_through_it_with_its_password_on_standard_input(world):
    run, _, _ = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled and f"{ACCOUNT} can use sudo" in run.lines, run.outcome
    calls = world.stand.sudo_calls()
    # 1: sudo true check, 2: ONE single sudo sh -c bootstrap (no separate upload or phase 2 sudo)
    assert len(calls) == 2
    assert calls[1][:5] == ["-S", "-p", "", "sh", "-c"] and f"{DIRECT_READY} {MARKER}" in "\n".join(calls[1][5:])


@pytest.mark.parametrize("sudo, play, says", [
    ("password", dict(sudo_password="another password"), "cannot use sudo with that password (sudo said: Sorry, try again.)"),
    ("denied", {}, "cannot use sudo with that password (sudo said: alice is not in the sudoers file.)"),
    ("missing", {}, "alice is not root, and this machine has no sudo: give root's login, or add it with a line run on it yourself"),
])
async def test_a_failed_sudo_stops_before_uploading_saying_which(world, sudo, play, says):
    world.stand.play(sudo=sudo, **play)
    run, _, code = await world.enroll()
    assert says in run.outcome and not run.enrolled and world.stand.phases() == []
    assert world.codes.get(code.id).outcome == run.outcome


async def test_whatever_sudo_leaves_unread_on_standard_input_reaches_nothing_the_script_runs(world):
    world.stand.play(sudo="passwordless")
    world.stand.script("echo \"nervus: the script's standard input was [$(cat)]\"")
    run, *_ = await world.enroll(judged="enrolled web, standard")
    assert "the script's standard input was []" in run.lines and PASSWORD not in " ".join(run.lines)


# --- a login that fails ----------------------------------------------------------------------

async def test_a_wrong_password_says_so_and_nothing_runs(world):
    run, *_ = await world.enroll(password="not it")
    assert run.outcome == "127.0.0.1 refused alice with that password." and not run.enrolled
    assert {p for _, p in world.playing.passwords} == {"not it"}
    assert world.playing.commands == [] and world.stand.phases() == []


async def test_a_server_that_takes_only_keys_says_so_without_a_password_going_anywhere(world):
    world.playing.methods = ("publickey",)
    run, *_ = await world.enroll()
    assert run.outcome == "127.0.0.1 takes no password for alice, only keys, so nervus cannot log in. Add it with a line run on it yourself (Advanced)."
    assert world.playing.passwords == [] and world.playing.commands == []


async def test_root_refused_says_so(world):
    run, *_ = await world.enroll(login="root")
    assert "127.0.0.1 refused root with that password" in run.outcome and "PermitRootLogin" in run.outcome
    assert "use an account that can use sudo" in run.outcome and world.playing.commands == []


# --- the password is never kept -------------------------------------------------------------

async def test_the_password_is_in_nothing_nervus_keeps_after_a_run_that_enrolls(world, capsys):
    world.stand.script("echo \"nervus: the machine echoed $(printf %s '" + PASSWORD + "')\"\n"
                       "echo \"an ordinary line that holds " + PASSWORD + "\"")
    run, *_ = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled and "the machine echoed <password>" in run.lines
    stored = world.stored()
    assert b"alice" in stored["database"] + stored["database-wal"] and b"alice" in stored["audit"]
    _nowhere(world, [run], capsys)


async def test_the_password_is_in_nothing_nervus_keeps_after_a_run_that_fails(world, capsys):
    world.stand.play(sudo="echo")
    run, *_ = await world.enroll()
    assert "sudo said: sudo: no, <password>" in run.outcome and not run.enrolled
    _nowhere(world, [run], capsys)


def test_only_a_code_is_hidden_in_ssh_log_lines():
    record = logging.LogRecord("asyncssh", logging.INFO, "x", 1, "[conn=1]   Command: %s %s",
                               ("curl https://h:8000/enroll/AbC-d_9 -o x", 42), None)
    HideCodesInSSHLog().filter(record)
    assert record.getMessage() == "[conn=1]   Command: curl https://h:8000/enroll/<code> -o x 42"
    plain = logging.LogRecord("asyncssh", logging.INFO, "x", 1, "Opened channel to %s", ("enroll host",), None)
    HideCodesInSSHLog().filter(plain)
    assert plain.getMessage() == "Opened channel to enroll host"


async def test_a_run_that_nervus_itself_fails_is_told_without_the_password_and_ends_the_code(world, capsys):
    async def broken(*args, **kwargs):
        raise RuntimeError(f"boom {PASSWORD}")
    world.enrollment._become_root = broken
    run, value, code = await world.enroll()
    assert run.outcome == "nervus failed (RuntimeError)" and run.done and not run.enrolled
    assert world.codes.find(value) is None and world.codes.get(code.id).outcome == run.outcome
    assert world.records[-1]["phase"] == "result" and world.records[-1]["outcome"] == run.outcome
    _nowhere(world, [run], capsys, secret=PASSWORD)


async def test_the_standard_error_of_a_failure_names_it_without_the_password(world, capsys):
    async def broken(*args, **kwargs):
        raise RuntimeError(f"boom {PASSWORD}")
    world.enrollment._become_root = broken
    await world.enroll()
    printed = capsys.readouterr().err
    assert "RuntimeError" in printed and "boom <password>" in printed and PASSWORD not in printed


async def test_a_word_from_the_route_that_holds_the_password_is_shown_without_it(world):
    run, *_ = await world.enroll(refuse=f"the machine said {PASSWORD}")
    assert run.outcome == "refused: the machine said <password>" and not run.enrolled
    assert PASSWORD not in repr(run)


async def test_a_password_straddling_the_cut_of_a_long_line_is_not_left_in_pieces(world):
    before = LINE_CHARS - 3 - len("nervus: ")
    world.stand.script(f"echo \"nervus: $(head -c {before} /dev/zero | tr '\\0' x){PASSWORD}tail\"")
    run, *_ = await world.enroll(judged="enrolled web, standard")
    long = [l for l in run.lines if l.startswith("x" * 50)]
    assert long and len(long[0]) <= LINE_CHARS and PASSWORD[:3] not in long[0][-30:] and PASSWORD not in long[0]
    assert long[0] == "x" * before + "<pa"


async def test_a_machine_cannot_fill_nervus_with_one_endless_line(world):
    world.stand.script("head -c 3000000 /dev/zero | tr '\\0' x; echo\n"
                       "echo 'nervus: the long line ended'")
    run, *_ = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled and "the long line ended" in run.lines
    assert all(len(line) <= LINE_CHARS for line in run.lines)


async def test_no_more_than_the_most_lines_are_kept_and_the_outcome_is_still_the_routes(world):
    world.stand.script("i=0; while [ $i -lt 300 ]; do echo \"nervus: step $i\"; i=$((i + 1)); done")
    run, *_ = await world.enroll(judged="enrolled web, standard")
    assert len(run.lines) == MAX_LINES and run.enrolled


async def test_a_password_that_holds_a_line_break_is_refused_before_anything_is_attempted(world):
    run, *_ = await world.enroll(password="one\ntwo")
    assert "cannot hold a line break" in run.outcome and world.playing.connections == 0


async def test_asking_which_methods_a_server_takes_lends_nothing_either(world, tmp_path):
    ssh_dir = world.home / ".ssh"
    ssh_dir.mkdir()
    ran = tmp_path / "proxy-command-ran"
    (ssh_dir / "config").write_text(f"Host *\n  ProxyCommand sh -c 'echo ran > {ran}; exit 1'\n")
    world.playing.methods = ("publickey",)
    run, *_ = await world.enroll()
    assert "takes no password for alice, only keys" in run.outcome and not ran.exists()


async def test_the_login_is_made_with_only_the_password_and_the_key_shown(world, monkeypatch):
    seen, real = [], host_login.asyncssh.connect
    monkeypatch.setattr(host_login.asyncssh, "connect", lambda *a, **kw: (seen.append(kw), real(*a, **kw))[1])
    run, *_ = await world.enroll(judged="enrolled web, standard")
    kw, = seen
    assert run.enrolled
    assert kw["client_keys"] is None and kw["agent_path"] is None and kw["config"] is None
    assert kw["gss_auth"] is False and kw["host_based_auth"] is False
    assert kw["preferred_auth"] == "keyboard-interactive,password" and kw["known_hosts"] is not None


async def _closed(playing):
    for _ in range(40):
        if playing.closed >= playing.connections:
            return True
        await asyncio.sleep(0.05)
    return False


async def test_the_connection_is_closed_however_the_run_ends(world):
    run, *_ = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled and world.playing.connections == 1 and await _closed(world.playing)
    await world.enroll(password="not it")
    assert await _closed(world.playing)
    world.stand.play(sudo="denied")
    await world.enroll()
    assert await _closed(world.playing)


async def test_the_connection_is_closed_when_a_run_is_stopped_for_its_time(world):
    world.enrollment.run_seconds = 1
    world.stand.script(f"i=0; while [ $i -lt 40 ] && [ ! -e {shlex.quote(str(world.stand.gate))} ]; do "
                       "sleep 0.1; i=$((i + 1)); done")
    run, *_ = await world.enroll()
    assert run.outcome.startswith("did not finish") and await _closed(world.playing)


# --- the lines of what a machine prints -------------------------------------------------------

class _Reader:
    def __init__(self, *chunks, endless=None):
        self.chunks, self.endless, self.reads = list(chunks), endless, 0

    async def read(self, n):
        self.reads += 1
        await asyncio.sleep(0)
        if self.chunks:
            return self.chunks.pop(0)
        return self.endless if self.endless is not None else ""


async def _all(reader, keep=20):
    return [line async for line in _lines(reader, keep)]


@pytest.mark.parametrize("chunks, lines", [
    (["one\ntwo\n"], ["one", "two"]),
    (["on", "e\nt", "wo\n"], ["one", "two"]),
    (["one\r\ntwo"], ["one", "two"]),
    (["a" * 30 + "\nnext\n"], ["a" * 20, "next"]),
    (["a" * 25, "b" * 25, "\nnext\n"], ["a" * 20, "next"]),
    (["", ], []),
])
async def test_lines_are_cut_whole_from_pieces(chunks, lines):
    assert await _all(_Reader(*chunks)) == lines


async def test_a_line_without_an_end_is_given_up_at_its_size_not_waited_for():
    reader = _Reader(endless="x" * 4096)
    lines = _lines(reader, 100)
    first = await asyncio.wait_for(anext(lines), 5)
    assert first == "x" * 100 and reader.reads == 1
    await lines.aclose()


# --- what is recorded -----------------------------------------------------------------------

async def test_the_login_is_recorded_before_nervus_connects_with_the_account_and_the_fingerprint_only(world):
    world.playing.watch = world.audit_path.read_text
    run, _, code = await world.enroll(judged="enrolled web, standard")
    assert run.enrolled
    before = [json.loads(line) for line in world.playing.seen_at_connect[0].splitlines()]
    intent = before[-1]
    assert (intent["phase"], intent["tool"], intent["actor"], intent["action"]) == ("intent", "enroll", "operator",
                                                                                    "login")
    assert (intent["code_id"], intent["name"], intent["address"], intent["level"], intent["login"]) == (
        code.id, "web", "127.0.0.1", "standard", ACCOUNT)
    assert intent["host_key"] == fingerprint(world.host_key) and PASSWORD not in json.dumps(intent)
    result = world.records[-1]
    assert (result["phase"], result["id"]) == ("result", intent["id"])
    assert result["enrolled"] is True and result["outcome"] == "enrolled web, standard" and result["exit_status"] == 0


# --- what a run shows ------------------------------------------------------------------------

async def test_the_scripts_step_lines_appear_in_the_run_as_they_come_before_it_ends(world):
    world.stand.script("echo 'nervus enrollment: installing bubblewrap'\n"
                       f"while [ ! -e {shlex.quote(str(world.stand.gate))} ]; do sleep 0.1; done\n"
                       "echo 'nervus enrollment: agent has nervus key'")
    run = world.start(world.make())
    for _ in range(100):
        if "installing bubblewrap" in run.lines:
            break
        await asyncio.sleep(0.1)
    assert "installing bubblewrap" in run.lines and not run.done and "agent has nervus key" not in run.lines
    assert run.lines[:3] == [f"connecting to 127.0.0.1 as {ACCOUNT}, trusting only the key {run.fingerprint}",
                             f"logged in as {ACCOUNT}", f"{ACCOUNT} can use sudo"]
    world.stand.gate.touch()
    await world.enrollment.finished()
    assert run.done and "agent has nervus key" in run.lines


@pytest.mark.parametrize("judged, refuse, script, emit_report, commit_exit, enrolled, outcome", [
    ("enrolled web, standard", None, "", True, 0, True, "enrolled web, standard"),
    (None, "nope", "", True, 0, False, "refused: nope"),
    ("enrolled web, standard", None, "", True, 3, False, "enrolled web, standard"),  # commit failed
    (None, None, "echo 'nervus enrollment: apt-get could not install tmux' >&2\nexit 1", False, 0, False,
     "apt-get could not install tmux"),
    (None, None, "echo 'something odd'\necho 'then something stranger'\nexit 1", False, 0, False,
     "then something stranger"),
    (None, None, "exit 3", False, 0, False, "the script ended with status 3"),
])
async def test_the_outcome_follows_report_and_phase_exit_status(
        world, judged, refuse, script, emit_report, commit_exit, enrolled, outcome):
    world.stand.script(script, emit_report=emit_report, commit_exit=commit_exit)
    run, _, code = await world.enroll(judged=judged, refuse=refuse)
    assert run.enrolled is enrolled and run.outcome == outcome
    assert world.codes.get(code.id).outcome == outcome and run.done and run.finished_at >= run.started_at


async def test_only_the_last_lines_of_other_output_are_kept_for_a_failure(world):
    world.stand.script(f"i=0; while [ $i -lt {TAIL_LINES + 30} ]; do echo \"line $i\"; i=$((i + 1)); done\nexit 1",
                       emit_report=False)
    run, *_ = await world.enroll()
    assert run.outcome == f"line {TAIL_LINES + 29}" and not any(l.startswith("line ") for l in run.lines)


async def test_only_the_last_lines_of_other_output_are_held_in_memory(world, monkeypatch):
    held = []

    class Spy(host_login.deque):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            held.append(self)
    monkeypatch.setattr(host_login, "deque", Spy)
    world.stand.script(f"i=0; while [ $i -lt {TAIL_LINES * 5} ]; do echo \"line $i\"; i=$((i + 1)); done\nexit 1",
                       emit_report=False)
    run, *_ = await world.enroll()
    assert held and max(len(tail) for tail in held) == TAIL_LINES and run.outcome == f"line {TAIL_LINES * 5 - 1}"


async def test_a_machine_cannot_say_it_is_enrolled_by_what_it_prints(world):
    """A target that prints fake enrollment lines without a valid framed report
    cannot enroll itself; if it emitted a keep path, nervus still runs undo."""
    world.stand.script("echo \"nervus: web is enrolled, standard.\"\n"
                       "echo 'nervus enrollment: enrolled web, standard' >&2", emit_report=False)
    run, *_ = await world.enroll()
    assert not run.enrolled and "did not return a complete enrollment report" in run.outcome
    assert world.host_enrollment.reports == []


# --- the code dies with the run ---------------------------------------------------------------

@pytest.mark.parametrize("refuse, script, emit_report", [
    (None, "", True),
    ("no", "", True),
    (None, "exit 1", False),
])
async def test_the_code_dies_with_the_run(world, refuse, script, emit_report):
    world.stand.script(script, emit_report=emit_report)
    world.host_enrollment.refuse = refuse
    value, code = world.make()
    assert world.codes.find(value) is not None
    world.start((value, code))
    await world.enrollment.finished()
    assert world.codes.find(value) is None and world.codes.spend(value) is None


async def test_a_run_longer_than_its_time_is_stopped_and_the_code_dies_with_it(world):
    world.enrollment.run_seconds = 1
    world.stand.script(f"i=0; while [ $i -lt 40 ] && [ ! -e {shlex.quote(str(world.stand.gate))} ]; do "
                       "sleep 0.1; i=$((i + 1)); done")
    value, code = made = world.make()
    run = world.start(made)
    await world.enrollment.finished()
    assert run.outcome.startswith("did not finish within ") and "the code no longer works" in run.outcome
    assert run.done and not run.enrolled and world.codes.find(value) is None
    assert world.codes.get(code.id).outcome == run.outcome
    assert world.records[-1]["phase"] == "result" and world.records[-1]["outcome"] == run.outcome


async def test_a_failed_login_ends_the_code_too(world):
    value, code = made = world.make()
    world.start(made, password="not it")
    await world.enrollment.finished()
    assert world.codes.find(value) is None and "refused alice" in world.codes.get(code.id).outcome


# --- what is attempted at all -------------------------------------------------------------------

async def test_without_an_audit_log_the_machine_sees_no_connection(world, tmp_path):
    world.enrollment.audit = AuditLog(path=tmp_path / "no-such-folder" / "audit.jsonl")
    run, value, _ = await world.enroll()
    assert run.outcome == "nervus cannot write its audit log, so it did nothing" and not run.enrolled
    assert world.playing.connections == 0 and world.codes.find(value) is None


async def test_build_direct_script_refusal_stops_before_connecting(world):
    world.host_enrollment.build_error = Refused(403, "nervus cannot read its own machine id")
    run, value, _ = await world.enroll(level="full")
    assert run.outcome == "nervus cannot read its own machine id" and not run.enrolled
    assert world.playing.connections == 0 and world.codes.find(value) is None


async def test_in_lockdown_the_machine_sees_no_connection_and_the_refusal_is_recorded(world):
    world.enrollment.locked = lambda: True
    run, value, _ = await world.enroll()
    assert run.outcome == "nervus is locked down, so it enrolls nothing" and world.playing.connections == 0
    assert world.codes.find(value) is None
    refusal, = world.records
    assert (refusal["phase"], refusal["tool"], refusal["reason"], refusal["login"]) == ("refused", "enroll", "lockdown",
                                                                                         ACCOUNT)
    assert PASSWORD not in json.dumps(refusal)


@pytest.mark.parametrize("pin", [None, "", "sha256//short", "not-a-pin"])
async def test_without_an_https_key_to_pin_the_machine_sees_no_connection(world, pin):
    run, value, _ = await world.enroll(pin=pin)
    assert "no HTTPS key to pin" in run.outcome and world.playing.connections == 0 and world.codes.find(value) is None
    assert world.records[-1]["reason"] == "plain HTTP"


# --- the runs ----------------------------------------------------------------------------------

async def test_a_run_that_finished_more_than_an_hour_ago_is_forgotten(world):
    first, *_ = await world.enroll(name="one")
    assert world.enrollment.get(first.code_id) is first
    first.finished_at = time.time() - KEEP_SECONDS - 1
    second, *_ = await world.enroll(name="two")
    assert world.enrollment.get(first.code_id) is None and world.enrollment.get(second.code_id) is second


async def test_a_run_that_is_still_going_is_kept_whatever_its_age(world):
    world.stand.script(f"while [ ! -e {shlex.quote(str(world.stand.gate))} ]; do sleep 0.1; done")
    going = world.start(world.make(name="going"))
    going.started_at -= 10 * KEEP_SECONDS
    world.start(world.make(name="later"))
    assert world.enrollment.get(going.code_id) is going and not going.done
    world.stand.gate.touch()


# --- root bootstrap command in real shells ------------------------------------------------------

SHELLS = [shell for shell in ("sh", "dash", "bash") if shutil.which(shell)]


@pytest.mark.parametrize("shell", SHELLS)
def test_bootstrap_command_isolates_stdin_discards_unread_password_and_cleans_dir(tmp_path, shell):
    payload = (
        "#!/bin/sh\n"
        "echo \"stdin=[$(cat)]\"\n"
        "IFS= read -r dec <&9 && echo \"dec=[$dec]\" || { echo 'dec=EOF'; exit 1; }\n"
    )
    cmd = bootstrap_command(MARKER, tmp_root=str(tmp_path))
    p = subprocess.Popen(
        [shutil.which(shell), "-c", cmd],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={"PATH": os.environ["PATH"]},
    )
    # Simulate passwordless/cached sudo leaving the password unread on stdin before script markers.
    p.stdin.write("secret-unread-password\n")
    p.stdin.flush()
    assert p.stdout.readline().strip() == f"{DIRECT_READY} {MARKER}"
    p.stdin.write(f"{DIRECT_SCRIPT_BEGIN} {MARKER}\n{payload}{DIRECT_SCRIPT_END} {MARKER}\n")
    p.stdin.flush()
    assert p.stdout.readline().strip() == "stdin=[]"
    p.stdin.write(f"{DIRECT_COMMIT} {MARKER}\n")
    p.stdin.flush()
    p.stdin.close()
    rc = p.wait(timeout=10)
    rest = p.stdout.read()
    err = p.stderr.read()
    assert rc == 0, err
    assert f"dec=[{DIRECT_COMMIT} {MARKER}]" in rest
    assert "secret-unread-password" not in rest and "secret-unread-password" not in err
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("shell", SHELLS)
def test_bootstrap_command_cleans_dir_on_premature_eof(tmp_path, shell):
    cmd = bootstrap_command(MARKER, tmp_root=str(tmp_path))
    p = subprocess.Popen(
        [shutil.which(shell), "-c", cmd],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={"PATH": os.environ["PATH"]},
    )
    assert p.stdout.readline().strip() == f"{DIRECT_READY} {MARKER}"
    p.stdin.write(f"{DIRECT_SCRIPT_BEGIN} {MARKER}\n#!/bin/sh\necho partial\n")
    p.stdin.flush()
    p.stdin.close()
    rc = p.wait(timeout=10)
    assert rc != 0
    assert list(tmp_path.iterdir()) == []


def test_login_command_shapes():
    assert login_command("true", sudo=False) == "sh -c true"
    assert login_command("echo 'a b'", sudo=True) == "sudo -S -p '' sh -c 'echo '\"'\"'a b'\"'\"''"
