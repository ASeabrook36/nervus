"""Enrolling a machine with an admin login its owner gives once (ADR-0026, ADR-0037).

nervus fetches the machine's SSH host key and shows it (`host_key`). The owner
checks it and types an admin account and its password. This file logs in to the
machine as that account, becomes root there (it is root, or uses `sudo` with
that password), starts one root bootstrap over the open SSH connection that
creates a `root`-owned `0700` temporary folder in `/tmp`, streams ADR-0024's
direct-mode enrollment script into a `0600` file inside that folder, runs setup
in the foreground while keeping the control pipe (fd 9) open, verifies and
commits the machine through `HostEnrollment.report_direct` (checking the admin
SSH channel is still open right before committing), and then sends `commit` or
`undo` over that same pipe. If the SSH connection drops before `commit` arrives,
the root process on the target receives EOF/`SIGHUP` (or hits its bounded wait
watchdog) and rolls itself back automatically. Neither `curl` on the target nor
an inbound connection back to nervus is needed.

This is the only code that ever holds an owner's admin password.

What it holds to:
- **The password goes only to the key the owner was shown.** The login is
  pinned to exactly that host key, so a server answering with another key is
  refused before authentication begins and is given no password.
- **The key shown is the machine's ed25519 key where it has one** (question
  9), the one the docs tell the owner to check; another type only from a
  machine that has none, and the page names that key's file.
- **nervus offers nothing of its own account.** No key, no SSH agent, nothing
  read from `~/.ssh/config`, no Kerberos or host-based login: only the
  password, by `keyboard-interactive` or `password`.
- **The password is kept nowhere.** It is held in memory for one run. Every
  text that reaches a step line, the tail of output, an outcome, the code's
  record, the audit log or standard error has it replaced by `<password>`
  first, in case the machine echoes it. A line is read in pieces of bounded
  size, so a machine cannot fill nervus' memory with one.
- **Whatever `sudo` leaves unread on standard input reaches nothing the
  script runs.** The root bootstrap discards every line before its framed
  script marker, moves the control pipe to fd 9, and runs the script with
  fd 0 from `/dev/null`.
- **Root never executes a file owned by the non-root admin user** (ADR-0037,
  amended 2026-12-04): `sudo` escalates first, and root itself creates the
  `0700` folder under `/tmp` and writes the `0600` script inside it.
- **No one-time code or enrollment script appears on any SSH command line**
  (ADR-0037); the SSH log filter stays as defence in depth.
- **The code works for nothing once a run ends, however it ends**: after an
  enrollment, a refusal, a timeout, or a failure of nervus' own.
- **The temporary folder is removed on every exit path**, and if setup ran
  without a commit—including when the SSH connection drops mid-check—the
  target's single root process rolls itself back automatically.
- **Nothing is attempted in lockdown, without an HTTPS key to pin, or
  without the audit record of the login:** the intent is written before
  nervus connects to anything.
- **Only the account name is recorded**, with the key's fingerprint; never
  the password.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import shlex
import socket
import sys
import time
from collections import deque
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh

from nervus.audit import AuditError, AuditLog
from nervus.enroller import pinned_known_hosts
from nervus.enrollment_codes import EnrollmentCode, EnrollmentCodes
from nervus.enrollments import host_keys
from nervus.host_enrollment import (DIRECT_BEGIN, DIRECT_COMMIT, DIRECT_END, DIRECT_READY, DIRECT_SCRIPT_BEGIN,
                                    DIRECT_SCRIPT_END, DIRECT_UNDO, REPORT_BYTES, HostEnrollment, Refused, unreached)

# The route's tool name, so the audit viewer shows a login and its report together.
TOOL = "enroll"
CONNECT_SECONDS = 10.0
CHECK_SECONDS = 20.0
RUN_SECONDS = 600.0  # installing packages on a slow machine
KEEP_SECONDS = 3600.0  # how long a finished run is kept for its page
MAX_LINES = 200
LINE_CHARS = 500
# A host key inside the direct report (for instance RSA-4096) can exceed LINE_CHARS.
REPORT_LINE_CHARS = 4096
TAIL_LINES = 20
SUDO_CHECK = "sudo -S -p '' true"
PIN = re.compile(r"sha256//[A-Za-z0-9+/]{43}=")
SCRUBBED = "<password>"
# Hardcoded sticky /tmp in production (never trusting caller TMPDIR); monkeypatched in unit tests.
TMP_ROOT = "/tmp"
# The server's host key types nervus asks for, in order: ed25519 first (question 9), then every other plain key
# type, so a machine without one still answers. asyncssh's own order puts RSA first.
HOST_KEY_ALGS = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed448",
                 "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")
_KEY_FILE_STEMS = {"ssh-ed25519": "ed25519", "ssh-ed448": "ed448", "ssh-rsa": "rsa", "ssh-dss": "dsa"}
STEP_PREFIXES = ("nervus enrollment: ", "nervus: ")


def fingerprint(host_key: str) -> str:
    """A host key as `ssh-keygen -l` prints it, algorithm then `SHA256:...`."""
    key = asyncssh.import_public_key(host_key)
    return f"{key.get_algorithm()} {key.get_fingerprint('sha256')}"


def key_file(host_key: str) -> str:
    """Where OpenSSH keeps a machine's public host key of this key's type: the
    file the owner checks the fingerprint of on the machine itself."""
    algorithm = asyncssh.import_public_key(host_key).get_algorithm()
    stem = "ecdsa" if algorithm.startswith("ecdsa-") else _KEY_FILE_STEMS.get(algorithm, "*")
    return f"/etc/ssh/ssh_host_{stem}_key.pub"


def bootstrap_command(marker: str, *, tmp_root: str | None = None) -> str:
    """Root bootstrap run inside the single SSH root/sudo session (ADR-0037,
    amended 2026-12-04): create a root-owned 0700 folder under `/tmp`, move
    stdin to fd 9 so the script's fd 0 is `/dev/null`, signal readiness, skip
    any unread line (such as a sudo password on NOPASSWD/cached sudo), write
    the framed script to a 0600 file inside that folder, run it in the
    foreground with fd 9 open for commit/undo, and remove the folder on exit or
    signal."""
    root = TMP_ROOT if tmp_root is None else tmp_root
    prefix = root.rstrip("/")
    q_tpl = shlex.quote(f"{prefix}/nervus-enroll-run.XXXXXX")
    q_ready = shlex.quote(f"{DIRECT_READY} {marker}")
    q_begin = shlex.quote(f"{DIRECT_SCRIPT_BEGIN} {marker}")
    q_end = shlex.quote(f"{DIRECT_SCRIPT_END} {marker}")
    return (
        "umask 077\n"
        f"d=$(mktemp -d {q_tpl}) || exit 1\n"
        's="$d/script"\n'
        'trap \'rm -rf "$d"\' EXIT\n'
        'trap \'rm -rf "$d"; exit 1\' HUP INT TERM\n'
        "exec 9<&0 </dev/null\n"
        "cr=$(printf '\\r')\n"
        f"printf '%s\\n' {q_ready}\n"
        "found=\n"
        "while IFS= read -r line <&9; do\n"
        '  line=${line%"$cr"}\n'
        f'  if [ "$line" = {q_begin} ]; then found=yes; break; fi\n'
        "done\n"
        '[ -n "$found" ] || exit 1\n'
        "ended=\n"
        "while IFS= read -r line <&9; do\n"
        '  line=${line%"$cr"}\n'
        f'  if [ "$line" = {q_end} ]; then ended=yes; break; fi\n'
        '  printf \'%s\\n\' "$line"\n'
        'done > "$s"\n'
        '[ -n "$ended" ] || exit 1\n'
        'sh "$s" </dev/null\n'
        "rc=$?\n"
        'rm -rf "$d"\n'
        'exit "$rc"'
    )


def login_command(root: str, *, sudo: bool) -> str:
    """`root` run as root: directly where the login is root, else by `sudo`
    taking its password from standard input."""
    return f"sudo -S -p '' sh -c {shlex.quote(root)}" if sudo else f"sh -c {shlex.quote(root)}"


class LoginRefused(Exception):
    """A login that cannot be made, in words for the owner."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass
class LoginRun:
    """One enrollment by login, for its progress page. It never holds the
    password."""
    code_id: str
    name: str
    address: str
    level: str
    login: str
    fingerprint: str
    started_at: float
    lines: list[str] = field(default_factory=list)
    finished_at: float | None = None
    enrolled: bool = False
    outcome: str = ""

    @property
    def done(self) -> bool:
        return self.finished_at is not None


_ENROLL_CODE = re.compile(r"/enroll/[A-Za-z0-9_-]+")


class HideCodesInSSHLog(logging.Filter):
    """Writes `/enroll/<code>` where a line of asyncssh's log holds a one-time
    enrollment code; defence in depth alongside direct push keeping codes off
    SSH command lines altogether."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _ENROLL_CODE.sub("/enroll/<code>", record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(_ENROLL_CODE.sub("/enroll/<code>", a) if isinstance(a, str) else a
                                for a in record.args)
        return True


def hide_codes_in_ssh_log() -> None:
    """Once per process: asyncssh's own logger names every command it runs."""
    ssh_log = logging.getLogger("asyncssh")
    if not any(isinstance(f, HideCodesInSSHLog) for f in ssh_log.filters):
        ssh_log.addFilter(HideCodesInSSHLog())


def _scrubbed(text: str, password: str) -> str:
    return text.replace(password, SCRUBBED) if password else text


async def _lines(reader, keep: int) -> AsyncIterator[str]:
    """Each line of `reader`, at most `keep` characters of it: what a machine
    prints is read in pieces and cut, never held whole. A line with no end
    that long is given as it stands, and the rest of it dropped."""
    pending, dropping = "", False
    while True:
        data = await reader.read(4096)
        if not data:
            break
        pending += data
        while "\n" in pending:
            head, _, pending = pending.partition("\n")
            if not dropping:
                yield head.rstrip("\r")[:keep]
            dropping = False
        if len(pending) >= keep:
            if not dropping:
                yield pending[:keep]
            pending, dropping = "", True
    if pending and not dropping:
        yield pending.rstrip("\r")[:keep]


class LoginEnrollment:
    """What nervus' page uses to add a machine by an admin login: the host key
    to show, and a run that logs in, pushes the enrollment script over SSH,
    verifies through `enrollment`, and commits or rolls back. `locked` is read
    at each run. Runs go on whether or not anyone watches the page."""

    def __init__(self, codes: EnrollmentCodes, audit: AuditLog, *, enrollment: HostEnrollment,
                 port: int = 22, locked: Callable[[], bool] = lambda: False,
                 connect_seconds: float = CONNECT_SECONDS, run_seconds: float = RUN_SECONDS,
                 unreachable: str = ""):
        """`unreachable` is added where no connection to the machine's SSH could be made: in Docker Desktop,
        what a Mac may be doing (host_enrollment.mac_refuses)."""
        self.codes, self.audit, self.enrollment = codes, audit, enrollment
        self.port, self.locked, self.unreachable = port, locked, unreachable
        self.connect_seconds, self.run_seconds = connect_seconds, run_seconds
        self._runs: dict[str, LoginRun] = {}
        self._tasks: set[asyncio.Task] = set()
        hide_codes_in_ssh_log()

    def _unreached(self, why: str) -> str:
        """`why` no connection could be made, and, in Docker Desktop, what a Mac may be doing."""
        if not self.unreachable:
            return why
        return f"{why}{'' if why.endswith('?') else '.'} {self.unreachable}"

    async def host_key(self, address: str) -> str:
        """The host key the SSH server at `address` answers with, as the store
        keeps keys. Nothing is sent but the key exchange. Raises LoginRefused,
        saying what is wrong."""
        try:
            key = await asyncio.wait_for(asyncssh.get_server_host_key(
                address, self.port, config=None, server_host_key_algs=list(HOST_KEY_ALGS)), self.connect_seconds)
        except socket.gaierror:
            raise LoginRefused(f"nervus' machine cannot find {address}: its DNS does not know that name. Give the "
                               f"machine's address, or, for a .local name, install avahi-daemon and libnss-mdns on "
                               f"nervus' machine.") from None
        except ConnectionRefusedError:
            raise LoginRefused(self._unreached(f"nothing answers SSH at {address}, port {self.port}: is its SSH "
                                               f"server running?")) from None
        except TimeoutError:
            raise LoginRefused(self._unreached(f"{address} did not answer within {self.connect_seconds:g} "
                                               f"seconds")) from None
        except OSError as exc:
            why = f"cannot reach {address}: {exc}"[:120]
            raise LoginRefused(self._unreached(why) if unreached(exc) else why) from None
        except asyncssh.Error as exc:
            raise LoginRefused(f"{address} did not answer as an SSH server ({exc.reason})") from None
        if key is None:
            raise LoginRefused(f"{address} showed no host key, so nervus cannot know it is that machine")
        return host_keys([key.export_public_key("openssh").decode()])[0]

    def start(self, code: EnrollmentCode, *, code_value: str, pin: str, host_key: str, login: str,
              password: str) -> LoginRun:
        """Begin the run for `code` in the background and return it. Called
        inside the event loop."""
        now = time.time()
        self._runs = {k: r for k, r in self._runs.items()
                      if r.finished_at is None or now - r.finished_at <= KEEP_SECONDS}
        run = LoginRun(code_id=code.id, name=code.name, address=code.address, level=code.level, login=login,
                       fingerprint=fingerprint(host_key), started_at=now)
        self._runs[code.id] = run
        task = asyncio.create_task(self._run(run, code_value=code_value, pin=pin, host_key=host_key,
                                             password=password))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return run

    def get(self, code_id: str) -> LoginRun | None:
        return self._runs.get(code_id)

    async def finished(self) -> None:
        """Wait for every run now going (for tests)."""
        await asyncio.gather(*self._tasks, return_exceptions=True)

    # --- the run -------------------------------------------------------------------

    async def _run(self, run: LoginRun, *, code_value: str, pin: str, host_key: str, password: str) -> None:
        scrub = lambda text: _scrubbed(text, password)  # noqa: E731
        tail: deque[str] = deque(maxlen=TAIL_LINES)
        state = {"run_id": None, "conn": None, "status": None, "last_error_step": None,
                 "process": None, "marker": None, "readers": None,
                 "awaiting_decision": False, "decision_sent": False}
        outcome: str | None = None
        try:
            async with asyncio.timeout(self.run_seconds) as limit:
                try:
                    await self._work(run, state, tail, scrub, code_value=code_value, pin=pin,
                                     host_key=host_key, password=password)
                except LoginRefused as exc:
                    outcome = exc.message
            if outcome is None:
                outcome = self._outcome(run, state, tail)
        except TimeoutError:
            if limit.expired():
                outcome = (f"did not finish within {int(self.run_seconds // 60)} minutes. nervus stopped waiting, and "
                           f"the code no longer works")
            else:
                outcome = "nervus failed (TimeoutError)"
        except Exception as exc:  # noqa: BLE001  (nothing a machine does may leave a run unfinished)
            outcome = f"nervus failed ({type(exc).__name__})"
            print(scrub(f"nervus: a login enrollment failed: {type(exc).__name__}: {exc}"), file=sys.stderr,
                  flush=True)
        finally:
            await self._cleanup(run, state)
            self._end(run, state, scrub(outcome or "nervus stopped before it finished"))
            password = ""  # nothing of it stays beyond the run

    def _outcome(self, run: LoginRun, state: dict, tail: deque) -> str:
        """What became of the run, the enrollment judgement first."""
        code = self.codes.get(run.code_id)
        status = state["status"]
        if code is not None and code.outcome:
            run.enrolled = status == 0 and code.outcome.startswith("enrolled")
            return code.outcome
        if state["last_error_step"]:
            return state["last_error_step"]
        if tail:
            return tail[-1]
        return f"the script ended with status {status}"

    async def _cleanup(self, run: LoginRun, state: dict) -> None:
        """Before closing the connection: if the target root process is waiting
        on fd 9 without a decision yet (for instance after a timeout or error
        during verification), send undo and wait briefly for rollback; otherwise
        close stdin and signal it so Phase 1's trap rolls back."""
        process = state["process"]
        readers = state["readers"]
        marker = state["marker"]
        try:
            if process is not None and not state["decision_sent"]:
                if state["awaiting_decision"] and marker and not run.enrolled:
                    with contextlib.suppress(Exception):
                        async with asyncio.timeout(CHECK_SECONDS):
                            await self._send_decision(process, f"{DIRECT_UNDO} {marker}", state)
                            await self._finish_process(process, readers, state, send_eof=False, record_status=False)
                else:
                    with contextlib.suppress(Exception):
                        process.stdin.write_eof()
                    with contextlib.suppress(Exception):
                        process.terminate()
        finally:
            if readers is not None:
                for task in readers:
                    if not task.done():
                        task.cancel()
                with contextlib.suppress(Exception):
                    await asyncio.gather(*readers, return_exceptions=True)
                state["readers"] = None
            state["process"] = None

    def _end(self, run: LoginRun, state: dict, outcome: str) -> None:
        """However the run ended: close the connection, make the code work for
        nothing more, say what became of it, and write the result."""
        conn = state["conn"]
        if conn is not None:
            conn.close()
        for what, action in (
            ("cancel the code", lambda: self.codes.cancel(run.code_id)),
            ("record the outcome", lambda: self._finish_code(run.code_id, outcome)),
            ("write the result", lambda: self._record_result(run, state, outcome)),
        ):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                print(f"nervus: a login enrollment could not {what}: {type(exc).__name__}", file=sys.stderr, flush=True)
        run.outcome = outcome
        run.finished_at = time.time()

    def _finish_code(self, code_id: str, outcome: str) -> None:
        code = self.codes.get(code_id)
        if code is not None and not code.outcome:
            self.codes.finish(code_id, outcome)

    def _record_result(self, run: LoginRun, state: dict, outcome: str) -> None:
        if state["run_id"] is not None:
            self.audit.record_result(state["run_id"], TOOL, {"enrolled": run.enrolled, "outcome": outcome,
                                                             "exit_status": state["status"]})

    async def _work(self, run: LoginRun, state: dict, tail: deque, scrub: Callable[[str], str], *,
                    code_value: str, pin: str, host_key: str, password: str) -> None:
        fields = {"actor": "operator", "action": "login", "code_id": run.code_id, "name": run.name,
                  "address": run.address, "level": run.level, "login": run.login}
        if not isinstance(pin, str) or not PIN.fullmatch(pin):
            self._refusal(fields, "plain HTTP")
            raise LoginRefused("this nervus has no HTTPS key to pin, so nervus logs in to nothing")
        if self.locked():
            self._refusal(fields, "lockdown")
            raise LoginRefused("nervus is locked down, so it enrolls nothing")
        if re.search(r"[\r\n\0]", password):
            raise LoginRefused("a password cannot hold a line break")
        try:
            script_text, marker = self.enrollment.build_direct_script(code_value)
        except Refused as exc:
            raise LoginRefused(exc.message) from None
        except AuditError:
            raise LoginRefused("nervus cannot write its audit log, so it did nothing") from None
        try:
            state["run_id"] = self.audit.record_intent(TOOL, {**fields, "host_key": run.fingerprint})
        except AuditError:
            raise LoginRefused("nervus cannot write its audit log, so it did nothing") from None

        address, login = run.address, run.login
        self._step(run, f"connecting to {address} as {login}, trusting only the key {run.fingerprint}", scrub)
        conn = await self._login(address, login, host_key, password, scrub)
        state["conn"] = conn
        self._step(run, f"logged in as {login}", scrub)

        root = await self._become_root(conn, login, password, scrub, run)
        state["marker"] = marker
        self._step(run, f"pushing and running nervus' enrollment script for {run.level} as root", scrub)

        process = await conn.create_process(
            login_command(bootstrap_command(marker), sudo=not root),
            encoding="utf-8", errors="replace",
        )
        state["process"] = process

        ready_line = f"{DIRECT_READY} {marker}"
        begin_line = f"{DIRECT_BEGIN} {marker}"
        end_line = f"{DIRECT_END} {marker}"
        ready_event, report_event, stdout_done = asyncio.Event(), asyncio.Event(), asyncio.Event()
        parsed: dict[str, object] = {"in_report": False, "done": False, "lines": [], "bytes": 0, "oversized": False}

        async def read_stream(reader, errors: bool) -> None:
            limit = (REPORT_LINE_CHARS if not errors else LINE_CHARS) + len(password)
            try:
                async for raw in _lines(reader, limit):
                    if not errors:
                        if not ready_event.is_set() and raw == ready_line:
                            ready_event.set()
                            continue
                        if parsed["in_report"]:
                            if raw == end_line:
                                parsed["in_report"] = False
                                parsed["done"] = True
                                report_event.set()
                            elif not parsed["oversized"]:
                                encoded = len(raw.encode("utf-8", "replace")) + 1
                                if int(parsed["bytes"]) + encoded > REPORT_BYTES:
                                    parsed["oversized"] = True
                                else:
                                    parsed["bytes"] = int(parsed["bytes"]) + encoded
                                    parsed["lines"].append(raw)
                            continue
                        if raw == begin_line:
                            parsed["in_report"] = True
                            parsed["done"] = False
                            parsed["lines"] = []
                            parsed["bytes"] = 0
                            parsed["oversized"] = False
                            continue
                    line = scrub(raw)[:LINE_CHARS]
                    step = next((line[len(p):] for p in STEP_PREFIXES if line.startswith(p)), None)
                    if step is None:
                        tail.append(line)
                        continue
                    self._step(run, step, scrub)
                    if errors:
                        state["last_error_step"] = step
            finally:
                if not errors:
                    stdout_done.set()

        readers = (asyncio.create_task(read_stream(process.stdout, False)),
                   asyncio.create_task(read_stream(process.stderr, True)))
        state["readers"] = readers

        if not root:
            try:
                process.stdin.write(password + "\n")
                await process.stdin.drain()
            except (OSError, asyncssh.Error):
                pass  # the machine ended the command already; what it printed says why

        try:
            await self._wait_until(ready_event, stdout_done, timeout=CHECK_SECONDS)
        except TimeoutError:
            raise LoginRefused("the machine did not start nervus' enrollment bootstrap in time") from None
        if not ready_event.is_set():
            await self._finish_process(process, readers, state, send_eof=True)
            if state["status"] == 0:
                raise LoginRefused("the machine did not start nervus' enrollment bootstrap")
            return

        end_marker = f"{DIRECT_SCRIPT_END} {marker}"
        if end_marker in script_text:
            raise RuntimeError("enrollment script unexpectedly contained stream terminator")
        trailing = "" if script_text.endswith("\n") else "\n"
        payload = f"{DIRECT_SCRIPT_BEGIN} {marker}\n{script_text}{trailing}{end_marker}\n"
        try:
            process.stdin.write(payload)
            await process.stdin.drain()
        except (OSError, asyncssh.Error):
            await self._finish_process(process, readers, state, send_eof=False)
            raise LoginRefused("lost connection while sending nervus' enrollment script") from None

        await self._wait_until(report_event, stdout_done)
        if not report_event.is_set():
            await self._finish_process(process, readers, state, send_eof=True)
            if state["status"] == 0:
                raise LoginRefused("the machine did not return a complete enrollment report")
            return

        if parsed["oversized"]:
            report_body = "x" * (REPORT_BYTES + 1)
        else:
            lines = parsed["lines"]
            report_body = "\n".join(lines) + ("\n" if lines else "")

        state["awaiting_decision"] = True

        def ensure_alive() -> None:
            if stdout_done.is_set() or conn.is_closed() or process.is_closing():
                raise Refused(409, "lost connection to the machine before enrollment finished")

        self._step(run, "asking nervus to check and add this machine", scrub)
        try:
            answer = await self.enrollment.report_direct(code_value, report_body, before_commit=ensure_alive)
        except Refused as exc:
            self._step(run, exc.message, scrub)
            await self._send_decision(process, f"{DIRECT_UNDO} {marker}", state)
            await self._finish_process(process, readers, state, send_eof=False)
            state["status"] = 1
            return
        except AuditError:
            raise LoginRefused("nervus cannot write its audit log, so it did not add the machine") from None

        for line in answer.splitlines():
            step = next((line[len(p):] for p in STEP_PREFIXES if line.startswith(p)), line)
            if step:
                self._step(run, step, scrub)

        await self._send_decision(process, f"{DIRECT_COMMIT} {marker}", state)
        await self._finish_process(process, readers, state, send_eof=False)

    def _refusal(self, fields: dict, reason: str) -> None:
        try:
            self.audit.record_refusal(TOOL, {**fields, "reason": reason})
        except AuditError:
            pass  # nothing is attempted either way; the run still says why

    def _step(self, run: LoginRun, text: str, scrub: Callable[[str], str]) -> None:
        if len(run.lines) < MAX_LINES:
            run.lines.append(scrub(text)[:LINE_CHARS])

    async def _login(self, address: str, login: str, host_key: str, password: str, scrub) -> asyncssh.SSHClientConnection:
        try:
            return await asyncssh.connect(
                address, self.port, username=login, password=password,
                known_hosts=pinned_known_hosts(address, self.port, (host_key,)), client_keys=None, agent_path=None,
                gss_auth=False, host_based_auth=False, preferred_auth="keyboard-interactive,password", config=None,
                connect_timeout=self.connect_seconds)
        except (asyncssh.HostKeyNotVerifiable, asyncssh.KeyExchangeFailed):
            # Another key of the same type fails the check; one of another type, which asyncssh does not offer
            # once a key is pinned, fails the key exchange first. To the owner both are the same (question 8).
            raise LoginRefused(f"the SSH server at {address} now answers with another key than the one shown, so "
                               f"nervus sent it no password. If the machine was reinstalled since, start again; if "
                               f"not, something else may be answering at that address.") from None
        except asyncssh.PermissionDenied:
            methods = await self._methods(address, login)
            if "password" not in methods and "keyboard-interactive" not in methods:
                raise LoginRefused(f"{address} takes no password for {login}, only keys, so nervus cannot log in. "
                                   f"Add it with a line run on it yourself (Advanced).") from None
            if login == "root":
                raise LoginRefused(f"{address} refused root with that password. Most machines refuse root's "
                                   f"password over SSH (PermitRootLogin); use an account that can use "
                                   f"sudo.") from None
            raise LoginRefused(f"{address} refused {login} with that password.") from None
        except Exception as exc:  # noqa: BLE001
            reason = getattr(exc, "reason", "") or str(exc)
            raise LoginRefused(scrub(f"cannot log in to {address} ({type(exc).__name__}: {reason})")[:200]) from None

    async def _methods(self, address: str, login: str) -> list[str]:
        """What the server takes for `login`, asked without sending any
        credential; none if it cannot be asked."""
        try:
            return list(await asyncio.wait_for(
                asyncssh.get_server_auth_methods(address, self.port, login, config=None), self.connect_seconds))
        except Exception:  # noqa: BLE001
            return []

    async def _become_root(self, conn, login: str, password: str, scrub, run: LoginRun) -> bool:
        """True if the login is root; False if it can use `sudo` with its
        password; else LoginRefused."""
        uid = await self._ask(conn, "id -u", None)
        if uid.stdout is not None and str(uid.stdout).strip() == "0":
            self._step(run, f"{login} is root", scrub)
            return True
        found = await self._ask(conn, SUDO_CHECK, password + "\n")
        if found.exit_status == 0:
            self._step(run, f"{login} can use sudo", scrub)
            return False
        said = [line for line in str(found.stderr or "").splitlines() if line.strip()]
        if found.exit_status == 127 or (said and "not found" in said[-1]):
            raise LoginRefused(f"{login} is not root, and this machine has no sudo: give root's login, or add it "
                               f"with a line run on it yourself, from a root shell")
        raise LoginRefused(scrub(f"{login} cannot use sudo with that password (sudo said: "
                                 f"{said[-1][:LINE_CHARS] if said else 'nothing'})"))

    async def _ask(self, conn, command: str, given: str | None):
        try:
            return await conn.run(command, input=given, check=False, timeout=CHECK_SECONDS)
        except (OSError, asyncssh.Error) as exc:
            raise LoginRefused(f"the machine did not answer `{command.split()[0]}` ({type(exc).__name__})") from None

    async def _wait_until(self, target: asyncio.Event, closed: asyncio.Event, *,
                          timeout: float | None = None) -> None:
        """Wait until either `target` is set or stdout reaches EOF (`closed`)."""
        if target.is_set() or closed.is_set():
            return
        t_target = asyncio.create_task(target.wait())
        t_closed = asyncio.create_task(closed.wait())
        try:
            done, pending = await asyncio.wait((t_target, t_closed), timeout=timeout,
                                               return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            with contextlib.suppress(Exception):
                await asyncio.gather(*pending, return_exceptions=True)
            if not done:
                raise TimeoutError()
        except asyncio.CancelledError:
            for task in (t_target, t_closed):
                if not task.done():
                    task.cancel()
            with contextlib.suppress(Exception):
                await asyncio.gather(t_target, t_closed, return_exceptions=True)
            raise

    async def _send_decision(self, process, line: str, state: dict) -> None:
        """Send `commit` or `undo` on the open stdin pipe and close it."""
        state["decision_sent"] = True
        state["awaiting_decision"] = False
        with contextlib.suppress(OSError, asyncssh.Error):
            process.stdin.write(line + "\n")
            await process.stdin.drain()
        with contextlib.suppress(OSError, asyncssh.Error):
            process.stdin.write_eof()

    async def _finish_process(self, process, readers, state: dict, *, send_eof: bool,
                              record_status: bool = True) -> None:
        """Wait for stdout/stderr readers and remote process exit, recording its status."""
        if send_eof:
            with contextlib.suppress(OSError, asyncssh.Error):
                process.stdin.write_eof()
        await asyncio.gather(*readers, return_exceptions=True)
        state["readers"] = None
        try:
            done = await process.wait()
            status = done.exit_status if done.exit_status is not None else -1
        except (OSError, asyncssh.Error):
            status = -1
        state["process"] = None
        state["awaiting_decision"] = False
        if record_status:
            state["status"] = status
