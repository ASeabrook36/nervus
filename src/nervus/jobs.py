from __future__ import annotations

import re
import shlex
import uuid
from dataclasses import dataclass

import asyncssh

from nervus.ssh import TRUNCATE_BYTES, cd_target, label_line, private_folder

# Default byte cap when reading job logs without an explicit tail or length,
# matching exec's output cap so a large build log never floods an agent's context.
DEFAULT_LOG_BYTES = TRUNCATE_BYTES
# Sentinel exit code from remote existence checks when neither a tmux session
# nor a job folder exists on the host for the given job_id.
_UNKNOWN_JOB_EXIT = 44


class JobError(Exception):
    """A job could not be started, or the target's tmux/job state was unreadable."""


# A client may supply the job id. It is interpolated into the target's tmux session
# name and its job paths under ~/.nervus/jobs, so it must match a safe shape: a shell
# metacharacter or a slash would otherwise inject or escape the jobs directory. The
# caller already has exec on that host, so this is defence in depth, not a boundary
# (procedure 056, C6). nervus' own default is a uuid4, which matches.
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _valid_job_id(job_id: str) -> str:
    if not isinstance(job_id, str) or _JOB_ID.fullmatch(job_id) is None:
        raise JobError(f"a job id is 1 to 64 characters of letters, digits, '-' or '_': {job_id!r}")
    return job_id


@dataclass(frozen=True)
class JobHandle:
    job_id: str
    session_name: str
    log_path: str
    exit_path: str


@dataclass(frozen=True)
class JobStatus:
    job_id: str
    running: bool
    exit_code: int | None


@dataclass(frozen=True)
class JobLogs:
    text: str
    total_bytes: int
    returned_bytes: int
    truncated: bool


def _session_name(job_id: str) -> str:
    return f"nervus-{_valid_job_id(job_id)}"


def _job_paths(job_id: str) -> tuple[str, str, str]:
    """Returns (job_dir, log_path, exit_path). See ssh.build_exec_script's
    docstring for why these use unquoted $HOME rather than `~`."""
    job_dir = f"$HOME/.nervus/jobs/{_valid_job_id(job_id)}"
    return job_dir, f"{job_dir}/log", f"{job_dir}/exit"


def build_job_script(job_id: str, cwd: str, command: str, label: str | None = None) -> tuple[str, JobHandle]:
    """A detached tmux session that outlives this SSH connection.

    tmux is given the pane command as separate exec-style argv
    (`bash -c <script>` as two tokens after the session name), not one
    string -- that way it execs bash directly rather than depending on
    whatever the target account's default shell happens to be.
    """
    session_name = _session_name(job_id)
    job_dir, log_path, exit_path = _job_paths(job_id)

    cd_failed = shlex.quote(f"nervus: cannot change to working directory: {cwd}")
    inner = (
        "set -o pipefail\n"
        f"cd {cd_target(cwd)} || {{ echo {cd_failed} | tee {log_path}; exit 97; }}\n"
        "{\n"
        f"{command}\n"
        "} 2>&1 | tee " + log_path + "\n"
        "ec=$?\n"
        f'echo "$ec" > {exit_path}\n'
    )

    # The label as the job starts, beside the tmux session (ADR-0025 decision 2).
    script = (
        label_line(label)
        + private_folder(job_dir)
        + f"tmux new-session -d -s {shlex.quote(session_name)} bash -c {shlex.quote(inner)}\n"
    )
    return script, JobHandle(job_id=job_id, session_name=session_name, log_path=log_path, exit_path=exit_path)


async def start_job(
    conn: asyncssh.SSHClientConnection,
    *,
    cwd: str,
    command: str,
    job_id: str | None = None,
    label: str | None = None,
) -> JobHandle:
    job_id = job_id or str(uuid.uuid4())
    script, handle = build_job_script(job_id, cwd, command, label)

    completed = await conn.run("bash -s", input=script, timeout=30)
    if completed.exit_status != 0:
        raise JobError(
            f"failed to start job {job_id}: {(completed.stdout or '') + (completed.stderr or '')}"
        )
    return handle


async def job_status(conn: asyncssh.SSHClientConnection, job_id: str) -> JobStatus:
    session_name = _session_name(job_id)
    job_dir, _, exit_path = _job_paths(job_id)

    has_session = await conn.run(f"tmux has-session -t {shlex.quote(session_name)} 2>/dev/null")
    running = has_session.exit_status == 0

    exit_code = None
    if not running:
        check = await conn.run(
            f"if [ ! -d {job_dir} ]; then exit {_UNKNOWN_JOB_EXIT}; fi; "
            f"cat {exit_path} 2>/dev/null || true"
        )
        if check.exit_status == _UNKNOWN_JOB_EXIT:
            raise JobError(f"unknown job {job_id!r} on this host")
        text = (check.stdout or "").strip()
        if text and (text.lstrip("-")).isdigit():
            exit_code = int(text)

    return JobStatus(job_id=job_id, running=running, exit_code=exit_code)


async def read_job_logs(
    conn: asyncssh.SSHClientConnection,
    job_id: str,
    *,
    tail: int | None = None,
    offset: int = 0,
    length: int | None = None,
) -> JobLogs:
    """Read a job's log with byte-range options and a safe default cap.

    `tail` (last N bytes) and `offset`/`length` (byte range from the start) are
    mutually exclusive. With neither, returns the last DEFAULT_LOG_BYTES (32 KiB)
    with a truncation marker if the log is larger. With `offset` alone, starts
    at `offset` and caps at DEFAULT_LOG_BYTES. Raises JobError if the job does
    not exist on the host.
    """
    session_name = _session_name(job_id)
    job_dir, log_path, _ = _job_paths(job_id)

    if tail is not None and (length is not None or offset != 0):
        raise JobError("give either tail, or offset/length, not both")
    if tail is not None and tail < 0:
        raise JobError("tail must be zero or positive")
    if offset < 0:
        raise JobError("offset must be zero or positive")
    if length is not None and length < 0:
        raise JobError("length must be zero or positive")

    prefix = (
        f"if [ ! -d {job_dir} ] && ! tmux has-session -t {shlex.quote(session_name)} 2>/dev/null; "
        f"then exit {_UNKNOWN_JOB_EXIT}; fi; "
        f"if [ ! -f {log_path} ]; then printf '0\\n'; exit 0; fi; "
        f"printf '%s\\n' \"$(wc -c < {log_path} | tr -d '[:space:]')\""
    )

    if tail == 0 or length == 0:
        command = prefix
        mode = "explicit"
    elif tail is not None:
        command = f"{prefix}; tail -c {int(tail)} {log_path}"
        mode = "explicit"
    elif length is not None:
        command = f"{prefix}; tail -c +{int(offset) + 1} {log_path} | head -c {int(length)}"
        mode = "explicit"
    elif offset > 0:
        command = f"{prefix}; tail -c +{int(offset) + 1} {log_path} | head -c {DEFAULT_LOG_BYTES}"
        mode = "offset_capped"
    else:
        command = f"{prefix}; tail -c {DEFAULT_LOG_BYTES} {log_path}"
        mode = "tail_capped"

    completed = await conn.run(command, encoding=None)
    if completed.exit_status == _UNKNOWN_JOB_EXIT:
        raise JobError(f"unknown job {job_id!r} on this host")
    if completed.exit_status != 0:
        err = (completed.stderr or b"").decode("utf-8", errors="replace").strip()
        raise JobError(f"failed to read logs for job {job_id!r}: {err or f'exit {completed.exit_status}'}")

    first, sep, raw = (completed.stdout or b"").partition(b"\n")
    if not sep:
        raise JobError(f"unreadable log size for job {job_id!r}")
    total_bytes = max(int(first.decode("ascii").strip()), len(raw))
    returned_bytes = len(raw)
    body = raw.decode("utf-8", errors="replace")

    if mode == "tail_capped" and total_bytes > DEFAULT_LOG_BYTES:
        marker = (
            f"[... truncated, showing last {returned_bytes} of {total_bytes} bytes; "
            f"use tail or offset/length to read more ...]\n"
        )
        return JobLogs(text=marker + body, total_bytes=total_bytes, returned_bytes=returned_bytes, truncated=True)
    if mode == "offset_capped" and total_bytes > offset + DEFAULT_LOG_BYTES:
        marker = (
            f"[... truncated, showing {returned_bytes} bytes from offset {offset} of {total_bytes} bytes; "
            f"use offset/length to read more ...]\n"
        )
        return JobLogs(text=marker + body, total_bytes=total_bytes, returned_bytes=returned_bytes, truncated=True)
    return JobLogs(text=body, total_bytes=total_bytes, returned_bytes=returned_bytes, truncated=False)


async def job_logs(
    conn: asyncssh.SSHClientConnection,
    job_id: str,
    *,
    tail: int | None = None,
    offset: int = 0,
    length: int | None = None,
) -> str:
    """Read the job's log text; see read_job_logs for capping and range details."""
    return (await read_job_logs(conn, job_id, tail=tail, offset=offset, length=length)).text


async def kill_job(conn: asyncssh.SSHClientConnection, job_id: str) -> None:
    session_name = _session_name(job_id)
    job_dir, _, _ = _job_paths(job_id)
    completed = await conn.run(
        f"if tmux has-session -t {shlex.quote(session_name)} 2>/dev/null; then "
        f"tmux kill-session -t {shlex.quote(session_name)} 2>/dev/null || true; "
        f"elif [ ! -d {job_dir} ]; then exit {_UNKNOWN_JOB_EXIT}; fi"
    )
    if completed.exit_status == _UNKNOWN_JOB_EXIT:
        raise JobError(f"unknown job {job_id!r} on this host")
