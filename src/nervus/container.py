"""nervus-container: nervus in its container image (ADR-0034).

    nervus-container setup [--desktop [--offer <address>]] [--this-computer | --address <address>
                           [--name <name>]...] [--client-port <port>] [--ui-port <port>]
                           [--restore <backup>] [--yes]
    nervus-container start
    nervus-container daily-backup
    nervus-container health

The compose file runs each. `setup` is run once, in a terminal, before nervus first starts
(question 2; nervus.container_setup says what it does). `start` is the nervus container's command;
`daily-backup` is the second, small container's (question 4); `health` is Docker's health check
(question 5).

`start` runs nervus with exactly the command line its settings give: the image's file in a
systemd unit's shape and the drop-in setup wrote, which nervus-ctl reads too ("Settled already").
Before that, in order, stopping at the first that fails, it:

  1. refuses until setup has finished, saying to run it. Docker starts the container again and
     again meanwhile; it starts nervus only once setup's last step is done;
  2. writes the drop-in's command line again from the image's own, keeping the installation's own
     flags, so a release whose command line differs runs its own, as install.sh --upgrade writes
     the drop-in again (ADR-0029 question 5a): its two ports, where sign-in links point, and the
     address Docker opens the ports on. So an upgrade keeps the ports chosen (ADR-0035);
  3. where the release differs from the one that last started on this storage, makes a backup
     first, before anything else uses nervus' database, and keeps it as the backup made before an
     upgrade is kept (ADR-0029 step 7), whichever way the release came: `docker compose pull`,
     another image named, or going back. Without that backup nervus does not start, as an upgrade
     by the installer does not begin without one; it says why, and how to go back. The backup kept
     for a release is the one made before it first ran, kept the next time it starts too, since it
     is the one a restore needs if that release harmed the database. Backups kept for other
     releases stay until nervus is seen up on an upgrade, and a going back removes none, so two
     failed releases in a row leave the one made before the first. Then it records the change in
     the audit log, as an upgrade's start is recorded, and the release.

The drop-in is read for the installation's own flags alone. The rest of its command line is the
release's that last wrote it, whose flags another release's parser may not know, so it is never
parsed whole: a release that adds a flag, or one that removes one, starts from the other's drop-in.
Its ports are read as nervus reads them, the last given: a drop-in written before ADR-0035 names
none of its own, and keeps the unit's, 8000 and 8443.

`health` judges nervus up as ADR-0029 question 7 does, in Docker's terms: its MCP endpoint and its
web UI answer over HTTPS, checked against its own root (tools/check-up), and its off switch can be
read, without which it refuses every client. Docker itself sees whether it stays running. Judging
nervus up on an upgrade, it notes that it saw it up, and nothing more: a check that did more could
outlast Docker's time for it, and call a nervus that is up down.

`daily-backup` ends an upgrade nervus was seen up on, at its next look, as install.sh --upgrade ends
one once it judges nervus up: the backups kept for other releases removed, and the upgrade recorded
as up, once each, as the installer does each, saying so where either fails. Its container is the one
that tends the backups folder; a start keeping its backup and this ending hold the folder one at a
time.

It makes a backup when the newest one the daily keeping holds is a day old, or there is none, as the installer's timer does once a day, into the backups folder on the machine, and the
keeping keeps them as ADR-0027 question 4 does. It does nothing until setup has made the recovery
key.

Every path here is the image's; tests give their own (Place).
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import io
import os
import re
import shlex
import subprocess
import tempfile
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from nervus import ctl, plainfile, restore
from nervus.config import ConfigError
from nervus.switches import SwitchesUnreadable, load_switches
from nervus.tls import root_cert_path

# The first line of the drop-in setup writes, and every start writes again.
MARKER = "# Written by nervus-container (ADR-0034): its command line is the image's, then this installation's flags."
# The installation's own flags, which the drop-in keeps from one release to the next: nervus' two ports, the
# one for clients and machines and the web UI's (ADR-0035), where sign-in links point, and the address Docker
# opens nervus' ports on. The ports first, so that the drop-in's last lines read as before.
FLAGS = ("--bind-port", "--ui-port", "--ui-url", "--published-on")
# nervus' two ports unless setup chose others (ADR-0035): the unit's, and the compose file's.
CLIENT_PORT, UI_PORT = 8000, 8443
# Each one a program not run as root may open, as nervus is never run as root (ADR-0035, "Settled already").
LOWEST_PORT, HIGHEST_PORT = 1024, 65535
# Setup's command alone on its line for Linux, so that pasted alone it is right; in Docker Desktop, where that command
# takes Linux's way inside Docker Desktop's own virtual machine, the release page's line again, which finds the
# computer's address and runs setup's Docker Desktop way (ADR-0036; found by the second review of its build).
SET_UP_HOW = ("Run its setup once, in a terminal, in the folder its compose file is in. On Linux:\n"
              "  docker compose run --rm setup\n"
              "In Docker Desktop, on a Mac or Windows, paste the release page's Docker Desktop line again instead: it "
              "finds this computer's address on its home network and runs setup Docker Desktop's way")
NOT_SET_UP = (f"nervus is not set up here yet, so it does not start. {SET_UP_HOW}. Docker starts nervus again by "
              "itself, and it starts once setup has finished (docs/install.md, The container image)")
# A backup a day (ADR-0027 question 4), as the timer makes one: checked every hour, made once the newest the
# daily keeping holds is this old. A little under a day, so that one check an hour keeps it near daily.
DUE_SECONDS = 24 * 3600 - 15 * 60
CHECK_SECONDS = 3600
# The daily backup's first look waits this long, so it never runs beside the backup nervus makes as it starts
# on a new release, in the container started beside it.
FIRST_WAIT_SECONDS = 300


@dataclass(frozen=True)
class Place:
    """Where things are, in the image."""

    state: Path = Path("/var/lib/nervus")  # nervus' storage, a named volume
    unit: Path = ctl.UNIT  # its settings, in a systemd unit's shape
    release_file: Path = Path("/opt/nervus/RELEASE")  # what tools/release-name says of the image's tree
    tools: Path = Path("/opt/nervus/tree/tools")
    here: Path = Path("/here")  # the compose file's folder, for setup alone

    @property
    def set_up(self) -> Path:
        """Setup's last step makes it: without it nervus does not start."""
        return self.state / "set-up"

    @property
    def last_ran(self) -> Path:
        """The release that last started on this storage."""
        return self.state / "release"

    @property
    def upgrade(self) -> Path:
        """An upgrade not yet ended: the release started on, then the one before, if one is recorded."""
        return self.state / "upgrade"

    @property
    def seen_up(self) -> Path:
        """The health check saw nervus up on that release: its name, and when."""
        return self.state / "seen-up"

    @property
    def drop_in(self) -> Path:
        """The installation's drop-in, where nervus-ctl reads it: the image links the unit's drop-in
        folder into the storage."""
        return self.unit.parent / f"{self.unit.name}.d" / "instance.conf"

    @property
    def backups(self) -> Path:
        """The backups folder: a folder on the machine, mounted over its place in the storage."""
        return self.state / "backups"


# --- the drop-in ------------------------------------------------------------------------

def command_lines(unit: Path) -> list[str]:
    """The unit's ExecStart, as the drop-in copies it: from its first line to the first that does not
    end in a backslash, which is given one, for the flags after it (install.sh's dropin_for)."""
    lines, on = [], False
    for line in plainfile.read_text(unit).splitlines():
        on = on or line.startswith("ExecStart=")
        if on:
            lines.append(line)
            if not line.endswith("\\"):
                return lines[:-1] + [lines[-1] + " \\"]
    raise ConfigError(f"{unit} has no ExecStart")


def drop_in_text(unit: Path, flags: dict[str, str]) -> str:
    """The drop-in: the marker, the unit's command line, then each of the installation's flags."""
    given = [(flag, flags[flag]) for flag in FLAGS if flags.get(flag)]
    if not given:
        raise ConfigError("the drop-in would give none of this installation's flags")
    head = [MARKER, "[Service]", "ExecStart=", *command_lines(unit)]
    tail = [f"    {flag} {value} \\" for flag, value in given]
    tail[-1] = tail[-1].removesuffix(" \\")
    return "\n".join(head + tail) + "\n"


def instance_flags(drop_in: Path) -> dict[str, str]:
    """The installation's own flags, as the drop-in gives them, each value checked as nervus' parser
    checks it; none for a drop-in that is not there. Nothing else of its command line is read."""
    from nervus.__main__ import _published_on, _ui_url

    try:
        text = plainfile.read_text(drop_in)
    except FileNotFoundError:
        return {}
    starts = [line.partition("=")[2] for line in text.replace("\\\n", " ").splitlines()
              if line.startswith("ExecStart=")]
    starts = [start for start in starts if start.strip()]
    try:
        words = shlex.split(starts[-1]) if starts else []
    except ValueError as exc:
        raise ConfigError(f"{drop_in} cannot be read as a command line: {exc}") from None
    found: dict[str, str] = {}
    for at, word in enumerate(words):
        for flag in FLAGS:
            if word == flag and at + 1 < len(words):
                found[flag] = words[at + 1]
            elif word.startswith(f"{flag}="):
                found[flag] = word.split("=", 1)[1]
    checks = {"--bind-port": port_value, "--ui-port": port_value, "--ui-url": _ui_url, "--published-on": _published_on}
    try:
        return {flag: checks[flag](value) for flag, value in found.items()}
    except argparse.ArgumentTypeError as exc:
        raise ConfigError(f"{drop_in}: {exc}") from None


def port_value(text: str) -> str:
    """A port, as the drop-in gives one: from LOWEST_PORT to HIGHEST_PORT."""
    if not text.isdigit() or not LOWEST_PORT <= int(text) <= HIGHEST_PORT:
        raise argparse.ArgumentTypeError(f"{text} is not a port from {LOWEST_PORT} to {HIGHEST_PORT}")
    return str(int(text))


# One of the installation's flags, as drop_in_text writes it: the drop-in's last lines.
FLAG_LINE = re.compile(r"    (--bind-port|--ui-port|--ui-url|--published-on) \S+(?: \\)?")


def with_flags(text: str, flags: dict[str, str]) -> str | None:
    """The drop-in `text`, its own command line kept, with these flags in place of its own; None if it is not
    one drop_in_text wrote. Setup changes the flags this way: its image may be another release than the one
    running, whose command line nervus-ctl and the health check read."""
    lines = text.splitlines()
    if not lines or lines[0] != MARKER:
        return None
    # The installation's flags as setup writes them, after the release's command line: all four, in FLAGS'
    # order; or, as it wrote them before ADR-0035, the last two alone. Only one of those is taken from the end,
    # the longest that matches, so the release's own last line, its --ui-port, is never taken for one of them
    # (found by the review, 2026-11-29).
    for form in (FLAGS, FLAGS[2:]):
        found = [FLAG_LINE.fullmatch(line) for line in lines[-len(form):]]
        if len(lines) > len(form) and all(found) and tuple(m.group(1) for m in found) == form:
            del lines[-len(form):]
            break
    given = [(flag, flags[flag]) for flag in FLAGS if flags.get(flag)]
    if len(lines) < 4 or not lines[-1].endswith("\\") or not given:
        return None
    tail = [f"    {flag} {value} \\" for flag, value in given]
    tail[-1] = tail[-1].removesuffix(" \\")
    return "\n".join(lines + tail) + "\n"


def write_drop_in(place: Place, flags: dict[str, str], keep_command_line: bool = False) -> bool:
    """The drop-in written, in one step, if it is not already this; whether it changed. It is the
    storage's, nervus' own account's, readable by every backup: written as that account, beside its
    place under a name of its own made exclusively, never one an account could have put a link at.
    With keep_command_line, the drop-in there keeps its command line, if it has one, and gets these flags."""
    try:
        there = plainfile.read_text(place.drop_in)
    except FileNotFoundError:
        there = None
    text = (keep_command_line and there is not None and with_flags(there, flags)) or drop_in_text(place.unit, flags)
    if there == text:
        return False
    place.drop_in.parent.mkdir(mode=0o755, exist_ok=True)
    write_file(place.drop_in, text, 0o644)
    return True


def write_file(path: Path, text: str, mode: int) -> None:
    """`path` written whole, in one step: beside it under a name of its own, made exclusively, so never
    through a link or a pipe an account had put at a name it could guess, then renamed over it."""
    fd, staging = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".new")
    try:
        try:
            os.fchmod(fd, mode)
            data = memoryview(text.encode())
            while data:  # every byte, or a full disk would leave the file cut short under its name
                data = data[os.write(fd, data):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(staging, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(staging)
        raise


# --- the release --------------------------------------------------------------------------

def image_release(place: Place) -> str:
    """The image's release, as its folder would be named: its number, a hyphen and twelve of its tree's hex digits."""
    words = plainfile.read_text(place.release_file).split()
    if not words or not ctl.RELEASE_NAME.fullmatch(words[0]):
        raise ConfigError(f"{place.release_file} does not name the image's release")
    return words[0]


def last_ran(place: Place) -> str | None:
    try:
        words = plainfile.read_text(place.last_ran).split()
    except FileNotFoundError:
        return None
    return words[0] if words and ctl.RELEASE_NAME.fullmatch(words[0]) else None


def record_release(place: Place, release: str) -> None:
    write_file(place.last_ran, release + "\n", 0o644)


def _number(release: str) -> tuple[int, ...]:
    return tuple(int(part) for part in release.split("-", 1)[0].split("."))


def go_back_lines(was: str) -> str:
    """The lines that run the release before again (question 5), each shell's on a line of its own and never joined,
    so that each, pasted alone, is right (found by the reviews of ADR-0036's build): Linux's and a Mac's, the one it
    always was; and Windows PowerShell's, where a setting is not given by NAME=value before a command, removed
    however the command ends, Ctrl+C included, so that no later line in that window runs the release before."""
    number = was.split("-", 1)[0]
    return (f"in the folder its compose file is in, on Linux or a Mac:\n  NERVUS_VERSION={number} docker compose up -d "
            f"--wait\nor in Windows PowerShell:\n  try {{ $env:NERVUS_VERSION='{number}'; docker compose up -d --wait }} "
            "finally { Remove-Item Env:NERVUS_VERSION }")


def release_changed(place: Place, service: ctl.Service, was: str | None, now: str, out) -> None:
    """Question 5: the backup before a new release uses nervus' database, kept as the one made before an
    upgrade is, and the change recorded. Raises ConfigError if any of it fails: nervus then does not start."""
    from_words = f"where {was} last ran" if was else "where no release is recorded as having run"
    if not service.recovery_key.exists():
        # Each command alone on its line, so that copied it is right (found by the third review of ADR-0036's build).
        raise ConfigError(f"nervus starts on {now}, {from_words}, and a backup is made before a new release "
                          f"starts, but there is no recovery key to lock it to ({service.recovery_key}). Make one, in the "
                          "folder its compose file is in, in a container whose output Docker does not log:\n"
                          "  docker compose run --rm ctl recovery-key"
                          + (f"\nOr go back, {go_back_lines(was)}" if was else ""))
    try:
        made = ctl.make_backup(service)
    except ConfigError as exc:
        raise ConfigError(f"nervus starts on {now}, {from_words}, and the backup made before a new release starts "
                          f"failed: {exc}. It does not start without it"
                          + (f". To go back, {go_back_lines(was)}" if was else "")) from None
    name = Path(made["file"]).name
    print(f"nervus starts on {now}, {from_words}: a backup first, {name}", file=out)
    said = io.StringIO()
    folder = restore.backups_folder(service)
    going_back = was is not None and _number(now) < _number(was)
    with backups_held(place):
        kept_for_now = [kept.name for kept in restore.listing(folder) if kept.kept_before == now]
        if kept_for_now:
            # Kept already, before this release first ran: the one a restore needs if it harmed the database. The
            # backup just made stays a daily one. Keeping it in its place would remove the first (procedure 074).
            said.write(f"{kept_for_now[-1]}, made before {now} first ran, stays kept\n")
        elif ctl.upgrade_backup(service, "keep", now, name, said) != 0:
            raise ConfigError(f"the backup made before {now}, {name}, could not be kept until the next release: "
                              f"{said.getvalue().strip()}")
        for line in said.getvalue().splitlines():
            print(f"  {line}", file=out)
        if was is not None:
            why = (f"nervus' container started on {now}, where {was} last ran; the backup made first is {name}")
            if ctl.upgrade_record(service, "back" if going_back else "begin", was, now, why, io.StringIO()) != 0:
                raise ConfigError(f"the change of release, from {was} to {now}, could not be recorded in the audit "
                                  "log, so nervus does not start on it (ADR-0001 s10)")
        # Backups kept for other releases stay until nervus is seen up on an upgrade (end_upgrade), as install.sh
        # removes them once it judges an upgrade up. A going back removes none: two failed releases in a row so
        # leave the one made before the first, which a restore needs if it harmed the database ("As built" 5).
        with contextlib.suppress(FileNotFoundError):
            place.seen_up.unlink()
        if going_back:
            with contextlib.suppress(FileNotFoundError):
                place.upgrade.unlink()
        else:
            write_file(place.upgrade, f"{now} {was or ''}".strip() + "\n", 0o644)


@contextlib.contextmanager
def backups_held(place: Place):
    """What is kept held, by a start keeping its backup or by the backup container ending an upgrade, so that
    neither comes between the other's reading what is kept and changing it; released however the holder ends. A
    lock on a folder of nervus' storage, which both containers mount: a Docker volume, always on the disk of the
    machine Docker runs on. Not the backups folder, which in Docker Desktop is shared from the computer's own
    disk, where a lock may not hold."""
    held = place.state / "kept-backups.lock"
    with contextlib.suppress(FileExistsError):
        held.mkdir(mode=0o700)
    folder = os.open(held, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(folder, fcntl.LOCK_EX)
        yield
    finally:
        os.close(folder)


def _upgrade(place: Place) -> tuple[str, str | None] | None:
    """The upgrade not yet ended, if one is written: the release, and the one before. Raises ValueError for a
    file that does not name one."""
    try:
        words = plainfile.read_text(place.upgrade).split()
    except FileNotFoundError:
        return None
    if not words or len(words) > 2 or not all(ctl.RELEASE_NAME.fullmatch(w) for w in words):
        raise ValueError(f"{place.upgrade} does not name an upgrade")
    return words[0], (words[1] if len(words) == 2 else None)


# --- start ---------------------------------------------------------------------------------

def start(place: Place, out=sys.stderr, execve=os.execve) -> int:
    if not place.set_up.exists():
        print(f"nervus: {NOT_SET_UP}", file=out)
        return 1
    try:
        if write_drop_in(place, instance_flags(place.drop_in)):
            print("nervus: its command line in the drop-in is this release's", file=out)
        now = image_release(place)
        was = last_ran(place)
        if was != now:
            release_changed(place, ctl.read_unit(place.unit), was, now, out)
            record_release(place, now)
        argv, workdir, _ = ctl._effective(place.unit)
    except (ConfigError, OSError) as exc:
        print(f"nervus: {exc}", file=out)
        return 1
    except SystemExit:  # nervus' parser refusing its own settings, which it has said
        return 1
    # Its settings are its command line's alone, as nervus-ctl reads them: none from the environment.
    env = {k: v for k, v in os.environ.items() if not k.startswith("NERVUS_")}
    out.flush()
    os.chdir(workdir)
    execve(argv[0], argv, env)
    return 1  # only a stand-in for execve returns


# --- health ----------------------------------------------------------------------------------

def health(place: Place, out=sys.stdout, run=subprocess.run) -> int:
    """Docker's health check: 0 when nervus is up as its clients need it, 1 with why not."""
    from nervus.__main__ import parse_args

    if not place.set_up.exists():
        print(f"not set up. {SET_UP_HOW}", file=out)
        return 1
    try:
        service = ctl.read_unit(place.unit)
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("NERVUS_")}
        try:
            args = parse_args(ctl.exec_start(place.unit)[1:])
        finally:
            os.environ.update(saved)
        load_switches(service.switches)
    except SwitchesUnreadable as exc:
        print(f"its off switch is unreadable, so it refuses every client: {exc}", file=out)
        return 1
    except (ConfigError, OSError) as exc:
        print(f"its settings cannot be read: {exc}", file=out)
        return 1
    except SystemExit:
        print("its settings cannot be read: nervus' parser refused them", file=out)
        return 1
    try:
        done = run([sys.executable, "-I", str(place.tools / "check-up"), "--wait", "0",
                    str(root_cert_path(service.tls_cert)), str(args.bind_port), str(args.ui_port)],
                   capture_output=True, text=True, timeout=40)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"check-up could not run: {exc}", file=out)
        return 1
    print((done.stdout or done.stderr).strip(), file=out)
    if done.returncode != 0:
        return 1
    note_seen_up(place, out)
    return 0


def note_seen_up(place: Place, out) -> None:
    """nervus judged up: where it is on an upgrade not yet ended, that it was seen up, and when, for the backup
    container to end the upgrade. Nothing that fails here makes nervus down."""
    try:
        upgrade = _upgrade(place)
        if upgrade is None or upgrade[0] != image_release(place):
            return
        try:
            if plainfile.read_text(place.seen_up).split()[:1] == [upgrade[0]]:
                return
        except FileNotFoundError:
            pass
        at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        write_file(place.seen_up, f"{upgrade[0]} {at}\n", 0o644)
        print(f"seen up on {upgrade[0]}, the upgrade's end left to the backup container's next look", file=out)
    except (ConfigError, OSError, ValueError) as exc:
        print(f"nervus is up, but that it was seen up on an upgrade could not be noted: {exc}", file=out)


# --- the daily backup ----------------------------------------------------------------------------

def backup_if_due(place: Place, out, now: float | None = None) -> str:
    """One look: a backup made if one is due. What it did, in a word: made, not-due, waiting, failed."""
    if not place.set_up.exists():
        return "waiting"
    try:
        service = ctl.read_unit(place.unit)
        if not service.recovery_key.exists():
            print(f"no backup is made: there is no recovery key ({service.recovery_key}). Make one: "
                  "docker compose exec nervus nervus-ctl recovery-key", file=out)
            return "waiting"
        daily = [b for b in restore.listing(restore.backups_folder(service)) if b.kept_before is None]
        moment = time.time() if now is None else now
        if daily and moment - daily[0].made_at < DUE_SECONDS:
            return "not-due"
        ctl.backup(service, out)
        return "made"
    except (ConfigError, OSError) as exc:
        print(f"the daily backup failed: {exc}", file=out)
        return "failed"


def end_upgrade(place: Place, out) -> str:
    """An upgrade the health check saw nervus up on, ended as install.sh --upgrade ends one once it judges nervus
    up: every kept backup but the new release's removed, then the upgrade recorded as up, each once and each
    saying so where it fails, as the installer's does. What it did, in a word: ended, none, failed."""
    if not place.set_up.exists():
        return "none"
    try:
        with backups_held(place):
            upgrade = _upgrade(place)
            if upgrade is None:
                return "none"
            now, was = upgrade
            try:
                seen = plainfile.read_text(place.seen_up).split()
            except FileNotFoundError:
                return "none"
            if seen[:1] != [now] or now != image_release(place):
                return "none"
            service = ctl.read_unit(place.unit)
            said = io.StringIO()
            try:
                if ctl.upgrade_backup(service, "only", now, None, said) != 0:
                    raise ConfigError(said.getvalue().strip())
            except ConfigError as exc:
                print(f"nervus is up on {now}, but a backup kept for another release could not be removed: {exc}",
                      file=out)
            for line in said.getvalue().splitlines():
                print(line, file=out)
            if was is not None:
                why = f"seen up by Docker's health check at {seen[1] if len(seen) > 1 else 'a time not noted'}"
                if ctl.upgrade_record(service, "up", was, now, why, io.StringIO()) != 0:
                    print(f"nervus is up on {now}, but the upgrade's end could not be recorded in the audit log",
                          file=out)
            place.upgrade.unlink()
            place.seen_up.unlink()
    except (ConfigError, OSError, ValueError) as exc:
        print(f"an upgrade nervus was seen up on could not be ended: {exc}", file=out)
        return "failed"
    print(f"the upgrade to {now} is ended" + (f", from {was}" if was else ""), file=out)
    return "ended"


def daily_backup(place: Place, out=sys.stdout, sleep=time.sleep, looks: int | None = None) -> int:
    sleep(FIRST_WAIT_SECONDS)
    done = 0
    while looks is None or done < looks:
        end_upgrade(place, out)
        backup_if_due(place, out)
        out.flush()
        done += 1
        if looks is None or done < looks:
            sleep(CHECK_SECONDS)
    return 0


# --- first start, for setup ------------------------------------------------------------------------

def first_start(place: Place, out=sys.stdout) -> int:
    """nervus' first start, without serving: its database made and its keys recorded, as setup does before
    anything else writes to the audit log (nervus.__main__.open_state). Run as nervus' own account."""
    from nervus.__main__ import open_state, parse_args

    argv, workdir, _ = ctl._effective(place.unit)
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("NERVUS_")}
    try:
        os.chdir(workdir)
        open_state(parse_args(argv[1:]))  # each use of the database opens and closes its own connection
    except ConfigError as exc:
        print(f"nervus: {exc}", file=out)
        return 1
    finally:
        os.environ.update(saved)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(prog="nervus-container", description=__doc__.splitlines()[0])
    parser.add_argument("command",
                        choices=("setup", "start", "daily-backup", "health", "first-start", "write-drop-in"))
    parsed, _ = parser.parse_known_args(argv[:1])
    command, rest, place = parsed.command, argv[1:], Place()
    if command == "setup":
        from nervus.container_setup import setup

        return setup(rest, place)
    if command == "first-start" and len(rest) <= 1:
        # Setup names the settings it wrote, as nervus-ctl's --unit does.
        return first_start(Place(unit=Path(rest[0])) if rest else place)
    if command == "write-drop-in" and (len(rest) == 5 or rest[5:] == ["--keep-command-line"]):
        # Setup has nervus' own account write its drop-in, in nervus' own folder: as root it would write
        # through whatever that account had put there.
        try:
            write_drop_in(Place(unit=Path(rest[0])), {"--ui-url": rest[1], "--published-on": rest[2],
                                                      "--bind-port": rest[3], "--ui-port": rest[4]},
                          keep_command_line=len(rest) == 6)
        except (ConfigError, OSError) as exc:
            print(f"nervus-container: {exc}", file=sys.stderr)
            return 1
        return 0
    if rest or command in ("first-start", "write-drop-in"):
        parser.error({"first-start": "first-start takes at most the settings file",
                      "write-drop-in": "write-drop-in takes <unit> <ui-url> <address> <client port> <web UI port> "
                                       "[--keep-command-line]"}
                     .get(command, f"{command} takes no arguments"))
    if command == "start":
        return start(place)
    if command == "health":
        return health(place)
    return daily_backup(place)


if __name__ == "__main__":
    sys.exit(main())
