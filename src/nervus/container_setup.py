"""nervus' setup in its container image: run once, in a terminal, before nervus first starts (ADR-0034
question 2).

    docker compose run --rm setup [--this-computer | --desktop | --address <address> [--name <name>]...]
                                  [--restore <backup>] [--yes]
    docker compose run --rm setup --new-address <address> [--yes]

It does for nervus' storage what install.sh does for a machine with systemd, in the installer's order:
asks which address and names clients and machines will use, unless told; shows its plan and waits for
"yes"; makes nervus' folders, an empty inventory and token file, and the off switch; makes nervus' SSH
key, its SSH certificate authority, and its TLS authority and certificate for those names; writes the
drop-in that names where sign-in links point and the address Docker opens nervus' ports on; does nervus'
first start without serving (its database made and its keys recorded), which must come before anything
else writes to the audit log; makes the recovery key every backup is locked to; writes `.env` beside the
compose file, which the compose file reads, so that no one edits it by hand; and, last, marks the storage
set up, before which nervus refuses to start. It ends with the recovery key's private half, shown at this
terminal only, the root's fingerprint, nervus' key, and a sign-in link.

The compose file runs it as root in a container of its own, removed when it ends, whose output Docker
does not log (`logging: none`), so nothing keeps the recovery key; with Linux's capabilities only to give
files to nervus' account and to run commands as it; on the machine's own network, so that it reads the
machine's own addresses and hostname, as the installer does.

- With no `--address`, it asks, as install.sh does (ADR-0032 question 3): it lists the machine's own
  addresses and its hostname, numbered, and takes numbers, or an address or a name typed in. One
  address, since Docker opens nervus' ports on one (question 3), and the names clients use.
- `--this-computer` is "try it on this computer": nervus' ports on this computer's own loopback
  address, 127.0.0.1, and nothing asked.
- `--desktop` is that in Docker Desktop on a Mac or a Windows computer, which has no machine id
  for nervus to read (ADR-0024 question 6): nervus there finds none, and so gives no machine full
  access, the rule where none can be read. `.env` then mounts an empty file in its place.
- `--restore <backup>` makes no keys: it puts back the backup's keys, database and audit log, from the
  backups folder (nervus-ctl restore, which asks for the recovery key), and nervus starts in lockdown
  (ADR-0027 question 5). It asks for one address, the one Docker opens the ports on, and takes one name
  at most, which sign-in links use: the certificate is the backup's.
- It is refused on storage already set up. What an earlier setup left, unfinished, is removed first,
  as part of the plan: nervus never starts before setup's last step, so nothing of it ever ran.
- `--new-address <address>`, on storage set up, is setup run again for a machine whose address has
  changed (question 3's cost): the address is added to nervus' certificate, from the same issuer, so
  every client keeps the root it saved (nervus tls-reissue); the drop-in's address, and its sign-in
  links' where they named the old one, and `.env`'s, become the new one. Nothing else changes.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import io
import ipaddress
import json
import os
import pwd
import re
import shutil
import signal
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from nervus import ctl, plainfile
from nervus.config import ConfigError
from nervus.container import Place, image_release, instance_flags, record_release, write_file
from nervus.tls import machine_addresses

ACCOUNT = "nervus"
# What a volume holds before setup: the backups folder's mount point, and what some file systems make.
EMPTY = ("backups", "lost+found")
# A registry path as the compose file takes it, before its tag: lower case, with an optional port.
IMAGE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# Docker's own interfaces on the machine: its default bridge, a compose network's bridge, and each container's
# end of one. No client reaches nervus at their addresses.
DOCKER_INTERFACE = re.compile(r"docker[0-9]*|docker_gwbridge|br-[0-9a-f]{12}|veth[0-9a-f]+|(?:cni-)?podman[0-9]*")


class Refused(Exception):
    """Setup will not go on; the message says why and what to do."""


def mounted(path: Path, mountinfo: Path = Path("/proc/self/mountinfo")) -> bool:
    """Whether something is mounted at `path`, as the kernel lists this container's mounts. Not
    os.path.ismount, which compares devices: a folder of the machine's mounted from the disk Docker
    keeps its volumes on is the same device as the volume it is mounted inside, and so not seen."""
    try:
        lines = plainfile.read_text(mountinfo).splitlines()
    except OSError:
        return os.path.ismount(path)
    where = os.path.realpath(path)
    # The fifth field is the mount point, with a space, a tab, a line break and a backslash written in octal.
    unescape = lambda text: re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), text)  # noqa: E731
    return any(len(fields) > 4 and unescape(fields[4]) == where for fields in (line.split(" ") for line in lines))


def own_addresses(run=subprocess.run) -> list[str]:
    """The machine's own addresses, as the installer lists them (tls.machine_addresses), less those of
    Docker's own interfaces, which setup sees from the machine's network and no client reaches nervus at.
    Found by the first trial (procedure 074): Docker's bridge, 172.17.0.1, was offered."""
    try:
        done = run(["ip", "-j", "address", "show"], capture_output=True, text=True, timeout=10)
        interfaces = json.loads(done.stdout) if done.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        interfaces = []
    dockers = {canonical(entry.get("local")) for interface in (interfaces if isinstance(interfaces, list) else [])
               if isinstance(interface, dict) and DOCKER_INTERFACE.fullmatch(str(interface.get("ifname", "")))
               for entry in (interface.get("addr_info") or []) if isinstance(entry, dict)}
    return [address for address in machine_addresses(run) if canonical(address) not in dockers]


def canonical(text) -> str:
    """An address in one form, as ipaddress writes it, so two spellings of one compare equal."""
    try:
        return str(ipaddress.ip_address(str(text)))
    except ValueError:
        return str(text)


def say(out, line: str = "") -> None:
    print(line, file=out, flush=True)


# --- what will do as nervus' address and names (install.sh's kind_of) ---------------------------

def kind_of(text: str) -> tuple[str | None, str]:
    """("address" or "name", "") if clients and machines could reach nervus by it; (None, why) if not."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        ip = None
    if ip is not None:
        why = ("it names a network interface after its %, which no link can hold" if getattr(ip, "scope_id", None)
               else "it is loopback, which only this machine reaches nervus at" if ip.is_loopback
               else "it is link-local, which reaches only the same stretch of network, and can change"
               if ip.is_link_local
               else "it stands for all of a machine's addresses, and no computer connects to it" if ip.is_unspecified
               else "it is a multicast address, which no computer connects to" if ip.is_multicast
               else "")
        return (None, why) if why else ("address", "")
    name = text.lower()
    if len(name) > 253 or not all(LABEL.fullmatch(label) for label in name.split(".")):
        return None, ("a name is labels of 1 to 63 letters, digits and hyphens, joined by dots, none beginning or "
                      "ending with a hyphen, and 253 characters at most")
    if name == "localhost" or name.endswith(".localhost"):
        return None, ("localhost is every computer to itself, so no other reaches nervus by it, and nervus' "
                      "certificate never names it")
    if name.rsplit(".", 1)[-1].isdigit():
        return None, "its last part is all digits: it is an address mistyped, not a name"
    return "name", ""


def given_address(text: str) -> str:
    """--address: an IP address Docker can open nervus' ports on. Loopback is one: this computer alone."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise Refused(f"--address {text} is not an IP address") from None
    if getattr(ip, "scope_id", None) or ip.is_unspecified or ip.is_multicast:
        raise Refused(f"--address {text} is not one address Docker can open nervus' ports on: give the one your "
                      "clients and machines reach this machine at")
    return str(ip)


@dataclass
class Answers:
    address: str = ""
    names: list[str] = field(default_factory=list)


def take_answers(line: str, listed: list[str], restore: bool, host_fault: str) -> Answers:
    """The person's answer: each word a number listed, or an address or a name, taken in order and each
    once. One address, which Docker opens the ports on; names as the certificate needs them. Raises
    Refused with why it will not do."""
    answers, seen = Answers(), set()
    for word in line.split():
        item = word
        if word.isdigit():
            if not (re.fullmatch(r"[1-9][0-9]{0,2}", word) and int(word) <= len(listed)):
                raise Refused(f"{word} is not one of the numbers listed")
            item = listed[int(word) - 1]
        if item in seen:
            continue
        seen.add(item)
        kind, why = kind_of(item)
        if kind is None:
            raise Refused(f"{word} will not do: {why}")
        if kind == "address":
            if answers.address:
                raise Refused("that is more than one address: Docker opens nervus' ports on one, so choose one, and "
                              "as many names as clients use")
            answers.address = item
        else:
            answers.names.append(item)
    if not seen:
        raise Refused("nothing was typed")
    if not answers.address:
        raise Refused("none of them is an IP address: Docker opens nervus' ports on one, and nervus' certificate "
                      "needs one")
    if restore:
        if len(answers.names) > 1:
            raise Refused("a restore takes one name at most, the one sign-in links use: its certificate is the "
                          "backup's, so nothing else here would be used")
    elif not answers.names and host_fault:
        raise Refused(f"none of them is a DNS name, and nervus' certificate needs one: {host_fault}")
    return answers


def ask_address(out, ask, restore: bool) -> Answers:
    """install.sh's question (ADR-0032 question 3a), as asked from this machine's own network."""
    listed, host_fault = own_addresses(), ""
    count = len(listed)
    try:
        host = socket.gethostname()
    except OSError:
        host = ""
    if not host:
        host_fault = "setup could not read this machine's hostname to use instead"
    elif kind_of(host)[0] == "name":
        listed.append(host)
    else:
        why = kind_of(host)[1] or "it is an address"
        host_fault = f"this machine's hostname, {host}, cannot be used instead ({why})"
    say(out)
    if restore:
        say(out, "Which address will your clients reach the restored nervus at, and, if they use one, which name?")
        say(out, "Docker opens nervus' ports on that address alone. Its certificate is the backup's, so give the")
        say(out, "address and name the backup's nervus had, which its clients trust; sign-in links use the name.")
    else:
        say(out, "Which address and names will your clients and machines reach nervus at? Docker opens nervus'")
        say(out, "ports on that one address alone, and they all go into its certificate; sign-in links use the")
        say(out, "first name, or else the address.")
    if count == 0:
        say(out, "This machine has no address another computer could reach it at, as `ip address` shows it.")
    if listed:
        say(out, "This machine's own:")
        for i, item in enumerate(listed, 1):
            say(out, f"  {i}  {item}" + ("  (its hostname)" if i > count else ""))
    say(out, "Type the numbers of the ones they will use, separated by spaces, or type an address or a DNS name of")
    say(out, "your own. One must be an IP address, and only one.")
    if host_fault and not restore:
        say(out, f"And one must be a DNS name, which the certificate needs too: {host_fault}.")
    with contextlib.suppress(Exception):  # a key pressed while the image downloaded would answer unseen
        import termios
        if sys.stdin.isatty():
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    while True:
        prompt = "Address and names" + (f" (Enter alone takes 1, {listed[0]}): " if count else ": ")
        try:
            line = ask(prompt)
        except EOFError:
            say(out)
            raise Refused("no answer to which address your clients reach nervus at; nothing changed") from None
        if not line.strip() and count:
            line = "1"
        try:
            return take_answers(line, listed, restore, host_fault)
        except Refused as exc:
            say(out, f"  {exc}. Try again.")


# --- the setup -----------------------------------------------------------------------------------

@dataclass
class Account:
    uid: int
    gid: int


class Setup:
    def __init__(self, place: Place, out, ask, account: Account, as_root: bool, image: str,
                 check_mounts: bool = True, secret=ctl.read_secret):
        self.place, self.out, self.ask, self.account = place, out, ask, account
        self.as_root, self.image, self.check_mounts, self.secret = as_root, image, check_mounts, secret
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("NERVUS_")}
        self.recovery = ""

    # --- small steps ---

    def ok(self, line: str) -> None:
        say(self.out, f"  ok    {line}")

    def give(self, path: Path, mode: int | None = None) -> None:
        """A path setup made, given its mode and to nervus' account, through a handle opened without
        following a link: Linux changes no mode by a link's name without following it."""
        kind = os.O_DIRECTORY if path.is_dir() and not path.is_symlink() else 0
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | kind)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise Refused(f"{path} is a link, which setup does not follow") from None
            raise
        try:
            if mode is not None:
                os.fchmod(fd, mode)
            if self.as_root:
                os.fchown(fd, self.account.uid, self.account.gid)
        finally:
            os.close(fd)

    def as_nervus(self, command: list[str], what: str, cwd: Path | None = None) -> str:
        """A command run as nervus' account and nothing more, as install.sh's runuser does; its output."""
        account = {"user": self.account.uid, "group": self.account.gid, "extra_groups": []} if self.as_root else {}
        done = subprocess.run(command, capture_output=True, text=True, cwd=cwd or self.place.state, env=self.env,
                              stdin=subprocess.DEVNULL, **account)
        if done.returncode != 0:
            raise Refused(f"{what} failed: {(done.stderr or done.stdout).strip() or f'exit {done.returncode}'}")
        return done.stdout

    def python(self) -> str:
        return sys.executable

    # --- what is checked before anything is asked ---

    def leftovers(self) -> list[Path]:
        """What is in nervus' storage before setup; refused if it is set up already."""
        if self.place.set_up.exists():
            raise Refused("this storage is set up already: setup is run once. Start nervus with: docker compose up -d "
                          "--wait. To restore a backup, setup is run on fresh storage (docs/install.md, The container "
                          "image); nothing changed")
        return sorted(p for p in self.place.state.iterdir() if p.name not in EMPTY)

    def preflight(self) -> None:
        state, backups, here = self.place.state, self.place.backups, self.place.here
        if self.check_mounts:
            if not mounted(state):
                raise Refused(f"nervus' storage is not mounted at {state}: run setup through its compose file, "
                              "docker compose run --rm setup, in the folder the compose file is in")
            if not mounted(backups):
                raise Refused(f"no folder of the machine's is mounted at {backups}, so backups would be kept in nervus' "
                              "own storage, which one command removes: run setup through its compose file")
        if not (here / "compose.yaml").is_file():
            raise Refused(f"the compose file's folder is not mounted at {here}, so setup cannot write .env beside it: "
                          "run setup through its compose file, docker compose run --rm setup")
        if not IMAGE.fullmatch(self.image):
            raise Refused(f"NERVUS_IMAGE is {self.image!r}, not the image's registry path, such as "
                          "ghcr.io/<owner>/nervus: give it as the release page's line does")
        if shutil.which("ssh-keygen") is None or shutil.which("age-keygen") is None:
            raise Refused("this image has no ssh-keygen or no age-keygen, which setup needs")

    def backup_file(self, given: str) -> Path:
        """--restore's backup: a file in the backups folder, named or given by path there."""
        path = Path(given) if "/" in given else self.place.backups / given
        if not path.is_file() or os.path.realpath(path.parent) != os.path.realpath(self.place.backups):
            raise Refused(f"--restore {given}: no such backup in the backups folder. Copy it into the folder backups, "
                          "beside the compose file, and give its name")
        return path

    # --- the plan ---

    def plan(self, answers: Answers, ui_host: str, restore: Path | None, desktop: bool, leftovers: list[Path]) -> None:
        number = self.release.split("-", 1)[0]
        say(self.out)
        say(self.out, f"It will set nervus {number} up on its storage, the volume nervus-data, from this image ({self.release}):")
        if leftovers:
            say(self.out, "  - what an earlier setup left here, unfinished, removed first (nervus never started on it):")
            say(self.out, "      " + ", ".join(p.name for p in leftovers))
        say(self.out, "  - nervus' folders there, an empty inventory and token file, and the off switch, nothing switched")
        say(self.out, "    off, all of them nervus' own account's, which runs nervus")
        if restore:
            say(self.out, f"  - no new keys: nervus' keys, certificates, database and audit log from the backup {restore.name}")
            say(self.out, "    (it asks for the recovery key), and nervus started in lockdown")
        else:
            names = [*answers.names, answers.address]
            say(self.out, "  - nervus' SSH key and SSH certificate authority, and its TLS authority and certificate for:")
            say(self.out, f"      {', '.join(names)}, and this machine's own addresses and hostname")
            say(self.out, "  - a recovery key, which every backup is locked to; its private half is shown once, at the end,")
            say(self.out, "    here, and kept nowhere")
        say(self.out, f"  - sign-in links at https://{ui_host}:8443, and nervus' two ports, 8000 for clients and 8443 for")
        say(self.out, f"    the web UI, opened by Docker on {answers.address} alone"
                      + (" (this computer alone)" if ipaddress.ip_address(answers.address).is_loopback else ""))
        # Written again where setup wrote it before, as an unfinished setup did; not the release page's line's,
        # which names the image alone.
        env = self.place.here / ".env"
        env_there = env.is_file() and not env.is_symlink() and "NERVUS_ADDRESS=" in plainfile.read_text(env)
        say(self.out, f"  - .env, beside the compose file{' (written again)' if env_there else ''}, which the compose file")
        say(self.out, f"    reads: the image, {self.image}, and that address"
                      + ("; and, Docker Desktop having no machine id, an empty file machine-id in its place" if desktop else ""))
        say(self.out, "  - a backup once a day, into the folder backups, beside the compose file, out of reach of")
        say(self.out, "    `docker compose down -v`")
        say(self.out, "Then the line's next command starts nervus: docker compose up -d --wait")
        say(self.out)

    def confirm(self, yes: bool) -> None:
        if yes:
            return
        try:
            answer = self.ask("Type yes to go ahead: ")
        except EOFError:
            answer = ""
        if answer.strip() != "yes":
            raise Refused("nothing changed")

    # --- the work ---

    def make_storage(self, leftovers: list[Path]) -> None:
        state = self.place.state
        for path in leftovers:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
        self.give(state, 0o700)
        for name, mode in (("secrets", 0o700), ("log", 0o750), ("transfer", 0o750),
                           (self.place.drop_in.parent.name, 0o755)):
            (state / name).mkdir(mode=mode, exist_ok=True)
            self.give(state / name, mode)
        # The backups folder is the machine's: nervus' account's, as its backups are. On Docker Desktop the
        # computer's own file sharing may keep its own owner; it still lets nervus write there.
        try:
            self.give(self.place.backups, 0o700)
        except OSError as exc:
            say(self.out, f"  note  the backups folder could not be given to nervus' account ({exc.strerror})")
        write_file(state / "hosts.yaml", "hosts: []\n", 0o644)
        self.give(state / "hosts.yaml")
        tokens = state / "secrets" / "tokens.yaml"
        write_file(tokens, "tokens: []\n", 0o600)
        self.give(tokens)
        self.ok("nervus' folders in its storage, an empty inventory and an empty token file")
        switches = ["--owner", ACCOUNT] if self.as_root else []
        done = subprocess.run([self.python(), str(self.place.tools / "ensure-switches"), *switches,
                               str(state / "switches.yaml")], capture_output=True, text=True, env=self.env)
        if done.returncode != 0:
            raise Refused(f"the off switch could not be made: {(done.stderr or done.stdout).strip()}")
        self.ok("the off switch, nothing switched off")

    def make_keys(self, answers: Answers) -> None:
        secrets = self.place.state / "secrets"
        for name, comment, what in (("nervus_ed25519", "nervus", "SSH key"),
                                    ("nervus_ca_ed25519", "nervus-ca", "SSH certificate authority")):
            self.as_nervus(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(secrets / name)],
                           f"making nervus' {what}")
            words = plainfile.read_text(secrets / f"{name}.pub").split()
            self.ok(f"nervus' {what}: {' '.join(words[:2])[:40]}…")
        names = [arg for n in [*answers.names, answers.address] for arg in ("--name", n)]
        self.as_nervus([self.nervus(), "tls-init", "--bind-host", "0.0.0.0", *names], "making nervus' TLS authority")
        self.ok("nervus' TLS authority and certificate")

    def nervus(self) -> str:
        return str(Path(self.python()).with_name("nervus"))

    def write_drop_in(self, ui_url: str, address: str, keep_command_line: bool = False) -> None:
        """The drop-in, written by nervus' own account, in its own folder (nervus.container's write-drop-in).
        Keeping its command line: the release running there may be another than this image's."""
        self.as_nervus([self.python(), "-I", "-m", "nervus.container", "write-drop-in", str(self.place.unit), ui_url,
                        address, *(["--keep-command-line"] if keep_command_line else [])], "writing nervus' drop-in")

    def write_settings(self, answers: Answers, ui_host: str) -> None:
        self.write_drop_in(f"https://{ui_host}:8443", answers.address)
        self.ok(f"nervus' drop-in: sign-in links at https://{ui_host}:8443, its ports on {answers.address}")

    def first_start(self) -> None:
        self.as_nervus([self.python(), "-I", "-m", "nervus.container", "first-start", str(self.place.unit)],
                       "nervus' first start (its database made, and its keys recorded)")
        self.ok("nervus' first start, without serving: its database made, and its keys recorded")

    def make_recovery_key(self, service: ctl.Service) -> None:
        # Ctrl-C ignored from before the key is made until it is shown: between nervus keeping its public half
        # and printing its private one, a stop would lock every backup to a key no one has (as install.sh).
        was = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            said = io.StringIO()
            if ctl.recovery_key(service, False, said) != 0:
                raise Refused(f"no recovery key was made: {said.getvalue().strip()}")
            self.recovery = said.getvalue().strip()
        finally:
            signal.signal(signal.SIGINT, was)
        self.ok("the recovery key")

    def write_env(self, answers: Answers, desktop: bool) -> None:
        here = self.place.here
        lines = ["# nervus' settings for its compose file, written by its setup (ADR-0034 question 2). The compose",
                 "# file reads them; setup wrote them from its answers, and runs once.",
                 f"NERVUS_IMAGE={self.image}",
                 f"NERVUS_ADDRESS={answers.address}"]
        if desktop:
            # Docker Desktop has no machine id to give nervus (ADR-0024 question 6): an empty file in its place.
            write_file(here / "machine-id", "", 0o644)
            lines.append("NERVUS_MACHINE_ID=./machine-id")
        write_file(here / ".env", "\n".join(lines) + "\n", 0o644)
        self.to_folder_owner([here / ".env", here / "machine-id"] if desktop else [here / ".env"])
        self.ok(".env, beside the compose file")

    def to_folder_owner(self, paths: list[Path]) -> None:
        """Files setup wrote in the compose file's folder, given to that folder's owner, the person; never
        through a link. On Docker Desktop the computer's file sharing keeps its own owner."""
        owner = self.place.here.stat()
        for path in paths:
            with contextlib.suppress(OSError):
                os.chown(path, owner.st_uid, owner.st_gid, follow_symlinks=False)

    def mark_set_up(self) -> None:
        record_release(self.place, self.release)
        self.give(self.place.last_ran)
        write_file(self.place.set_up, f"set up by nervus-container setup, from {self.release}\n", 0o644)
        self.give(self.place.set_up)
        self.ok("nervus' storage marked set up: nervus starts on it now")

    # --- the end ---

    def finish(self, service: ctl.Service, restored: Path | None, ui_host: str, address: str, desktop: bool) -> None:
        shown = self.as_nervus([self.nervus(), "tls-fingerprint"], "reading nervus' fingerprint")
        root_fp = next((line.split("root certificate SHA-256 ", 1)[1] for line in shown.splitlines()
                        if "root certificate SHA-256 " in line), "")
        pin = next((line.split("public key pin ", 1)[1] for line in shown.splitlines() if "public key pin " in line), "")
        link = io.StringIO()
        if ctl.signin(service, link) != 0:
            link = io.StringIO(f"(no link: {link.getvalue().strip()}; make one once nervus runs: "
                               "docker compose exec nervus nervus-ctl signin)")
        out = self.out
        say(out)
        if restored:
            say(out, f"nervus is restored from {restored.name}, and starts in LOCKDOWN: it acts for no client until you")
            say(out, "lift it, once you have looked.")
            if not (self.place.state / "secrets" / "recovery.pub").exists():
                say(out, "  NOTE  the backup held no recovery key, so none is made yet, and no backup can be: once nervus")
                say(out, "        runs, docker compose exec nervus nervus-ctl recovery-key")
        else:
            say(out, "nervus is set up.")
            say(out)
            for line in self.recovery.splitlines():
                say(out, f"  {line}" if line else "")
            self.recovery = ""
        say(out)
        say(out, "Its root certificate's fingerprint (keep it with nervus' key below; on a computer with a copy of")
        say(out, "nervus' repository, tools/nervus-trust compares it):")
        say(out, f"  {root_fp}")
        say(out)
        say(out, "nervus' key, as the lines its web UI gives you carry it (keep it with the fingerprint above):")
        say(out, f"  {pin}")
        say(out, "The web UI's Machines and Clients pages show this key above each line they give you to run.")
        say(out, "Before you run one, check that the key shown there is this one; if it is not, do not run it.")
        say(out)
        say(out, "Backups go into the folder backups, beside the compose file, once a day. A backup on this")
        say(out, "computer does not survive it: copy them off it." + (
            "" if desktop else " They are nervus' account's: copy them with sudo."))
        say(out)
        say(out, "Next, from docs/install.md and docs/clients.md:")
        say(out, "  1. The line's next command starts nervus: docker compose up -d --wait. Then sign in to the web UI")
        say(out, "     with this link (it works once, within 5 minutes; docker compose exec nervus nervus-ctl signin")
        say(out, "     makes another):")
        for line in link.getvalue().strip().splitlines():
            say(out, f"     {line}" if line else "")
        if restored:
            say(out, "  2. Look before lifting lockdown. The Machines page says when the backup was made: machines added")
            say(out, "     and tokens issued after it are not here: add them again. A client switched off stays off.")
            say(out, "  3. Lift lockdown: docker compose exec nervus nervus-ctl unlock --all, or on its Clients page.")
            say(out, "  4. If clients reach nervus at an address the backup's nervus did not have, add it to its")
            say(out, f"     certificate: docker compose exec nervus nervus tls-reissue --name {address}")
        else:
            tier = (" Here, in Docker Desktop on your everyday computer, that is tier 3" if desktop else
                    " On this computer alone, that is tier 2 or 3" if ipaddress.ip_address(address).is_loopback else "")
            say(out, f"  2. On its setup page, the first it shows, choose nervus' tier (docs/install.md step 3).{tier}")
            say(out, "  3. On its Machines page, add each machine nervus will reach, and on its Clients page, issue a")
            say(out, "     token for each client.")
            say(out, "  4. On each computer a client runs on, run the line the Clients page gives you when you issue")
            say(out, "     the client's token, once you have checked that the key it shows above the line is the one")
            say(out, "     printed above.")
        say(out)
        if desktop:
            say(out, "In Docker Desktop nervus cannot read which computer it runs on, so it gives no machine full")
            say(out, "access; read-only works (docs/install.md, The container image).")
        else:
            say(out, "Never give nervus full access to this machine (it refuses): an agent could then read nervus'")
            say(out, "own key and tokens through nervus (docs/install.md, Where nervus may run).")

    # --- a machine whose address has changed (question 3) ---

    def move(self, given: str, yes: bool) -> int:
        if not self.place.set_up.exists():
            raise Refused("nervus is not set up on this storage, so it has no address to change: run setup")
        address = given_address(given)
        flags = instance_flags(self.place.drop_in)
        old = flags.get("--published-on", "")
        if address == old:
            raise Refused(f"nervus' ports are opened on {address} already; nothing changed")
        url_old = f"[{old}]" if ":" in old else old
        url_new = f"[{address}]" if ":" in address else address
        ui_url = flags.get("--ui-url", f"https://{url_new}:8443").replace(f"https://{url_old}:", f"https://{url_new}:", 1)
        say(self.out)
        say(self.out, f"It will move nervus from {old} to {address}:")
        say(self.out, f"  - {address} added to nervus' certificate, from the same issuer: every client keeps the root")
        say(self.out, "    it saved, and a browser asks once more")
        say(self.out, f"  - nervus' ports opened on {address} alone, by the drop-in and .env; sign-in links at {ui_url}")
        say(self.out, "Then `docker compose up -d --wait` opens them there. Clients that reach nervus by its address")
        say(self.out, "change it in their URL; clients that use a name need nothing, once the name points there.")
        say(self.out)
        self.confirm(yes)
        self.as_nervus([self.nervus(), "tls-reissue", "--name", address], "adding the address to nervus' certificate")
        self.ok(f"{address} added to nervus' certificate")
        self.write_drop_in(ui_url, address, keep_command_line=True)
        self.ok(f"nervus' drop-in: its ports on {address}, sign-in links at {ui_url}")
        env = self.place.here / ".env"
        lines = [f"NERVUS_ADDRESS={address}" if line.startswith("NERVUS_ADDRESS=") else line
                 for line in plainfile.read_text(env).splitlines()]
        write_file(env, "\n".join(lines) + "\n", 0o644)
        self.to_folder_owner([env])
        self.ok(".env, beside the compose file")
        say(self.out)
        say(self.out, "Next: docker compose up -d --wait, which opens nervus' ports on the new address.")
        return 0

    # --- all of it ---

    def run(self, opts: argparse.Namespace) -> int:
        say(self.out, "nervus setup: reading nervus' storage; nothing changes until you say yes.")
        self.preflight()
        if opts.new_address:
            if opts.address or opts.name or opts.restore or opts.this_computer or opts.desktop:
                raise Refused("--new-address is given alone, on storage set up: nervus keeps all else")
            return self.move(opts.new_address, opts.yes)
        self.release = image_release(self.place)
        leftovers = self.leftovers()
        restored = self.backup_file(opts.restore) if opts.restore else None
        desktop = opts.desktop
        if opts.desktop or opts.this_computer:
            if opts.address or opts.name:
                raise Refused("--this-computer and --desktop are this computer's own address, 127.0.0.1: give no "
                              "--address or --name with them")
            answers = Answers("127.0.0.1", [])
        elif opts.address:
            answers = Answers(given_address(opts.address), [])
            for name in opts.name or []:
                kind, why = kind_of(name)
                if kind != "name":
                    raise Refused(f"--name {name} will not do: {why or 'it is an IP address, not a DNS name'}")
                answers.names.append(name)
            if restored and len(answers.names) > 1:
                raise Refused("a restore takes one --name at most, the one sign-in links use: its certificate is the "
                              "backup's")
        elif opts.name:
            raise Refused("--name needs --address: give both, or neither and setup asks for them")
        elif opts.yes:
            raise Refused("give --address, or --this-computer: without them setup asks, and with --yes no one is "
                          "there to answer")
        else:
            answers = ask_address(self.out, self.ask, restored is not None)
        address = answers.address
        url_host = f"[{address}]" if ":" in address else address
        ui_host = answers.names[0] if answers.names else url_host
        self.plan(answers, ui_host, restored, desktop, leftovers)
        self.confirm(opts.yes)
        try:
            self.make_storage(leftovers)
            if not restored:
                self.make_keys(answers)
            self.write_settings(answers, ui_host)
            service = ctl.read_unit(self.place.unit)
            if restored:
                if ctl.restore_backup(service, str(restored), True, self.out, self.ask, self.secret, manage=False) != 0:
                    raise Refused("the restore did not finish, as it says above")
                self.ok(f"restored from {restored.name}, in lockdown")
            else:
                self.first_start()
                self.make_recovery_key(service)
            self.write_env(answers, desktop)
            self.mark_set_up()
            self.finish(service, restored, ui_host, address, desktop)
        finally:
            if self.recovery:
                say(self.out)
                say(self.out, "Setup stopped before its end, after it made the recovery key. Its private half, shown this once:")
                for line in self.recovery.splitlines():
                    say(self.out, f"  {line}" if line else "")
                say(self.out, "Keep it as docs/install.md step 2 says; what stopped setup is above.")
        return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="docker compose run --rm setup",
                                description="Set nervus up on its storage, once, before it first starts (ADR-0034).")
    where = p.add_mutually_exclusive_group()
    where.add_argument("--this-computer", action="store_true",
                       help="nervus' ports on this computer's own address, 127.0.0.1: try it on this computer")
    where.add_argument("--desktop", action="store_true",
                       help="--this-computer in Docker Desktop on a Mac or Windows computer, which has no machine id")
    p.add_argument("--address", help="the address your clients and machines reach this machine at")
    p.add_argument("--name", action="append", help="a DNS name clients reach nervus by; repeat for more")
    p.add_argument("--restore", metavar="BACKUP", help="a backup in the backups folder to restore, in place of new keys")
    p.add_argument("--new-address", metavar="ADDRESS",
                   help="on storage set up: the machine's address has changed, and nervus' ports move to this one")
    p.add_argument("--yes", action="store_true", help="do not wait for yes")
    return p


def setup(argv: list[str], place: Place, out=sys.stdout, ask=input) -> int:
    opts = parser().parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise Refused("setup runs as root in a container of its own: docker compose run --rm setup")
        try:
            entry = pwd.getpwnam(ACCOUNT)
        except KeyError:
            raise Refused(f"there is no account {ACCOUNT} in this image") from None
        return Setup(place, out, ask, Account(entry.pw_uid, entry.pw_gid), True,
                     os.environ.get("NERVUS_IMAGE", "")).run(opts)
    except (Refused, ConfigError) as exc:
        print(f"setup: {exc}", file=sys.stderr, flush=True)
        return 1
