"""nervus' setup in its container image: run once, in a terminal, before nervus first starts (ADR-0034
question 2).

    docker compose run --rm setup [--this-computer | --address <address> [--name <name>]...]
                                  [--client-port <port>] [--ui-port <port>] [--restore <backup>] [--yes]
    docker compose run --rm setup --desktop [--offer <address>] [--address <address> [--name <name>]...]
                                  [--client-port <port>] [--ui-port <port>] [--restore <backup>] [--yes]
    docker compose run --rm setup --new-address <address> [--yes]
    docker compose run --rm setup --ports [--client-port <port>] [--ui-port <port>] [--yes]

It does for nervus' storage what install.sh does for a machine with systemd, in the installer's order:
asks which address and names clients and machines will use, unless told; checks that nervus' two
ports are free there, and asks for another where one is taken (ADR-0035); shows its plan and waits for
"yes"; makes nervus' folders, an empty inventory and token file, and the off switch; makes nervus' SSH
key, its SSH certificate authority, and its TLS authority and certificate for those names; writes the
drop-in that names nervus' two ports, where sign-in links point and the address Docker opens the ports on; does nervus'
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
- `--desktop` is Docker Desktop, on a Mac or a Windows computer, which has no machine id for nervus
  to read (ADR-0024 question 6): nervus there finds none, and so gives no machine full access, the
  rule where none can be read. `.env` then mounts an empty file in its place. Setup there runs in
  Docker Desktop's own virtual machine and cannot see the computer's addresses, so the release page's
  line finds the computer's address on its home network and gives it, `--offer <address>`. Setup takes
  it, asking nothing, and its plan names it and says who reaches nervus there, and how to give another
  where it is the wrong one, `--address <address> [--name <name>]...` (ADR-0036, "Decided again").
  Where the line found none, setup stops before anything is made, and says to connect the computer and
  run the line again. "This computer alone" goes there: `--this-computer` and a loopback address are
  refused, at setup and at `--new-address`, since no machine could then reach nervus to be added.
- `--restore <backup>` makes no keys: it puts back the backup's keys, database and audit log, from the
  backups folder (nervus-ctl restore, given the recovery key setup asked for), and nervus starts in lockdown
  (ADR-0027 question 5). It asks for one address, the one Docker opens the ports on, and takes one name
  at most, which sign-in links use: the certificate is the backup's. In Docker Desktop it asks neither:
  it takes the address the line found, as setup does there, and a name is given with `--name`.
- It is refused on storage already set up. What an earlier setup left, unfinished, is removed first,
  as part of the plan: nervus never starts before setup's last step, so nothing of it ever ran.
- `--new-address <address>`, on storage set up, is setup run again for a machine whose address has
  changed (question 3's cost): the address is added to nervus' certificate, from the same issuer, so
  every client keeps the root it saved (nervus tls-reissue); the drop-in's address, and its sign-in
  links' where they named the old one, and `.env`'s, become the new one. Its ports are checked on the
  new address first, and asked for as at setup where one is taken there. Nothing else changes.
- nervus' two ports (ADR-0035) are 8000, for clients and machines, and 8443, for the web UI. Setup checks
  each is free on the address Docker opens them on, before its plan, and asks nothing where both are.
  Where one is taken it says so and offers the first free port after it, Enter taking it; given on the
  command line, `--client-port` or `--ui-port`, a port taken stops setup, naming it, as does a port taken
  with `--yes` and none given, since no one is there to answer. A restore starts from the ports the
  backup's nervus was on, which its clients use, read from its drop-in in the backup, opened before the
  plan with the recovery key, which is asked for once; it checks and asks the same way. In
  Docker Desktop setup runs in Docker Desktop's own virtual machine, so it asks the computer itself
  (tools/port-free): for this computer alone at host.docker.internal, where the computer's own programs
  answer, and for another address at that address. The ports chosen go into the drop-in, where nervus listens on them
  inside its container, and into `.env`, where Docker opens them; every line and link nervus gives names
  them, and every release keeps them.
- `--ports`, on storage set up, moves nervus to other ports, checking that they are free, as
  `--new-address` moves it to another address: the drop-in's, its sign-in links' and `.env`'s ports
  change, and nothing else. Its certificate does not change: it names addresses and names, not ports.
  Each client changes the port in nervus' address; a machine enrolled needs nothing.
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
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import textwrap
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from nervus import ctl, plainfile, restore
from nervus.config import ConfigError
from nervus.container import (CLIENT_PORT, HIGHEST_PORT, LOWEST_PORT, SET_UP_HOW, UI_PORT, Place, image_release,
                              instance_flags, port_value, record_release, write_file)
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
# Docker Desktop's name for the computer it runs on, from inside its own virtual machine: a program listening
# on the computer's own loopback answers there (ADR-0035).
DESKTOP_HOST = "host.docker.internal"
# "This computer alone": the computer's own loopback address, which no other machine reaches. On Linux the
# machine nervus runs on can still be added to itself there. In Docker Desktop it goes (ADR-0036 "Decided again",
# after procedure 077's third trial): a machine being added reaches nervus where clients do, and the computer
# itself is no machine for nervus, so nothing could be added. Every loopback address, then, not 127.0.0.1 alone.
THIS_COMPUTER = "127.0.0.1"
NOT_ALONE = ("in Docker Desktop nervus cannot be on this computer alone: no machine could reach nervus there to be "
             "added, and this computer is not one nervus reaches, so nervus would have nothing to do")
# What a Mac may ask the first time nervus reaches a machine, and refuses Docker until it is answered: seen at
# procedure 077's third trial, where the first machine's line failed meanwhile. By Connect it is nervus' first
# look at the machine that fails. Written in ASCII, for a Windows PowerShell 5.1 console. A restored nervus first
# reaches a machine at a client's command, which nervus fails with the connection's own error, not yet seen.
_MAC_ASKS = ("On a Mac, the first time nervus reaches a machine, macOS may ask: Allow \"Docker\" to find devices on "
             "local networks? Allow it. Until you do, the Mac refuses Docker, ")
_MAC_KEEPS = " The Mac keeps your answer in System Settings, Privacy & Security, Local Network."
MAC_ASKS = (_MAC_ASKS + "nervus cannot reach the machine, and adding it fails, nervus saying that nothing answers SSH "
            "there, or that the machine has no SSH. Then add the machine again; a line run on the machine works "
            "once, so make a new one." + _MAC_KEEPS)
MAC_ASKS_RESTORED = (_MAC_ASKS + "nervus cannot reach any machine, and a client's command there fails with a "
                     "connection error." + _MAC_KEEPS)
# Who reaches nervus at its address in Docker Desktop: the operator's words for it.
WHO_REACHES = ("Clients on this computer and on others on your network reach nervus there, and so do the machines "
               "you add.")
# Starts nervus again in Docker Desktop, whether it was not started or still runs but cannot be reached: a nervus left
# running while the computer was away from home is untried, and `up -d --wait` alone does nothing to a container
# that runs (found by the third review). One command, as written in any shell.
START_AGAIN = "docker compose up -d --force-recreate --wait"
# What each of nervus' ports is for, in the words setup says it with, and the option that gives it.
CLIENT, UI = "client", "ui"
FOR = {CLIENT: "for clients and machines", UI: "for the web UI"}
OPTION = {CLIENT: "--client-port", UI: "--ui-port"}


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


def loopback(text: str) -> bool:
    """Whether this is a loopback address, this computer alone."""
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def desktop_address(text: str, what: str) -> str:
    """An address given in Docker Desktop: refused if it is a loopback address, this computer alone."""
    if loopback(text):
        raise Refused(f"{what} will not do: {NOT_ALONE}. Give this computer's address on its home network")
    return text


def given_in_desktop(restore: Path | None) -> list[str]:
    """Setup's command with an address given, in Docker Desktop, and the start after it: each alone on its line,
    as written in any shell."""
    if restore:
        return [f"docker compose run --rm setup --restore {restore.name} --desktop --address <this computer's "
                "address> --name <the backup's nervus' name>", "docker compose up -d --wait"]
    return ["docker compose run --rm setup --desktop --address <this computer's address>",
            "docker compose up -d --wait"]


# A restore asked for the name the backup's nervus had, which sign-in links and passkeys use; in Docker Desktop
# nothing is asked, so the command that gives an address says where the name goes (found by the review).
NAME_TOO = "Leave --name and the name out if the backup's nervus had none"


def no_address(why_none: str, restore: Path | None) -> str:
    """Why setup in Docker Desktop stops with no address to set nervus up on, and what to do (ADR-0036 "Decided
    again", place 3)."""
    return (f"{why_none}. Nothing was made. In Docker Desktop nervus is set up on this computer's address on its home "
            "network, where its clients and the machines you add reach it, so this computer must be on that network "
            "when nervus is set up: connect it, then run the line again. If it is connected, give its address "
            "yourself (a Mac's Wi-Fi settings show it, under Details; on Windows, ipconfig does), in this folder, "
            f"then start nervus{'. ' + NAME_TOO if restore else ''}:\n  " + "\n  ".join(given_in_desktop(restore)))


def paragraph(out, text: str, indent: str = "") -> None:
    """`text` said in lines of 100 at most, no command it gives broken across two."""
    whole = (START_AGAIN, "setup --new-address")
    for command in whole:
        text = text.replace(command, command.replace(" ", "\x00"))
    for line in textwrap.wrap(text, width=100, initial_indent=indent, subsequent_indent=indent,
                              break_on_hyphens=False):
        say(out, line.replace("\x00", " "))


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
class PortState:
    """Whether a port is taken: True, False, or None where it could not be told, and then `why`; where taken,
    the first free port after it, if one was found."""

    taken: bool | None
    offered: int | None = None
    why: str = ""


@dataclass(frozen=True)
class Ports:
    client: int = CLIENT_PORT
    ui: int = UI_PORT

    def of(self, which: str) -> int:
        return self.client if which == CLIENT else self.ui


def port_state(tools: Path, address: str, port: int, skip: tuple[int, ...], desktop: bool,
               run=subprocess.run) -> PortState:
    """tools/port-free's answer: whether a program already holds `port` where Docker will open it, on
    `address`, from the machine's own network; in Docker Desktop, on the computer itself, asked from Docker
    Desktop's own virtual machine by connecting: for this computer alone at host.docker.internal, where the
    computer's own loopback answers, and for its address on the home network at that address (ADR-0036)."""
    connect = (DESKTOP_HOST if loopback(address) else address) if desktop else None
    command = [sys.executable, "-I", str(tools / "port-free"), *(["--connect", connect] if connect else []),
               *(word for other in skip for word in ("--skip", str(other))), address, str(port)]
    try:
        # The tool answers within seconds: its search past a taken port stops at its own time.
        done = run(command, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return PortState(None, why=f"tools/port-free could not run: {exc}")
    words = done.stdout.split()
    if done.returncode == 0 and words == ["free"]:
        return PortState(False)
    if done.returncode == 1 and words[:1] == ["taken"]:
        return PortState(True, int(words[1]) if len(words) > 1 and words[1].isdigit() else None)
    said = done.stdout.strip().removeprefix("unknown ") or done.stderr.strip() or f"exit {done.returncode}"
    return PortState(None, why=said)


def drop_in_ports(texts: list[str]) -> Ports:
    """nervus' ports as these drop-ins, read in order as systemd reads them, give them: the last ExecStart that
    is not empty, and in it the last --bind-port and --ui-port, as nervus' parser takes them. Where they give
    none, or none that is a port, 8000 and 8443, as a backup from before ADR-0035 has."""
    starts = [line.partition("=")[2] for text in texts for line in text.replace("\\\n", " ").splitlines()
              if line.startswith("ExecStart=")]
    starts = [start for start in starts if start.strip()]
    try:
        words = shlex.split(starts[-1]) if starts else []
    except ValueError:
        words = []
    found = {}
    for at, word in enumerate(words[:-1]):
        if word in ("--bind-port", "--ui-port"):
            with contextlib.suppress(argparse.ArgumentTypeError):
                found[word] = int(port_value(words[at + 1]))
    client, ui = found.get("--bind-port", CLIENT_PORT), found.get("--ui-port", UI_PORT)
    return Ports(client, ui) if client != ui else Ports()


def moved_port(url: str, old: int, new: int) -> str:
    """A sign-in link's address with the web UI's port moved, where it named the old one; "" if it did not."""
    parts = urllib.parse.urlsplit(url)
    try:
        if not parts.hostname or parts.port != old:
            return ""
    except ValueError:
        return ""
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return urllib.parse.urlunsplit(parts._replace(netloc=f"{host}:{new}"))


def port_given(text: str | None, option: str) -> int | None:
    """A port given on the command line: from LOWEST_PORT to HIGHEST_PORT."""
    if text is None:
        return None
    if not text.isdigit() or not LOWEST_PORT <= int(text) <= HIGHEST_PORT:
        raise Refused(f"{option} {text} is not a port from {LOWEST_PORT} to {HIGHEST_PORT}: each of nervus' two ports "
                      "is one a program not run as root may open")
    return int(text)


def flush_terminal() -> None:
    """What waits at the terminal thrown away before a question: a key pressed while the image downloaded would
    answer unseen. Never answers piped in, which are meant."""
    with contextlib.suppress(Exception):
        import termios
        if sys.stdin.isatty():
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)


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
    flush_terminal()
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


# --- Docker Desktop's address (ADR-0036) ----------------------------------------------------------

def offered_address(given: str | None) -> tuple[str, str]:
    """--offer, the address the release page's line found on the computer: (it, "") if it will do as the
    computer's address on its home network; ("", why none is offered) if not."""
    if given is None:
        return "", ("setup cannot see this computer's addresses from inside Docker Desktop, and was given none (the "
                    "release page's Docker Desktop lines and the guide's give it, with --offer)")
    text = given.strip()
    if not text:
        return "", ("the line that ran setup found none where it looks: an IPv4 address on a connected network "
                    "adapter that this computer's default route uses")
    kind, why = kind_of(text)
    if kind != "address":
        return "", f"the line that ran setup found {text}, which will not do: {why or 'it is not an IP address'}"
    return canonical(text), ""


# --- the setup -----------------------------------------------------------------------------------

@dataclass
class Account:
    uid: int
    gid: int


class Setup:
    def __init__(self, place: Place, out, ask, account: Account, as_root: bool, image: str,
                 check_mounts: bool = True, secret=ctl.read_secret, ports=None):
        self.place, self.out, self.ask, self.account = place, out, ask, account
        self.as_root, self.image, self.check_mounts, self.secret = as_root, image, check_mounts, secret
        # Whether a port is free (tools/port-free); tests give their own.
        self.port_state = ports or (lambda address, port, skip, desktop:
                                    port_state(self.place.tools, address, port, skip, desktop))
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
            # Each says how setup is run as nervus' own words before setup do (SET_UP_HOW): Linux's command alone on
            # its line, and Docker Desktop's way beside it (found by the third review of ADR-0036's build).
            if not mounted(state):
                raise Refused(f"nervus' storage is not mounted at {state}: setup is run through its compose file. "
                              f"{SET_UP_HOW}")
            if not mounted(backups):
                raise Refused(f"no folder of the machine's is mounted at {backups}, so backups would be kept in nervus' "
                              f"own storage, which one command removes: setup is run through its compose file. "
                              f"{SET_UP_HOW}")
        if not (here / "compose.yaml").is_file():
            raise Refused(f"the compose file's folder is not mounted at {here}, so setup cannot write .env beside it: "
                          f"setup is run through its compose file. {SET_UP_HOW}")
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

    # --- nervus' two ports (ADR-0035) ---

    def where(self, address: str, desktop: bool) -> str:
        return "on this computer" if desktop and loopback(address) else f"on {address}"

    def given_ports(self, opts: argparse.Namespace) -> tuple[int | None, int | None]:
        """--client-port and --ui-port, each a port, and the two different."""
        client, ui = port_given(opts.client_port, OPTION[CLIENT]), port_given(opts.ui_port, OPTION[UI])
        if client is not None and client == ui:
            raise Refused(f"--client-port and --ui-port are both {client}: nervus' two ports differ")
        return client, ui

    def choose_ports(self, opts: argparse.Namespace, address: str, desktop: bool, own: Ports = Ports(),
                     holds: tuple[int, ...] = ()) -> Ports:
        """nervus' two ports, checked free where Docker will open them before anything is made: each the one
        given, or else its own, `own`: 8000 or 8443 at setup, the backup's at a restore, the ones it is on at a
        new address; where that is taken, another asked for (question 2 a). Those nervus holds now are not
        asked about."""
        client, ui = self.given_ports(opts)
        if client == own.ui and ui is None:
            raise Refused(f"--client-port {client} is the web UI's port, {own.ui}: the two differ, so give --ui-port too")
        if ui == own.client and client is None:
            raise Refused(f"--ui-port {ui} is the port for clients and machines, {own.client}: the two differ, so give "
                          "--client-port too")
        client = self.choose_port(CLIENT, client, own.client, ui or own.ui, address, desktop, opts.yes, holds)
        ui = self.choose_port(UI, ui, own.ui, client, address, desktop, opts.yes, holds)
        return Ports(client, ui)

    def choose_port(self, which: str, given: int | None, own: int, other: int, address: str, desktop: bool,
                    yes: bool, holds: tuple[int, ...] = ()) -> int:
        port = given or own
        if port in holds:
            return port
        state = self.port_state(address, port, (other,), desktop)
        if state.taken is None:
            self.cannot_check(port, state)
            return port
        if not state.taken:
            return port
        where, words = self.where(address, desktop), FOR[which]
        if given:
            raise Refused(f"{OPTION[which]} {port}: port {port} is taken {where}: another program listens on it. Give "
                          "another, or stop that program; nothing changed")
        if yes:
            raise Refused(f"port {port}, nervus' port {words}, is taken {where}: another program listens on it. Give "
                          f"another with {OPTION[which]}"
                          + (f", such as {state.offered}, the first free one after it" if state.offered else "")
                          + ": with --yes no one is there to answer; nothing changed")
        say(self.out)
        say(self.out, f"Port {port}, nervus' port {words}, is taken {where}:")
        say(self.out, "another program listens on it. nervus can use another: every line and link it gives then")
        say(self.out, "names it.")
        return self.ask_port(which, state.offered, other, address, desktop)

    def ask_port(self, which: str, enter: int | None, other: int, address: str, desktop: bool, keeps: bool = False,
                 holds: tuple[int, ...] = ()) -> int:
        """A port asked for until one will do: a port, not nervus' other, and free, unless nervus holds it now
        (`holds`, on a move). Enter alone takes `enter`, the first free port after a taken one; on a move, it
        keeps nervus' own (`keeps`). At the end of input, nothing changed."""
        flush_terminal()
        hint = f" (Enter alone {'keeps' if keeps else 'takes'} {enter})" if enter else ""
        other_words = FOR[UI if which == CLIENT else CLIENT]
        while True:
            try:
                line = self.ask(f"Port {FOR[which]}{hint}: ")
            except EOFError:
                say(self.out)
                raise Refused(f"no answer to which port nervus uses {FOR[which]}; nothing changed") from None
            text = line.strip() or (str(enter) if enter else "")
            if not text.isdigit() or not LOWEST_PORT <= int(text) <= HIGHEST_PORT:
                say(self.out, f"  {text or 'nothing'} is not a port from {LOWEST_PORT} to {HIGHEST_PORT}. Try again.")
                continue
            port = int(text)
            if port == other:
                say(self.out, f"  {port} is nervus' port {other_words}: the two differ. Try again.")
                continue
            if port in holds:
                return port
            state = self.port_state(address, port, (other,), desktop)
            if state.taken:
                say(self.out, f"  {port} is taken{'' if keeps else ' too'} {self.where(address, desktop)}"
                              + (f"; {state.offered} is free" if state.offered else "") + ". Try again.")
                continue
            if state.taken is None:
                self.cannot_check(port, state)
            return port

    def cannot_check(self, port: int, state: PortState) -> None:
        say(self.out, f"  note  setup could not check that port {port} is free ({state.why}). If Docker says it is")
        say(self.out, "        taken, move nervus to another: docker compose run --rm setup --ports")

    # --- a restore's ports (the operator's word on As built item 10) ---

    def recovery_identity(self) -> str:
        say(self.out)
        say(self.out, "setup opens the backup now, to read the ports its nervus was on, which its clients use. It asks")
        say(self.out, "for the recovery key once, for this and the restore.")
        try:
            return self.secret(ctl.SECRET_PROMPT)
        except EOFError:
            raise Refused("no recovery key was given, so the backup cannot be opened; nothing changed") from None

    def ports_of_backup(self, path: Path, identity: str) -> Ports:
        """The ports the backup's nervus was on, as its drop-ins give them; 8000 and 8443 where they name none."""
        try:
            opened = restore.open_backup(path, identity)
        except restore.BackupRefused as exc:
            raise Refused(f"{exc}; nothing changed") from None
        return drop_in_ports([data.decode(errors="replace") for role, data in sorted(opened.files.items())
                              if role.startswith("drop_ins/")])

    # --- the plan ---

    def plan(self, answers: Answers, ui_host: str, restore: Path | None, desktop: bool, leftovers: list[Path],
             ports: Ports, found: bool = False) -> None:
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
            say(self.out, "    (opened with the recovery key given above), and nervus started in lockdown")
        else:
            names = [*answers.names, answers.address]
            say(self.out, "  - nervus' SSH key and SSH certificate authority, and its TLS authority and certificate for:")
            say(self.out, f"      {', '.join(names)}, and this machine's own addresses and hostname")
            say(self.out, "  - a recovery key, which every backup is locked to; its private half is shown once, at the end,")
            say(self.out, "    here, and kept nowhere")
        say(self.out, f"  - nervus' two ports, {ports.client} for clients and machines and {ports.ui} for the web UI, opened")
        say(self.out, f"    by Docker on {answers.address} alone"
                      + (" (this computer alone)" if ipaddress.ip_address(answers.address).is_loopback else "")
                      + f"; sign-in links at https://{ui_host}:{ports.ui}")
        if desktop:
            self.desktop_words(answers.address, found, restore)
        # Written again where setup wrote it before, as an unfinished setup did; not the release page's line's,
        # which names the image alone.
        env = self.place.here / ".env"
        env_there = env.is_file() and not env.is_symlink() and "NERVUS_ADDRESS=" in plainfile.read_text(env)
        say(self.out, f"  - .env, beside the compose file{' (written again)' if env_there else ''}, which the compose file reads:")
        say(self.out, f"    the image, {self.image}, that address and the two ports"
                      + (";" if desktop else ""))
        if desktop:
            say(self.out, "    and, Docker Desktop having no machine id, an empty file machine-id in its place")
        say(self.out, "  - a backup once a day, into the folder backups, beside the compose file, out of reach of")
        say(self.out, "    `docker compose down -v`")
        say(self.out, "Then the line's next command starts nervus: docker compose up -d --wait")
        say(self.out)

    def desktop_words(self, address: str, found: bool, restore: Path | None) -> None:
        """What nervus' address in Docker Desktop means, in the plan, read before yes (ADR-0036 "Decided again",
        places 1, 2 and 4): whose it is, who reaches nervus there, how to give another where the line found the
        wrong one, and that nervus stays on it. `found`: it is the one the line found, taken unasked; one given
        with --address is the person's own, and is not second-guessed. A restore, which asked for the name the
        backup's nervus had, says there where the name is given."""
        if found and restore:
            paragraph(self.out, "That is this computer's address on its home network, as the line that ran setup found "
                                f"it. {WHO_REACHES} Sign-in links will use that address. If it is not the address of "
                                "this computer's that your machines can reach, as on a computer on two networks or on "
                                "a VPN, or if the backup's nervus had a name, which sign-in links and passkeys use, "
                                f"type no, and run setup with the address and the name, then start nervus. {NAME_TOO}:",
                      "    ")
        elif found:
            paragraph(self.out, "That is this computer's address on its home network, as the line that ran setup found "
                                f"it. {WHO_REACHES} If it is not the address of this computer's that your machines can "
                                "reach, as on a computer on two networks or on a VPN, type no, and run setup with the "
                                "right one, then start nervus:", "    ")
        if found:
            for line in given_in_desktop(restore):
                say(self.out, f"      {line}")
        else:
            paragraph(self.out, "Docker Desktop opens them there only if it is one of this computer's own addresses. "
                                f"{WHO_REACHES}", "    ")
        paragraph(self.out, "nervus stays on that address: away from home it cannot be reached; back home with the "
                            f"same address nothing needs moving, and if clients cannot reach it, {START_AGAIN} starts "
                            "it again; only if the home network gives this computer a new address, or if this turns "
                            "out to be the wrong one of its addresses, does setup --new-address move it. So nervus is "
                            "better on a computer that stays on one network than on a laptop carried between them",
                  "    ")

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

    def write_drop_in(self, ui_url: str, address: str, ports: Ports, keep_command_line: bool = False) -> None:
        """The drop-in, written by nervus' own account, in its own folder (nervus.container's write-drop-in).
        Keeping its command line: the release running there may be another than this image's."""
        self.as_nervus([self.python(), "-I", "-m", "nervus.container", "write-drop-in", str(self.place.unit), ui_url,
                        address, str(ports.client), str(ports.ui), *(["--keep-command-line"] if keep_command_line else [])],
                       "writing nervus' drop-in")

    def write_settings(self, answers: Answers, ui_host: str, ports: Ports) -> None:
        self.write_drop_in(f"https://{ui_host}:{ports.ui}", answers.address, ports)
        self.ok(f"nervus' drop-in: sign-in links at https://{ui_host}:{ports.ui}, its ports, {ports.client} and "
                f"{ports.ui}, on {answers.address}")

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

    def write_env(self, answers: Answers, desktop: bool, ports: Ports) -> None:
        here = self.place.here
        lines = ["# nervus' settings for its compose file, written by its setup (ADR-0034 question 2). The compose",
                 "# file reads them; setup wrote them from its answers, and runs once.",
                 f"NERVUS_IMAGE={self.image}",
                 f"NERVUS_ADDRESS={answers.address}",
                 # nervus' two ports (ADR-0035), which the drop-in names too: Docker opens them, nervus listens on them.
                 f"NERVUS_CLIENT_PORT={ports.client}",
                 f"NERVUS_UI_PORT={ports.ui}"]
        if desktop:
            # Docker Desktop has no machine id to give nervus (ADR-0024 question 6): an empty file in its place.
            write_file(here / "machine-id", "", 0o644)
            lines.append("NERVUS_MACHINE_ID=./machine-id")
        write_file(here / ".env", "\n".join(lines) + "\n", 0o644)
        self.to_folder_owner([here / ".env", here / "machine-id"] if desktop else [here / ".env"])
        self.ok(".env, beside the compose file")

    def set_env(self, values: dict[str, str]) -> None:
        """`.env`'s lines for these settings changed, or added where it has none, its others kept as they are."""
        env = self.place.here / ".env"
        lines, left = plainfile.read_text(env).splitlines(), dict(values)
        for i, line in enumerate(lines):
            key = line.split("=", 1)[0]
            if "=" in line and key in left:
                lines[i] = f"{key}={left.pop(key)}"
        lines += [f"{key}={value}" for key, value in left.items()]
        write_file(env, "\n".join(lines) + "\n", 0o644)
        self.to_folder_owner([env])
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

    def finish(self, service: ctl.Service, restored: Path | None, ui_host: str, address: str, desktop: bool,
               ports: Ports, backup_ports: Ports = Ports(), given: tuple[str, ...] = ()) -> None:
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
            step = 5
            for which in (CLIENT, UI):
                if ports.of(which) == backup_ports.of(which):
                    continue
                # Why it is another, truly: given on the command line, or the backup's found taken here.
                now, was = ports.of(which), backup_ports.of(which)
                if which in given:
                    say(out, f"  {step}. Its port {FOR[which]} is {now}, as given, in place of the backup's {was}, which its")
                    say(out, "     clients use: change it in each, or move nervus back to it: docker compose run --rm setup --ports")
                else:
                    say(out, f"  {step}. Its port {FOR[which]} is {now}, in place of the backup's {was}, which was taken")
                    say(out, "     here. Its clients use the backup's: change it in each, or once that port is free, move")
                    say(out, "     nervus back to it: docker compose run --rm setup --ports")
                step += 1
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
            # A Mac's own question, on the way to the first machine (ADR-0036 "Decided again", place 5); a
            # restored nervus has its machines already, and meets it at a client's command.
            paragraph(out, MAC_ASKS_RESTORED if restored else MAC_ASKS)
            say(out)
            # Only what is known (found by the reviews of ADR-0036's build): Docker's words at `docker compose up` are
            # a Mac's, as procedure 077 saw them; whether nervus left running away from home answers again back home
            # is untried, so one command starts it again either way; nervus is never moved to whatever network the
            # computer is on (question 4); and the words are ASCII, for a Windows PowerShell 5.1 console's code page.
            for line in textwrap.wrap(
                    f"nervus is on {address}, and stays there. Away from home, clients and machines cannot reach it. "
                    "Back home with the same address, nothing needs moving; if clients cannot reach nervus, start it "
                    "again, as written in any shell, in the folder its compose file is in:", width=100):
                say(out, line)
            say(out, f"  {START_AGAIN}")
            for line in textwrap.wrap(
                    "Started while this computer lacks that address, nervus does not start: at docker compose up, Docker "
                    "Desktop says why, on a Mac in these words, \"ports are not available: ... can't assign requested "
                    "address\" (Windows' are not yet seen); started by Docker Desktop or this computer restarting, it is "
                    "simply not started, and clients cannot reach it until it is started again. Move it only when the "
                    "home network gives this computer a new address, or if it was set up on the wrong one of this "
                    "computer's addresses, and then start it there:", width=100):
                say(out, line)
            say(out, "  docker compose run --rm setup --new-address <this computer's new address>")
            say(out, "  docker compose up -d --wait")
            # The cost of a move, and the computer nervus is better on, said plainly (place 4).
            paragraph(out, "Each client that reaches nervus by its address must then be given the new one, as the move "
                           "says. Have your router keep this computer's address, and nervus need never be moved "
                           "(docs/install.md, The container image). nervus is better on a computer that stays on one "
                           "network than on a laptop carried between them: away from home it cannot be reached.")
            say(out)
        if desktop:
            say(out, "In Docker Desktop nervus cannot read which computer it runs on, so it gives no machine full")
            say(out, "access; read-only works (docs/install.md, The container image).")
        else:
            say(out, "Never give nervus full access to this machine (it refuses): an agent could then read nervus'")
            say(out, "own key and tokens through nervus (docs/install.md, Where nervus may run).")

    # --- a machine whose address has changed (question 3) ---

    def move(self, opts: argparse.Namespace) -> int:
        if not self.place.set_up.exists():
            raise Refused("nervus is not set up on this storage, so it has no address to change: run setup")
        address = given_address(opts.new_address)
        if self.in_desktop():
            desktop_address(address, f"--new-address {opts.new_address}")
        flags = instance_flags(self.place.drop_in)
        old = flags.get("--published-on", "")
        if address == old:
            raise Refused(f"nervus' ports are opened on {address} already; nothing changed")
        url_old = f"[{old}]" if ":" in old else old
        url_new = f"[{address}]" if ":" in address else address
        now, desktop = self.ports_now(flags), self.in_desktop()
        # Its ports checked on the new address before anything changes, and others asked for where one is taken
        # there, as at setup (the operator's word on As built item 11). In Docker Desktop too: there they are asked
        # at the new address itself, where nervus, opened on its old one, does not answer (ADR-0036 "As built" item
        # 7, found by the review of its build; ADR-0035's item 11 said nervus answered on them there, as it did when
        # every check went to host.docker.internal).
        ports = self.choose_ports(opts, address, desktop, own=now)
        ui_url = flags.get("--ui-url", f"https://{url_new}:{ports.ui}").replace(f"https://{url_old}:", f"https://{url_new}:", 1)
        ui_url = moved_port(ui_url, now.ui, ports.ui) or ui_url
        say(self.out)
        say(self.out, f"It will move nervus from {old} to {address}:")
        say(self.out, f"  - {address} added to nervus' certificate, from the same issuer: every client keeps the root")
        say(self.out, "    it saved, and a browser asks once more")
        say(self.out, f"  - nervus' ports opened on {address} alone, by the drop-in and .env; sign-in links at {ui_url}")
        if desktop:
            say(self.out, "  - clients on this computer and on others on your network reach nervus there, and so do the")
            say(self.out, "    machines you add; Docker Desktop opens the ports there only if it is one of this computer's")
            say(self.out, "    own addresses")
        for which in (CLIENT, UI):
            if ports.of(which) != now.of(which):
                say(self.out, f"  - the port {FOR[which]}: from {now.of(which)} to {ports.of(which)}")
        say(self.out, "Then `docker compose up -d --wait` opens them there. Clients that reach nervus by its address")
        say(self.out, "change it in their URL; clients that use a name need nothing, once the name points there.")
        if desktop:
            say(self.out, "Machines added keep nothing that names nervus' address, but must reach it at the new one.")
        say(self.out)
        self.confirm(opts.yes)
        self.as_nervus([self.nervus(), "tls-reissue", "--name", address], "adding the address to nervus' certificate")
        self.ok(f"{address} added to nervus' certificate")
        self.write_drop_in(ui_url, address, ports, keep_command_line=True)
        self.ok(f"nervus' drop-in: its ports on {address}, sign-in links at {ui_url}")
        self.set_env({"NERVUS_ADDRESS": address, **({"NERVUS_CLIENT_PORT": str(ports.client),
                                                     "NERVUS_UI_PORT": str(ports.ui)} if ports != now else {})})
        say(self.out)
        say(self.out, "Next: docker compose up -d --wait, which opens nervus' ports on the new address. Run that, not")
        say(self.out, "docker compose restart: a restart keeps them where Docker opened them before.")
        if ports.client != now.client:
            say(self.out, f"Each client must change the port in nervus' address, in its own settings, to {ports.client}")
            say(self.out, "(docs/clients.md). A machine enrolled needs nothing: nothing it keeps names nervus' ports.")
        return 0

    def in_desktop(self) -> bool:
        """Whether setup was run in Docker Desktop: `.env` gives a machine id of its own, as setup --desktop alone
        writes it, Docker Desktop having none."""
        env = self.place.here / ".env"
        return env.is_file() and any(line.startswith("NERVUS_MACHINE_ID=") for line in plainfile.read_text(env).splitlines())

    # --- other ports (ADR-0035 question 3) ---

    def ports_now(self, flags: dict[str, str]) -> Ports:
        """The ports nervus is on: its drop-in's, or, where it names none, as written before ADR-0035, its own."""
        return Ports(int(flags.get("--bind-port", CLIENT_PORT)), int(flags.get("--ui-port", UI_PORT)))

    def move_ports(self, opts: argparse.Namespace) -> int:
        if not self.place.set_up.exists():
            raise Refused("nervus is not set up on this storage, so it has no ports to move: run setup")
        flags = instance_flags(self.place.drop_in)
        address, old = flags.get("--published-on", ""), self.ports_now(flags)
        if not address:
            raise Refused(f"{self.place.drop_in} names no address Docker opens nervus' ports on; nothing changed")
        desktop = self.in_desktop()
        client, ui = self.given_ports(opts)
        if client is None and ui is None:
            if opts.yes:
                raise Refused("give --client-port, --ui-port or both: without them setup asks, and with --yes no one "
                              "is there to answer")
            say(self.out)
            say(self.out, f"nervus is on port {old.client} {FOR[CLIENT]} and {old.ui} {FOR[UI]},")
            say(self.out, f"{self.where(address, desktop)}. Type another for either, or Enter alone to keep it.")
            client = self.ask_port(CLIENT, old.client, old.ui, address, desktop, keeps=True, holds=(old.client, old.ui))
            ui = self.ask_port(UI, old.ui, client, address, desktop, keeps=True, holds=(old.client, old.ui))
        new = Ports(old.client if client is None else client, old.ui if ui is None else ui)
        if new.client == new.ui:
            raise Refused(f"that would put both of nervus' ports on {new.client}: the two differ; nothing changed")
        if new == old:
            raise Refused(f"nervus is on ports {old.client} and {old.ui} already; nothing changed")
        for which in (CLIENT, UI):
            port = new.of(which)
            if port in (old.client, old.ui):
                continue  # nervus' own, which it gives up as it moves
            state = self.port_state(address, port, (new.of(UI if which == CLIENT else CLIENT),), desktop)
            if state.taken:
                raise Refused(f"{OPTION[which]} {port}: port {port} is taken {self.where(address, desktop)}: another "
                              "program listens on it. Give another, or stop that program; nothing changed")
            if state.taken is None:
                self.cannot_check(port, state)
        # The link keeps its name, which passkeys are made for: only its port moves, where it named the web UI's.
        ui_url = (moved_port(flags["--ui-url"], old.ui, new.ui) or flags["--ui-url"]) if flags.get("--ui-url") \
            else f"https://{f'[{address}]' if ':' in address else address}:{new.ui}"
        host = urllib.parse.urlsplit(ui_url).hostname or address
        mcp = f"https://{f'[{host}]' if ':' in host else host}:{new.client}/mcp"
        moves = lambda which: (f"from {old.of(which)} to {new.of(which)}" if old.of(which) != new.of(which)  # noqa: E731
                               else f"stays on {new.of(which)}")
        say(self.out)
        say(self.out, f"It will move nervus' ports, {self.where(address, desktop)}:")
        say(self.out, f"  - the port {FOR[CLIENT]}: {moves(CLIENT)}")
        say(self.out, f"  - the port {FOR[UI]}: {moves(UI)}; sign-in links at {ui_url}")
        say(self.out, "  - in nervus' drop-in and in .env. Its certificate does not change: it names addresses and names,")
        say(self.out, "    not ports, so every client keeps the root it saved")
        say(self.out, "Then `docker compose up -d --wait` opens them there.")
        say(self.out)
        self.confirm(opts.yes)
        self.write_drop_in(ui_url, address, new, keep_command_line=True)
        self.ok(f"nervus' drop-in: its ports, {new.client} and {new.ui}, sign-in links at {ui_url}")
        self.set_env({"NERVUS_CLIENT_PORT": str(new.client), "NERVUS_UI_PORT": str(new.ui)})
        say(self.out)
        say(self.out, "Next: docker compose up -d --wait, which moves nervus to its new ports. Run that, not docker")
        say(self.out, "compose restart: a restart keeps the ports Docker opened before, where nervus no longer listens.")
        if new.client != old.client:
            say(self.out, f"Each client must change the port in nervus' address, in its own settings, to {new.client}")
            say(self.out, f"(docs/clients.md): {mcp}")
            say(self.out, "A machine enrolled needs nothing: nothing it keeps names nervus' ports.")
        else:
            say(self.out, f"Clients need nothing: only the web UI moved, to {ui_url}.")
        return 0

    # --- all of it ---

    def run(self, opts: argparse.Namespace) -> int:
        say(self.out, "nervus setup: reading nervus' storage; nothing changes until you say yes.")
        self.preflight()
        offer = opts.offer is not None
        if opts.new_address:
            if opts.address or opts.name or opts.restore or opts.this_computer or opts.desktop or offer or opts.ports:
                raise Refused("--new-address takes only --client-port, --ui-port and --yes, on storage set up: nervus "
                              "keeps all else")
            return self.move(opts)
        if opts.ports:
            if opts.address or opts.name or opts.restore or opts.this_computer or opts.desktop or offer:
                raise Refused("--ports takes only --client-port, --ui-port and --yes, on storage set up: nervus keeps "
                              "all else")
            return self.move_ports(opts)
        desktop = opts.desktop
        if offer and not desktop:
            raise Refused("--offer is Docker Desktop's: the address of this computer's that the release page's line "
                          "found, for setup to take. Give it with --desktop")
        self.release = image_release(self.place)
        leftovers = self.leftovers()
        restored = self.backup_file(opts.restore) if opts.restore else None
        # In Docker Desktop, the address the line found on the computer (ADR-0036 question 3), if it will do.
        offered, why_none = offered_address(opts.offer) if desktop else ("", "")
        if opts.this_computer:
            if opts.address or opts.name:
                raise Refused("--this-computer is this computer's own address, 127.0.0.1: give no --address or --name "
                              "with it")
            if desktop:
                raise Refused(f"--this-computer will not do with --desktop: {NOT_ALONE}. Give --address with this "
                              "computer's address on its home network")
            answers = Answers(THIS_COMPUTER, [])
        elif opts.address:
            answers = Answers(given_address(opts.address), [])
            if desktop:
                desktop_address(answers.address, f"--address {opts.address}")
            for name in opts.name or []:
                kind, why = kind_of(name)
                if kind != "name":
                    raise Refused(f"--name {name} will not do: {why or 'it is an IP address, not a DNS name'}")
                answers.names.append(name)
            if restored and len(answers.names) > 1:
                raise Refused("a restore takes one --name at most, the one sign-in links use: its certificate is the "
                              "backup's")
        elif opts.name:
            raise Refused("--name needs --address: give both" + (
                "" if desktop else ", or neither and setup asks for them"))
        elif desktop and not offered:
            # Nowhere a machine could reach nervus: nothing is made (ADR-0036 "Decided again", place 3).
            raise Refused(no_address(why_none, restored))
        elif opts.yes and desktop:
            # As on Linux, and as a taken port with --yes (ADR-0035 "As built" item 1): no address taken that no
            # one saw. Without --yes the plan shows it, and yes is the person's word for it.
            raise Refused(f"give --address {offered}, this computer's address on its home network as the line found "
                          "it: without it setup takes that address and shows it in its plan, and with --yes no one is "
                          "there to read it")
        elif opts.yes:
            raise Refused("give --address, or --this-computer: without them setup asks, and with --yes no one is "
                          "there to answer")
        elif desktop:
            # No question (ADR-0036 question 2, decided again: c): the address the line found, named in the plan.
            answers = Answers(offered, [])
        else:
            answers = ask_address(self.out, self.ask, restored is not None)
        address = answers.address
        url_host = f"[{address}]" if ":" in address else address
        ui_host = answers.names[0] if answers.names else url_host
        # A restore starts from the ports the backup's nervus was on, which its clients use (the operator's word on
        # As built item 10): read from the backup, opened now with the recovery key, asked for once and used for
        # the restore too. A wrong key stops it here, before anything is made.
        identity, backup_ports = "", Ports()
        if restored:
            identity = self.recovery_identity()
            backup_ports = self.ports_of_backup(restored, identity)
        ports = self.choose_ports(opts, address, desktop, own=backup_ports)
        self.plan(answers, ui_host, restored, desktop, leftovers, ports,
                  found=desktop and not opts.address and address == offered)
        self.confirm(opts.yes)
        try:
            self.make_storage(leftovers)
            if not restored:
                self.make_keys(answers)
            self.write_settings(answers, ui_host, ports)
            service = ctl.read_unit(self.place.unit)
            if restored:
                given, identity = identity, ""
                if ctl.restore_backup(service, str(restored), True, self.out, self.ask, lambda prompt: given,
                                      manage=False) != 0:
                    raise Refused("the restore did not finish, as it says above")
                given = ""
                self.ok(f"restored from {restored.name}, in lockdown")
            else:
                self.first_start()
                self.make_recovery_key(service)
            self.write_env(answers, desktop, ports)
            self.mark_set_up()
            self.finish(service, restored, ui_host, address, desktop, ports, backup_ports,
                        tuple(which for which, option in ((CLIENT, opts.client_port), (UI, opts.ui_port)) if option))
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
    p.add_argument("--this-computer", action="store_true",
                   help="nervus' ports on this computer's own address, 127.0.0.1: try it on this computer")
    p.add_argument("--desktop", action="store_true",
                   help="in Docker Desktop on a Mac or Windows computer, which has no machine id; nervus is set up on "
                        "--offer's address, or --address', and never on this computer alone (ADR-0036)")
    p.add_argument("--offer", metavar="ADDRESS",
                   help="with --desktop: this computer's address on its home network, as the release page's line finds "
                        "it, which setup takes and names in its plan; empty where it found none, and setup stops")
    p.add_argument("--address", help="the address your clients and machines reach this machine at")
    p.add_argument("--name", action="append", help="a DNS name clients reach nervus by; repeat for more")
    p.add_argument("--restore", metavar="BACKUP", help="a backup in the backups folder to restore, in place of new keys")
    p.add_argument("--client-port", metavar="PORT",
                   help=f"nervus' port for clients and machines, in place of {CLIENT_PORT} (ADR-0035)")
    p.add_argument("--ui-port", metavar="PORT", help=f"nervus' port for the web UI, in place of {UI_PORT} (ADR-0035)")
    p.add_argument("--new-address", metavar="ADDRESS",
                   help="on storage set up: the machine's address has changed, and nervus' ports move to this one")
    p.add_argument("--ports", action="store_true",
                   help="on storage set up: move nervus to other ports, --client-port, --ui-port or both, or asked")
    p.add_argument("--yes", action="store_true", help="do not wait for yes")
    return p


def setup(argv: list[str], place: Place, out=sys.stdout, ask=input) -> int:
    opts = parser().parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise Refused(f"setup runs as root in a container of its own, as its compose file runs it. {SET_UP_HOW}")
        try:
            entry = pwd.getpwnam(ACCOUNT)
        except KeyError:
            raise Refused(f"there is no account {ACCOUNT} in this image") from None
        return Setup(place, out, ask, Account(entry.pw_uid, entry.pw_gid), True,
                     os.environ.get("NERVUS_IMAGE", "")).run(opts)
    except (Refused, ConfigError) as exc:
        print(f"setup: {exc}", file=sys.stderr, flush=True)
        return 1
