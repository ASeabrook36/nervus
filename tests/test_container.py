"""nervus in its container image (ADR-0034): setup, the start, the health check and the daily backup.

Run on the image's own settings file, deploy/container/nervus.service, with its paths moved into a
temporary folder and its program this venv's nervus: the paths the image uses are the file's, and
these tests read them from it. Setup runs as the person running the tests, as nervus' own account would
run it, without root: what it gives to nervus' account in the image is that person's here.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import sys
from pathlib import Path

import pytest

from nervus import container, ctl
from nervus.config import ConfigError
from nervus.container import Place
from nervus.container_setup import Account, Answers, PortState, Refused, Setup, kind_of, parser, take_answers

REPO = Path(__file__).resolve().parent.parent
IMAGE_UNIT = REPO / "deploy" / "container" / "nervus.service"
NERVUS = Path(sys.executable).with_name("nervus")
RELEASE = "0.5.0-0123456789ab"
NEWER = "0.6.0-ba9876543210"

needs_tools = pytest.mark.skipif(shutil.which("age-keygen") is None or shutil.which("ssh-keygen") is None,
                                 reason="setup needs age-keygen and ssh-keygen")


def make_place(tmp_path: Path, release: str = RELEASE) -> Place:
    """The image's places, in tmp_path: its unit with its paths moved there, the unit's drop-in folder a link
    into the storage as in the image, the compose file's folder, and the backups folder."""
    state, etc, here = tmp_path / "state", tmp_path / "etc", tmp_path / "here"
    for folder in (state, etc, here, state / "backups"):
        folder.mkdir(parents=True, exist_ok=True)
    unit = etc / "nervus.service"
    unit.write_text(IMAGE_UNIT.read_text().replace("/var/lib/nervus", str(state))
                    .replace("/opt/nervus/.venv/bin/nervus", str(NERVUS)))
    (etc / "nervus.service.d").symlink_to(state / "nervus.service.d")
    (here / "compose.yaml").write_text("name: nervus\n")
    (tmp_path / "RELEASE").write_text(f"{release} {release.split('-')[0]} {'0' * 64}\n")
    return Place(state=state, unit=unit, release_file=tmp_path / "RELEASE", tools=REPO / "tools", here=here)


def ports(taken=(), checked: list | None = None):
    """Setup's question of whether a port is free (tools/port-free), these ports taken and every other free;
    each asking noted in `checked`: the address, the port, and whether by Docker Desktop's way."""
    def check(address, port, skip, desktop):
        if checked is not None:
            checked.append((address, port, desktop))
        if port in taken:
            return PortState(True, next(p for p in range(port + 1, 65536) if p not in taken and p not in skip))
        return PortState(False)
    return check


def make_setup(place: Place, answers: list[str] | None = None, image: str = "ghcr.io/someone/nervus",
               taken=(), checked: list | None = None, prompts: list | None = None):
    out = io.StringIO()
    asked = iter(answers or ["yes"])

    def ask(prompt):
        if prompts is not None:
            prompts.append(prompt)
        return next(asked)
    me = Account(os.getuid(), os.getgid())
    return Setup(place, out, ask, me, as_root=False, image=image, check_mounts=False,
                 ports=ports(taken, checked)), out


def run_setup(place: Place, *argv: str, answers: list[str] | None = None, taken=(), checked: list | None = None,
              prompts: list | None = None) -> tuple[int, str]:
    setup, out = make_setup(place, answers, taken=taken, checked=checked, prompts=prompts)
    code = setup.run(parser().parse_args(list(argv)))
    return code, out.getvalue()


@pytest.fixture
def set_up(tmp_path):
    place = make_place(tmp_path)
    code, said = run_setup(place, "--address", "192.0.2.10", "--name", "nervus.example", "--yes")
    assert code == 0, said
    return place, said


# --- setup ------------------------------------------------------------------------------------------

@needs_tools
def test_setup_makes_the_keys_the_drop_in_the_database_the_recovery_key_and_env(set_up):
    place, said = set_up
    state = place.state
    for made in ("secrets/nervus_ed25519", "secrets/nervus_ca_ed25519", "secrets/tls.crt", "secrets/tls.key",
                 "secrets/tls-root.crt", "secrets/recovery.pub", "secrets/tokens.yaml", "hosts.yaml",
                 "switches.yaml", "nervus.db", "log/audit.jsonl", "release", "set-up"):
        assert (state / made).exists(), made
    assert (state / "release").read_text().strip() == RELEASE
    drop_in = place.drop_in.read_text()
    assert drop_in.startswith(container.MARKER)
    assert drop_in.rstrip().endswith("--ui-url https://nervus.example:8443 \\\n    --published-on 192.0.2.10")
    service = ctl.read_unit(place.unit)
    assert service.ui_url == "https://nervus.example:8443"
    assert service.recovery_key == state / "secrets" / "recovery.pub"
    env = (place.here / ".env").read_text()
    assert "NERVUS_IMAGE=ghcr.io/someone/nervus\n" in env and "NERVUS_ADDRESS=192.0.2.10\n" in env
    assert "MACHINE_ID" not in env
    # nervus' first start came before the recovery key's record: its keys were recorded first.
    actions = [json.loads(line).get("action") or json.loads(line).get("tool")
               for line in (state / "log" / "audit.jsonl").read_text().splitlines()]
    assert actions.index("recovery_key") > 0
    assert "signin" in actions


@needs_tools
def test_setup_shows_the_recovery_key_once_and_keeps_only_its_public_half(set_up):
    place, said = set_up
    assert said.count("AGE-SECRET-KEY-") == 1
    for path in place.state.rglob("*"):
        if path.is_file():
            assert b"AGE-SECRET-KEY-" not in path.read_bytes(), path
    assert "AGE-SECRET-KEY-" not in (place.here / ".env").read_text()
    assert "/signin?link=" in said and "root certificate" not in said.split("Its root certificate")[0][-1:]
    assert "sha256//" in said


@needs_tools
def test_setup_is_refused_on_storage_set_up_already(set_up):
    place, _ = set_up
    before = sorted(p.name for p in place.state.iterdir())
    with pytest.raises(Refused, match="set up already"):
        run_setup(place, "--this-computer", "--yes")
    assert sorted(p.name for p in place.state.iterdir()) == before


@needs_tools
def test_what_an_unfinished_setup_left_is_removed_first_and_said_in_the_plan(tmp_path):
    place = make_place(tmp_path)
    (place.state / "secrets").mkdir()
    (place.state / "secrets" / "nervus_ed25519").write_text("half made")
    (place.state / "nervus.db").write_text("not a database")
    code, said = run_setup(place, "--this-computer", "--yes")
    assert code == 0
    assert "removed first" in said and "nervus.db, secrets" in said
    assert (place.state / "set-up").exists()


@needs_tools
def test_this_computer_opens_the_ports_on_loopback_and_desktop_mounts_an_empty_machine_id(tmp_path):
    place = make_place(tmp_path)
    code, said = run_setup(place, "--this-computer", "--yes")
    assert code == 0
    assert "NERVUS_ADDRESS=127.0.0.1\n" in (place.here / ".env").read_text()
    assert "--published-on 127.0.0.1" in place.drop_in.read_text()
    desktop = make_place(tmp_path / "desktop")
    code, said = run_setup(desktop, "--desktop", "--address", HOME_ADDRESS, "--yes")
    assert code == 0
    env = (desktop.here / ".env").read_text()
    assert f"NERVUS_ADDRESS={HOME_ADDRESS}\n" in env and "NERVUS_MACHINE_ID=./machine-id\n" in env
    assert (desktop.here / "machine-id").read_text() == ""
    assert "gives no machine full" in said


@needs_tools
def test_nothing_changes_without_yes(tmp_path):
    place = make_place(tmp_path)
    with pytest.raises(Refused, match="nothing changed"):
        run_setup(place, "--address", "192.0.2.10", answers=["no"])
    assert [p.name for p in place.state.iterdir()] == ["backups"]
    assert not (place.here / ".env").exists()


def test_setup_needs_the_image_named_as_the_line_names_it(tmp_path):
    place = make_place(tmp_path)
    setup, _ = make_setup(place, image="")
    with pytest.raises(Refused, match="NERVUS_IMAGE"):
        setup.run(parser().parse_args(["--this-computer", "--yes"]))


def test_setup_refuses_yes_without_an_address(tmp_path):
    place = make_place(tmp_path)
    with pytest.raises(Refused, match="no one is there to answer"):
        run_setup(place, "--yes")


@pytest.mark.parametrize("given", ["0.0.0.0", "::", "224.0.0.1", "nervus.example"])
def test_an_address_docker_cannot_open_the_ports_on_is_refused(tmp_path, given):
    with pytest.raises(Refused):
        run_setup(make_place(tmp_path), "--address", given, "--yes")


def test_answers_take_one_address_and_names():
    listed = ["192.0.2.10", "198.51.100.7", "box"]
    assert take_answers("1 3", listed, False, "") == Answers("192.0.2.10", ["box"])
    assert take_answers("1 nervus.example 1", listed, False, "") == Answers("192.0.2.10", ["nervus.example"])
    with pytest.raises(Refused, match="more than one address"):
        take_answers("1 2", listed, False, "")
    with pytest.raises(Refused, match="none of them is an IP address"):
        take_answers("3", listed, False, "")
    with pytest.raises(Refused, match="needs one"):
        take_answers("1", listed, False, "its hostname is an address")
    with pytest.raises(Refused, match="one name at most"):
        take_answers("1 a.example b.example", listed, True, "")
    with pytest.raises(Refused, match="not one of the numbers"):
        take_answers("9", listed, False, "")
    with pytest.raises(Refused, match="loopback"):
        take_answers("127.0.0.1", listed, False, "")


def test_kind_of_is_install_sh_s():
    assert kind_of("192.0.2.1") == ("address", "")
    assert kind_of("nervus.example")[0] == "name"
    for bad in ("localhost", "fe80::1", "10.0.0", "-bad.example", "0.0.0.0"):
        assert kind_of(bad)[0] is None, bad


@needs_tools
def test_setup_asks_for_the_address_when_not_told(tmp_path, monkeypatch):
    place = make_place(tmp_path)
    monkeypatch.setattr("nervus.container_setup.own_addresses", lambda: ["192.0.2.10"])
    monkeypatch.setattr("nervus.container_setup.socket.gethostname", lambda: "box")
    code, said = run_setup(place, answers=["192.0.2.10 198.51.100.1", "1 2", "yes"])
    assert code == 0
    assert "  1  192.0.2.10" in said and "  2  box  (its hostname)" in said
    assert "more than one address" in said
    assert "--ui-url https://box:8443" in place.drop_in.read_text()


# --- start --------------------------------------------------------------------------------------------

class Exec(Exception):
    pass


def capture_exec(calls):
    def execve(program, argv, env):
        calls.append((program, argv, env))
        raise Exec()
    return execve


def test_nervus_started_before_setup_refuses_saying_to_run_it(tmp_path):
    place = make_place(tmp_path)
    out = io.StringIO()
    assert container.start(place, out, execve=capture_exec([])) == 1
    assert "docker compose run --rm setup" in out.getvalue()


@needs_tools
def test_start_runs_nervus_with_the_drop_in_s_command_line_and_no_settings_from_the_environment(set_up, monkeypatch):
    place, _ = set_up
    monkeypatch.setenv("NERVUS_UI_URL", "https://elsewhere.example:8443")
    calls = []
    monkeypatch.chdir(place.here)
    with pytest.raises(Exec):
        container.start(place, io.StringIO(), execve=capture_exec(calls))
    program, argv, env = calls[0]
    assert program == str(NERVUS) and argv[0] == str(NERVUS)
    assert argv[-4:] == ["--ui-url", "https://nervus.example:8443", "--published-on", "192.0.2.10"]
    assert not any(k.startswith("NERVUS_") for k in env)
    assert os.getcwd() == str(place.state)


@needs_tools
def test_a_new_release_s_command_line_is_written_into_the_drop_in_keeping_the_flags(set_up, monkeypatch):
    place, _ = set_up
    place.unit.write_text(place.unit.read_text().replace("--ui-port 8443", "--ui-port 8443 \\\n    --ssh-port 2222"))
    monkeypatch.chdir(place.here)
    calls = []
    with pytest.raises(Exec):
        container.start(place, io.StringIO(), execve=capture_exec(calls))
    argv = calls[0][1]
    assert "--ssh-port" in argv and argv[-4:] == ["--ui-url", "https://nervus.example:8443", "--published-on",
                                                  "192.0.2.10"]


@needs_tools
def test_a_new_release_makes_a_backup_first_kept_until_the_next_and_recorded(set_up, monkeypatch):
    place, _ = set_up
    newer = make_place(place.state.parent / "newer", NEWER)
    place = Place(state=place.state, unit=place.unit, release_file=newer.release_file, tools=place.tools,
                  here=place.here)
    monkeypatch.chdir(place.here)
    out, calls = io.StringIO(), []
    with pytest.raises(Exec):
        container.start(place, out, execve=capture_exec(calls))
    kept = [p.name for p in place.backups.iterdir() if f".before-{NEWER}." in p.name]
    assert len(kept) == 1, sorted(p.name for p in place.backups.iterdir())
    assert (place.state / "release").read_text().strip() == NEWER
    records = [json.loads(line) for line in (place.state / "log" / "audit.jsonl").read_text().splitlines()]
    upgrade = [r for r in records if r.get("action") == "upgrade"]
    assert upgrade and upgrade[-1]["from"] == RELEASE and upgrade[-1]["to"] == NEWER
    assert upgrade[-1]["stage"] == "begin"
    assert "a backup first" in out.getvalue()
    # Started again on the same release: no second backup.
    with pytest.raises(Exec):
        container.start(place, io.StringIO(), execve=capture_exec(calls))
    assert len([p for p in place.backups.iterdir() if p.name.startswith("nervus-backup-") and ".before-" not in p.name]) == 1


@needs_tools
def test_without_its_backup_a_new_release_does_not_start_and_says_how_to_go_back(set_up, monkeypatch):
    place, _ = set_up
    (place.state / "secrets" / "recovery.pub").unlink()
    newer = make_place(place.state.parent / "newer", NEWER)
    place = Place(state=place.state, unit=place.unit, release_file=newer.release_file, tools=place.tools,
                  here=place.here)
    out = io.StringIO()
    assert container.start(place, out, execve=capture_exec([])) == 1
    assert "no recovery key" in out.getvalue()
    assert "NERVUS_VERSION=0.5.0 docker compose up -d --wait" in out.getvalue()
    assert (place.state / "release").read_text().strip() == RELEASE


# --- health and the daily backup ------------------------------------------------------------------------

def test_health_is_down_before_setup(tmp_path):
    out = io.StringIO()
    assert container.health(make_place(tmp_path), out) == 1
    assert "not set up" in out.getvalue()


@needs_tools
def test_health_asks_check_up_on_nervus_root_and_ports(set_up):
    place, _ = set_up
    asked = []

    def run(command, **kwargs):
        asked.append(command)
        return type("Done", (), {"returncode": 0, "stdout": "nervus answers", "stderr": ""})()

    out = io.StringIO()
    assert container.health(place, out, run=run) == 0
    assert asked[0][3:6] == ["--wait", "0", str(place.state / "secrets" / "tls-root.crt")]
    assert asked[0][6:] == ["8000", "8443"]


@needs_tools
def test_health_is_down_while_the_off_switch_is_unreadable(set_up):
    place, _ = set_up
    (place.state / "switches.yaml").write_text("lockdown: maybe\n")
    out = io.StringIO()
    assert container.health(place, out, run=lambda *a, **k: None) == 1
    assert "refuses every client" in out.getvalue()


@needs_tools
def test_the_daily_backup_makes_one_when_due_and_not_before(set_up):
    place, _ = set_up
    out = io.StringIO()
    assert container.backup_if_due(place, out) == "made"
    assert container.backup_if_due(place, out) == "not-due"
    newest = ctl.restore.listing(place.backups)[0]
    assert container.backup_if_due(place, out, now=newest.made_at + container.DUE_SECONDS - 60) == "not-due"


def test_the_daily_backup_waits_for_setup(tmp_path):
    assert container.backup_if_due(make_place(tmp_path), io.StringIO()) == "waiting"


@needs_tools
def test_setup_restores_a_backup_from_the_backups_folder_onto_fresh_storage_in_lockdown(set_up, tmp_path):
    # ADR-0034 "Settled already": a backup taken in place of new keys, as install.sh --restore does, with
    # nervus not started meanwhile; and verification 5's restore by setup on a fresh machine.
    place, said = set_up
    private = next(word for word in said.split() if word.startswith("AGE-SECRET-KEY-"))
    ctl.backup(ctl.read_unit(place.unit), io.StringIO())
    made = ctl.restore.listing(place.backups)[0].name
    fresh = make_place(tmp_path / "fresh")
    shutil.copy2(place.backups / made, fresh.backups / made)
    out = io.StringIO()
    asked = iter(["yes"])
    setup = Setup(fresh, out, lambda prompt: next(asked), Account(os.getuid(), os.getgid()), as_root=False,
                  image="ghcr.io/someone/nervus", check_mounts=False, secret=lambda prompt: private, ports=ports())
    assert setup.run(parser().parse_args(["--restore", made, "--address", "192.0.2.10",
                                          "--name", "nervus.example", "--yes"])) == 0, out.getvalue()
    for piece in ("secrets/nervus_ed25519", "secrets/tls.key", "secrets/recovery.pub"):
        assert (fresh.state / piece).read_bytes() == (place.state / piece).read_bytes(), piece
    assert ctl.identity.recorded(fresh.state / "nervus.db")  # the backup's database, with nervus' keys recorded
    assert ctl.load_switches(fresh.state / "switches.yaml").lockdown
    assert (fresh.state / "set-up").exists() and "LOCKDOWN" in out.getvalue()
    assert "AGE-SECRET-KEY-" not in out.getvalue()
    assert "--published-on 192.0.2.10" in fresh.drop_in.read_text()


def test_restore_without_systemctl_says_setup_restores_in_the_image(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("systemctl")
    monkeypatch.setattr(ctl.subprocess, "run", missing)
    with pytest.raises(ctl.ConfigError, match="docker compose run --rm setup --restore"):
        ctl._systemctl("stop", "nervus")


@needs_tools
def test_new_address_moves_the_ports_the_links_and_env_and_adds_it_to_the_certificate(set_up):
    # Question 3's cost: a machine whose address changes runs setup again, which keeps all else.
    place, _ = set_up
    root = (place.state / "secrets" / "tls-root.crt").read_bytes()
    code, said = run_setup(place, "--new-address", "192.0.2.77", "--yes")
    assert code == 0, said
    flags = container.instance_flags(place.drop_in)
    assert flags == {"--bind-port": "8000", "--ui-port": "8443", "--ui-url": "https://nervus.example:8443",
                     "--published-on": "192.0.2.77"}
    env = (place.here / ".env").read_text()
    assert "NERVUS_ADDRESS=192.0.2.77\n" in env and "NERVUS_IMAGE=ghcr.io/someone/nervus\n" in env
    assert (place.state / "secrets" / "tls-root.crt").read_bytes() == root  # every client keeps its root
    from cryptography import x509
    names = x509.load_pem_x509_certificate((place.state / "secrets" / "tls.crt").read_bytes()).extensions \
        .get_extension_for_class(x509.SubjectAlternativeName).value
    assert "192.0.2.77" in [str(ip) for ip in names.get_values_for_type(x509.IPAddress)]


@needs_tools
def test_new_address_follows_links_that_named_the_old_address_and_needs_storage_set_up(tmp_path):
    place = make_place(tmp_path)
    with pytest.raises(Refused, match="not set up"):
        run_setup(place, "--new-address", "192.0.2.77", "--yes")
    code, said = run_setup(place, "--address", "192.0.2.10", "--yes")
    assert code == 0, said
    assert run_setup(place, "--new-address", "192.0.2.77", "--yes")[0] == 0
    assert container.instance_flags(place.drop_in)["--ui-url"] == "https://192.0.2.77:8443"
    with pytest.raises(Refused, match="already"):
        run_setup(place, "--new-address", "192.0.2.77", "--yes")


# --- found by the build's independent review -----------------------------------------------------------------

@needs_tools
def test_a_release_starts_from_a_drop_in_another_release_wrote_with_a_flag_it_does_not_know(set_up, monkeypatch):
    # Going back from a release whose command line has a flag this one's parser does not know, or a release
    # that removed one: the drop-in is read for the installation's two flags alone, never parsed whole.
    place, _ = set_up
    text = place.drop_in.read_text().replace("--ui-port 8443 \\\n", "--ui-port 8443 \\\n    --a-later-flag on \\\n")
    place.drop_in.write_text(text)
    monkeypatch.chdir(place.here)
    calls = []
    with pytest.raises(Exec):
        container.start(place, io.StringIO(), execve=capture_exec(calls))
    assert "--a-later-flag" not in calls[0][1] and "--a-later-flag" not in place.drop_in.read_text()
    assert calls[0][1][-4:] == ["--ui-url", "https://nervus.example:8443", "--published-on", "192.0.2.10"]


def started_on(place: Place, release: str) -> Place:
    """nervus' container started on `release`, on `place`'s storage: the place as that release's image has it."""
    import time as clock
    other = make_place(place.state.parent / f"r-{release}-{clock.time()}", release)
    clock.sleep(1.1)  # a backup a second, as they are named
    on = Place(state=place.state, unit=place.unit, release_file=other.release_file, tools=place.tools,
               here=place.here)
    with pytest.raises(Exec):
        container.start(on, io.StringIO(), execve=capture_exec([]))
    return on


def seen(place: Place, up: bool = True) -> tuple[int, str]:
    """Docker's health check on `place`, check-up answering up or not."""
    def run(command, **kwargs):
        return type("Done", (), {"returncode": 0 if up else 1, "stdout": "nervus answers" if up else "",
                                 "stderr": "" if up else "no answer"})()
    out = io.StringIO()
    return container.health(place, out, run=run), out.getvalue()


def ended(place: Place) -> tuple[str, str]:
    """The backup container's look at an upgrade to end."""
    out = io.StringIO()
    return container.end_upgrade(place, out), out.getvalue()


def kept(place: Place) -> list[str]:
    return sorted(b.kept_before for b in ctl.restore.listing(place.backups) if b.kept_before)


def upgrade_records(place: Place) -> list[dict]:
    lines = (place.state / "log" / "audit.jsonl").read_text().splitlines()
    return [r for r in map(json.loads, lines) if r.get("action") == "upgrade"]


LATER = "0.7.0-cccccccccccc"


@needs_tools
def test_two_failed_releases_in_a_row_keep_the_backup_made_before_the_first(set_up, monkeypatch):
    # Upgraded, the release fails, gone back; a later release fails too: the backup made before the first failed
    # release ran is still there, the one a restore needs if it harmed nervus' records. The installer keeps it so,
    # removing it only once an upgrade is up (ADR-0034 "As built" item 5, at the operator's word).
    place, _ = set_up
    monkeypatch.chdir(place.here)
    on = started_on(place, NEWER)
    assert seen(on, up=False)[0] == 1 and ended(on)[0] == "none"
    assert kept(place) == [NEWER]
    on = started_on(place, RELEASE)  # back
    assert not place.upgrade.exists()
    assert seen(on)[0] == 0 and ended(on)[0] == "none"  # up, on the release before: a going back removes nothing
    assert kept(place) == [RELEASE, NEWER]
    on = started_on(place, LATER)
    assert kept(place) == [RELEASE, NEWER, LATER]
    assert seen(on, up=False)[0] == 1 and ended(on)[0] == "none"
    on = started_on(place, RELEASE)  # back again: the one kept for RELEASE is the first, and stays
    assert seen(on)[0] == 0 and ended(on)[0] == "none"
    assert kept(place) == [RELEASE, NEWER, LATER]


@needs_tools
def test_once_nervus_is_seen_up_on_an_upgrade_only_its_own_kept_backup_stays_and_it_is_recorded_up(set_up, monkeypatch):
    place, _ = set_up
    monkeypatch.chdir(place.here)
    started_on(place, NEWER)
    started_on(place, RELEASE)
    on = started_on(place, LATER)
    code, said = seen(on)
    assert code == 0 and "seen up" in said, said
    assert kept(place) == [RELEASE, NEWER, LATER]  # the health check itself removes nothing
    what, said = ended(on)
    assert what == "ended", said
    assert kept(place) == [LATER]
    assert "removed" in said and f"before-{NEWER}" in said
    up = [r for r in upgrade_records(place) if r["stage"] == "up"]
    assert len(up) == 1 and up[0]["from"] == RELEASE and up[0]["to"] == LATER and "health check" in up[0]["why"]
    assert not place.upgrade.exists() and not place.seen_up.exists()
    # Seen up again, and looked at again: nothing more removed, nothing more recorded.
    assert seen(on)[0] == 0 and ended(on)[0] == "none"
    assert len([r for r in upgrade_records(place) if r["stage"] == "up"]) == 1


@needs_tools
def test_kept_backups_that_cannot_be_removed_are_said_and_the_upgrade_still_ends_once(set_up, monkeypatch):
    # As install.sh --upgrade: a removal that fails is said, the upgrade is recorded up all the same, and the next
    # upgrade seen up removes what is left.
    place, _ = set_up
    monkeypatch.chdir(place.here)
    started_on(place, NEWER)
    started_on(place, RELEASE)
    on = started_on(place, LATER)
    assert seen(on)[0] == 0

    def cannot(*args, **kwargs):
        raise ConfigError("removing kept backups failed: no room")
    monkeypatch.setattr(ctl, "upgrade_backup", cannot)
    what, said = ended(on)
    assert what == "ended" and "a backup kept for another release could not be removed: removing kept" in said
    assert kept(place) == [RELEASE, NEWER, LATER]
    assert len([r for r in upgrade_records(place) if r["stage"] == "up"]) == 1
    assert ended(on)[0] == "none"
    assert len([r for r in upgrade_records(place) if r["stage"] == "up"]) == 1


@needs_tools
def test_a_note_that_cannot_be_read_never_makes_nervus_down(set_up, monkeypatch):
    place, _ = set_up
    monkeypatch.chdir(place.here)
    on = started_on(place, NEWER)
    place.upgrade.write_bytes(b"\xff\xfe not a release\n")
    code, said = seen(on)
    assert code == 0 and "could not be noted" in said
    assert ended(on)[0] == "failed"
    assert kept(place) == [NEWER]


@needs_tools
def test_an_upgrade_is_ended_only_once_seen_up_and_only_by_its_own_release(set_up, monkeypatch):
    place, _ = set_up
    monkeypatch.chdir(place.here)
    started_on(place, NEWER)
    on = started_on(place, LATER)
    assert ended(on)[0] == "none"  # not seen up
    place.seen_up.write_text(f"{NEWER} 2026-11-29T00:00:00Z\n")
    assert ended(on)[0] == "none"  # seen up on another release
    place.seen_up.unlink()
    assert seen(on)[0] == 0
    other = make_place(place.state.parent / "other", NEWER)
    as_other = Place(state=place.state, unit=place.unit, release_file=other.release_file, tools=place.tools,
                     here=place.here)
    assert ended(as_other)[0] == "none"  # a container of another release, as while Docker swaps them
    assert kept(place) == [NEWER, LATER]
    assert ended(on)[0] == "ended" and kept(place) == [LATER]


@needs_tools
def test_a_build_of_the_same_number_is_an_upgrade(set_up, monkeypatch):
    # A release candidate published again, at the same number: once it is seen up, its backup alone stays kept.
    place, _ = set_up
    monkeypatch.chdir(place.here)
    started_on(place, NEWER)
    rebuilt = NEWER.split("-")[0] + "-ffffffffffff"
    on = started_on(place, rebuilt)
    assert place.upgrade.read_text().split() == [rebuilt, NEWER]
    assert seen(on)[0] == 0 and ended(on)[0] == "ended"
    assert kept(place) == [rebuilt]
    assert [r["stage"] for r in upgrade_records(place)][-2:] == ["begin", "up"]


@needs_tools
def test_ending_an_upgrade_waits_while_a_start_holds_the_backups(set_up, monkeypatch):
    import threading
    place, _ = set_up
    monkeypatch.chdir(place.here)
    started_on(place, NEWER)
    on = started_on(place, LATER)
    assert seen(on)[0] == 0
    done = []
    with container.backups_held(place):
        worker = threading.Thread(target=lambda: done.append(ended(on)[0]))
        worker.start()
        worker.join(1.0)
        assert worker.is_alive() and kept(place) == [NEWER, LATER]
    worker.join(30)
    assert done == ["ended"] and kept(place) == [LATER]


@needs_tools
def test_the_backup_container_ends_an_upgrade_at_its_look(set_up, monkeypatch):
    place, _ = set_up
    monkeypatch.chdir(place.here)
    started_on(place, NEWER)
    on = started_on(place, LATER)
    assert seen(on)[0] == 0
    out = io.StringIO()
    assert container.daily_backup(on, out, sleep=lambda seconds: None, looks=1) == 0
    assert f"the upgrade to {LATER} is ended" in out.getvalue()
    assert kept(place) == [LATER]


@needs_tools
def test_the_drop_in_is_never_written_through_a_name_planted_beside_it(set_up, tmp_path):
    place, _ = set_up
    target = tmp_path / "elsewhere"
    target.write_text("untouched\n")
    for guess in (f".instance.conf.{os.getpid()}.new", ".instance.conf.new", ".instance.conf.1.new"):
        (place.drop_in.parent / guess).symlink_to(target)
    container.write_drop_in(place, {"--ui-url": "https://nervus.example:8443", "--published-on": "192.0.2.99"})
    assert target.read_text() == "untouched\n"
    assert "--published-on 192.0.2.99" in place.drop_in.read_text()


def test_setup_gives_nothing_through_a_link(tmp_path):
    place = make_place(tmp_path)
    setup, _ = make_setup(place)
    (place.state / "hosts.yaml").symlink_to(tmp_path / "RELEASE")
    before = (tmp_path / "RELEASE").stat().st_mode
    with pytest.raises(Refused, match="is a link"):
        setup.give(place.state / "hosts.yaml", 0o600)
    assert (tmp_path / "RELEASE").stat().st_mode == before


@needs_tools
def test_without_a_recovery_key_the_refusal_names_a_container_docker_does_not_log(set_up):
    place, _ = set_up
    (place.state / "secrets" / "recovery.pub").unlink()
    newer = make_place(place.state.parent / "newer", NEWER)
    out = io.StringIO()
    container.start(Place(state=place.state, unit=place.unit, release_file=newer.release_file, tools=place.tools,
                          here=place.here), out, execve=capture_exec([]))
    assert "docker compose run --rm ctl recovery-key" in out.getvalue()
    assert "run --rm nervus nervus-ctl" not in out.getvalue()


def test_a_folder_is_seen_mounted_by_the_kernel_s_list_even_from_its_parent_s_own_disk(tmp_path):
    # Found by the first trial (procedure 074): os.path.ismount compares devices, and the backups folder
    # comes from the very disk Docker keeps the volume it sits in on, so it was not seen, and setup refused.
    from nervus.container_setup import mounted
    state, backups = tmp_path / "state", tmp_path / "state" / "backups"
    backups.mkdir(parents=True)
    info = tmp_path / "mountinfo"
    info.write_text(f"30 25 8:1 /var/lib/docker/volumes/nervus-data/_data {state} rw,relatime - ext4 /dev/sda1 rw\n"
                    f"31 30 8:1 /home/friend/nervus/backups {backups} rw,relatime - ext4 /dev/sda1 rw\n")
    assert mounted(state, info) and mounted(backups, info)
    assert not mounted(tmp_path, info)
    spaced = tmp_path / "a folder"
    spaced.mkdir()
    info.write_text(f"32 25 8:1 /x {str(spaced).replace(' ', chr(92) + '040')} rw - ext4 /dev/sda1 rw\n")
    assert mounted(spaced, info)


def test_the_addresses_offered_leave_out_docker_s_own_interfaces():
    # Found by the first trial (procedure 074): from the machine's network setup saw Docker's bridge,
    # 172.17.0.1, and offered it; no client reaches nervus there.
    import json as js
    from nervus.container_setup import own_addresses
    shown = [{"ifname": "eth0", "addr_info": [{"local": "192.0.2.10", "scope": "global"}]},
             {"ifname": "docker0", "addr_info": [{"local": "172.17.0.1", "scope": "global"}]},
             {"ifname": "br-0123456789ab", "addr_info": [{"local": "172.18.0.1", "scope": "global"}]},
             {"ifname": "wg0", "addr_info": [{"local": "10.8.0.2", "scope": "global"}]}]
    ran = lambda *args, **kwargs: type("Done", (), {"returncode": 0, "stdout": js.dumps(shown)})()  # noqa: E731
    assert own_addresses(ran) == ["192.0.2.10", "10.8.0.2"]


# --- found by the second review, of the fixes ------------------------------------------------------------------

@needs_tools
def test_trying_a_failed_release_again_keeps_the_backup_made_before_it_first_ran(set_up, monkeypatch):
    # A -> B, B harms the database, back to A, then B again (a plain `docker compose up` starts it): the backup
    # kept for B is still the one made before B first ran, and once B is seen up it is the one that stays.
    place, _ = set_up
    monkeypatch.chdir(place.here)
    started_on(place, NEWER)
    first = next(b.name for b in ctl.restore.listing(place.backups) if b.kept_before == NEWER)
    started_on(place, RELEASE)
    on = started_on(place, NEWER)
    kept_for_newer = lambda: [b.name for b in ctl.restore.listing(place.backups) if b.kept_before == NEWER]  # noqa: E731
    assert kept_for_newer() == [first]
    assert seen(on)[0] == 0 and ended(on)[0] == "ended"
    assert kept_for_newer() == [first] and kept(place) == [NEWER]


@needs_tools
def test_new_address_keeps_the_drop_in_s_command_line_the_running_release_s(set_up):
    # Setup's image may be another release than the one running: it changes the flags alone, so nervus-ctl and
    # the health check, which parse the drop-in whole, still read the running release's command line.
    place, _ = set_up
    running = place.drop_in.read_text().replace("--ui-port 8443 \\\n", "--ui-port 8443 \\\n    --a-flag-only-it-knows on \\\n")
    place.drop_in.write_text(running)
    code, said = run_setup(place, "--new-address", "192.0.2.77", "--yes")
    assert code == 0, said
    text = place.drop_in.read_text()
    assert "--a-flag-only-it-knows on" in text and text.rstrip().endswith("--published-on 192.0.2.77")
    assert text.count("--published-on") == 1 and text.count("--ui-url") == 1


def test_a_file_is_written_whole_or_not_at_all(tmp_path, monkeypatch):
    target = tmp_path / "f"
    target.write_text("before\n")

    def refused(*args):
        raise OSError("refused on purpose")
    monkeypatch.setattr(container.os, "replace", refused)
    with pytest.raises(OSError):
        container.write_file(target, "after\n", 0o644)
    assert target.read_text() == "before\n" and sorted(p.name for p in tmp_path.iterdir()) == ["f"]


@pytest.mark.parametrize("argv", [["write-drop-in"], ["write-drop-in", "a", "b"], ["first-start", "a", "b"],
                                  ["health", "x"], ["start", "x"]])
def test_a_command_given_the_wrong_arguments_is_refused_and_runs_nothing(argv, monkeypatch):
    monkeypatch.setattr(container, "daily_backup", lambda *a, **k: pytest.fail("the daily backup ran"))
    with pytest.raises(SystemExit) as stopped:
        container.main(argv)
    assert stopped.value.code == 2


def test_docker_s_and_podman_s_own_interfaces_are_left_out_however_the_address_is_written():
    import json as js
    from nervus.container_setup import own_addresses
    shown = [{"ifname": "eth0", "addr_info": [{"local": "2001:db8:0:0::10", "scope": "global"}]},
             {"ifname": "docker_gwbridge", "addr_info": [{"local": "172.19.0.1", "scope": "global"}]},
             {"ifname": "podman0", "addr_info": [{"local": "10.88.0.1", "scope": "global"}]},
             {"ifname": "cni-podman0", "addr_info": [{"local": "10.89.0.1", "scope": "global"}]}]
    ran = lambda *args, **kwargs: type("Done", (), {"returncode": 0, "stdout": js.dumps(shown)})()  # noqa: E731
    assert own_addresses(ran) == ["2001:db8::10"]


# --- nervus' two ports, chosen where one is taken (ADR-0035) ---------------------------------------------

def env_of(place: Place) -> dict[str, str]:
    return dict(line.split("=", 1) for line in (place.here / ".env").read_text().splitlines()
                if "=" in line and not line.startswith("#"))


def effective(place: Place):
    """nervus' settings as it starts with them: the unit and the drop-in, as nervus-ctl reads them."""
    from nervus.__main__ import parse_args
    return parse_args(ctl.exec_start(place.unit)[1:])


@needs_tools
def test_free_ports_ask_nothing_and_nervus_is_on_8000_and_8443(tmp_path):
    # Verification 7: nothing changes for free ports.
    place, checked = make_place(tmp_path), []
    code, said = run_setup(place, "--address", "192.0.2.10", "--name", "nervus.example", "--yes", checked=checked)
    assert code == 0, said
    assert checked == [("192.0.2.10", 8000, False), ("192.0.2.10", 8443, False)]
    assert "taken" not in said and "8000 for clients and machines and 8443 for the web UI" in said
    args = effective(place)
    assert (args.bind_port, args.ui_port, args.ui_url) == (8000, 8443, "https://nervus.example:8443")
    env = env_of(place)
    assert (env["NERVUS_CLIENT_PORT"], env["NERVUS_UI_PORT"]) == ("8000", "8443")


@needs_tools
def test_a_taken_port_is_said_and_the_first_free_one_after_it_offered_enter_taking_it(tmp_path):
    # Question 2 a: asked before anything is made, and only where taken.
    place, prompts = make_place(tmp_path), []
    code, said = run_setup(place, "--address", "192.0.2.10", "--name", "nervus.example",
                           answers=["", "yes"], taken={8000}, prompts=prompts)
    assert code == 0, said
    assert said.index("Port 8000, nervus' port for clients and machines, is taken on 192.0.2.10") \
        < said.index("It will set nervus")
    assert prompts[0] == "Port for clients and machines (Enter alone takes 8001): "
    args = effective(place)
    assert (args.bind_port, args.ui_port) == (8001, 8443)
    assert env_of(place)["NERVUS_CLIENT_PORT"] == "8001"
    assert "8001 for clients and machines and 8443 for the web UI" in said


@needs_tools
def test_a_taken_web_ui_port_moves_the_sign_in_links_with_it(tmp_path):
    place = make_place(tmp_path)
    code, said = run_setup(place, "--address", "192.0.2.10", "--name", "nervus.example",
                           answers=["9443", "yes"], taken={8443})
    assert code == 0, said
    args = effective(place)
    assert (args.bind_port, args.ui_port, args.ui_url) == (8000, 9443, "https://nervus.example:9443")
    assert "https://nervus.example:9443/signin?link=" in said
    assert env_of(place)["NERVUS_UI_PORT"] == "9443"


@needs_tools
def test_a_port_typed_is_checked_as_the_one_offered_was(tmp_path):
    place = make_place(tmp_path)
    code, said = run_setup(place, "--address", "192.0.2.10", answers=["80", "8443", "8001", "9000", "yes"],
                           taken={8000, 8001})
    assert code == 0, said
    assert "80 is not a port from 1024 to 65535" in said
    assert "8443 is nervus' port for the web UI: the two differ" in said
    assert "8001 is taken too" in said
    assert effective(place).bind_port == 9000


@needs_tools
def test_ports_given_on_the_command_line_are_used_without_a_question(tmp_path):
    # Verification 3.
    place, checked = make_place(tmp_path), []
    code, said = run_setup(place, "--this-computer", "--client-port", "9000", "--ui-port", "9443", "--yes",
                           checked=checked)
    assert code == 0, said
    assert checked == [("127.0.0.1", 9000, False), ("127.0.0.1", 9443, False)]
    args = effective(place)
    assert (args.bind_port, args.ui_port, args.ui_url) == (9000, 9443, "https://127.0.0.1:9443")


@pytest.mark.parametrize("given, port", [(["--client-port", "9000"], "9000"), (["--ui-port", "9443"], "9443")])
def test_a_taken_port_given_stops_setup_before_anything_is_made_naming_it(tmp_path, given, port):
    place = make_place(tmp_path)
    with pytest.raises(Refused, match=f"{port}: port {port} is taken on 192.0.2.10.*nothing changed"):
        run_setup(place, "--address", "192.0.2.10", *given, "--yes", taken={9000, 9443})
    assert [p.name for p in place.state.iterdir()] == ["backups"] and not (place.here / ".env").exists()


def test_with_yes_a_taken_port_and_none_given_stops_saying_how_to_give_one(tmp_path):
    place = make_place(tmp_path)
    with pytest.raises(Refused, match="port 8000, nervus' port for clients and machines, is taken.*--client-port.*"
                                      "8001.*no one is there to answer"):
        run_setup(place, "--address", "192.0.2.10", "--yes", taken={8000})
    assert [p.name for p in place.state.iterdir()] == ["backups"]


@pytest.mark.parametrize("given, says", [
    (["--client-port", "80"], "--client-port 80 is not a port from 1024 to 65535"),
    (["--ui-port", "70000"], "--ui-port 70000 is not a port from 1024 to 65535"),
    (["--client-port", "9000", "--ui-port", "9000"], "both 9000: nervus' two ports differ"),
    (["--client-port", "8443"], "--client-port 8443 is the web UI's port, 8443: the two differ, so give --ui-port too"),
    (["--ui-port", "8000"], "--ui-port 8000 is the port for clients and machines, 8000: the two differ, so give "
                            "--client-port too"),
])
def test_the_two_ports_differ_and_are_from_1024_to_65535(tmp_path, given, says):
    with pytest.raises(Refused, match=re.escape(says)):
        run_setup(make_place(tmp_path), "--address", "192.0.2.10", *given, "--yes")


def test_a_port_that_cannot_be_checked_is_said_and_setup_goes_on(tmp_path):
    place = make_place(tmp_path)
    setup, out = make_setup(place)
    setup.port_state = lambda address, port, skip, desktop: PortState(None, why="host.docker.internal is not a name known here")
    chosen = setup.choose_ports(parser().parse_args(["--yes"]), "127.0.0.1", True)
    assert (chosen.client, chosen.ui) == (8000, 8443)
    assert "could not check that port 8000 is free (host.docker.internal is not a name known here)" in out.getvalue()
    assert "docker compose run --rm setup --ports" in out.getvalue()


@needs_tools
def test_a_restore_checks_the_ports_and_asks_the_same_way(tmp_path):
    fresh, made, private = backed_up(tmp_path)
    keys = []
    with pytest.raises(Refused, match="port 8443, nervus' port for the web UI, is taken"):
        restore_onto(fresh, made, private, "--yes", taken={8443}, keys=keys)
    assert sorted(p.name for p in fresh.state.iterdir()) == ["backups"] and len(keys) == 1


@needs_tools
def test_an_upgrade_keeps_the_ports_chosen(tmp_path, monkeypatch):
    # Verification 6, in the image: the drop-in's command line is the new release's, the ports kept.
    place = make_place(tmp_path)
    assert run_setup(place, "--address", "192.0.2.10", "--client-port", "9000", "--ui-port", "9443", "--yes")[0] == 0
    newer = make_place(tmp_path / "newer", NEWER)
    place = Place(state=place.state, unit=place.unit, release_file=newer.release_file, tools=place.tools,
                  here=place.here)
    place.unit.write_text(place.unit.read_text().replace("--ui-port 8443", "--ui-port 8443 \\\n    --ssh-port 2222"))
    monkeypatch.chdir(place.here)
    calls = []
    with pytest.raises(Exec):
        container.start(place, io.StringIO(), execve=capture_exec(calls))
    argv = calls[0][1]
    assert "--ssh-port" in argv
    assert argv[-8:] == ["--bind-port", "9000", "--ui-port", "9443", "--ui-url", "https://192.0.2.10:9443",
                         "--published-on", "192.0.2.10"]


@needs_tools
def test_an_installation_from_before_with_no_port_recorded_keeps_8000_and_8443(set_up, monkeypatch):
    place, _ = set_up
    # As setup wrote it before ADR-0035: the image's command line, then where sign-in links point and the address.
    place.drop_in.write_text(container.drop_in_text(place.unit, {"--ui-url": "https://nervus.example:8443",
                                                                 "--published-on": "192.0.2.10"}))
    assert place.drop_in.read_text().count("--bind-port") == 1
    monkeypatch.chdir(place.here)
    calls = []
    with pytest.raises(Exec):
        container.start(place, io.StringIO(), execve=capture_exec(calls))
    args = effective(place)
    assert (args.bind_port, args.ui_port) == (8000, 8443)


@needs_tools
def test_health_asks_nervus_on_the_ports_chosen(tmp_path):
    place = make_place(tmp_path)
    assert run_setup(place, "--this-computer", "--client-port", "9000", "--ui-port", "9443", "--yes")[0] == 0
    asked = []

    def run(command, **kwargs):
        asked.append(command)
        return type("Done", (), {"returncode": 0, "stdout": "nervus answers", "stderr": ""})()
    assert container.health(place, io.StringIO(), run=run) == 0
    assert asked[0][6:] == ["9000", "9443"]


@needs_tools
def test_ports_moves_nervus_to_new_ports_keeping_its_certificate_and_says_what_clients_change(set_up):
    # Question 3 a, verification 4.
    place, _ = set_up
    cert = (place.state / "secrets" / "tls.crt").read_bytes()
    checked = []
    code, said = run_setup(place, "--ports", "--client-port", "9000", "--ui-port", "9443", "--yes", checked=checked)
    assert code == 0, said
    assert checked == [("192.0.2.10", 9000, False), ("192.0.2.10", 9443, False)]
    assert container.instance_flags(place.drop_in) == {
        "--bind-port": "9000", "--ui-port": "9443", "--ui-url": "https://nervus.example:9443",
        "--published-on": "192.0.2.10"}
    env = env_of(place)
    assert (env["NERVUS_CLIENT_PORT"], env["NERVUS_UI_PORT"], env["NERVUS_ADDRESS"]) == ("9000", "9443", "192.0.2.10")
    assert (place.state / "secrets" / "tls.crt").read_bytes() == cert
    # The running release's command line kept whole, its own ports included, and the installation's after it.
    text = place.drop_in.read_text()
    assert text.count("    --bind-port 8000 \\\n") == 1 and text.count("    --ui-port 8443 \\\n") == 1
    assert text.count("--bind-port") == 2 and text.count("--ui-port") == 2
    assert "Each client must change the port in nervus' address" in said
    assert "https://nervus.example:9000/mcp" in said and "docker compose up -d --wait" in said


@needs_tools
def test_ports_asks_with_enter_keeping_each_and_checks_the_new_one_is_free(set_up):
    place, _ = set_up
    prompts = []
    code, said = run_setup(place, "--ports", answers=["9000", "9001", "", "yes"], taken={9000}, prompts=prompts)
    assert code == 0, said
    assert prompts[:3] == ["Port for clients and machines (Enter alone keeps 8000): "] * 2 + [
        "Port for the web UI (Enter alone keeps 8443): "]
    assert "9000 is taken on 192.0.2.10" in said
    assert (effective(place).bind_port, effective(place).ui_port) == (9001, 8443)
    with pytest.raises(Refused, match="--client-port 9000: port 9000 is taken on 192.0.2.10"):
        run_setup(place, "--ports", "--client-port", "9000", "--yes", taken={9000})
    code, said = run_setup(place, "--ports", answers=["", "9443", "yes"])
    assert code == 0, said
    args = effective(place)
    assert (args.bind_port, args.ui_port, args.ui_url) == (9001, 9443, "https://nervus.example:9443")
    assert "Clients need nothing" in said


@needs_tools
def test_ports_is_refused_where_nothing_would_move(set_up, tmp_path):
    place, _ = set_up
    with pytest.raises(Refused, match="no one is there to answer"):
        run_setup(place, "--ports", "--yes")
    with pytest.raises(Refused, match="on ports 8000 and 8443 already; nothing changed"):
        run_setup(place, "--ports", "--client-port", "8000", "--yes")
    with pytest.raises(Refused, match="takes only --client-port, --ui-port and --yes"):
        run_setup(place, "--ports", "--address", "192.0.2.11", "--yes")
    with pytest.raises(Refused, match="not set up"):
        run_setup(make_place(tmp_path / "fresh"), "--ports", "--client-port", "9000", "--yes")


@needs_tools
def test_new_address_keeps_the_ports_chosen(tmp_path):
    place = make_place(tmp_path)
    assert run_setup(place, "--address", "192.0.2.10", "--client-port", "9000", "--ui-port", "9443", "--yes")[0] == 0
    assert run_setup(place, "--new-address", "192.0.2.77", "--yes")[0] == 0
    args = effective(place)
    assert (args.bind_port, args.ui_port, args.ui_url) == (9000, 9443, "https://192.0.2.77:9443")


# --- found by the review of ADR-0035's build ---------------------------------------------------------------

@pytest.mark.parametrize("says, code, state", [
    ("free", 0, PortState(False)),
    ("taken 8001", 1, PortState(True, 8001)),
    ("taken", 1, PortState(True, None)),
    ("unknown host.docker.internal is not a name known here", 3,
     PortState(None, why="host.docker.internal is not a name known here")),
    ("Traceback (most recent call last)", 1, PortState(None, why="Traceback (most recent call last)")),
])
def test_setup_asks_tools_port_free_and_reads_its_answer(tmp_path, says, code, state):
    from nervus.container_setup import port_state
    tools, asked = tmp_path / "tools", tmp_path / "asked"
    tools.mkdir()
    (tools / "port-free").write_text(f"import sys\nopen({str(asked)!r}, 'w').write(' '.join(sys.argv[1:]))\n"
                                     f"print({says!r})\nsys.exit({code})\n")
    assert port_state(tools, "192.0.2.10", 8000, (8443,), False) == state
    assert asked.read_text() == "--skip 8443 192.0.2.10 8000"
    port_state(tools, "127.0.0.1", 8000, (8443,), True)
    assert asked.read_text() == "--connect host.docker.internal --skip 8443 127.0.0.1 8000"


@needs_tools
def test_ports_keeps_the_sign_in_links_name_moving_only_the_port_they_named(set_up):
    # A link naming another port than the web UI's is kept as it is, its name and all: passkeys are made for it.
    place, _ = set_up
    container.write_drop_in(place, {**container.instance_flags(place.drop_in), "--ui-url": "https://nervus.example"},
                            keep_command_line=True)
    assert run_setup(place, "--ports", "--ui-port", "9443", "--yes")[0] == 0
    assert effective(place).ui_url == "https://nervus.example"
    container.write_drop_in(place, {**container.instance_flags(place.drop_in),
                                    "--ui-url": "https://nervus.example:9443"}, keep_command_line=True)
    assert run_setup(place, "--ports", "--ui-port", "9444", "--yes")[0] == 0
    assert effective(place).ui_url == "https://nervus.example:9444"


@needs_tools
@pytest.mark.parametrize("argv", [["--ports", "--client-port", "9000"], ["--new-address", "192.0.2.77"]])
def test_a_move_says_to_run_up_and_not_restart(set_up, argv):
    # A restart keeps the ports Docker opened before, where nervus no longer listens, and its health check,
    # asked inside the container, would still call it up.
    place, _ = set_up
    code, said = run_setup(place, *argv, "--yes")
    assert code == 0, said
    assert "not docker compose restart" in " ".join(said.split())


@needs_tools
def test_a_drop_in_from_before_keeps_the_release_s_own_last_line_when_its_flags_change(set_up):
    # Written before ADR-0035: the image's command line, ending with its own --ui-port 8443, then the two flags.
    place, _ = set_up
    before = container.drop_in_text(place.unit, {"--ui-url": "https://nervus.example:8443",
                                                 "--published-on": "192.0.2.10"})
    text = container.with_flags(before, {"--bind-port": "9000", "--ui-port": "9443",
                                         "--ui-url": "https://nervus.example:9443", "--published-on": "192.0.2.10"})
    assert text.count("    --ui-port 8443 \\\n") == 1, text
    assert text.endswith("    --bind-port 9000 \\\n    --ui-port 9443 \\\n    --ui-url https://nervus.example:9443 \\\n"
                         "    --published-on 192.0.2.10\n")
    assert text.replace("    --bind-port 9000 \\\n    --ui-port 9443 \\\n", "").replace(":9443", ":8443") == before


# --- the operator's word on As built items 10 and 11 (2026-11-29) --------------------------------------------

@needs_tools
def test_new_address_checks_the_ports_there_and_asks_where_one_is_taken(set_up):
    place, _ = set_up
    checked, prompts = [], []
    code, said = run_setup(place, "--new-address", "192.0.2.77", answers=["", "yes"], taken={8000},
                           checked=checked, prompts=prompts)
    assert code == 0, said
    assert checked[0] == ("192.0.2.77", 8000, False) and ("192.0.2.77", 8443, False) in checked
    assert prompts[0] == "Port for clients and machines (Enter alone takes 8001): "
    assert said.index("Port 8000, nervus' port for clients and machines, is taken on 192.0.2.77") \
        < said.index("It will move nervus from 192.0.2.10 to 192.0.2.77")
    args = effective(place)
    assert (args.bind_port, args.ui_port, args.published_on) == (8001, 8443, "192.0.2.77")
    env = env_of(place)
    assert (env["NERVUS_ADDRESS"], env["NERVUS_CLIENT_PORT"], env["NERVUS_UI_PORT"]) == ("192.0.2.77", "8001", "8443")
    assert "Each client must change the port in nervus' address" in said


@needs_tools
def test_new_address_with_a_port_taken_there_and_yes_stops_before_changing_anything(set_up):
    place, _ = set_up
    cert, drop_in, env = ((place.state / "secrets" / "tls.crt").read_bytes(), place.drop_in.read_text(),
                          (place.here / ".env").read_text())
    with pytest.raises(Refused, match="port 8443, nervus' port for the web UI, is taken on 192.0.2.77.*--ui-port.*"
                                      "no one is there to answer"):
        run_setup(place, "--new-address", "192.0.2.77", "--yes", taken={8443})
    with pytest.raises(Refused, match="--client-port 9000: port 9000 is taken on 192.0.2.77"):
        run_setup(place, "--new-address", "192.0.2.77", "--client-port", "9000", "--yes", taken={9000})
    assert (place.state / "secrets" / "tls.crt").read_bytes() == cert
    assert place.drop_in.read_text() == drop_in and (place.here / ".env").read_text() == env


@needs_tools
def test_new_address_takes_the_ports_given_with_it(set_up):
    place, _ = set_up
    code, said = run_setup(place, "--new-address", "192.0.2.77", "--client-port", "9000", "--ui-port", "9443", "--yes")
    assert code == 0, said
    args = effective(place)
    assert (args.bind_port, args.ui_port, args.ui_url, args.published_on) == (
        9000, 9443, "https://nervus.example:9443", "192.0.2.77")


def backed_up(tmp_path, *setup_args: str, before_0035: bool = False):
    """A nervus set up with those arguments and backed up, and fresh storage beside it with that backup in its
    backups folder: the fresh place, the backup's name, and the recovery key that opens it. `before_0035`: its
    drop-in as setup wrote it before ADR-0035, naming no port of its own."""
    place = make_place(tmp_path / "first")
    code, said = run_setup(place, "--address", "192.0.2.10", "--name", "nervus.example", *setup_args, "--yes")
    assert code == 0, said
    if before_0035:
        # Its release's own command line on other ports than 8000 and 8443, so that what is read is the drop-in's,
        # not a default (found by the second review).
        place.drop_in.write_text(container.drop_in_text(place.unit, {"--ui-url": "https://nervus.example:8543",
                                                                     "--published-on": "192.0.2.10"})
                                 .replace("--bind-port 8000 \\\n", "--bind-port 8100 \\\n")
                                 .replace("--ui-port 8443 \\\n", "--ui-port 8543 \\\n"))
    ctl.backup(ctl.read_unit(place.unit), io.StringIO())
    made = ctl.restore.listing(place.backups)[0].name
    fresh = make_place(tmp_path / "fresh")
    shutil.copy2(place.backups / made, fresh.backups / made)
    return fresh, made, next(word for word in said.split() if word.startswith("AGE-SECRET-KEY-"))


def restore_onto(fresh: Place, made: str, private: str, *argv: str, answers=None, taken=(), checked=None,
                 keys: list | None = None) -> tuple[int, str]:
    """Setup --restore of that backup onto the fresh storage; each time the recovery key is asked for noted in
    `keys`."""
    setup, out = make_setup(fresh, answers, taken=taken, checked=checked)

    def secret(prompt):
        if keys is not None:
            keys.append(prompt)
        return private
    setup.secret = secret
    code = setup.run(parser().parse_args(["--restore", made, "--address", "192.0.2.10", "--name", "nervus.example",
                                          *argv]))
    return code, out.getvalue()


@needs_tools
def test_a_restore_starts_from_the_ports_the_backup_s_nervus_was_on(tmp_path):
    # The operator's word on As built item 10 ("The backup's ports"): its clients use those.
    fresh, made, private = backed_up(tmp_path, "--client-port", "9000", "--ui-port", "9443")
    checked, keys = [], []
    code, said = restore_onto(fresh, made, private, "--yes", checked=checked, keys=keys)
    assert code == 0, said
    assert checked == [("192.0.2.10", 9000, False), ("192.0.2.10", 9443, False)]
    assert len(keys) == 1  # asked once, before the plan, and used for the restore too
    args = effective(fresh)
    assert (args.bind_port, args.ui_port, args.ui_url) == (9000, 9443, "https://nervus.example:9443")
    env = env_of(fresh)
    assert (env["NERVUS_CLIENT_PORT"], env["NERVUS_UI_PORT"]) == ("9000", "9443")
    assert "setup --ports" not in said and "LOCKDOWN" in said


@needs_tools
def test_a_restore_asks_where_a_port_of_the_backup_s_is_taken_and_says_its_clients_use_that_one(tmp_path):
    fresh, made, private = backed_up(tmp_path, "--client-port", "9000")
    code, said = restore_onto(fresh, made, private, answers=["", "yes"], taken={9000})
    assert code == 0, said
    assert "Port 9000, nervus' port for clients and machines, is taken on 192.0.2.10" in said
    assert effective(fresh).bind_port == 9001
    words = " ".join(said.split())
    assert "in place of the backup's 9000" in words and "docker compose run --rm setup --ports" in words


@needs_tools
def test_ports_given_at_a_restore_win_over_the_backup_s(tmp_path):
    fresh, made, private = backed_up(tmp_path, "--client-port", "9000", "--ui-port", "9443")
    code, said = restore_onto(fresh, made, private, "--client-port", "9100", "--ui-port", "9543", "--yes")
    assert code == 0, said
    assert (effective(fresh).bind_port, effective(fresh).ui_port) == (9100, 9543)


@needs_tools
def test_a_backup_from_before_adr_0035_gives_the_ports_its_release_s_command_line_named(tmp_path):
    # It names none of its own after the release's command line, which it copies: those are the ports it was on.
    fresh, made, private = backed_up(tmp_path, before_0035=True)
    checked = []
    code, said = restore_onto(fresh, made, private, "--yes", checked=checked)
    assert code == 0, said
    assert checked == [("192.0.2.10", 8100, False), ("192.0.2.10", 8543, False)]


def test_drop_ins_that_name_no_port_give_8000_and_8443():
    from nervus.container_setup import Ports, drop_in_ports
    assert drop_in_ports([]) == Ports(8000, 8443)
    assert drop_in_ports(["[Service]\nRestart=always\n"]) == Ports(8000, 8443)
    assert drop_in_ports(["[Service]\nExecStart=\nExecStart=/x/nervus --bind-port 8100 --ui-port 8543\n"]) == Ports(8100, 8543)


@needs_tools
def test_a_restore_with_the_wrong_key_stops_before_anything_is_made(tmp_path):
    fresh, made, _ = backed_up(tmp_path)
    other = __import__("subprocess").run(["age-keygen"], capture_output=True, text=True).stdout
    wrong = next(line for line in other.splitlines() if line.startswith("AGE-SECRET-KEY-"))
    with pytest.raises(Refused, match="not the one this backup was locked to.*nothing changed"):
        restore_onto(fresh, made, wrong, "--yes")
    assert sorted(p.name for p in fresh.state.iterdir()) == ["backups"]


@needs_tools
def test_a_restore_s_last_words_say_a_port_given_was_given_not_taken(tmp_path):
    fresh, made, private = backed_up(tmp_path, "--client-port", "9000", "--ui-port", "9443")
    code, said = restore_onto(fresh, made, private, "--client-port", "9100", "--yes")
    assert code == 0, said
    words = " ".join(said.split())
    assert "Its port for clients and machines is 9100, as given, in place of the backup's 9000" in words
    assert "was taken here" not in words


# --- nervus in Docker Desktop, reachable on the home network (ADR-0036) ----------------------------------------

HOME_ADDRESS = "192.0.2.50"  # as the release page's line finds it, the computer's address on its home network
OTHER_ADDRESS = "198.51.100.7"  # another address of the computer's: a second network's, or its new one
# Why "this computer alone" goes in Docker Desktop (ADR-0036 "Decided again").
NOT_ALONE = ("in Docker Desktop nervus cannot be on this computer alone: no machine could reach nervus there to be "
             "added, and this computer is not one nervus reaches, so nervus would have nothing to do")
# Starts nervus again, whether it was not started or still runs unreachable (found by the third review).
AGAIN_LINE = "docker compose up -d --force-recreate --wait"


def words(said: str) -> str:
    return " ".join(said.split())


def cert_ips(place: Place) -> list[str]:
    from cryptography import x509
    names = x509.load_pem_x509_certificate((place.state / "secrets" / "tls.crt").read_bytes()).extensions \
        .get_extension_for_class(x509.SubjectAlternativeName).value
    return [str(ip) for ip in names.get_values_for_type(x509.IPAddress)]


@needs_tools
def test_in_docker_desktop_setup_asks_no_address_and_its_plan_names_the_one_the_line_found(tmp_path):
    # Question 2, decided again: c, no question. The plan names the address the line found and who reaches nervus
    # there, and says what to do if it is the wrong one, before yes.
    place, prompts = make_place(tmp_path), []
    code, said = run_setup(place, "--desktop", "--offer", HOME_ADDRESS, answers=["yes"], prompts=prompts)
    assert code == 0, said
    told, lines = words(said), [line.strip() for line in said.splitlines()]
    assert prompts == ["Type yes to go ahead: "]
    assert "Where will your clients" not in told and "this computer alone" not in told
    assert (f"opened by Docker on {HOME_ADDRESS} alone; sign-in links at https://{HOME_ADDRESS}:8443 That is this "
            "computer's address on its home network, as the line that ran setup found it. Clients on this computer "
            "and on others on your network reach nervus there, and so do the machines you add. If it is not the "
            "address of this computer's that your machines can reach, as on a computer on two networks or on a VPN, "
            "type no, and run setup with the right one, then start nervus:") in told
    assert "docker compose run --rm setup --desktop --address <this computer's address>" in lines
    assert lines.count("docker compose up -d --wait") >= 1
    # Before yes: that nervus stays there, what moves it, a wrong address among it (found by the review: typed
    # yes on the wrong one, nothing said the move was the cure), and the computer nervus is better on.
    assert ("nervus stays on that address: away from home it cannot be reached; back home with the same address "
            "nothing needs moving, and if clients cannot reach it, docker compose up -d --force-recreate --wait "
            "starts it again; only if the home network gives this computer a new address, or if this turns out to "
            "be the wrong one of its addresses, does setup --new-address move it. So nervus is better on a computer "
            "that stays on one network than on a laptop carried between them") in told
    assert told.index("That is this computer's address") < told.index("Then the line's next command starts nervus")
    # No command setup gives in its prose is broken across two lines (found by the review: nothing held it).
    for command in (AGAIN_LINE, "setup --new-address"):
        assert told.count(command) == said.count(command) >= 2, command
    args = effective(place)
    assert (args.published_on, args.ui_url) == (HOME_ADDRESS, f"https://{HOME_ADDRESS}:8443")
    env = env_of(place)
    assert (env["NERVUS_ADDRESS"], env["NERVUS_MACHINE_ID"]) == (HOME_ADDRESS, "./machine-id")
    assert HOME_ADDRESS in cert_ips(place)
    # Its last words. A Mac's own question about Docker and the network, on the way to the first machine: what it
    # asks, what to answer, what fails meanwhile and why a new line is needed, and where the Mac keeps the answer
    # (procedure 077 section 23).
    after = said[said.index("nervus is set up."):]
    assert after.isascii()  # read in a Windows PowerShell 5.1 console too, whose code page may not be UTF-8
    assert ("On a Mac, the first time nervus reaches a machine, macOS may ask: Allow \"Docker\" to find devices on "
            "local networks? Allow it. Until you do, the Mac refuses Docker, nervus cannot reach the machine, and "
            "adding it fails, nervus saying that nothing answers SSH there, or that the machine has no SSH. Then add "
            "the machine again; a line run on the machine works once, so make a new one. The Mac keeps your answer "
            "in System Settings, Privacy & Security, Local Network.") in told
    assert "a client's command there fails" not in told
    assert told.index("add each machine nervus will reach") < told.index("On a Mac, the first time nervus reaches")
    # What to do when the computer's address changes, saying only what is known (found by the reviews): away from
    # home, unreachable; back home with the same address, nothing to move, and one command, right whether nervus
    # was not started meanwhile or still runs unreachable, if clients cannot reach it; Docker's words at `docker
    # compose up` are a Mac's, Windows' unseen; after a restart nervus is simply not started; and a move only when
    # the home network gives the computer a new address (question 4: never to a cafe's network).
    assert (f"nervus is on {HOME_ADDRESS}, and stays there. Away from home, clients and machines cannot reach it. "
            "Back home with the same address, nothing needs moving; if clients cannot reach nervus, start it again, "
            "as written in any shell, in the folder its compose file is in:") in told
    assert f"  {AGAIN_LINE}" in said.splitlines()
    assert ("Started while this computer lacks that address, nervus does not start: at docker compose up, Docker "
            "Desktop says why, on a Mac in these words, \"ports are not available: ... can't assign requested "
            "address\" (Windows' are not yet seen); started by Docker Desktop or this computer restarting, it is "
            "simply not started, and clients cannot reach it until it is started again.") in told
    assert "works again" not in told and "café" not in said
    assert ("Move it only when the home network gives this computer a new address, or if it was set up on the "
            "wrong one of this computer's addresses, and then start it there:") in told
    assert "does not start nervus" not in told and "refuses, saying" not in told
    assert "docker compose run --rm setup --new-address <this computer's new address>" in lines
    # The cost of a move, and the computer nervus is better on, said plainly (the operator's condition).
    assert ("Each client that reaches nervus by its address must then be given the new one, as the move says. Have "
            "your router keep this computer's address, and nervus need never be moved (docs/install.md, The "
            "container image). nervus is better on a computer that stays on one network than on a laptop carried "
            "between them: away from home it cannot be reached.") in told
    assert "gives no machine full access" in told and "tier 3" in told
    assert "&&" not in said


@pytest.mark.parametrize("given, says", [
    (["--this-computer"], f"--this-computer will not do with --desktop: {NOT_ALONE}. Give --address with this "
                          "computer's address on its home network"),
    (["--address", "127.0.0.1"], f"--address 127.0.0.1 will not do: {NOT_ALONE}. Give this computer's address on its "
                                 "home network"),
    (["--address", "127.0.0.2"], f"--address 127.0.0.2 will not do: {NOT_ALONE}"),
    (["--address", "::1"], f"--address ::1 will not do: {NOT_ALONE}"),
])
def test_in_docker_desktop_this_computer_alone_is_refused_saying_why_and_what_to_give(tmp_path, given, says):
    # Decided again: "this computer alone" goes in Docker Desktop, where a machine being added reaches nervus where
    # clients do and the computer itself is no machine for nervus (verification 2). Every loopback address, then.
    place = make_place(tmp_path)
    for more in ([], ["--yes"], ["--offer", HOME_ADDRESS]):
        with pytest.raises(Refused) as refused:
            run_setup(place, "--desktop", *given, *more)
        assert says in str(refused.value)
    assert [p.name for p in place.state.iterdir()] == ["backups"] and not (place.here / ".env").exists()


@needs_tools
def test_in_docker_desktop_another_address_and_names_are_given_with_their_options(tmp_path):
    # Where the line found the wrong address, as on a computer on two networks, the plan's own command gives the
    # right one; it asks nothing, and its plan does not call it the one the line found.
    place, prompts = make_place(tmp_path), []
    code, said = run_setup(place, "--desktop", "--offer", HOME_ADDRESS, "--address", OTHER_ADDRESS, "--name",
                           "nervus.example", answers=["yes"], prompts=prompts)
    assert code == 0, said
    told = words(said)
    assert prompts == ["Type yes to go ahead: "]
    args = effective(place)
    assert (args.published_on, args.ui_url) == (OTHER_ADDRESS, "https://nervus.example:8443")
    assert ("Docker Desktop opens them there only if it is one of this computer's own addresses. Clients on this "
            "computer and on others on your network reach nervus there, and so do the machines you add. nervus "
            "stays on that address:") in told
    assert "as the line that ran setup found it" not in told and "type no" not in told


@pytest.mark.parametrize("offer, why", [
    # Where it looks, said so that it holds on a Mac and on Windows, a VPN's connection with no network adapter
    # included, and whichever line ran setup (found by the second review).
    (["--offer", ""], "the line that ran setup found none where it looks: an IPv4 address on a connected network "
                      "adapter that this computer's default route uses"),
    ([], "setup cannot see this computer's addresses from inside Docker Desktop, and was given none"),
    (["--offer", "169.254.10.20"], "the line that ran setup found 169.254.10.20, which will not do: it is link-local"),
    (["--offer", "127.0.0.1"], "the line that ran setup found 127.0.0.1, which will not do: it is loopback"),
])
@pytest.mark.parametrize("yes", [[], ["--yes"]])
def test_in_docker_desktop_with_no_address_found_setup_stops_saying_why_and_what_to_do(tmp_path, offer, why, yes):
    # Decided again (verification 7): with no address there is nowhere a machine could reach nervus, so setup makes
    # nothing, and says to connect the computer and run the line again, or to give the address, each command alone
    # on its line.
    place, prompts = make_place(tmp_path), []
    with pytest.raises(Refused) as refused:
        run_setup(place, "--desktop", *offer, *yes, prompts=prompts)
    said = str(refused.value)
    told, lines = words(said), [line.strip() for line in said.splitlines()]
    assert told.startswith(why), told
    assert ("Nothing was made. In Docker Desktop nervus is set up on this computer's address on its home network, "
            "where its clients and the machines you add reach it, so this computer must be on that network when "
            "nervus is set up: connect it, then run the line again. If it is connected, give its address yourself (a "
            "Mac's Wi-Fi settings show it, under Details; on Windows, ipconfig does), in this folder, then start "
            "nervus: docker compose run") in told
    assert lines[-2:] == ["docker compose run --rm setup --desktop --address <this computer's address>",
                          "docker compose up -d --wait"]
    assert said.isascii() and "&&" not in said and prompts == []
    assert [p.name for p in place.state.iterdir()] == ["backups"] and not (place.here / ".env").exists()


def test_in_docker_desktop_yes_with_no_address_given_stops_naming_the_one_found(tmp_path):
    # With --yes no one reads the plan: as on Linux, setup takes no address it was not given.
    place = make_place(tmp_path)
    with pytest.raises(Refused, match=re.escape(f"give --address {HOME_ADDRESS}, this computer's address on its home "
                                                "network as the line found it: without it setup takes that address "
                                                "and shows it in its plan, and with --yes no one is there to read "
                                                "it")):
        run_setup(place, "--desktop", "--offer", HOME_ADDRESS, "--yes")
    assert [p.name for p in place.state.iterdir()] == ["backups"] and not (place.here / ".env").exists()


@needs_tools
def test_in_docker_desktop_an_address_given_asks_nothing(tmp_path):
    place = make_place(tmp_path)
    code, said = run_setup(place, "--desktop", "--offer", HOME_ADDRESS, "--address", HOME_ADDRESS, "--yes")
    assert code == 0, said
    assert effective(place).published_on == HOME_ADDRESS and env_of(place)["NERVUS_MACHINE_ID"] == "./machine-id"
    # The address the line found, given: it is the person's own now, so the plan does not say to type no, which
    # with --yes no one could (found by the review).
    told = words(said)
    assert "as the line that ran setup found it" not in told and "type no" not in told
    assert "Docker Desktop opens them there only if it is one of this computer's own addresses" in told


def test_a_name_alone_says_what_holds_where(tmp_path):
    # In Docker Desktop setup asks for neither (found by the review: it said it would).
    with pytest.raises(Refused) as refused:
        run_setup(make_place(tmp_path / "desktop"), "--desktop", "--offer", HOME_ADDRESS, "--name", "nervus.example")
    assert str(refused.value) == "--name needs --address: give both"
    with pytest.raises(Refused, match="--name needs --address: give both, or neither and setup asks for them"):
        run_setup(make_place(tmp_path / "linux"), "--name", "nervus.example")


def test_offer_is_docker_desktop_s_alone(tmp_path):
    with pytest.raises(Refused, match="--offer is Docker Desktop's.*Give it with --desktop"):
        run_setup(make_place(tmp_path), "--offer", HOME_ADDRESS, "--address", HOME_ADDRESS, "--yes")


@needs_tools
def test_in_docker_desktop_the_ports_are_checked_at_the_address_found(tmp_path):
    # "Settled already": checked there, and asked for where one is taken (ADR-0035), seen at the third trial.
    place, checked, prompts = make_place(tmp_path), [], []
    code, said = run_setup(place, "--desktop", "--offer", HOME_ADDRESS, answers=["", "yes"], taken={8000},
                           checked=checked, prompts=prompts)
    assert code == 0, said
    assert checked[0] == (HOME_ADDRESS, 8000, True) and all(desktop for _, _, desktop in checked)
    assert f"Port 8000, nervus' port for clients and machines, is taken on {HOME_ADDRESS}" in said
    assert effective(place).bind_port == 8001 and len(prompts) == 2 and prompts[0].startswith("Port for clients")


def test_in_docker_desktop_a_port_is_asked_of_the_address_itself_and_of_the_computer_s_own_for_this_computer(tmp_path):
    # From Docker Desktop's own virtual machine: the computer's own loopback answers at host.docker.internal, and
    # its address on the home network at that address.
    from nervus.container_setup import port_state
    tools, asked = tmp_path / "tools", tmp_path / "asked"
    tools.mkdir()
    (tools / "port-free").write_text(f"import sys\nopen({str(asked)!r}, 'w').write(' '.join(sys.argv[1:]))\n"
                                     "print('free')\n")
    assert port_state(tools, HOME_ADDRESS, 8000, (8443,), True) == PortState(False)
    assert asked.read_text() == f"--connect {HOME_ADDRESS} --skip 8443 {HOME_ADDRESS} 8000"
    port_state(tools, "127.0.0.1", 8000, (8443,), True)
    assert asked.read_text() == "--connect host.docker.internal --skip 8443 127.0.0.1 8000"


@needs_tools
def test_in_docker_desktop_a_restore_asks_no_address_either(tmp_path):
    fresh, made, private = backed_up(tmp_path)
    prompts = []
    setup, out = make_setup(fresh, ["yes"], prompts=prompts)
    setup.secret = lambda prompt: private
    assert setup.run(parser().parse_args(["--restore", made, "--desktop", "--offer", HOME_ADDRESS])) == 0, out.getvalue()
    said = out.getvalue()
    told = words(said)
    assert prompts == ["Type yes to go ahead: "] and "Which address will your clients" not in told
    # A restore asked for the name the backup's nervus had, which sign-in links and passkeys use: with nothing
    # asked, its plan says where the name is given, and its command carries it (found by the review).
    assert ("That is this computer's address on its home network, as the line that ran setup found it. Clients on "
            "this computer and on others on your network reach nervus there, and so do the machines you add. Sign-in "
            "links will use that address. If it is not the address of this computer's that your machines can reach, "
            "as on a computer on two networks or on a VPN, or if the backup's nervus had a name, which sign-in links "
            "and passkeys use, type no, and run setup with the address and the name, then start nervus. Leave --name "
            "and the name out if the backup's nervus had none:") in told
    command = (f"docker compose run --rm setup --restore {made} --desktop --address <this computer's address> --name "
               "<the backup's nervus' name>")
    assert command in [line.strip() for line in said.splitlines()]
    assert effective(fresh).published_on == HOME_ADDRESS and env_of(fresh)["NERVUS_MACHINE_ID"] == "./machine-id"
    assert effective(fresh).ui_url == f"https://{HOME_ADDRESS}:8443"
    assert "LOCKDOWN" in told and "can't assign requested address" in told
    assert "If clients reach nervus at an address the backup's nervus did not have, add it" in told
    # A restored nervus has its machines already: a Mac's question meets it at a client's command.
    assert ("Until you do, the Mac refuses Docker, nervus cannot reach any machine, and a client's command there fails "
            "with a connection error. The Mac keeps your answer in System Settings, Privacy & Security, Local "
            "Network.") in told
    assert "adding it fails" not in told
    # With --yes and no address given, a restore stops as setup does, before the recovery key is asked for; and
    # with none found, its command is a restore's too.
    again = make_place(tmp_path / "again")
    shutil.copy2(fresh.backups / made, again.backups / made)
    for offer, says in ((HOME_ADDRESS, "no one is there to read it"),
                        ("", "then start nervus. Leave --name and the name out if the backup's nervus had none:\n  "
                             + command)):
        setup, _ = make_setup(again)
        setup.secret = lambda prompt: pytest.fail("the recovery key was asked for")
        with pytest.raises(Refused, match=re.escape(says)):
            setup.run(parser().parse_args(["--restore", made, "--desktop", "--offer", offer, "--yes"]))
    # The command the plan gives, with a name: sign-in links use it.
    setup, out = make_setup(again)
    setup.secret = lambda prompt: private
    assert setup.run(parser().parse_args(["--restore", made, "--desktop", "--offer", HOME_ADDRESS, "--address",
                                          HOME_ADDRESS, "--name", "nervus.example", "--yes"])) == 0, out.getvalue()
    assert effective(again).ui_url == "https://nervus.example:8443" and "type no" not in words(out.getvalue())


@needs_tools
def test_in_docker_desktop_new_address_moves_nervus_to_the_computer_s_new_address_and_never_to_this_computer_alone(tmp_path):
    # Decided again: setup --new-address moves it to the computer's new address, and "this computer alone" is no
    # place to move it to (verification 3).
    place, checked = make_place(tmp_path), []
    assert run_setup(place, "--desktop", "--address", HOME_ADDRESS, "--yes")[0] == 0
    code, said = run_setup(place, "--new-address", OTHER_ADDRESS, "--yes", checked=checked)
    assert code == 0, said
    told = words(said)
    assert f"It will move nervus from {HOME_ADDRESS} to {OTHER_ADDRESS}" in told
    assert ("clients on this computer and on others on your network reach nervus there, and so do the machines you "
            "add; Docker Desktop opens the ports there only if it is one of this computer's own addresses") in told
    assert "Clients that reach nervus by its address change it in their URL" in told
    assert "Machines added keep nothing that names nervus' address, but must reach it at the new one" in told
    args = effective(place)
    assert (args.published_on, args.ui_url) == (OTHER_ADDRESS, f"https://{OTHER_ADDRESS}:8443")
    env = env_of(place)
    assert (env["NERVUS_ADDRESS"], env["NERVUS_MACHINE_ID"]) == (OTHER_ADDRESS, "./machine-id")
    assert OTHER_ADDRESS in cert_ips(place)
    # nervus' own ports too, at the new address, where nervus, opened on its old one, does not answer (found by
    # the review; ADR-0036 "As built" item 7 amends ADR-0035's item 11 for Docker Desktop).
    assert checked == [(OTHER_ADDRESS, 8000, True), (OTHER_ADDRESS, 8443, True)] and "&&" not in said
    checked.clear()
    for alone in ("127.0.0.1", "127.0.0.2", "::1"):
        with pytest.raises(Refused, match=re.escape(f"--new-address {alone} will not do: {NOT_ALONE}. Give this "
                                                    "computer's address on its home network")):
            run_setup(place, "--new-address", alone, "--yes", checked=checked)
    assert effective(place).published_on == OTHER_ADDRESS and env_of(place)["NERVUS_ADDRESS"] == OTHER_ADDRESS
    assert checked == []
    # Another port given with it is checked at the new address, the Docker Desktop way.
    code, said = run_setup(place, "--new-address", HOME_ADDRESS, "--client-port", "9000", "--yes", checked=checked)
    assert code == 0, said
    assert checked == [(HOME_ADDRESS, 9000, True), (HOME_ADDRESS, 8443, True)]


@needs_tools
def test_on_linux_this_computer_says_nothing_of_docker_desktop(tmp_path):
    # Verification 6: nothing changes on Linux; --this-computer stays 127.0.0.1, where the machine itself is added.
    place = make_place(tmp_path)
    code, said = run_setup(place, "--this-computer", "--yes")
    assert code == 0, said
    told = words(said)
    # None of Docker Desktop's words: a Mac's question, the laptop, the home network (found by the review: what
    # this looked for, no code said any more).
    for unsaid in ("On a Mac", "macOS", "Docker Desktop", "laptop", "home network", "type no"):
        assert unsaid not in told, unsaid
    assert "add each machine nervus will reach" in told and "MACHINE_ID" not in (place.here / ".env").read_text()


# --- found by the review of ADR-0036's build ----------------------------------------------------------------

@needs_tools
def test_in_docker_desktop_new_address_asks_where_a_port_nervus_is_on_is_taken_there(tmp_path):
    place = make_place(tmp_path)
    assert run_setup(place, "--desktop", "--address", HOME_ADDRESS, "--yes")[0] == 0
    code, said = run_setup(place, "--new-address", OTHER_ADDRESS, answers=["", "yes"], taken={8000})
    assert code == 0, said
    assert f"Port 8000, nervus' port for clients and machines, is taken on {OTHER_ADDRESS}" in said
    assert (effective(place).bind_port, effective(place).published_on) == (8001, OTHER_ADDRESS)
    with pytest.raises(Refused, match=f"port 8443, nervus' port for the web UI, is taken on {HOME_ADDRESS}"):
        run_setup(place, "--new-address", HOME_ADDRESS, "--yes", taken={8443})


@needs_tools
def test_the_way_back_is_given_for_powershell_too(set_up, monkeypatch):
    # nervus' own words for going back are read in Windows PowerShell too, where NAME=value before a command is not
    # how a setting is given.
    place, _ = set_up
    (place.state / "secrets" / "recovery.pub").unlink()
    newer = make_place(place.state.parent / "newer", NEWER)
    place = Place(state=place.state, unit=place.unit, release_file=newer.release_file, tools=place.tools,
                  here=place.here)
    out = io.StringIO()
    assert container.start(place, out, execve=capture_exec([])) == 1
    # Each shell's on a line of its own, never joined: pasted whole, a line joining them with ";" went back and
    # then started the failing release again in zsh, and failed in bash (found by the second review). Linux's line
    # is the one it was. PowerShell's removes its setting however the command ends (tests/test_install_doc.py).
    lines = [line.strip() for line in out.getvalue().splitlines()]
    assert "NERVUS_VERSION=0.5.0 docker compose up -d --wait" in lines
    assert ("try { $env:NERVUS_VERSION='0.5.0'; docker compose up -d --wait } finally { Remove-Item "
            "Env:NERVUS_VERSION }") in lines
    assert not [line for line in lines if "NERVUS_VERSION=0.5.0" in line and "$env:" in line]



def test_nervus_s_words_for_setup_give_linux_s_command_alone_and_docker_desktop_s_way(tmp_path, monkeypatch):
    # In Docker Desktop, `docker compose run --rm setup` takes Linux's way inside Docker Desktop's virtual machine:
    # it lists that machine's addresses, writes no machine-id file, and nervus does not start (found by the second
    # review). Each of nervus' and nervus-ctl's words that gives the command gives Docker Desktop's way too, and
    # Linux's command alone on its line, so that pasted alone it is right.
    place = make_place(tmp_path)
    started, health = io.StringIO(), io.StringIO()
    assert container.start(place, started, execve=capture_exec([])) == 1
    assert container.health(place, health) == 1

    def missing(*args, **kwargs):
        raise FileNotFoundError("systemctl")
    monkeypatch.setattr(ctl.subprocess, "run", missing)
    with pytest.raises(ctl.ConfigError) as refused:
        ctl._systemctl("stop", "nervus")
    for said, command, desktop in (
            (started.getvalue(), "docker compose run --rm setup", "paste the release page's Docker Desktop line again"),
            (health.getvalue(), "docker compose run --rm setup", "paste the release page's Docker Desktop line again"),
            (str(refused.value), "docker compose run --rm setup --restore <backup>",
             "the guide's Docker Desktop restore line")):
        assert command in [line.strip() for line in said.splitlines()], said
        assert desktop in " ".join(said.split()), said
    assert started.getvalue().startswith("nervus: nervus is not set up here yet")  # GitHub's build looks for it


def test_setup_s_refusals_that_say_to_run_it_give_linux_s_command_alone_and_docker_desktop_s_way(tmp_path, monkeypatch,
                                                                                                 capsys):
    # As nervus' own words do: setup's refusals when its storage, its backups folder or the compose file's folder is
    # not mounted, and when it is not run as root, gave `docker compose run --rm setup` inline, which in Docker
    # Desktop takes Linux's way (found by the third review).
    from nervus import container_setup
    refusals = []
    place = make_place(tmp_path)
    setup, _ = make_setup(place)
    setup.check_mounts = True
    for mounted_now in ((), ("state",)):
        monkeypatch.setattr(container_setup, "mounted",
                            lambda path, mounted_now=mounted_now: path == place.state and "state" in mounted_now)
        with pytest.raises(Refused) as refused:
            setup.preflight()
        refusals.append(str(refused.value))
    (place.here / "compose.yaml").unlink()
    setup.check_mounts = False
    with pytest.raises(Refused) as refused:
        setup.preflight()
    refusals.append(str(refused.value))
    monkeypatch.setattr(container_setup.os, "geteuid", lambda: 1000)
    assert container_setup.setup(["--yes"], place) == 1
    refusals.append(capsys.readouterr().err)
    assert len(refusals) == 4
    for said in refusals:
        assert "docker compose run --rm setup" in [line.strip() for line in said.splitlines()], said
        assert "paste the release page's Docker Desktop line again" in " ".join(said.split()), said


@needs_tools
def test_nervus_s_refusal_with_no_recovery_key_gives_each_command_alone_on_its_line(set_up):
    # Copied whole, "docker compose run --rm ctl recovery-key; or go back, ..." ran the command and then failed on
    # "or"; and "in the folder its compose file is in" read as going back's alone (found by the third review).
    place, _ = set_up
    (place.state / "secrets" / "recovery.pub").unlink()
    newer = make_place(place.state.parent / "newer", NEWER)
    place = Place(state=place.state, unit=place.unit, release_file=newer.release_file, tools=place.tools,
                  here=place.here)
    out = io.StringIO()
    assert container.start(place, out, execve=capture_exec([])) == 1
    lines = [line.strip() for line in out.getvalue().splitlines()]
    assert "docker compose run --rm ctl recovery-key" in lines
    assert "NERVUS_VERSION=0.5.0 docker compose up -d --wait" in lines
    assert "in the folder its compose file is in" in lines[0]
    assert not [line for line in lines if "docker compose" in line and line.split("docker compose")[0].strip()
                and not line.startswith(("try {", "NERVUS_VERSION="))], lines
