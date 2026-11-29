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
import shutil
import sys
from pathlib import Path

import pytest

from nervus import container, ctl
from nervus.config import ConfigError
from nervus.container import Place
from nervus.container_setup import Account, Answers, Refused, Setup, kind_of, parser, take_answers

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


def make_setup(place: Place, answers: list[str] | None = None, image: str = "ghcr.io/someone/nervus"):
    out = io.StringIO()
    asked = iter(answers or ["yes"])
    me = Account(os.getuid(), os.getgid())
    return Setup(place, out, lambda prompt: next(asked), me, as_root=False, image=image, check_mounts=False), out


def run_setup(place: Place, *argv: str, answers: list[str] | None = None) -> tuple[int, str]:
    setup, out = make_setup(place, answers)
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
    code, said = run_setup(place, "--desktop", "--yes")
    assert code == 0
    env = (place.here / ".env").read_text()
    assert "NERVUS_ADDRESS=127.0.0.1\n" in env and "NERVUS_MACHINE_ID=./machine-id\n" in env
    assert (place.here / "machine-id").read_text() == ""
    assert "--published-on 127.0.0.1" in place.drop_in.read_text()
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
                  image="ghcr.io/someone/nervus", check_mounts=False, secret=lambda prompt: private)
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
    assert flags == {"--ui-url": "https://nervus.example:8443", "--published-on": "192.0.2.77"}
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
