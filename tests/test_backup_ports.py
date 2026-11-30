"""tools/backup-ports (ADR-0035, the operator's word on As built item 10): the ports the backup's nervus was on,
read from the drop-ins a backup holds, opened with the recovery key handed to it on a file descriptor, never
asked for and never written; 8000 and 8443 where they name none. Tried on backups locked with age itself."""

import io
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "tools" / "backup-ports"

pytestmark = pytest.mark.skipif(shutil.which("age") is None or shutil.which("age-keygen") is None,
                                reason="needs age and age-keygen")

UNIT_LINE = ("ExecStart=\nExecStart=/opt/nervus/.venv/bin/nervus \\\n    --bind-port 8000 \\\n"
             "    --database /var/lib/nervus/nervus.db \\\n    --ui-port 8443 \\\n")


def _key() -> tuple[str, str]:
    made = subprocess.run(["age-keygen"], capture_output=True, text=True, check=True).stdout
    private = next(line for line in made.splitlines() if line.startswith("AGE-SECRET-KEY-"))
    public = next(line.split(": ", 1)[1] for line in made.splitlines() if line.startswith("# public key: "))
    return private, public


def _backup(tmp_path: Path, public: str, drop_ins: dict[str, str]) -> Path:
    """A backup as nervus makes one: a gzipped tar of its pieces, locked to the recovery key by age."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        pieces = {"manifest.json": b"{}", "pieces/audit_log": b"{}\n" * 1000,
                  **{f"pieces/drop_ins/{name}": text.encode() for name, text in drop_ins.items()}}
        for name, data in pieces.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    path = tmp_path / "nervus-backup-20261129T100000Z.tar.gz.age"
    path.write_bytes(subprocess.run(["age", "-r", public], input=raw.getvalue(), capture_output=True, check=True).stdout)
    return path


def _ports(path: Path, private: str) -> tuple[int, str, str]:
    read, write = os.pipe()
    os.write(write, private.encode() + b"\n")
    os.close(write)
    try:
        done = subprocess.run([sys.executable, "-I", str(TOOL), "--identity-fd", str(read), str(path)],
                              capture_output=True, text=True, pass_fds=(read,), stdin=subprocess.DEVNULL,
                              start_new_session=True, timeout=60)
    finally:
        os.close(read)
    return done.returncode, done.stdout, done.stderr


def test_the_ports_the_backup_s_drop_in_names_after_the_unit_s(tmp_path):
    private, public = _key()
    backup = _backup(tmp_path, public, {"instance.conf": "[Service]\n" + UNIT_LINE + "    --bind-port 9000 \\\n"
                                        "    --ui-port 9443 \\\n    --ui-url https://nervus.example:9443\n"})
    assert _ports(backup, private) == (0, "9000 9443\n", "")


def test_a_backup_from_before_adr_0035_gives_the_ports_its_release_s_command_line_named(tmp_path):
    # It names none of its own after the release's command line, which it copies: those are the ports it was on.
    # On other ports than 8000 and 8443, so that what is read is the drop-in's, not a default (second review).
    private, public = _key()
    unit = UNIT_LINE.replace("--bind-port 8000", "--bind-port 8100").replace("--ui-port 8443", "--ui-port 8543")
    backup = _backup(tmp_path, public, {"instance.conf": "[Service]\n" + unit + "    --ui-url https://n.example:8543\n"})
    assert _ports(backup, private) == (0, "8100 8543\n", "")


def test_a_backup_whose_drop_ins_name_no_port_gives_8000_and_8443(tmp_path):
    private, public = _key()
    assert _ports(_backup(tmp_path, public, {}), private) == (0, "8000 8443\n", "")
    backup = _backup(tmp_path, public, {"instance.conf": "[Service]\nRestart=always\n"})
    assert _ports(backup, private) == (0, "8000 8443\n", "")


def test_the_drop_ins_are_read_in_systemd_s_order_the_last_command_line_counting(tmp_path):
    private, public = _key()
    backup = _backup(tmp_path, public, {
        "b.conf": "[Service]\n" + UNIT_LINE + "    --bind-port 9100\n",
        "a.conf": "[Service]\n" + UNIT_LINE + "    --bind-port 9000\n"})
    assert _ports(backup, private) == (0, "9100 8443\n", "")


def test_another_key_is_refused_saying_so(tmp_path):
    _, public = _key()
    other, _ = _key()
    code, out, err = _ports(_backup(tmp_path, public, {}), other)
    assert code == 1 and out == "" and "not the one this backup was locked to" in err


def test_no_key_on_the_descriptor_is_refused(tmp_path):
    _, public = _key()
    code, out, err = _ports(_backup(tmp_path, public, {}), "")
    assert code == 1 and "no recovery key" in err
