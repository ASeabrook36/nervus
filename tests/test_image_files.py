"""The container image's files hold to ADR-0034, read without Docker: compose.yaml's ports, storage,
limits and setup; the Dockerfile's base, libraries and account; and .dockerignore leaving nothing
committed out of the image."""

from __future__ import annotations

import fnmatch
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
COMPOSE = yaml.safe_load((REPO / "compose.yaml").read_text())
SERVICES = COMPOSE["services"]
DOCKERFILE = (REPO / "Dockerfile").read_text()
VERSION = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]["version"]


# --- compose.yaml ----------------------------------------------------------------------------------------

def test_the_project_and_its_storage_have_fixed_names_and_no_compose_command_removes_the_storage():
    # "Settled already": every release, unpacked anywhere, finds the same storage. Made outside compose,
    # `docker compose down -v` leaves it (the first of Docker's three hazards).
    assert COMPOSE["name"] == "nervus"
    assert COMPOSE["volumes"] == {"nervus-data": {"name": "nervus-data", "external": True}}


def test_the_image_is_named_by_release_and_its_default_is_this_release():
    image = SERVICES["nervus"]["image"]
    assert image.startswith("${NERVUS_IMAGE:?") and image.endswith(f":${{NERVUS_VERSION:-{VERSION}}}")
    assert all(service["image"] == image for service in SERVICES.values())


def test_nervus_ports_are_opened_on_the_setup_address_alone():
    # Question 3: never every address of the machine. ADR-0035: the ports setup chose, which nervus listens on
    # inside its container too, or else 8000 and 8443.
    ports = SERVICES["nervus"]["ports"]
    assert [(p["target"], p["published"]) for p in ports] == [
        ("${NERVUS_CLIENT_PORT:-8000}", "${NERVUS_CLIENT_PORT:-8000}"), ("${NERVUS_UI_PORT:-8443}", "${NERVUS_UI_PORT:-8443}")]
    assert all(p["host_ip"] == "${NERVUS_ADDRESS:-127.0.0.1}" for p in ports)
    for name, service in SERVICES.items():
        if name != "nervus":
            assert "ports" not in service and "expose" not in service, name


def test_no_service_has_docker_s_socket_or_the_host_s_namespaces_beyond_setup_s_network():
    for name, service in SERVICES.items():
        for volume in service.get("volumes", []):
            assert "docker.sock" not in volume and not volume.startswith("/var/run") and not volume.startswith("/run"), name
        assert not service.get("privileged"), name
        assert "pid" not in service and "ipc" not in service and "devices" not in service, name
    assert SERVICES["nervus"].get("network_mode") is None
    assert SERVICES["backup"]["network_mode"] == "none"
    assert SERVICES["setup"]["network_mode"] == "host"  # to read the machine's own addresses, as the installer does


def test_every_service_runs_with_the_image_read_only_no_capability_and_no_new_privileges():
    assert sorted(SERVICES) == ["backup", "ctl", "nervus", "setup"]
    for name, service in SERVICES.items():
        assert service["read_only"] is True, name
        assert service["cap_drop"] == ["ALL"], name
        assert service["security_opt"] == ["no-new-privileges:true"], name
        assert service["tmpfs"] == ["/tmp"], name


def test_nervus_and_its_backup_run_as_its_account_and_setup_as_root_with_only_what_it_needs():
    for name in ("nervus", "backup"):
        assert "user" not in SERVICES[name] and "cap_add" not in SERVICES[name], name
    assert re.search(r"^USER nervus$", DOCKERFILE, re.M)
    setup = SERVICES["setup"]
    assert setup["user"] == "root"
    assert sorted(setup["cap_add"]) == ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"]


def test_setup_is_run_on_purpose_and_docker_logs_nothing_it_prints():
    # Question 2: the recovery key shown at setup's terminal only.
    setup = SERVICES["setup"]
    assert setup["profiles"] == ["setup"]
    assert setup["logging"] == {"driver": "none"}
    assert setup["entrypoint"] == ["nervus-container", "setup"]
    assert setup["environment"] == {"NERVUS_IMAGE": "${NERVUS_IMAGE}"}
    assert setup["volumes"] == ["nervus-data:/var/lib/nervus", "./backups:/var/lib/nervus/backups", ".:/here"]


def test_backups_are_in_a_folder_of_the_machine_s_and_the_machine_id_is_read_only():
    # Question 4, and ADR-0024 question 6 kept.
    assert SERVICES["nervus"]["volumes"] == [
        "nervus-data:/var/lib/nervus", "./backups:/var/lib/nervus/backups",
        "${NERVUS_MACHINE_ID:-/etc/machine-id}:/etc/machine-id:ro"]
    assert SERVICES["backup"]["volumes"] == ["nervus-data:/var/lib/nervus", "./backups:/var/lib/nervus/backups"]


def test_each_container_runs_its_part_and_only_nervus_is_health_checked():
    assert SERVICES["nervus"]["command"] == ["nervus-container", "start"]
    assert SERVICES["backup"]["command"] == ["nervus-container", "daily-backup"]
    assert "healthcheck" not in SERVICES["nervus"]
    for name in ("backup", "setup", "ctl"):
        assert SERVICES[name]["healthcheck"] == {"disable": True}, name
    for name in ("nervus", "backup"):
        assert SERVICES[name]["restart"] == "unless-stopped" and SERVICES[name]["init"] is True


# --- the Dockerfile ------------------------------------------------------------------------------------------

def test_the_base_is_a_debian_python_image_named_by_its_digest():
    froms = re.findall(r"^FROM (\S+)", DOCKERFILE, re.M)
    assert len(froms) == 1
    assert re.fullmatch(r"python:3\.1[1-9]\.\d+-slim-trixie@sha256:[0-9a-f]{64}", froms[0])


def test_the_image_installs_the_release_s_lock_by_hash_and_nervus_with_nothing_more_fetched():
    assert "pip install --no-cache-dir --quiet --require-hashes \\\n      -r /opt/nervus/tree/requirements.lock" in DOCKERFILE
    assert "--no-deps --no-index --no-build-isolation \\\n      /opt/nervus/tree" in DOCKERFILE
    assert "tools/lock-libraries --check /opt/nervus/tree" in DOCKERFILE
    assert "tools/release-name --full /opt/nervus/tree > /opt/nervus/RELEASE" in DOCKERFILE
    assert "pip check" in DOCKERFILE


def test_the_image_carries_its_settings_where_nervus_ctl_reads_them():
    assert "deploy/container/nervus.service /etc/systemd/system/nervus.service" in DOCKERFILE
    assert "ln -s /var/lib/nervus/nervus.service.d /etc/systemd/system/nervus.service.d" in DOCKERFILE
    assert re.search(r'^HEALTHCHECK .*\n\s+CMD \["nervus-container", "health"\]$', DOCKERFILE, re.M)
    assert DOCKERFILE.rstrip().endswith('CMD ["nervus-container", "start"]')


def test_the_image_s_settings_file_is_the_installer_s_unit_s_command_line_with_one_storage_folder():
    from nervus import ctl

    image_unit = REPO / "deploy" / "container" / "nervus.service"
    unit = image_unit.read_text()
    words, workdir, user = ctl._effective(image_unit)
    installed = ctl.exec_start(REPO / "deploy" / "nervus.service")
    flags = lambda argv: {w for w in argv if w.startswith("--")}  # noqa: E731
    assert flags(installed) <= flags(words)
    assert words[0] == "/opt/nervus/.venv/bin/nervus" and (workdir, user) == ("/var/lib/nervus", "nervus")
    for path in [w for w in words[1:] if w.startswith("/")]:
        assert path.startswith("/var/lib/nervus/"), path
    assert "Environment" not in unit  # nervus-ctl refuses settings from the environment
    assert "User=nervus" in unit and "WorkingDirectory=/var/lib/nervus" in unit


def test_dockerignore_leaves_out_nothing_committed_but_what_release_name_leaves_out():
    patterns = [line for line in (REPO / ".dockerignore").read_text().splitlines()
                if line and not line.startswith("#")]
    assert {"secrets", ".git", ".venv"} <= set(patterns)
    # An export's tests run on a tree that is no git checkout: there nothing is committed to compare.
    listed = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True)
    tracked = listed.stdout.splitlines() if listed.returncode == 0 else []
    if not tracked:
        pytest.skip("not a git checkout")
    # The deployment record's inventory, which no release holds and tools/release-name leaves out of its code.
    for path in (p for p in tracked if p != "hosts.yaml"):
        parts = path.split("/")
        for pattern in patterns:
            if pattern.startswith("**/"):
                assert not any(fnmatch.fnmatch(part, pattern[3:]) for part in parts), (path, pattern)
            else:
                assert not fnmatch.fnmatch(parts[0], pattern), (path, pattern)


# --- GitHub's build file ------------------------------------------------------------------------------------

WORKFLOW = yaml.safe_load((REPO / ".github" / "workflows" / "image.yml").read_text())


def test_github_builds_the_image_when_a_release_or_pre_release_is_published_and_at_no_other_time():
    on = WORKFLOW.get("on", WORKFLOW.get(True))  # YAML 1.1 reads a bare `on` as true
    assert on == {"release": {"types": ["published"]}}


def test_the_build_s_token_may_read_the_repository_and_write_packages_and_nothing_else():
    assert WORKFLOW["permissions"] == {"contents": "read", "packages": "write"}
    text = (REPO / ".github" / "workflows" / "image.yml").read_text()
    assert set(re.findall(r"secrets\.([A-Z_]+)", text)) == {"GITHUB_TOKEN"}


def test_every_borrowed_step_is_named_by_its_commit():
    steps = WORKFLOW["jobs"]["image"]["steps"]
    used = [step["uses"] for step in steps if "uses" in step]
    assert len(used) == 5
    for name in used:
        assert re.fullmatch(r"(actions|docker)/[a-z-]+@[0-9a-f]{40}", name), name


def test_the_build_is_for_both_chips_from_the_checked_out_tree_named_by_the_tag_s_number():
    steps = WORKFLOW["jobs"]["image"]["steps"]
    build = next(step["with"] for step in steps if step.get("uses", "").startswith("docker/build-push-action@"))
    assert build["platforms"] == "linux/amd64,linux/arm64" and build["context"] == "."
    assert build["tags"] == "${{ steps.release.outputs.image }}:${{ steps.release.outputs.number }}"
    check = next(step for step in steps if step.get("id") == "release")
    assert '[ "$TAG" != "v$number" ]' in check["run"] and "exit 1" in check["run"]
    # The tag reaches the script as a variable, never pasted into it, so no tag name runs as a command.
    assert "${{" not in check["run"]
    started = steps[-1]
    assert "linux/amd64 linux/arm64" in started["run"] and "nervus is not set up here yet" in started["run"]
    assert "${{" not in started["run"]


def test_nervus_ctl_while_nervus_does_not_start_runs_as_its_account_with_nothing_logged():
    # The recovery key and sign-in links are printed by nervus-ctl; Docker's log keeps neither (question 2).
    ctl = SERVICES["ctl"]
    assert ctl["profiles"] == ["ctl"] and ctl["entrypoint"] == ["nervus-ctl"]
    assert ctl["logging"] == {"driver": "none"} and "user" not in ctl and "cap_add" not in ctl
    assert ctl["volumes"] == ["nervus-data:/var/lib/nervus", "./backups:/var/lib/nervus/backups"]


def test_compose_asks_for_the_engine_that_keeps_other_machines_off_a_containers_own_address():
    assert "Docker Engine 28 or later" in (REPO / "compose.yaml").read_text()


def test_the_two_images_the_build_runs_are_named_by_their_digests():
    steps = WORKFLOW["jobs"]["image"]["steps"]
    qemu = next(s for s in steps if s.get("uses", "").startswith("docker/setup-qemu-action@"))
    buildx = next(s for s in steps if s.get("uses", "").startswith("docker/setup-buildx-action@"))
    assert re.fullmatch(r"tonistiigi/binfmt:[\w.-]+@sha256:[0-9a-f]{64}", qemu["with"]["image"])
    assert re.fullmatch(r"image=moby/buildkit:v[\d.]+@sha256:[0-9a-f]{64}", buildx["with"]["driver-opts"])


def test_nervus_and_its_backup_log_to_docker_s_rotating_store():
    # Found by the first trial (procedure 074): the health check answers twice a minute.
    for name in ("nervus", "backup"):
        assert SERVICES[name]["logging"] == {"driver": "local", "options": {"max-size": "10m", "max-file": "5"}}, name


def test_docker_compose_reads_the_ports_setup_chose_or_else_8000_and_8443(tmp_path):
    # ADR-0035: what Docker itself makes of the compose file, where it can be asked (it reads, and runs nothing).
    import shutil
    import json
    if shutil.which("docker") is None:
        pytest.skip("no docker here to read the compose file")
    (tmp_path / "compose.yaml").write_text((REPO / "compose.yaml").read_text())

    def published(env: str) -> list[tuple]:
        (tmp_path / ".env").write_text("NERVUS_IMAGE=ghcr.io/someone/nervus\n" + env)
        done = subprocess.run(["docker", "compose", "config", "--format", "json"], cwd=tmp_path, capture_output=True,
                              text=True, timeout=60)
        if done.returncode != 0 and "compose" in done.stderr and "unknown" in done.stderr:
            pytest.skip("no docker compose here")
        assert done.returncode == 0, done.stderr
        ports = json.loads(done.stdout)["services"]["nervus"]["ports"]
        return [(p["target"], p["published"], p["host_ip"]) for p in ports]
    assert published("") == [(8000, "8000", "127.0.0.1"), (8443, "8443", "127.0.0.1")]
    assert published("NERVUS_ADDRESS=192.0.2.10\nNERVUS_CLIENT_PORT=9000\nNERVUS_UI_PORT=9443\n") == [
        (9000, "9000", "192.0.2.10"), (9443, "9443", "192.0.2.10")]



def test_the_compose_file_s_comments_say_where_each_command_holds_and_where_windows_forms_are():
    # Its comments gave bash's forms alone, and Linux's setup, which in Docker Desktop takes Linux's way (found by the
    # second review). This reads the comments' words; it runs nothing: tests/test_install_doc.py runs the guide's
    # commands, which these are, in each shell.
    header = " ".join((REPO / "compose.yaml").read_text().split("\nname: nervus", 1)[0].replace("#", " ").split())
    for said in ("In this folder, once, on Linux:", "In Docker Desktop, on a Mac or Windows, the release page's line",
                 "then, on Linux or a Mac:", "To run the release before again, on Linux or a Mac:",
                 "docs/install.md, The container image, gives each command for Windows PowerShell"):
        assert said in header, said
