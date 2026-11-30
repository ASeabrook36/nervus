"""tools/port-free (ADR-0035): whether a port nervus would listen on is free, asked before anything is
made, as the program that opens it would find it; and, where it is taken, the first free one after it.
Asked here of real ports on this machine's loopback address, one held by a socket listening."""

import socket
import subprocess
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "tools" / "port-free"


def port_free(*args: str) -> tuple[int, str]:
    done = subprocess.run([sys.executable, "-I", str(TOOL), *args], capture_output=True, text=True, timeout=60)
    return done.returncode, (done.stdout + done.stderr).strip()


@pytest.fixture
def held():
    """A port another program holds on 127.0.0.1: a socket listening there."""
    with socket.socket() as listening:
        listening.bind(("127.0.0.1", 0))
        listening.listen(1)
        yield listening.getsockname()[1]


def a_free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_a_port_another_program_listens_on_is_taken_and_the_next_free_one_offered(held):
    code, said = port_free("127.0.0.1", str(held))
    assert code == 1 and said.startswith("taken"), said
    offered = int(said.split()[1])
    assert offered > held
    assert port_free("127.0.0.1", str(offered)) == (0, "free")


def test_a_port_skipped_is_never_offered(held):
    # Such as nervus' other port: the two differ.
    if held + 1 > 65535:
        pytest.skip("no port after the one held")
    code, said = port_free("--skip", str(held + 1), "127.0.0.1", str(held))
    assert code == 1 and said.split()[0] == "taken", said
    assert len(said.split()) == 1 or int(said.split()[1]) > held + 1


def test_a_free_port_is_free():
    assert port_free("127.0.0.1", str(a_free_port())) == (0, "free")


def test_an_address_this_machine_does_not_have_cannot_be_told():
    code, said = port_free("192.0.2.123", "8000")  # TEST-NET-1: no machine's
    assert code == 3 and said.startswith("unknown ") and "not one of this machine's addresses" in said, said


def test_docker_desktop_s_way_asks_by_connecting(held):
    # In Docker Desktop's own virtual machine, a program on the computer answers at host.docker.internal.
    code, said = port_free("--connect", "127.0.0.1", "127.0.0.1", str(held))
    assert code == 1 and said.startswith("taken"), said
    assert port_free("--connect", "127.0.0.1", "127.0.0.1", str(a_free_port())) == (0, "free")
    code, said = port_free("--connect", "no-such-host.invalid", "127.0.0.1", str(held))
    assert code == 3 and "is not a name known here" in said, said


@pytest.mark.parametrize("args", [["127.0.0.1", "80"], ["127.0.0.1", "65536"], ["127.0.0.1", "eight"],
                                  ["nervus.example", "8000"], ["--skip", "1", "127.0.0.1", "8000"]])
def test_a_port_out_of_range_or_a_name_for_an_address_is_refused(args):
    code, said = port_free(*args)
    assert code == 2 and "port-free: error" in said, said


def _tool():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("port_free", str(TOOL))
    spec = importlib.util.spec_from_loader("port_free", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def test_the_search_stops_at_the_first_port_it_cannot_tell_and_the_taken_one_stays_taken(monkeypatch, capsys):
    # Found by the review: where host.docker.internal drops connections instead of refusing them, each try waits,
    # and a search of a thousand ports outlasted setup's time for the tool, which then reported a port it knew
    # was taken as one it could not tell. The taken port is said taken, at once, with nothing offered.
    tool, tried = _tool(), []

    def asked(host, port):
        tried.append(port)
        if port == 8000:
            return True
        raise tool.Unknown(f"{host} did not answer or refuse on port {port}")
    monkeypatch.setattr(tool, "taken_by_connecting", asked)
    assert tool.main(["--connect", "host.docker.internal", "127.0.0.1", "8000"]) == 1
    assert capsys.readouterr().out == "taken\n"
    assert tried == [8000, 8001]


def test_the_search_stops_at_its_time_however_many_ports_are_taken(monkeypatch, capsys):
    tool, now = _tool(), [0.0]

    def asked(host, port):
        now[0] += 1.0  # each try takes a second
        return True
    monkeypatch.setattr(tool, "taken_by_connecting", asked)
    monkeypatch.setattr(tool.time, "monotonic", lambda: now[0])
    assert tool.main(["--connect", "host.docker.internal", "127.0.0.1", "8000"]) == 1
    assert capsys.readouterr().out == "taken\n" and now[0] <= tool.SEARCH_SECONDS + 2


def test_anything_unforeseen_is_said_as_cannot_tell_never_as_taken(monkeypatch, capsys):
    # Python's own exit for an error it did not catch is 1, which is "taken": the tool never exits so.
    tool = _tool()
    monkeypatch.setattr(tool, "taken_by_opening", lambda address, port: 1 / 0)
    assert tool.main(["127.0.0.1", "8000"]) == 3
    assert capsys.readouterr().out.startswith("unknown ")
