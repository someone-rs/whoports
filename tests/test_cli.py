"""End-to-end CLI tests for whoports."""

import json
import socket
import subprocess
import sys

import pytest

from whoports.cli import EXIT_ERROR, EXIT_NONE, EXIT_OK, main


def run_cli(*argv):
    """Run main() capturing stdout/stderr via capsys-style return."""
    import io
    from contextlib import redirect_stdout, redirect_stderr

    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def test_cli_lists_live_socket(listening_tcp, capsys):
    port = listening_tcp.getsockname()[1]
    code, out, _ = run_cli(str(port))
    assert code == EXIT_OK
    assert str(port) in out
    assert "LISTEN" in out


def test_cli_json_output(listening_tcp):
    port = listening_tcp.getsockname()[1]
    code, out, _ = run_cli("--json", str(port))
    assert code == EXIT_OK
    data = json.loads(out)
    assert len(data) == 1
    row = data[0]
    assert row["local_port"] == port
    assert row["state"] == "LISTEN"
    assert row["proto"] == "tcp"
    assert row["pid"] is not None
    assert row["process"]


def test_cli_check_free_port():
    # Port 1 is (almost certainly) free and unprivileged to check.
    code, out, _ = run_cli("--check", "1")
    assert code == EXIT_NONE
    assert out == ""


def test_cli_check_listening_port(listening_tcp):
    port = listening_tcp.getsockname()[1]
    code, _, _ = run_cli("--check", str(port))
    assert code == EXIT_OK


def test_cli_check_requires_target():
    with pytest.raises(SystemExit) as exc:
        main(["--check"])
    assert exc.value.code == 2


def test_cli_bad_port():
    with pytest.raises(SystemExit) as exc:
        main(["99999"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        main(["notaport"])
    assert exc.value.code == 2


def test_cli_udp_filter(listening_udp):
    port = listening_udp.getsockname()[1]
    code, out, _ = run_cli("--udp", "--json", str(port))
    assert code == EXIT_OK
    data = json.loads(out)
    assert len(data) == 1
    assert data[0]["proto"] == "udp"
    code, out, _ = run_cli("--tcp", "--json", str(port))
    assert code == EXIT_OK
    assert json.loads(out) == []


def test_cli_no_match_message():
    code, out, _ = run_cli("1")
    assert code == EXIT_OK
    assert "No listening sockets" in out


def test_cli_process_filter(listening_tcp):
    code, out, _ = run_cli("--process", "definitely-not-a-process-name-xyz")
    assert code == EXIT_OK
    assert "No listening sockets" in out


def test_cli_subprocess_smoke(listening_tcp):
    """Real installed entry point via `python -m whoports`."""
    port = listening_tcp.getsockname()[1]
    result = subprocess.run(
        [sys.executable, "-m", "whoports", "--json", str(port)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == EXIT_OK
    data = json.loads(result.stdout)
    assert data and data[0]["local_port"] == port
