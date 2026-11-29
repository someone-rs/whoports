"""Shared fixtures for whoports tests."""

import os
import socket

import pytest


@pytest.fixture()
def fake_proc(tmp_path):
    """A fake /proc tree with net tables and two processes.

    Process 1111 owns TCP inode 100 (listening 127.0.0.1:8080) and
    process 2222 owns UDP inode 200 (listening 0.0.0.0:5353).
    Returns (proc_root, pids).
    """
    proc = tmp_path / "proc"
    net = proc / "net"
    net.mkdir(parents=True)
    (net / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 100 1 0000000000000000 100 0 0 10 0\n"
        "   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 101 1 0000000000000000 100 0 0 10 0\n"
        "   2: 0100007F:1F91 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 102 1 0000000000000000 100 0 0 10 0\n"
    )
    (net / "tcp6").write_text(
        "  sl  local_address                         remote_address                        st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 110 1 0000000000000000 100 0 0 10 0\n"
    )
    (net / "udp").write_text(
        "  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        "  100: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 200 2 0000000000000000 0\n"
    )
    (net / "udp6").write_text(
        "  sl  local_address                         remote_address                        st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
    )
    for pid, comm, cmdline, inode in (
        (1111, "python3", "python3 demo/server.py\x00", 100),
        (2222, "avahi-daemon", "avahi-daemon: running\x00", 200),
    ):
        pdir = proc / str(pid)
        (pdir / "fd").mkdir(parents=True)
        (pdir / "comm").write_text(comm + "\n")
        (pdir / "cmdline").write_bytes(cmdline.encode())
        os.symlink("socket:[{}]".format(inode), pdir / "fd" / "3")
    return str(proc)


@pytest.fixture()
def listening_tcp():
    """A real TCP socket bound to 127.0.0.1 on an ephemeral port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    yield sock
    sock.close()


@pytest.fixture()
def listening_udp():
    """A real UDP socket bound to 127.0.0.1 on an ephemeral port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    yield sock
    sock.close()
