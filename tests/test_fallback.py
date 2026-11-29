"""Tests for the `ss` fallback parser."""

from whoports.fallback import parse_ss_line, parse_ss_text


SS_SAMPLE = """\
tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("python3",pid=1234,fd=3))
tcp LISTEN 0 4096 [::1]:9000 [::]:* users:(("node",pid=5678,fd=12))
udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=999,fd=7))
tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*
"""


def test_parse_ss_tcp_with_process():
    sock = parse_ss_line(SS_SAMPLE.splitlines()[0])
    assert sock is not None
    assert sock.proto == "tcp"
    assert sock.local_addr == "0.0.0.0"
    assert sock.local_port == 8080
    assert sock.state == "LISTEN"
    assert sock.pid == 1234
    assert sock.process == "python3"


def test_parse_ss_ipv6():
    sock = parse_ss_line(SS_SAMPLE.splitlines()[1])
    assert sock.local_addr == "::1"
    assert sock.local_port == 9000
    assert sock.pid == 5678
    assert sock.process == "node"
    assert sock.local == "[::1]:9000"


def test_parse_ss_udp():
    sock = parse_ss_line(SS_SAMPLE.splitlines()[2])
    assert sock.proto == "udp"
    assert sock.state == "UNCONN"
    assert sock.local_port == 5353


def test_parse_ss_no_process():
    sock = parse_ss_line(SS_SAMPLE.splitlines()[3])
    assert sock is not None
    assert sock.local_port == 5432
    assert sock.pid is None
    assert sock.process is None


def test_parse_ss_text():
    sockets = parse_ss_text(SS_SAMPLE)
    assert len(sockets) == 4
    assert sorted(s.local_port for s in sockets) == [5353, 5432, 8080, 9000]


def test_parse_ss_junk_returns_none():
    assert parse_ss_line("") is None
    assert parse_ss_line("not a socket line") is None
    assert parse_ss_line("tcp LISTEN 0 4096") is None
