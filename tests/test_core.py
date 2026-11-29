"""Tests for /proc parsing, inode mapping and filtering."""

import socket

import pytest

from whoports.core import (
    ProcUnavailable,
    SocketInfo,
    build_inode_map,
    decode_hex_address,
    enrich,
    filter_sockets,
    parse_proc_net_line,
    parse_proc_net_text,
    read_proc_net,
    scan,
)


def test_decode_ipv4():
    assert decode_hex_address("0100007F") == "127.0.0.1"
    assert decode_hex_address("00000000") == "0.0.0.0"
    assert decode_hex_address("0101A8C0") == "192.168.1.1"


def test_decode_ipv6_loopback():
    assert decode_hex_address("00000000000000000000000001000000") == "::1"


def test_decode_ipv6_link_local():
    assert decode_hex_address("000080FE000000000000000000000000") == "fe80::"


def test_decode_bad_length():
    with pytest.raises(ValueError):
        decode_hex_address("00")


def test_parse_tcp_listen_line():
    line = (
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 "
        "00:00000000 00000000  1000        0 100 1 0000000000000000 100 0 0 10 0"
    )
    sock = parse_proc_net_line(line, "tcp")
    assert sock is not None
    assert sock.local_addr == "127.0.0.1"
    assert sock.local_port == 8080
    assert sock.state == "LISTEN"
    assert sock.uid == 1000
    assert sock.inode == 100
    assert sock.local == "127.0.0.1:8080"


def test_parse_header_line_returns_none():
    header = (
        "  sl  local_address rem_address   st tx_queue:rx_queue "
        "tr:tm->when retrnsmt   uid  timeout inode"
    )
    assert parse_proc_net_line(header, "tcp") is None


def test_parse_malformed_line_returns_none():
    assert parse_proc_net_line("garbage", "tcp") is None
    assert parse_proc_net_line("   0: short", "tcp") is None


def test_parse_tcp_states():
    for hex_state, name in (
        ("01", "ESTABLISHED"),
        ("06", "TIME_WAIT"),
        ("08", "CLOSE_WAIT"),
        ("0A", "LISTEN"),
    ):
        line = (
            "   0: 0100007F:1F90 00000000:0000 {} 00000000:00000000 "
            "00:00000000 00000000  1000        0 100 1 0000000000000000 100 0 0 10 0"
        ).format(hex_state)
        assert parse_proc_net_line(line, "tcp").state == name


def test_parse_udp_state_is_unconn():
    line = (
        "  100: 00000000:14E9 00000000:0000 07 00000000:00000000 "
        "00:00000000 00000000  1000        0 200 2 0000000000000000 0"
    )
    sock = parse_proc_net_line(line, "udp")
    assert sock.state == "UNCONN"
    assert sock.local_port == 5353


def test_parse_ipv6_bracketed_local():
    line = (
        "   0: 00000000000000000000000001000000:1F90 "
        "00000000000000000000000000000000:0000 0A 00000000:00000000 "
        "00:00000000 00000000  1000        0 110 1 0000000000000000 100 0 0 10 0"
    )
    sock = parse_proc_net_line(line, "tcp6")
    assert sock.local_addr == "::1"
    assert sock.local == "[::1]:8080"


def test_read_fake_proc(fake_proc):
    sockets = read_proc_net(fake_proc)
    by_port = {(s.proto, s.local_port): s for s in sockets}
    assert by_port[("tcp", 8080)].local_addr == "127.0.0.1"
    assert by_port[("tcp", 80)].state == "LISTEN"
    assert by_port[("tcp", 8081)].state == "ESTABLISHED"
    assert by_port[("tcp6", 8080)].local_addr == "::1"
    assert by_port[("udp", 5353)].state == "UNCONN"


def test_read_missing_proc_raises(tmp_path):
    with pytest.raises(ProcUnavailable):
        read_proc_net(str(tmp_path / "nope"))


def test_inode_map_fake_proc(fake_proc):
    mapping = build_inode_map(fake_proc)
    assert mapping == {100: 1111, 200: 2222}


def test_enrich_fake_proc(fake_proc):
    sockets = read_proc_net(fake_proc)
    mapping = build_inode_map(fake_proc)
    by_inode = {s.inode: s for s in sockets}
    enrich(by_inode[100], mapping, fake_proc)
    assert by_inode[100].pid == 1111
    assert by_inode[100].process == "python3"
    assert by_inode[100].cmdline == "python3 demo/server.py"
    enrich(by_inode[200], mapping, fake_proc)
    assert by_inode[200].pid == 2222
    assert by_inode[200].process == "avahi-daemon"
    # Unknown inode: pid stays None, user still filled in.
    enrich(by_inode[101], mapping, fake_proc)
    assert by_inode[101].pid is None
    assert by_inode[101].user is not None


def test_scan_fake_proc(fake_proc):
    sockets = scan(fake_proc)
    assert len(sockets) == 5
    tcp8080 = [s for s in sockets if s.proto == "tcp" and s.local_port == 8080][0]
    assert tcp8080.pid == 1111
    assert tcp8080.process == "python3"


def test_scan_live_socket_found(listening_tcp):
    port = listening_tcp.getsockname()[1]
    sockets = scan()
    found = [s for s in sockets if s.local_port == port and s.family == "tcp"]
    assert found, "live listening socket on {} not found".format(port)
    assert found[0].state == "LISTEN"
    assert found[0].local_addr == "127.0.0.1"
    assert found[0].pid is not None
    assert found[0].process is not None


def test_scan_live_udp_found(listening_udp):
    port = listening_udp.getsockname()[1]
    sockets = scan()
    found = [s for s in sockets if s.local_port == port and s.family == "udp"]
    assert found, "live UDP socket on {} not found".format(port)
    assert found[0].state == "UNCONN"


def _sock(proto, port, state="LISTEN", pid=None, process=None):
    return SocketInfo(
        proto=proto, local_addr="127.0.0.1", local_port=port,
        state=state, uid=1000, inode=1, pid=pid, process=process,
    )


def test_filter_ports():
    sockets = [_sock("tcp", 80), _sock("tcp", 8080), _sock("udp", 5353)]
    assert [s.local_port for s in filter_sockets(sockets, ports={8080})] == [8080]


def test_filter_pid_and_process():
    sockets = [
        _sock("tcp", 80, pid=10, process="nginx"),
        _sock("tcp", 443, pid=10, process="nginx"),
        _sock("tcp", 8080, pid=20, process="python3"),
    ]
    assert len(filter_sockets(sockets, pids={10})) == 2
    assert len(filter_sockets(sockets, process="NGINX")) == 2
    assert len(filter_sockets(sockets, process="pyth")) == 1
    assert filter_sockets(sockets, process="missing") == []


def test_filter_states_and_protos():
    sockets = [
        _sock("tcp", 80, state="LISTEN"),
        _sock("tcp", 81, state="TIME_WAIT"),
        _sock("udp", 53, state="UNCONN"),
    ]
    assert len(filter_sockets(sockets, states={"LISTEN"})) == 1
    assert len(filter_sockets(sockets, protos={"udp"})) == 1
    assert len(filter_sockets(sockets, states={"LISTEN", "UNCONN"})) == 2
