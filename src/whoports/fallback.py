"""Fallback socket discovery via the ``ss`` command.

Used when /proc/net is unavailable (non-Linux, containers without
/proc). Parses ``ss -tulnpH`` output; returns None when ``ss`` is
missing or fails, so the caller can report honestly instead of
pretending the machine has no sockets.
"""

from __future__ import annotations

import re
import shutil
import subprocess

from .core import UDP_STATE, SocketInfo

_SS_LINE = re.compile(
    r"^(tcp|udp)\s+"
    r"(?:\S+)\s+"  # state
    r"\d+\s+\d+\s+"
    r"(\S+)\s+"  # local addr:port
    r"\S+"  # peer addr:port
    r"(?:\s+users:\(\(\"([^\"]+)\",pid=(\d+),fd=\d+\)\))?",
    re.IGNORECASE,
)

_SS_STATE = re.compile(r"^(tcp|udp)\s+(\S+)\s+", re.IGNORECASE)


def parse_ss_line(line: str) -> SocketInfo | None:
    """Parse one line of ``ss -tulnpH`` output."""
    match = _SS_LINE.match(line.strip())
    if not match:
        return None
    proto = match.group(1).lower()
    local = match.group(2)
    process = match.group(3)
    pid = match.group(4)
    state_match = _SS_STATE.match(line.strip())
    raw_state = state_match.group(2).upper() if state_match else ""
    if proto == "udp":
        state = UDP_STATE
    else:
        state = raw_state if raw_state else "LISTEN"
    addr, _, port = local.rpartition(":")
    addr = addr.strip("[]")
    if addr in ("*", "0.0.0.0"):
        addr = "0.0.0.0"
    elif addr == "::":
        addr = "::"
    try:
        port_num = int(port)
    except ValueError:
        return None
    sock = SocketInfo(
        proto=proto,
        local_addr=addr,
        local_port=port_num,
        state=state,
        uid=-1,
        inode=-1,
    )
    if pid is not None:
        sock.pid = int(pid)
    if process is not None:
        sock.process = process
    return sock


def parse_ss_text(text: str) -> list:
    """Parse whole ``ss`` output."""
    sockets = []
    for line in text.splitlines():
        sock = parse_ss_line(line)
        if sock is not None:
            sockets.append(sock)
    return sockets


def scan_via_ss() -> list | None:
    """Run ``ss -tulnpH`` and parse it. None if ss is unavailable."""
    ss = shutil.which("ss")
    if ss is None:
        return None
    try:
        result = subprocess.run(
            [ss, "-tulnpH"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return parse_ss_text(result.stdout)
