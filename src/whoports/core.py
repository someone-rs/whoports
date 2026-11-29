"""Core socket discovery for whoports.

Primary source is Linux ``/proc/net/{tcp,tcp6,udp,udp6}`` plus the
``/proc/<pid>/fd`` symlinks that map a socket inode to its owning
process. Everything here is pure stdlib and takes an injectable
``proc_root`` so tests can point it at a fake ``/proc`` tree.
"""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass, field

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

# UDP has no real states; 07 (CLOSE) is what an unconnected, bound
# socket reports, which for our purposes means "listening".
UDP_STATE = "UNCONN"

# Files under /proc/net, in the order we read them.
PROC_FILES = (
    ("tcp", "tcp"),
    ("tcp6", "tcp6"),
    ("udp", "udp"),
    ("udp6", "udp6"),
)


class ProcUnavailable(Exception):
    """Raised when /proc/net cannot be read (not a Linux /proc)."""


@dataclass
class SocketInfo:
    """One socket, optionally enriched with its owning process."""

    proto: str  # "tcp", "tcp6", "udp" or "udp6"
    local_addr: str
    local_port: int
    state: str
    uid: int
    inode: int
    pid: int | None = None
    process: str | None = None
    user: str | None = None
    cmdline: str | None = None

    @property
    def local(self) -> str:
        """``addr:port`` display form (IPv6 bracketed)."""
        if ":" in self.local_addr and not self.local_addr.startswith("["):
            return "[{}]:{}".format(self.local_addr, self.local_port)
        return "{}:{}".format(self.local_addr, self.local_port)

    @property
    def family(self) -> str:
        """``tcp`` or ``udp`` — the transport, without the 6 suffix."""
        return self.proto.rstrip("6")

    def as_dict(self) -> dict:
        return {
            "proto": self.proto,
            "local_addr": self.local_addr,
            "local_port": self.local_port,
            "local": self.local,
            "state": self.state,
            "uid": self.uid,
            "inode": self.inode,
            "pid": self.pid,
            "process": self.process,
            "user": self.user,
            "cmdline": self.cmdline,
        }


def decode_hex_address(hex_ip: str) -> str:
    """Decode a /proc/net hex address (little-endian words) to text.

    IPv4: ``0100007F`` -> ``127.0.0.1``.
    IPv6: 32 hex chars, four little-endian 32-bit words ->
    ``::1``, ``fe80::1`` etc. via :func:`socket.inet_ntop`.
    """
    raw = bytes.fromhex(hex_ip)
    if len(raw) == 4:
        # IPv4 is stored as one little-endian 32-bit word.
        return socket.inet_ntoa(raw[::-1])
    if len(raw) == 16:
        # IPv6 is stored as four little-endian 32-bit words.
        words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
        return socket.inet_ntop(socket.AF_INET6, b"".join(words))
    raise ValueError("unexpected address length: {!r}".format(hex_ip))


def _split_addr(field: str) -> tuple:
    """Split a /proc/net ``ADDR:PORT`` field into (address, port)."""
    hex_ip, hex_port = field.rsplit(":", 1)
    return decode_hex_address(hex_ip), int(hex_port, 16)


def parse_proc_net_line(line: str, proto: str) -> SocketInfo | None:
    """Parse one data line of /proc/net/{tcp,tcp6,udp,udp6}.

    Returns None for the header line and for malformed lines.
    """
    parts = line.split()
    if len(parts) < 10 or not parts[0].rstrip(":").isdigit():
        return None  # header line or junk
    try:
        local_addr, local_port = _split_addr(parts[1])
        state_hex = parts[3].upper()
        uid = int(parts[7])
        inode = int(parts[9])
    except (ValueError, IndexError):
        return None
    if proto.startswith("udp"):
        state = UDP_STATE
    else:
        state = TCP_STATES.get(state_hex, "UNKNOWN({})".format(state_hex))
    return SocketInfo(
        proto=proto,
        local_addr=local_addr,
        local_port=local_port,
        state=state,
        uid=uid,
        inode=inode,
    )


def parse_proc_net_text(text: str, proto: str) -> list:
    """Parse a whole /proc/net file's contents."""
    sockets = []
    for line in text.splitlines():
        sock = parse_proc_net_line(line, proto)
        if sock is not None:
            sockets.append(sock)
    return sockets


def read_proc_net(proc_root: str = "/proc") -> list:
    """Read all four /proc/net socket tables.

    Raises ProcUnavailable if /proc/net/tcp cannot be read at all.
    A single missing table (e.g. no IPv6) is skipped, not fatal.
    """
    sockets = []
    missing = 0
    for filename, proto in PROC_FILES:
        path = os.path.join(proc_root, "net", filename)
        try:
            with open(path, "r", encoding="ascii") as fh:
                sockets.extend(parse_proc_net_text(fh.read(), proto))
        except FileNotFoundError:
            missing += 1
        except (OSError, UnicodeDecodeError):
            missing += 1
    if not sockets and missing == len(PROC_FILES):
        raise ProcUnavailable(
            "cannot read {}/net/tcp — is this a Linux system with /proc?".format(
                proc_root
            )
        )
    return sockets


def build_inode_map(proc_root: str = "/proc") -> dict:
    """Map socket inode -> pid by walking /proc/<pid>/fd symlinks.

    Inodes we cannot read (other users' processes, permission denied)
    are simply absent from the map; the caller reports those sockets
    with pid/process unknown rather than failing.
    """
    inode_to_pid = {}
    try:
        pids = os.listdir(proc_root)
    except OSError:
        return inode_to_pid
    for name in pids:
        if not name.isdigit():
            continue
        pid = int(name)
        fd_dir = os.path.join(proc_root, name, "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                try:
                    inode = int(target[len("socket:[") : -1])
                except ValueError:
                    continue
                inode_to_pid.setdefault(inode, pid)
    return inode_to_pid


def _read_first_line(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.readline().strip()
    except OSError:
        return None


def _lookup_user(uid: int) -> str:
    try:
        import pwd

        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError, OverflowError):
        return str(uid)


def enrich(sock: SocketInfo, inode_to_pid: dict, proc_root: str = "/proc") -> SocketInfo:
    """Fill in pid/process/user/cmdline for one socket, in place."""
    sock.user = _lookup_user(sock.uid)
    pid = inode_to_pid.get(sock.inode)
    if pid is None:
        return sock
    sock.pid = pid
    comm = _read_first_line(os.path.join(proc_root, str(pid), "comm"))
    if comm:
        sock.process = comm
    try:
        with open(
            os.path.join(proc_root, str(pid), "cmdline"),
            "rb",
        ) as fh:
            raw = fh.read()
        if raw:
            args = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
            sock.cmdline = " ".join(args)
            if not sock.process and args:
                sock.process = os.path.basename(args[0])
    except OSError:
        pass
    return sock


def scan(proc_root: str = "/proc", enrich_processes: bool = True) -> list:
    """Return every socket in the /proc/net tables, enriched if asked."""
    sockets = read_proc_net(proc_root)
    if enrich_processes:
        inode_to_pid = build_inode_map(proc_root)
        for sock in sockets:
            enrich(sock, inode_to_pid, proc_root)
    else:
        for sock in sockets:
            sock.user = _lookup_user(sock.uid)
    return sockets


def filter_sockets(
    sockets,
    ports=None,
    pids=None,
    process=None,
    states=None,
    protos=None,
):
    """Filter a socket list. All filters are ANDed; None means no filter.

    ``ports``/``pids`` are iterables of ints, ``process`` is a
    case-insensitive substring matched against the process name,
    ``states`` is a set like {"LISTEN"}, ``protos`` like {"tcp", "udp"}.
    """
    out = []
    for sock in sockets:
        if ports is not None and sock.local_port not in ports:
            continue
        if pids is not None and sock.pid not in pids:
            continue
        if process is not None:
            name = (sock.process or "").lower()
            if process.lower() not in name:
                continue
        if states is not None and sock.state not in states:
            continue
        if protos is not None and sock.family not in protos:
            continue
        out.append(sock)
    return out
