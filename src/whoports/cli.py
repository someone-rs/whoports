"""CLI for whoports — "who's using that port?"."""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import time

from . import __version__
from .core import ProcUnavailable, SocketInfo, filter_sockets, scan
from .fallback import scan_via_ss

EXIT_OK = 0
EXIT_NONE = 1  # --check: nothing listening on the requested port(s)
EXIT_ERROR = 2

_LISTEN_STATES = {"LISTEN", "UNCONN"}


def _parse_ports(values) -> set:
    ports = set()
    for value in values or []:
        for chunk in str(value).split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            try:
                port = int(chunk)
            except ValueError:
                raise argparse.ArgumentTypeError(
                    "not a port number: {!r}".format(chunk)
                )
            if not 0 <= port <= 65535:
                raise argparse.ArgumentTypeError(
                    "port out of range 0-65535: {}".format(port)
                )
            ports.add(port)
    return ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="whoports",
        description=(
            "Show which processes are listening on your machine's ports — "
            "protocol, address, state, PID, user and process name in one table."
        ),
        epilog=(
            "Examples:\n"
            "  whoports            list everything listening\n"
            "  whoports 8080       who is using port 8080?\n"
            "  whoports --check 8080   exit 0 if something listens, 1 if free\n"
            "  whoports --process nginx --json\n"
            "  whoports --all --watch 2\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version="whoports " + __version__)
    parser.add_argument(
        "ports",
        nargs="*",
        metavar="PORT",
        help="only show these ports (e.g. 8080 or 80,443)",
    )
    parser.add_argument(
        "--port",
        action="append",
        metavar="PORT",
        help="only show this port (repeatable; same as a positional PORT)",
    )
    parser.add_argument("--pid", action="append", type=int, metavar="PID",
                        help="only show sockets owned by this PID (repeatable)")
    parser.add_argument("--process", metavar="NAME",
                        help="only show sockets whose process name contains NAME")
    parser.add_argument("--tcp", action="store_true", help="only TCP sockets")
    parser.add_argument("--udp", action="store_true", help="only UDP sockets")
    parser.add_argument(
        "--all",
        action="store_true",
        help="include non-listening TCP states (ESTABLISHED, TIME_WAIT, ...)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 0 if anything matches, 1 if nothing does (for scripts); "
        "prints nothing unless --json or --verbose",
    )
    parser.add_argument("--json", action="store_true",
                        help="print results as JSON instead of a table")
    parser.add_argument("--sort", choices=["port", "pid", "process"],
                        default="port", help="sort order (default: port)")
    parser.add_argument(
        "--watch",
        type=float,
        metavar="SECONDS",
        help="refresh the table every SECONDS until interrupted",
    )
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colors even on a TTY")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="show the full command line instead of the process name")
    return parser


def _collect_sockets(args) -> list:
    """Scan via /proc, falling back to `ss`; raises ProcUnavailable if neither works."""
    try:
        return scan()
    except ProcUnavailable:
        sockets = scan_via_ss()
        if sockets is None:
            raise
        return sockets


def _apply_filters(args, sockets: list) -> list:
    ports = _parse_ports(list(args.ports) + list(args.port or []))
    protos = None
    if args.tcp and not args.udp:
        protos = {"tcp"}
    elif args.udp and not args.tcp:
        protos = {"udp"}
    states = None if args.all else _LISTEN_STATES
    filtered = filter_sockets(
        sockets,
        ports=ports or None,
        pids=set(args.pid) if args.pid else None,
        process=args.process,
        states=states,
        protos=protos,
    )
    if args.sort == "pid":
        filtered.sort(key=lambda s: (s.pid is None, s.pid or 0, s.local_port))
    elif args.sort == "process":
        filtered.sort(key=lambda s: ((s.process or "").lower(), s.local_port))
    else:
        filtered.sort(key=lambda s: (s.local_port, s.family, s.local_addr))
    return filtered


def _format_table(sockets: list, verbose: bool, use_color: bool) -> str:
    rows = []
    for sock in sockets:
        process = sock.process or "-"
        if verbose and sock.cmdline:
            process = sock.cmdline
        rows.append(
            (
                sock.proto.upper(),
                sock.local,
                sock.state,
                str(sock.pid) if sock.pid is not None else "-",
                sock.user or "-",
                process,
            )
        )
    headers = ("PROTO", "LOCAL", "STATE", "PID", "USER", "PROCESS")
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    lines = []
    header = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    if use_color:
        header = "\033[1m" + header + "\033[0m"
    lines.append(header)
    for row in rows:
        lines.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(lines)


def _print_results(args, sockets: list, out) -> None:
    if args.json:
        out.write(json.dumps([s.as_dict() for s in sockets], indent=2) + "\n")
    else:
        if not sockets:
            out.write("No listening sockets match.\n")
        else:
            out.write(_format_table(sockets, args.verbose, _use_color(args)) + "\n")


def _use_color(args) -> bool:
    return (not args.no_color) and sys.stdout.isatty()


def _now() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        ports = _parse_ports(list(args.ports) + list(args.port or []))
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))

    if args.watch is not None and args.watch <= 0:
        parser.error("--watch needs a positive number of seconds")

    if args.check and not ports and not args.pid and not args.process:
        parser.error("--check needs a port, --pid or --process to check for")

    def one_pass(first: bool) -> tuple:
        try:
            sockets = _collect_sockets(args)
        except ProcUnavailable as exc:
            print("whoports: {}".format(exc), file=sys.stderr)
            print(
                "whoports: could not list sockets — need Linux /proc or the "
                "`ss` command.",
                file=sys.stderr,
            )
            return None, EXIT_ERROR
        return _apply_filters(args, sockets), None

    if args.watch is not None:
        try:
            while True:
                sockets, err = one_pass(True)
                if err is not None:
                    return err
                if not args.json:
                    print("--- {} ---".format(_now()))
                _print_results(args, sockets, sys.stdout)
                sys.stdout.flush()
                time.sleep(args.watch)
        except KeyboardInterrupt:
            return EXIT_OK

    sockets, err = one_pass(True)
    if err is not None:
        return err

    if args.check:
        if args.json:
            _print_results(args, sockets, sys.stdout)
        elif args.verbose:
            _print_results(args, sockets, sys.stdout)
        return EXIT_OK if sockets else EXIT_NONE

    _print_results(args, sockets, sys.stdout)
    return EXIT_OK
