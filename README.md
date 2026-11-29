# whoports

[![PyPI](https://img.shields.io/pypi/v/whoports.svg)](https://pypi.org/project/whoports/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)

**Who's using that port?**

`whoports` lists every listening socket on your machine together with the
process that owns it — protocol, address, state, PID, user and process name
in one table. No `sudo`, no parsing `netstat` output by hand, no
`lsof -i :8080` incantation to remember. Pure Python, stdlib only.

## Install

```sh
pip install whoports
```

Requires Python 3.9+. Linux is fully supported (reads `/proc/net`); on
other systems it falls back to parsing `ss -tulnpH` when available.

## Quickstart

```sh
$ whoports
PROTO  LOCAL           STATE   PID    USER  PROCESS
UDP    127.0.0.1:5353  UNCONN  10087  root  python3
TCP    127.0.0.1:8080  LISTEN  10087  root  python3
```

Something already on port 8080 and `npm start` just failed with
`EADDRINUSE`? Ask directly:

```sh
$ whoports 8080
PROTO  LOCAL           STATE   PID    USER  PROCESS
TCP    127.0.0.1:8080  LISTEN  10087  root  python3

$ whoports --check 8080 && echo "port is busy"
port is busy
```

## Usage

```
whoports [PORT ...] [options]
```

| Option | What it does |
| ------ | ------------ |
| `PORT` (positional) | Only show these ports (`whoports 80 443` or `whoports 80,443`) |
| `--port PORT` | Same as positional, repeatable |
| `--pid PID` | Only sockets owned by this PID (repeatable) |
| `--process NAME` | Only sockets whose process name contains NAME (case-insensitive) |
| `--tcp` / `--udp` | Only TCP / only UDP sockets |
| `--all` | Include non-listening TCP states (`ESTABLISHED`, `TIME_WAIT`, …) |
| `--check` | Exit `0` if anything matches, `1` if nothing does — for scripts |
| `--json` | Print results as JSON instead of a table |
| `--sort port\|pid\|process` | Sort order (default: `port`) |
| `--watch SECONDS` | Refresh the table every SECONDS until interrupted |
| `--verbose` / `-v` | Show the full command line instead of the process name |
| `--no-color` | Disable ANSI colors even on a TTY |

### Examples

```sh
# Everything nginx is listening on
whoports --process nginx

# Is anything on 3000? (exit code only — silent unless --json/--verbose)
whoports --check 3000 || echo "port 3000 is free"

# All sockets, including established connections, as JSON for scripting
whoports --all --json | jq '.[] | select(.state == "ESTABLISHED")'

# Watch port 5432 while you restart Postgres
whoports --watch 2 5432

# Who owns this PID's sockets, with full command lines
whoports --pid 1234 --verbose
```

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Success (or `--check` found a match) |
| `1` | `--check` found nothing listening |
| `2` | Usage error, or sockets could not be listed at all |

## How it works

On Linux, `whoports` reads `/proc/net/tcp`, `tcp6`, `udp` and `udp6`
directly — the same tables `ss` and `netstat` read — then maps each
socket's inode to a PID by walking `/proc/<pid>/fd` symlinks, and reads
the process name, command line and user from `/proc/<pid>/comm`,
`cmdline` and the socket's UID. Sockets owned by other users (which your
user can't inspect) are still listed, with PID/process shown as `-`
instead of failing. When `/proc/net` is unavailable it falls back to
parsing `ss -tulnpH`; if neither works it says so plainly and exits `2`.

## Library use

```python
from whoports import scan, filter_sockets

for sock in filter_sockets(scan(), ports={8080}):
    print(sock.local, sock.state, sock.pid, sock.process)
    # 127.0.0.1:8080 LISTEN 10087 python3
```

`scan()` returns a list of `SocketInfo` dataclasses (`proto`,
`local_addr`, `local_port`, `state`, `uid`, `inode`, `pid`, `process`,
`user`, `cmdline`); `filter_sockets()` filters by ports, pids, process
substring, states and protocols.

## Demo

```sh
sh demo/run.sh
```

Starts a tiny TCP server on 8080 and a UDP server on 5353, then runs
`whoports` against them (table, single-port, JSON and `--check`).

## Development

```sh
pip install -e .
pip install pytest
pytest
```

## License

MIT — see [LICENSE](LICENSE).
