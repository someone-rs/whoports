"""whoports — find out who's using that port.

Lists listening sockets on your machine together with the process that
owns each one, so ``whoports 8080`` answers the question in the name.
"""

from .core import SocketInfo, filter_sockets, scan

__version__ = "1.0.0"
__all__ = ["SocketInfo", "filter_sockets", "scan", "__version__"]
