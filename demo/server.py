"""Tiny demo server for the whoports README demo.

Listens on 127.0.0.1:8080 (TCP) and 127.0.0.1:5353 (UDP) so you can
watch whoports find it.
"""

import socket
import threading
import time


def serve_tcp():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 8080))
    srv.listen(5)
    print("demo TCP server listening on 127.0.0.1:8080")
    while True:
        try:
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            break


def serve_udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 5353))
    print("demo UDP server listening on 127.0.0.1:5353")
    while True:
        try:
            sock.recvfrom(1024)
        except OSError:
            break


if __name__ == "__main__":
    threading.Thread(target=serve_tcp, daemon=True).start()
    threading.Thread(target=serve_udp, daemon=True).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\ndemo stopped")
