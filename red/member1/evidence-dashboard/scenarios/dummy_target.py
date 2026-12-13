"""
CyberSentinel AI - Dummy target service
========================================
A tiny, deliberately-vulnerable-looking TCP service that the lab stands
up on 127.0.0.1 so that scenarios have something to "attack" without
ever touching a real host, a real account, or the public network.
It is the lab's own disposable training target, not a real system.
"""

import socket
import threading
import time

HOST = "127.0.0.1"


class DummyTargetServer:
    """One lightweight TCP listener. `mode='probe'` just accepts/closes
    (for recon rehearsals); `mode='login'` reads a line and compares it
    to a secret, replying OK/DENIED (for auth-failure rehearsals)."""

    def __init__(self, port: int, mode: str = "probe", secret: str = "correct-horse"):
        self.port = port
        self.mode = mode
        self.secret = secret
        self._sock = None
        self._thread = None
        self._stop = threading.Event()

    def start(self, retries: int = 5, backoff: float = 0.15):
        last_err = None
        for attempt in range(retries):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((HOST, self.port))
            except OSError as e:
                last_err = e
                sock.close()
                time.sleep(backoff * (attempt + 1))
                continue
            self._sock = sock
            self._sock.listen(16)
            self._sock.settimeout(0.5)
            self._thread = threading.Thread(target=self._serve, daemon=True)
            self._thread.start()
            return self
        raise OSError(f"Could not bind 127.0.0.1:{self.port} after {retries} attempts: {last_err}")

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            with conn:
                conn.settimeout(2)
                if self.mode == "login":
                    data = conn.recv(256).decode("utf-8", "ignore").strip()
                    time.sleep(0.02)
                    if data == self.secret:
                        conn.sendall(b"OK\n")
                    else:
                        conn.sendall(b"DENIED\n")
                else:
                    conn.recv(64)
                    conn.sendall(b"ACK\n")
        except (socket.timeout, OSError):
            pass

    def stop(self):
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass


def spin_up(ports, mode="probe", secret="correct-horse"):
    servers = []
    try:
        for p in ports:
            servers.append(DummyTargetServer(p, mode=mode, secret=secret).start())
    except OSError:
        # Don't leak whatever already bound if a later port in the batch fails.
        tear_down(servers)
        raise
    time.sleep(0.2)  # let listeners bind before anyone connects
    return servers


def tear_down(servers):
    for s in servers:
        s.stop()
