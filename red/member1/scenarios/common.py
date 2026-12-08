"""Shared, scope-enforcing client context for all scenarios."""
import random, socket, threading, time

from lab.scripts.labconfig import assert_authorized, ScopeViolation


class ScenarioContext:
    def __init__(self, cfg, seed, sleep_scale=1.0):
        if not 0 <= sleep_scale <= 1:
            raise ValueError("sleep_scale must be between 0 and 1")
        self.cfg, self.rng = cfg, random.Random(seed)
        self.sleep_scale = sleep_scale
        self._connection_lock = threading.Lock()
        self.host = cfg["target_address"]
        self.client_ports, self.attempts, self.max = [], 0, cfg["max_connections_per_run"]
        self.svc_port = {k: v["port"] for k, v in cfg["services"].items()}

    def sleep(self, base, jitter=0.0):
        d = (base + (self.rng.uniform(0, jitter) if jitter else 0)) * self.sleep_scale
        if d > 0:
            time.sleep(d)

    def connect(self, port, timeout=1.0):
        """Return (socket|None, outcome). Every connection passes the scope guard and budget."""
        assert_authorized(self.cfg, self.host, port)
        with self._connection_lock:
            if self.attempts >= self.max:
                raise ScopeViolation(f"connection budget {self.max} exhausted")
            self.attempts += 1
            s = socket.socket()
            s.settimeout(timeout)
            s.bind((self.host, 0))
            self.client_ports.append(s.getsockname()[1])
        try:
            s.connect((self.host, port))
            return s, "open"
        except ConnectionRefusedError:
            s.close()
            return None, "refused"
        except socket.timeout:
            s.close()
            return None, "timeout"

    def recv_line(self, s):
        try:
            return s.recv(256)
        except (socket.timeout, OSError):
            return b""

    def login_ssh(self, user, pw):
        s, o = self.connect(self.svc_port["ssh_sim"])
        if not s:
            return o
        self.recv_line(s)
        s.sendall(f"AUTH {user} {pw}\r\n".encode())
        r = self.recv_line(s)
        s.close()
        return r.strip().decode()

    def http(self, method, path, body=""):
        s, o = self.connect(self.svc_port["http_sim"])
        if not s:
            return o
        req = f"{method} {path} HTTP/1.0\r\nHost: lab\r\nContent-Length: {len(body)}\r\n\r\n{body}"
        s.sendall(req.encode())
        r = b""
        try:
            while True:
                chunk = s.recv(512)
                if not chunk:
                    break
                r += chunk
        except (socket.timeout, OSError):
            pass
        s.close()
        return r.split(b" ", 2)[1].decode() if r.startswith(b"HTTP") else "none"

    def login_http(self, user, pw):
        return self.http("POST", "/login", f"user={user}&pass={pw}")

    def banner_grab(self, port):
        s, o = self.connect(port)
        if not s:
            return o
        b = self.recv_line(s)
        s.close()
        return b[:20].decode(errors="replace")

    def probe(self, port, timeout=0.005):
        """TCP connect probe: connect, then close immediately (no payload)."""
        s, o = self.connect(port, timeout=timeout)
        if s:
            s.close()
        return o
