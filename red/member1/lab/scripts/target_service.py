"""Simulated local target: four loopback-only TCP services with structured application logs.

The application log records only auth outcomes and HTTP statuses. Passwords are never logged and
account names are stored as a truncated SHA-256 identifier.
"""
import hashlib, json, socketserver, threading, time, datetime as dt

from lab.scripts.labconfig import port_to_service  # noqa: F401  (re-export convenience)


def now_iso():
    us = time.time_ns() // 1000
    return dt.datetime.fromtimestamp(us // 1_000_000, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{us % 1_000_000:06d}Z"


def account_id(name):
    return hashlib.sha256(name.encode()).hexdigest()[:12]


class _Logger:
    def __init__(self, path):
        self._fh = open(path, "a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, rec):
        with self._lock:
            self._fh.write(json.dumps(rec, sort_keys=True) + "\n")
            self._fh.flush()

    def close(self):
        self._fh.close()


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


def _make_handler(service, cfg, log):
    valid = cfg["synthetic_identities"]["valid_accounts"]
    timeout = cfg["service_idle_timeout_s"]

    class Handler(socketserver.StreamRequestHandler):
        def setup(self):
            super().setup()
            self.request.settimeout(timeout)

        def _log(self, event, **kw):
            peer = self.client_address
            log.write({"ts": now_iso(), "event": event, "service": service,
                       "peer_addr": peer[0], "peer_port": peer[1],
                       "local_port": self.server.server_address[1], **kw})

        def handle(self):
            try:
                getattr(self, "_" + service)()
            except (OSError, ValueError):
                pass

        def _ftp_sim(self):
            self.wfile.write(b"220 SimFTP ready\r\n")
            self.rfile.readline()

        def _db_sim(self):
            self.wfile.write(b"SIMDB-0.1 handshake\r\n")
            self.rfile.readline()

        def _ssh_sim(self):
            self.wfile.write(b"SSH-2.0-SimSSH_1.0\r\n")
            line = self.rfile.readline().decode(errors="replace").strip()
            parts = line.split(" ")
            if len(parts) == 3 and parts[0] == "AUTH":
                ok = valid.get(parts[1]) == parts[2]
                self._log("auth_attempt", auth_result="success" if ok else "failure", account=account_id(parts[1]))
                self.wfile.write(b"OK\r\n" if ok else b"FAIL\r\n")

        def _http_sim(self):
            req = self.rfile.readline().decode(errors="replace").strip()
            length = 0
            while True:
                h = self.rfile.readline().decode(errors="replace").strip()
                if not h:
                    break
                if h.lower().startswith("content-length:"):
                    length = int(h.split(":", 1)[1])
            body = self.rfile.read(length).decode(errors="replace") if length else ""
            parts = req.split(" ")
            method, path = (parts + ["", ""])[:2]
            if method == "POST" and path == "/login":
                form = dict(kv.split("=", 1) for kv in body.split("&") if "=" in kv)
                ok = valid.get(form.get("user", "")) == form.get("pass")
                status = 200 if ok else 401
                self._log("auth_attempt", auth_result="success" if ok else "failure",
                          account=account_id(form.get("user", "")), http_status=status)
            elif method == "GET" and (path in ("/", "/items") or path.startswith("/items/")):
                status = 200
                self._log("http_request", http_status=status)
            else:
                status = 404
                self._log("http_request", http_status=status)
            payload = f"simulated {status}".encode()
            self.wfile.write(b"HTTP/1.0 %d X\r\nContent-Length: %d\r\n\r\n" % (status, len(payload)) + payload)

    return Handler


class TargetLab:
    """Start/stop all simulated services, bound to the loopback target address only."""

    def __init__(self, cfg, app_log_path):
        self.cfg, self.log, self.servers, self.threads = cfg, _Logger(app_log_path), [], []

    def start(self):
        for name, spec in self.cfg["services"].items():
            srv = _Server((self.cfg["target_address"], spec["port"]), _make_handler(name, self.cfg, self.log))
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05},
                                 daemon=True, name=f"svc-{name}")
            t.start()
            self.servers.append(srv)
            self.threads.append(t)

    def stop(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self.log.close()
