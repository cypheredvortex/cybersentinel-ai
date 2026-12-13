"""
CyberSentinel AI - Scenario: benign baseline traffic
=====================================================
Reference traffic with no attack pattern: a handful of well-spaced,
mostly-successful loopback connections. Used to give the model (and
the dashboard charts) a "normal day" to contrast against.
"""

import random
import socket
import time

from core.schema import LogEvent
from scenarios.dummy_target import spin_up, tear_down, HOST

PORTS = [9100, 9101, 9102]


def run(run_id: str, collector, n_events: int = 12, progress_cb=None, fast: bool = False):
    servers = spin_up(PORTS, mode="probe")
    try:
        for i in range(n_events):
            port = random.choice(PORTS)
            t0 = time.perf_counter()
            status = "success"
            try:
                with socket.create_connection((HOST, port), timeout=1) as s:
                    s.sendall(b"hello")
                    s.recv(64)
            except OSError:
                status = "timeout"
            dur_ms = (time.perf_counter() - t0) * 1000

            event = LogEvent.new(
                run_id=run_id, scenario="baseline",
                source_ip="127.0.0.1", dest_ip=HOST, dest_port=port,
                protocol="tcp", event_type="connection", status=status,
                payload_size=random.randint(32, 256), duration_ms=round(dur_ms, 2),
                label="benign",
            )
            collector.write(event)
            if progress_cb:
                progress_cb(i + 1, n_events, event.to_dict())
            time.sleep(random.uniform(0.12, 0.3) if not fast else random.uniform(0.02, 0.05))
    finally:
        tear_down(servers)
