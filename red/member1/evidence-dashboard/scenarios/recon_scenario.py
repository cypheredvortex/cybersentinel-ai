"""
CyberSentinel AI - Scenario: controlled local reconnaissance
==============================================================
Simulates a reconnaissance sweep: fast, sequential probes across many
loopback ports in a short window. Everything is local - the lab's own
dummy listeners - nothing ever leaves 127.0.0.1.
"""

import random
import socket
import time

from core.schema import LogEvent
from scenarios.dummy_target import spin_up, tear_down, HOST

PORT_RANGE = list(range(9200, 9220))  # 20 dummy ports to sweep


def run(run_id: str, collector, n_events: int = 20, progress_cb=None, fast: bool = False):
    servers = spin_up(PORT_RANGE, mode="probe")
    try:
        ports = random.sample(PORT_RANGE, k=min(n_events, len(PORT_RANGE)))
        for i, port in enumerate(ports):
            t0 = time.perf_counter()
            status = "success"
            try:
                with socket.create_connection((HOST, port), timeout=0.3) as s:
                    s.sendall(b"\x00")
                    s.recv(16)
            except OSError:
                status = "timeout"
            dur_ms = (time.perf_counter() - t0) * 1000

            event = LogEvent.new(
                run_id=run_id, scenario="recon",
                source_ip="127.0.0.1", dest_ip=HOST, dest_port=port,
                protocol="tcp", event_type="port_probe", status=status,
                payload_size=random.randint(1, 16), duration_ms=round(dur_ms, 2),
                label="reconnaissance",
            )
            collector.write(event)
            if progress_cb:
                progress_cb(i + 1, len(ports), event.to_dict())
            if not fast:
                time.sleep(random.uniform(0.02, 0.08))  # fast, bursty - the recon signature
    finally:
        tear_down(servers)
