"""
CyberSentinel AI - Scenario: simulated connection/authentication failures
===========================================================================
Repeated login attempts against the lab's own dummy login service using
a short, fixed, local word list. The service and the "credentials" are
both disposable fixtures created only for this rehearsal - this models
the *traffic pattern* of credential pressure for the blue-team dataset,
not a working credential-attack tool against any real system.
"""

import random
import socket
import time

from core.schema import LogEvent
from scenarios.dummy_target import spin_up, tear_down, HOST

PORT = 9300
SECRET = "correct-horse"
# Fixed, harmless placeholder guesses - not a real-world wordlist.
GUESSES = ["admin123", "letmein", "password1", "qwerty99", "temp2026",
           "welcome1", "changeme", "guest0000", "correct-horse"]


def run(run_id: str, collector, n_events: int = 15, progress_cb=None, fast: bool = False):
    servers = spin_up([PORT], mode="login", secret=SECRET)
    try:
        for i in range(n_events):
            guess = GUESSES[i % len(GUESSES)]
            # Last attempt in the batch "succeeds" so the dashboard can
            # show a realistic resolved-incident arc.
            if i == n_events - 1:
                guess = SECRET
            t0 = time.perf_counter()
            status = "failed"
            try:
                with socket.create_connection((HOST, PORT), timeout=1) as s:
                    s.sendall(guess.encode())
                    reply = s.recv(32).decode("utf-8", "ignore").strip()
                    status = "success" if reply == "OK" else "failed"
            except OSError:
                status = "timeout"
            dur_ms = (time.perf_counter() - t0) * 1000

            event = LogEvent.new(
                run_id=run_id, scenario="auth_failure",
                source_ip="127.0.0.1", dest_ip=HOST, dest_port=PORT,
                protocol="tcp", event_type="login_attempt", status=status,
                payload_size=len(guess), duration_ms=round(dur_ms, 2),
                label="credential_pressure",
            )
            collector.write(event)
            if progress_cb:
                progress_cb(i + 1, n_events, event.to_dict())
            time.sleep(random.uniform(0.08, 0.2) if not fast else random.uniform(0.01, 0.03))
    finally:
        tear_down(servers)
