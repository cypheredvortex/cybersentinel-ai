# Laboratory architecture (v1.0.0)

**Design choice.** The environment has no Docker, VMware, tshark or tcpdump, and the smallest architecture that
satisfies the brief is a **single-host, loopback-only lab**: Python simulated services plus a Python packet
capture on `lo`. No virtual machines are used. Nothing in the lab can route to a third-party system.

```mermaid
flowchart LR
  subgraph HOST["Single host - loopback 127.0.0.0/8 (no external route)"]
    UI["operator_app.py + operator_ui.html<br/>local GUI/API on 127.0.0.1"]
    ORCH["run_lab.py<br/>approval gate + isolation check"]
    CLI["Scenario clients<br/>S0 benign / S1 recon / S2 failed auth<br/>(scope guard + connection budget)"]
    subgraph TGT["Target 127.0.0.1"]
      HTTP["http_sim :12080"]
      SSH["ssh_sim :12222"]
      FTP["ftp_sim :12121"]
      DB["db_sim :13306"]
    end
    SNF["sniffer.py<br/>AF_PACKET on lo"]
    ORCH --> CLI
    UI -. "read status / artifacts" .-> EV
    UI -. "isolation checks / replay pipeline" .-> PIPE
    CLI -- "TCP" --> TGT
    SNF -. "copies frames" .- CLI
  end
  SNF --> PCAP[("raw/capture.pcap")]
  TGT --> LOG[("raw/target_app.log.jsonl")]
  PCAP --> PIPE["collection pipeline<br/>parse - normalize - validate"]
  LOG --> PIPE
  PIPE --> EV[("processed/events.csv|json<br/>model_observations")]
  ORCH --> GT[("ground_truth/runs.jsonl<br/>event_labels")]
```

## Component inventory
| Component | File | Role |
|---|---|---|
| Orchestrator | `lab/scripts/run_lab.py` | isolation pre-check, approval gate, runs plan, records ground truth |
| Target | `lab/scripts/target_service.py` | 4 simulated services, application log (no passwords logged) |
| Capture | `lab/scripts/sniffer.py` | loopback capture, headers only (80 B), kernel drop accounting |
| Guard | `lab/scripts/labconfig.py` | `assert_authorized`: only 127.0.0.1, ports 11000-13999 |
| Scenarios | `scenarios/*/scenario.py` | S0_BENIGN, S1_RECON, S2_FAILED_AUTH (12 variants) |
| Pipeline | `collection/**` | parse, flows, normalize, validate, label, export |
| Operator GUI | `operator_app.py`, `operator_ui.html` | loopback-only UI/API; reads project artifacts, invokes isolation checks and replay pipeline, exports reports/evidence |

The operator GUI is a local presentation and operations surface. It binds to `127.0.0.1` and accepts no target address. On Linux, a named operator can ask it to invoke the existing approval-gated orchestrator for one catalogued scenario or the full plan; isolation checks still run before network activity. On hosts without Linux AF_PACKET, use the committed trace replay described in `docs/operator_guide.md`.

## Addressing and service inventory
Single address **127.0.0.1** (clients bind 127.0.0.1 with ephemeral ports 32768-60999; the lab range 11000-13999 is disjoint).

| Service | Port | Behaviour |
|---|---|---|
| http_sim | 12080 | `GET /`, `/items`, `/items/<n>` -> 200; other -> 404; `POST /login` -> 200/401 |
| ssh_sim | 12222 | banner, then `AUTH user pass` -> `OK`/`FAIL` |
| ftp_sim | 12121 | banner only |
| db_sim | 13306 | banner only |

Synthetic identities: valid `synth_user_01/02` with dummy passwords; unknown `synth_guest_01..08`. Defined in
`lab/configuration/lab.json`; none are real credentials.

## Isolation verification procedure
`python -m lab.scripts.isolation` (pre-check) and the same check with the target running (run automatically by `run_lab.py`):
target inside 127.0.0.0/8; guard rejects 8.8.8.8 / 192.0.2.2 / 127.0.0.2 / out-of-range ports without sending packets;
service ports inside the authorized range; ephemeral range disjoint; capture interface is `lo`; sockets listen on
127.0.0.1 only (parsed from `/proc/net/tcp`); connecting to the host's own non-loopback IP on the service ports is refused.
Failure of any check aborts network execution (exit 3) - use replay of `data/samples` instead.

## Start / stop / reset
* Data generation: `python -m lab.scripts.run_lab --approved-by "NAME"` (starts and stops everything itself).
* Manual target: `python -m lab.scripts.labctl start` (Ctrl-C stops), `labctl status`.
* Clean state: `python -m lab.scripts.labctl reset --yes` removes generated data (keeps samples). Services are stateless.

## Limitations
Loopback has no loss/latency/MTU/middleboxes; software timestamps; single client/target address; services are
simulators (not real SSH/HTTP stacks); capture is Python (user space) so a kernel-drop check is mandatory (see card).
Scenarios must never run without `--approved-by`.
