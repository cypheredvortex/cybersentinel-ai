# CyberSentinel AI - Red Team Member 1: laboratory, authorized scenarios, data collection

**For a beginner-friendly, end-to-end project manual, start at the repository [main README](../../README.md).**

Isolated **loopback-only** lab + validated pipeline producing structured datasets (CSV/JSON) from two authorized scenarios
(`S1_RECON`, `S2_FAILED_AUTH`) and a benign baseline (`S0_BENIGN`). Everything runs against simulated services on 127.0.0.1;
no external system is ever contacted (enforced in code and checked by tests). Scenarios refuse to run without `--approved-by`.

## Prerequisites
Linux, Python >= 3.10, `pip install -r requirements.txt`. Live capture needs `AF_PACKET` (root / CAP_NET_RAW). Without it, replay `data/samples`.
tshark/Docker are **not** required (optional: open `capture.pcap` in Wireshark).

## Reproduce
```
cd red/member1
pip install -r requirements.txt
python -m lab.scripts.isolation                         # must pass (exit 0)
python -m lab.scripts.run_lab --dry-run                 # show the plan
python -m lab.scripts.run_lab --session session_main --approved-by "YOUR NAME"   # ~2 min, 60 runs
python -m collection.normalization.pipeline session_main                          # raw -> processed + labels
python docs/build_docs.py session_main                  # regenerate specs/dictionary/statistics
python -m pytest -q                                     # ~1 min
```
Replay without capture: `python -m collection.normalization.pipeline session_sample --raw-root data/samples/raw --truth-root data/samples/ground_truth --out-root data/samples/processed`.
On Windows or any host without AF_PACKET, replay is the supported validation route; live capture is intentionally unavailable.
Clean state: `python -m lab.scripts.labctl reset --yes`. Manual target: `labctl start|status`.

## Layout
| Path | Content |
|---|---|
| `lab/` | architecture doc + inventory, config, target simulator, sniffer, isolation check, orchestrator, `labctl` |
| `scenarios/` | `benign_activity`, `reconnaissance`, `failed_connections` modules + scope-guarded client |
| `collection/` | pcap/app-log parsers, flow assembly, normalization, validation, labeling, leakage guard |
| `schemas/` | event schema v1.0.0, ground-truth schema, data dictionary (CSV) |
| `data/raw/<session>/` | pcap, app log, isolation report, session meta (SHA-256) - not committed |
| `data/processed/<session>/` | `events.csv/json`, `model_observations.*`, `run_summaries.csv`, `dataset_card.json`, `quality_report.json`, `quarantine.jsonl` |
| `data/ground_truth/<session>/` | `runs.jsonl`, `event_labels.*`, `run_labels.csv` - **never model input** |
| `data/samples/` | committed small raw+processed+truth session (`session_sample`, 887 events) |
| `docs/` | data dictionary, scenario specs (measured), statistics, journal |
| `handoff/` | packs for Member 2, Member 3, Blue Team, scenario catalogue |
| `tests/` | pytest checks for schema, isolation, ground truth, replay and quality gates |

## Pipeline
raw pcap -> packets -> TCP flows (state from flags) ; raw app log -> events ; both -> UTC-normalized rows -> sort -> deterministic `event_id`
-> duplicates flagged (kept) -> JSON-Schema validation (failures quarantined) -> CSV/JSON export -> labels joined from ground truth into separate files.

## Troubleshooting
* `sniffer failed to start`: need root / CAP_NET_RAW; otherwise use sample replay.
* `capture_completeness.complete=false`: packets dropped - rerun (the session is not usable).
* Port already in use: another process occupies 12080/12222/12121/13306; change `lab/configuration/lab.json` (keep inside 11000-13999).
* `FileExistsError` on session: session ids are never overwritten; choose a new id or `labctl reset --yes`.
