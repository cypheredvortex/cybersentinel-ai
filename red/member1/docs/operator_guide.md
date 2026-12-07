# Member 1 operator interface

The local operator interface exposes Member 1's existing lab and data pipeline. It is deliberately separate from the Member 2 recommendation model and the Member 3 project dashboard.

## Start

From PowerShell or a Linux shell, run from `red/member1`:

```text
python -m pip install -r requirements.txt
python operator_app.py
```

Open `http://127.0.0.1:8765`. The HTTP server binds to loopback only. Use `python operator_app.py --no-browser` for a presentation host that should not open a browser, and `--port 8766` if the default port is already occupied. Python 3.10 or later is required. No new Python package is needed for the UI; replay processing uses the existing requirements.

## Data flow and project tree

```text
operator_ui.html                 Browser UI; local API calls only
operator_app.py                  Loopback HTTP API, safe artifact indexing and job status
lab/scripts/isolation.py         Existing environment and scope checks
collection/normalization/pipeline.py
                                 Existing raw → events → labels → quality outputs
data/samples/{raw,ground_truth,processed}/session_sample/
                                 Committed replay fixture (source remains read-only in GUI replay)
data/raw/<experiment>/           Original experiment raw evidence
data/ground_truth/<experiment>/  Runs and event/run labels
data/processed/<experiment>/     Normalized events, summaries, card and quality report
data/exports/                    Explicit copies created by the export/report action
```

The UI indexes processed sessions under `data/processed/` and the committed fixture under `data/samples/processed/`. Ground truth is joined by `event_id` for display only. Model-observation exports remain leakage-free. Event detail links application events to JSONL records and TCP flow events to packet headers by tuple and time; payloads are not retained by the capture.

## Workflows

- **Laboratory:** checks configured loopback scope, packet-capture capability, local service reachability and project data-directory read/write access. A service reported “not listening” means no simulator is currently running; replay does not require it.
- **Scenarios:** inspect S0_BENIGN, S1_RECON and S2_FAILED_AUTH against existing labels. On Linux with AF_PACKET, each scenario has a controlled-run action that asks for an approving operator name, checks isolation, and invokes `lab/scripts/run_lab.py` for that category's approved variants once. The full-plan action invokes the existing orchestrator for all 12 variants × 5 repetitions. On Windows or any host without AF_PACKET, use replay. Replay copies the committed sample into a unique `gui_replay_*` raw/truth session and invokes the existing pipeline; it sends no network traffic and does not replace the source sample.
- **Telemetry:** filter by experiment, scenario, type, source and timestamp; search, sort and paginate; select a row to compare the normalized event to its matched raw source and ground truth.
- **Processing:** replay uses the GUI's processing action; a controlled live run calls the existing orchestrator then the same normalization pipeline. Generated status is held in memory while the job runs; completed output remains in the normal raw, ground-truth and processed session tree and appears in the session index.
- **Quality and exports:** display the pipeline's real quality report. Export copies an allowlisted file to `data/exports/`; report generation creates an HTML summary there. Original evidence is not modified by either action.
- **Demonstration mode:** follow the guided steps and use their links to open the live data views. It uses the same backend and artifacts as the rest of the UI.

A single-category controlled run is useful to demonstrate one scenario; its quality gate will normally fail because other classes are absent and it has fewer than 60 runs. Use the full approved plan for a balanced, quality-gated collection. The committed replay fixture has 12 independent runs, so the project quality gate correctly flags the minimum-60-run criterion. A gate failure is shown as a quality finding, not as a processing failure. Existing `session_main` is the larger verified dataset; inspect its own quality report for its status.

## Platform and safety

Native Windows does not provide the project's Linux `AF_PACKET` capture. The UI reports this and supports trace replay. On Linux, UI live collection requires a named operator, performs isolation checks, and delegates to the established `lab/scripts/run_lab.py`; it only targets the configured loopback simulator. The UI does not accept target addresses. The existing CLI and Linux/WSL instructions in the repository README remain available.

All read paths are selected from the project's known data roots, experiment IDs are validated, exported filenames are allowlisted, download paths are constrained to `data/exports`, and cross-origin POST requests are rejected.

## Validation

Run the existing and operator integration tests from `red/member1`:

```text
python -m pytest -q
```

The operator tests check artifact-backed overview counts, ground-truth joins, filtering and pagination, raw-source mapping for app/pcap events, local lab configuration and path/file allowlists.
