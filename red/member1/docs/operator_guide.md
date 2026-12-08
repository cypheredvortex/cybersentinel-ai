# Member 1 Operator Guide

This guide covers the local interface for operating and demonstrating the existing CyberSentinel Member 1 laboratory. The interface calls the project pipeline and orchestrator; it does not replace them or the Member 2/3 components.

## Start the interface

From PowerShell or a Linux shell, change to `red/member1` and run:

```text
python -m pip install -r requirements.txt
python operator_app.py
```

Open `http://127.0.0.1:8765`. The server binds to loopback only. Use `python operator_app.py --no-browser` to suppress automatic browser launch, or `python operator_app.py --port 8766` to choose another local port. Python 3.10 or later is required.

## Interface map

| Section | What the operator can do |
|---|---|
| Control Center | Choose the live demonstration, sample replay, or experiment history. Launching the app does not start a run. |
| Lab readiness | Inspect scope, capture support, required checks, and whether simulator ports are free. |
| Live run plan | Review the three scenario groups, variants, repetitions, order, and total workload before approval. |
| Experiment monitor | Follow the live or replay task and final result. When nothing is running, inspect the latest saved artifact or start a replay/check readiness. |
| Telemetry explorer | Filter and inspect normalized events, source evidence, and ground-truth joins. |
| Audit details: Processing | Read how the evidence was transformed; this tab does not start processing. |
| Audit details: Ground truth | Inspect read-only run and event labels, kept separate from model features. |
| Audit details: Dataset quality | Review class balance and validation findings for a stored experiment. |
| Reports & exports | Create a report or copy selected evidence to the export folder. |
| Experiment history | Review existing sample, replay, and controlled-run artifacts. |

The navigation stays labeled at small screen sizes in a slide-out menu. Keyboard users can skip to the page content, tab through controls, see focus outlines, and press Escape to close the navigation or approval dialog. Tables can scroll horizontally on narrow screens. Status colors are paired with text labels.

## Recommended live demonstration

1. Start the app. Confirm the Control Center says that startup itself does not run a scenario.
2. Choose Run all three scenarios. Review loopback scope, capture mode, port availability, and writable output folders. Packet capture is optional; without AF_PACKET, the app uses fresh simulator application logs only. When the checks pass, click **Continue to live run plan**; the readiness check does not navigate away automatically.
3. Review the ordered stages: benign baseline, reconnaissance, and failed authentication. Check variants and the total planned workload (normally 60 runs).
4. Enter the operator name and explicitly approve. The app opens the monitor as soon as the task is queued.
5. Narrate the active scenario and completed stages. A temporary status-fetch error is retried and does not itself stop the run. When finished, review event/run totals, per-class counts, and quality status.
6. Inspect Telemetry and select the experiment and scenario. Use its next-step button to continue.
7. Follow Processing → Ground truth → Dataset quality. These pages show the selected artifact's real stored method, labels, counts, and validation results; they do not fabricate or regenerate them.
8. Generate the report or export evidence for that same selected experiment, then return to Experiment history.

If a required scope, port, or storage check fails, the live plan and approval remain unavailable until it is resolved. A host without Linux AF_PACKET can still execute the controlled scenarios in log-only mode: this creates fresh traffic and target application logs, but no packet-flow records, and the quality report flags the missing capture. Use Linux/WSL with capture permission when packet-level telemetry is required. Replay sample is a separate option; it reprocesses committed evidence and does not execute scenarios or create new network traffic.

## Control Center, operation flow, and terminology help

The launch page offers three distinct choices: run the live three-scenario demonstration, replay sample evidence, or inspect experiment history. Starting the server performs no scenario execution. The live path checks readiness, presents the ordered plan, requires a named operator and explicit approval, then opens Experiment Monitor. The GUI uses the orchestrator in ordered-scenario mode so all variants for Benign baseline run before Reconnaissance, followed by Failed authentication. The orchestrator CLI keeps its default shuffled order unless the ordered-scenarios option is supplied. When packet capture is unavailable, the GUI selects log-only mode rather than treating the optional capture check as a failure.

The monitor retains scenario-stage progress as each group runs. After processing completes it shows the experiment ID, event and run totals, counts by class, and quality status. Inspect telemetry is the primary next action. When no operation is active, the monitor shows the latest saved artifact with its method, counts, and quality state, and offers routes to inspect it, replay the sample, or check lab readiness. Processing, Ground truth, and Dataset quality are read-only review pages in the guided chain: Telemetry → Processing → Ground truth → Dataset quality → Reports & exports → Experiment history. The current experiment selection follows the operator between those pages and report/export controls.

If live readiness fails, the Laboratory page identifies failed checks and offers sample replay. Replay uses the committed evidence without generating traffic; it is not described as a live execution. The Control Center explains that all values come from saved experiment files: replay processes a copy of the committed synthetic simulator fixture, while a controlled run creates fresh synthetic local-simulator activity. Neither is production network data. Progress, last task ID, and selected experiment are saved in the browser tab. Task status is held in server memory, so restarting the operator server clears transient status while processed artifacts remain on disk.

Click an underlined term or circular information icon for a concise explanation. The searchable Glossary covers scenario labels, quality checks, capture concepts, schema fields, and run-level metrics. Its dialog stays centered and within the current screen, with the term list scrolling inside it. For field types, units, and missing-value rules, see the data dictionary.

## How evidence is organized

```text
operator_ui.html                   Browser interface and local API client
operator_app.py                    Loopback HTTP API and UI job coordinator
lab/scripts/isolation.py           Existing environment and scope checks
lab/scripts/run_lab.py             Approved live scenario orchestrator
collection/normalization/pipeline.py Existing parse, normalize, label, and quality pipeline
data/samples/{raw,ground_truth,processed}/session_sample/  Committed replay source and outputs
data/raw/<session>/                Original session PCAP and application JSONL
data/ground_truth/<session>/       Run manifest and event/run labels
 data/processed/<session>/          Normalized events, observations, summaries, card, quality report
data/exports/                      Explicit report and evidence copies made by the UI
```

The UI indexes sessions from processed artifacts. Ground truth is joined by `event_id` only for display; it remains separate from model-observation exports. Event detail maps application events to JSONL records and TCP flows to packet headers by tuple and time. Captures contain headers only; payloads are not retained.

A replay creates a fresh `gui_replay_*` session under raw, ground-truth, and processed data roots. It does not replace the committed sample. These outputs are evidence and are intentionally preserved. Review and stage any generated session files deliberately before delivery; the UI does not automatically delete them.

## Execution methods and quality expectations

- **Trace replay** copies the supplied sample to a new session and processes the copy. It is reproducible, creates no new traffic, and must be described as replay rather than a live run.
- **Controlled execution** invokes the existing orchestrator against the configured simulator on `127.0.0.1`. It requires an operator name, available service ports, writable output folders, and successful isolation checks. It uses packet capture when permitted; otherwise it runs log-only and records that limitation. The UI does not accept a target address.
- **Scenario-scoped execution** runs the selected scenario's approved variants once. It is helpful for an individual demonstration but normally cannot pass the complete dataset gate.
- **Full-plan execution** runs 12 approved variants five times (60 independent runs). A complete Linux capture and successful processing are needed to pass the dataset gate.

The committed sample has 12 independent runs and is meant for replay and compatibility checks. Its quality report can correctly flag a minimum-run threshold. A gate finding is not the same as a processing failure. Inspect each session's own report rather than assuming status from another session.

## Platform and safety

The lab target is `127.0.0.1`; configured ports and connection limits are in `lab/configuration/lab.json`. The UI binds to `127.0.0.1`, rejects cross-origin POST requests, validates session IDs and export names, and constrains downloads to `data/exports/`. It delegates supported live work to the established isolation checks and orchestrator.

Native Windows does not provide the project's Linux `AF_PACKET` capture. The operator UI can still run the controlled loopback scenarios in log-only mode; use Linux/WSL with capture permission when packet-level telemetry is required. A log-only run is real simulator activity, not sample replay, but it cannot satisfy the packet-capture quality gate. Existing Windows PowerShell and WSL workflows remain in the repository README. Do not widen the authorized target or port scope for a demonstration.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Page reports a connection error | Confirm `operator_app.py` is still running and visit the same local port shown in the terminal. |
| Port 8765 is already in use | Restart with `python operator_app.py --port 8766`. |
| A local simulator service is not listening | This is expected when the lab is stopped. Replay does not need the simulator. |
| Live controls are absent | Check the specific required failure and whether a simulator port is occupied. AF_PACKET is optional for log-only live mode. |
| A quality gate reports issues | Read the selected session's quality report. Small sample or single-scenario runs are not expected to meet the full 60-run threshold. |
| An experiment does not appear in the session list | Check its task result in Experiment monitor and confirm that the processing pipeline completed. |

## Validation

Run tests from `red/member1`:

```text
python -m pytest -q
```

The operator integration tests cover artifact-backed counts, ground-truth joins, filters and pagination, raw event mapping, loopback readiness, session/export allowlists, and optional-capture readiness. The broader suite covers schemas, pipeline behavior, isolation and reproducibility. Live packet capture requires Linux `AF_PACKET`; it is skipped where that capability is unavailable.
