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
| Overview | Review artifact-backed experiment, event, dataset, quality, and export counts; jump to readiness checks, scenarios, or reports. |
| Laboratory | Read the configured loopback scope and inspect individual environment, directory, service, and capture checks. |
| Scenarios | Inspect S0_BENIGN, S1_RECON, and S2_FAILED_AUTH; open matching evidence; replay the committed sample; on a supported Linux host, request a guarded scenario run or full plan. |
| Experiment monitor | Follow the current or most recent UI operation, its method, progress, result, errors, and generated events. |
| Telemetry explorer | Select a session, filter/search/sort/page normalized events, then inspect its raw source and ground-truth join. |
| Processing pipeline | Review the schema and transformations that create normalized observations, summaries, and quality outputs. |
| Ground truth | Review event and run labels separately from model features. |
| Datasets & quality | Inspect per-session dataset size, class balance, and the actual quality report. |
| Reports & exports | Create an HTML experiment report and download allowlisted evidence copies. |
| Demonstration mode | Follow a guided walkthrough that links to the same data-backed screens. |

The navigation stays labeled at small screen sizes in a slide-out menu. Keyboard users can skip to the page content, tab through controls, see focus outlines, and press Escape to close the navigation or approval dialog. Tables can scroll horizontally on narrow screens. Status colors are paired with text labels.

## Recommended demonstration

1. Start at **Overview**. Explain that the displayed figures are read from the indexed project artifacts.
2. Open **Laboratory** and run environment validation. Review the loopback address and each readiness result.
3. Open **Scenarios** and inspect all three approved classes. The evidence selector is useful for comparing the larger `session_main` dataset with the committed sample.
4. On Windows, choose **Replay verified sample through pipeline**. This creates a new `gui_replay_*` session from the committed sample and invokes the existing pipeline; it sends no network traffic. On Linux with capture support, use the named-operator confirmation to request a catalogued controlled run or the full approved plan.
5. Follow the operation in **Experiment monitor**. Read the method badge to distinguish trace replay from controlled loopback execution.
6. Open **Telemetry explorer**, filter by scenario or event type, then select an event to compare its normalized fields, matched raw record, and separate ground truth.
7. Visit **Processing pipeline**, **Ground truth**, and **Datasets & quality** to explain how observations are transformed, labeled, and checked.
8. Use **Reports & exports** to create the HTML report and download selected evidence.

## Guided walkthrough, task results, and terminology help

The sidebar follows the operator’s evidence chronology: Overview → Laboratory → Scenarios → Experiment monitor → Telemetry explorer → Processing pipeline → Ground truth → Datasets & quality → Reports & exports. After successful lab validation, the regular interface opens Scenarios; replay opens Experiment monitor. The later review pages provide **Continue to …** actions in that same order. Demonstration mode is the guided entry point to the sequence. Its eight steps are: verify the lab scope; inspect one approved scenario; replay the committed sample and review the monitor result; inspect telemetry; review processing; verify separate ground truth; review dataset quality; export evidence. In the walkthrough, successful validation advances to scenario selection. The replay opens the monitor, where its persistent result has a **Continue walkthrough** action. While inspecting another page, use **Done here · continue** to return to the next numbered step. Use **Restart walkthrough** to begin again or **Exit walkthrough** to leave the guided path. Progress is saved in the browser tab.

The **Experiment monitor** retains the latest operation card after completion and after navigation to another section. The browser tab saves the last task ID and requests its status again after a page reload while the operator server is running. Task status itself is held in server memory; restarting the server clears that transient status. Processed evidence remains in the session artifact directories and can still be inspected from the experiment list.

Click an underlined term or its circular information icon to open a concise definition. Table headings, quality-report keys, and run-summary feature names are clickable too. **Glossary** opens a searchable list of scenario labels, quality checks, capture concepts, schema fields, and run-level metrics. The dialog stays within the current screen and scrolls internally on smaller displays. These explanations clarify displayed values without changing the underlying dataset. For field types, units, and missing-value rules, see the [data dictionary](data_dictionary.md).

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
- **Controlled execution** invokes the existing orchestrator against the configured simulator on `127.0.0.1`. It requires an operator name, platform capture support, available services/ports, and successful isolation checks. The UI does not accept a target address.
- **Scenario-scoped execution** runs the selected scenario's approved variants once. It is helpful for an individual demonstration but normally cannot pass the complete dataset gate.
- **Full-plan execution** runs 12 approved variants five times (60 independent runs). A complete Linux capture and successful processing are needed to pass the dataset gate.

The committed sample has 12 independent runs and is meant for replay and compatibility checks. Its quality report can correctly flag a minimum-run threshold. A gate finding is not the same as a processing failure. Inspect each session's own report rather than assuming status from another session.

## Platform and safety

The lab target is `127.0.0.1`; configured ports and connection limits are in `lab/configuration/lab.json`. The UI binds to `127.0.0.1`, rejects cross-origin POST requests, validates session IDs and export names, and constrains downloads to `data/exports/`. It delegates supported live work to the established isolation checks and orchestrator.

Native Windows does not provide the project's Linux `AF_PACKET` capture, so use replay there. Linux live actions are shown only when the platform/capture checks report support. Existing Windows PowerShell and WSL workflows remain in the repository README. Do not widen the authorized target or port scope for a demonstration.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Page reports a connection error | Confirm `operator_app.py` is still running and visit the same local port shown in the terminal. |
| Port 8765 is already in use | Restart with `python operator_app.py --port 8766`. |
| A local simulator service is not listening | This is expected when the lab is stopped. Replay does not need the simulator. |
| Live controls are absent | Check the platform and AF_PACKET status on the Laboratory page; use replay when unavailable. |
| A quality gate reports issues | Read the selected session's quality report. Small sample or single-scenario runs are not expected to meet the full 60-run threshold. |
| An experiment does not appear in the session list | Check its task result in Experiment monitor and confirm that the processing pipeline completed. |

## Validation

Run tests from `red/member1`:

```text
python -m pytest -q
```

The operator integration tests cover artifact-backed counts, ground-truth joins, filters and pagination, raw event mapping, loopback readiness, session/export allowlists, and live-platform gating. The broader suite covers schemas, pipeline behavior, isolation and reproducibility. Live packet capture requires Linux `AF_PACKET`; it is skipped where that capability is unavailable.
