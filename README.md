# CyberSentinel AI - Project Manual

CyberSentinel AI is an isolated cybersecurity laboratory for creating and documenting machine-learning-ready telemetry. It currently contains the first Red Team project member:

- an approved, loopback-only laboratory;
- simulated benign activity and two controlled scenario categories;
- network and application telemetry collection;
- event parsing, flow reconstruction and ground-truth labeling;
- event-level and run-level datasets;
- validation and leakage-prevention checks;
- handoff documentation for the next project members.

This repository **does not train a recommendation model** and **does not execute recommended actions automatically**. It provides the controlled observations and labels needed to develop and evaluate such a model later.

## Member 1 evidence dashboard

The [Flask evidence dashboard](red/member1/evidence-dashboard/README.md) provides a browser workflow for the local lab, run history, evidence validation, and Member 2 exports. Run `python main.py` from that directory after installing its requirements. The included feature files are a saved snapshot. Collector logs and the audit database are created locally.

## What the project does

The project follows this sequence:

```text
1. A human approves a lab session.
2. Isolation checks verify that only the local simulator may be contacted.
3. The target starts on loopback address 127.0.0.1.
4. A scenario executes one approved variant.
5. Packet capture records the network traffic.
6. The target simulator records application events.
7. The pipeline parses and normalizes both evidence sources.
8. TCP flows and application events become one event table.
9. Ground truth is created in a separate directory.
10. The pipeline exports event-level and run-level datasets.
11. Quality gates detect missing, incomplete or leaking data.
12. A developer can use the run-level data for scenario identification.
```

The three scenario classes are:

| Label | Scenario ID | Purpose |
|---|---|---|
| `benign` | `S0_BENIGN` | Normal simulated web, login and service-health activity |
| `reconnaissance` | `S1_RECON` | Controlled port sweeps and service probes |
| `failed_authentication` | `S2_FAILED_AUTH` | Failed logins and connection attempts |

### Target and scenario behavior

The only target is the project's own simulator at `127.0.0.1`; there is no remote host. The simulator listens on four configured ports: HTTP-like service `12080`, SSH-like service `12222`, FTP-like banner service `12121`, and database-like banner service `13306`. These are deliberately local protocol simulators, not real services.

| Class | What the scenario does in this lab | What it is intended to measure |
|---|---|---|
| Benign | Sends scripted page requests, health checks and synthetic successful/occasional mistyped logins | Ordinary established flows, successful application events and normal HTTP responses |
| Reconnaissance | Performs bounded TCP connect probes against ports on the local simulator; one variant reads simulator banners | Flow count, destination-port variety, rejected connections and service-probe events |
| Failed authentication | Sends bounded login attempts using only the dummy identities/passwords in the simulator, or opens and drops a simulated connection | Authentication success/failure events, HTTP error status and connection behavior |

This is a **controlled data-generation lab**, not a tool for testing real systems. Do not change the target, authorized range, or guard to direct scenarios at other hosts.

### Data collected and generated

Two independent evidence sources are combined:

1. `red/member1/data/samples/raw/session_sample/capture.pcap`: local TCP packet headers from the loopback interface. The capture is outgoing-only, truncates headers at 80 bytes, and does not retain application payloads. A live session writes the same filename under `red/member1/data/raw/<session>/`.
2. `red/member1/data/samples/raw/session_sample/target_app.log.jsonl`: simulator-generated application records for HTTP requests and authentication attempts. Passwords are not logged. A live session writes the same filename under `red/member1/data/raw/<session>/`.

The pipeline reconstructs TCP flows and combines them with application records. The event table contains UTC timestamp, source/destination address and port, protocol, event type, service, flow state, duration, packet/byte counts, authentication result and HTTP status. Fields that do not apply to a particular event type are structurally null. The exact definitions are in [red/member1/schemas/event_schema_v1.0.0.json](red/member1/schemas/event_schema_v1.0.0.json) and [red/member1/docs/data_dictionary.md](red/member1/docs/data_dictionary.md).

Ground truth (scenario, variant, label and run ID) is stored separately from model observations to prevent label leakage. The primary learning table is `red/member1/data/processed/<session>/run_summaries.csv`; `red/member1/data/processed/<session>/model_observations.csv` is event-level and must not be randomly split by row.

## Safety model

The laboratory is restricted by several mandatory controls:

- Target address: `127.0.0.1` only.
- Authorized network: `127.0.0.0/8`.
- Authorized destination ports: `11000-13999`.
- Maximum of 600 connection attempts per run.
- Synthetic accounts and dummy passwords only.
- No external target, real credential or personal data.
- No Docker, virtual machine, third-party network or exploit execution.
- Every live scenario run requires `--approved-by "HUMAN NAME"`.
- Scenario recommendations are not executed automatically.

The complete laboratory configuration is at [red/member1/lab/configuration/lab.json](red/member1/lab/configuration/lab.json).

## Important distinction

The available labels support **scenario identification**:

```text
Observed telemetry -> Which scenario generated this run?
```

They do **not** contain an independently collected recommendation target:

```text
Observed findings + objective/context -> Which scenario should be performed next?
```

Member 2 must therefore define a recommendation target separately before building a real recommendation model. The current model target is only `benign`, `reconnaissance`, or `failed_authentication`.

## Run and validate on Windows (PowerShell)

The commands below are for **PowerShell**, not Bash. They work from any current directory and replay the included sample. This validates preprocessing and tests; it does **not** start the target, contact the simulator ports, or create a new live collection.

Copy and run this one block:

```powershell
# Enter the project folder that contains requirements.txt, lab/, collection/, and tests/.
Set-Location 'C:\Users\Dell\cybersentinel-ai\red\member1'

# Create a project-local Python environment; this does not start any lab service.
py -3 -m venv .venv

# Stop here if Python could not create the environment.
if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }

# Install this project's Python dependencies into that environment.
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Stop here if dependency installation failed.
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }

# Replay the 12 already-recorded sample runs; no target or attack scenario is launched.
& .\.venv\Scripts\python.exe -m collection.normalization.pipeline session_sample --raw-root data/samples/raw --truth-root data/samples/ground_truth --out-root data/samples/processed

# Stop here if sample parsing, normalization, or labeling failed.
if ($LASTEXITCODE -ne 0) { throw 'Sample replay failed.' }

# Regenerate the documentation from the processed sample session.
& .\.venv\Scripts\python.exe docs/build_docs.py session_sample

# Stop here if documentation generation failed.
if ($LASTEXITCODE -ne 0) { throw 'Documentation generation failed.' }

# Run the project's automated test suite.
& .\.venv\Scripts\python.exe -m pytest -q

# Stop here if any test failed.
if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
```

Your pasted output shows this replay worked as intended: it produced 887 events, observed all 799 expected flows, generated the documentation, and finished with 46 tests passed and 1 skipped. The quality gate is correctly **false** because this sample has 12 independent runs while the gate requires 60; that is a sample-size warning, not a replay or test failure. The skipped test requires live capture.

The replay overwrites generated files in `red/member1/data/samples/processed/session_sample/` and label exports in `red/member1/data/samples/ground_truth/session_sample/`; it leaves raw evidence in `red/member1/data/samples/raw/session_sample/` and the run manifest unchanged.

**A new full collection cannot run natively in Windows Python.** Live capture requires Linux `AF_PACKET`; native Windows fails the capture check and [red/member1/lab/scripts/run_lab.py](red/member1/lab/scripts/run_lab.py) refuses to run scenarios. To run it from Windows, use the WSL PowerShell commands below.

### Run a live collection from Windows PowerShell using WSL

The live capture is Linux-only, but you can invoke it from **Windows PowerShell** through WSL. These commands target the installed `Ubuntu` WSL 2 distribution and the repository at `C:\Users\Dell\cybersentinel-ai`. The project is mounted in WSL at `/mnt/c/Users/Dell/cybersentinel-ai`.

The capture check requires `AF_PACKET` permission. In this WSL setup, it fails as the regular Linux user and passes as `root`, so the isolation pre-check and live orchestrator below deliberately use `wsl.exe -u root`. The other steps use the regular WSL user. The orchestrator starts and stops the simulator itself; **do not start the target separately**. Its services bind only to `127.0.0.1`: HTTP-like port `12080`, FTP-like port `12121`, SSH-like port `12222`, and database-like port `13306`. The scenarios run only against the simulator and within the configured loopback port range `11000-13999`.

Copy and run this block in **Windows PowerShell**:

```powershell
# Set the WSL working directory to the member 1 project.
$WSL_PROJECT = '/mnt/c/Users/Dell/cybersentinel-ai/red/member1'

# Create a separate WSL environment so it cannot collide with Windows' existing .venv.
wsl.exe -d Ubuntu --cd $WSL_PROJECT -- python3 -m venv .venv-wsl

# Stop if WSL could not create the virtual environment.
if ($LASTEXITCODE -ne 0) { throw 'WSL virtual environment creation failed.' }

# Install dependencies into the separate WSL virtual environment.
wsl.exe -d Ubuntu --cd $WSL_PROJECT -- .venv-wsl/bin/python -m pip install -r requirements.txt

# Stop if dependency installation failed.
if ($LASTEXITCODE -ne 0) { throw 'WSL dependency installation failed.' }

# Verify loopback scope and AF_PACKET capture availability as root before collecting anything.
wsl.exe -d Ubuntu -u root --cd $WSL_PROJECT -- .venv-wsl/bin/python -m lab.scripts.isolation

# Stop unless every isolation check passes.
if ($LASTEXITCODE -ne 0) { throw 'WSL isolation pre-check failed; no live run was started.' }

# Preview the 60-run scenario plan; --dry-run starts no service and sends no traffic.
wsl.exe -d Ubuntu --cd $WSL_PROJECT -- .venv-wsl/bin/python -m lab.scripts.run_lab --seed 1337 --reps 5 --dry-run

# Stop if the orchestrator could not build the plan.
if ($LASTEXITCODE -ne 0) { throw 'WSL dry-run failed.' }

# Enter the name of the human operator approving this loopback-only run.
$OPERATOR = Read-Host 'Operator approving this loopback-only run'

# Require a non-empty operator name before creating the session.
if ([string]::IsNullOrWhiteSpace($OPERATOR)) { throw 'An operator name is required.' }

# Make a new session identifier so existing session files are not overwritten.
$SESSION = "redteam_{0}_{1}" -f ([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')), ([guid]::NewGuid().ToString('N'))

# As root, start the four local services on 127.0.0.1 ports 12080, 12121, 12222, and 13306;
# run all 12 approved scenario variants five times each, capture evidence, and stop the target.
wsl.exe -d Ubuntu -u root --cd $WSL_PROJECT -- .venv-wsl/bin/python -m lab.scripts.run_lab --session "$SESSION" --seed 1337 --reps 5 --approved-by "$OPERATOR"

# Stop if the orchestrator refused or failed the live run.
if ($LASTEXITCODE -ne 0) { throw 'Live collection failed; do not continue to processing.' }

# Normalize the session's packet capture and application log, then export labels and features.
wsl.exe -d Ubuntu --cd $WSL_PROJECT -- .venv-wsl/bin/python -m collection.normalization.pipeline "$SESSION"

# Stop if normalization or labeling failed.
if ($LASTEXITCODE -ne 0) { throw 'Session processing failed.' }

# Generate session-specific documentation and statistics.
wsl.exe -d Ubuntu --cd $WSL_PROJECT -- .venv-wsl/bin/python docs/build_docs.py "$SESSION"

# Stop if documentation generation failed.
if ($LASTEXITCODE -ne 0) { throw 'Documentation generation failed.' }

# Run the automated tests inside WSL.
wsl.exe -d Ubuntu --cd $WSL_PROJECT -- .venv-wsl/bin/python -m pytest -q

# Report any test failure to PowerShell.
if ($LASTEXITCODE -ne 0) { throw 'WSL tests failed.' }
```

The WSL live run should create 60 runs (12 variants x 5 repetitions). The orchestrator writes raw evidence, ground truth, and processed outputs under `red/member1/data/raw/<session>/`, `red/member1/data/ground_truth/<session>/`, and `red/member1/data/processed/<session>/`, respectively. The WSL isolation pre-check passed as root, and the 60-run dry-run preview passed. The live collection itself has **not** been run as part of this README update.

**Member 2 handoff:** for a full live session, join `red/member1/data/processed/<session>/run_summaries.csv` to `red/member1/data/ground_truth/<session>/run_labels.csv` one-to-one on `run_id`. Keep `label`, `scenario_id`, and `variant` out of model features and split/evaluate by `run_id`. Do not randomly split event-level `model_observations.csv`.

The live orchestrator refuses execution if:

- `--approved-by` is absent;
- isolation checks fail;
- the target is not bound exclusively to loopback;
- live capture cannot start (the scenario loop does not begin);
- a later pipeline quality report detects an incomplete or dropped capture. The pipeline records this as a failed quality gate; it does not repair the capture.

Never replace `127.0.0.1` or widen the port range without explicitly updating and auditing the laboratory design.

## Project workflow and implementation

### 1. Configure the laboratory

Start with [red/member1/lab/configuration/lab.json](red/member1/lab/configuration/lab.json). It defines:

- the loopback target;
- the authorized port range;
- the HTTP, SSH, FTP and database simulator ports;
- the maximum connection count;
- the synthetic account names.

Review [red/member1/lab/architecture/architecture.md](red/member1/lab/architecture/architecture.md) before changing the system.

### 2. Start the target and execute scenarios

The target implementation is [red/member1/lab/scripts/target_service.py](red/member1/lab/scripts/target_service.py). It implements four local TCP services:

| Port | Service | Behavior |
|---|---|---|
| 12080 | `http_sim` | GET pages, 404 responses and synthetic login |
| 12222 | `ssh_sim` | Banner and `AUTH user pass` protocol |
| 12121 | `ftp_sim` | Banner only |
| 13306 | `db_sim` | Banner only |

[red/member1/lab/scripts/run_lab.py](red/member1/lab/scripts/run_lab.py) starts and stops the target automatically around the approved scenario plan. Do not start the target manually for a normal collection run; the standalone [red/member1/lab/scripts/labctl.py](red/member1/lab/scripts/labctl.py) control is for inspection/manual service testing only.

Scenario implementations are under [red/member1/scenarios/](red/member1/scenarios/):

- [red/member1/scenarios/benign_activity/scenario.py](red/member1/scenarios/benign_activity/scenario.py)
- [red/member1/scenarios/reconnaissance/scenario.py](red/member1/scenarios/reconnaissance/scenario.py)
- [red/member1/scenarios/failed_connections/scenario.py](red/member1/scenarios/failed_connections/scenario.py)

The scenarios share scope and connection-budget enforcement from [red/member1/scenarios/common.py](red/member1/scenarios/common.py).

The default plan contains 12 variants and five repetitions of each variant:

| Scenario | Variants |
|---|---|
| Benign | web browsing, valid login session, mixed routine, health check |
| Reconnaissance | narrow sweep, wide random, slow sweep, service probe |
| Failed authentication | single-account repeat, multi-account spray, slow failed, connect-and-drop |

The optional `--dry-run` flag previews the plan without creating a session or sending scenario traffic.

### 3. Collect raw evidence

For a live session, collection creates `red/member1/data/raw/<session>/` and `red/member1/data/ground_truth/<session>/`. The latter contains execution metadata required to label the observations; it is not model input. Typical raw files are:

| File | Purpose |
|---|---|
| `red/member1/data/raw/<session>/capture.pcap` | Captured loopback TCP packets |
| `red/member1/data/raw/<session>/target_app.log.jsonl` | Authentication and HTTP application events |
| `red/member1/data/raw/<session>/isolation_report.json` | Isolation-check results |
| `red/member1/data/raw/<session>/session_meta.json` | Session ID, seed, approval, counts, packet drops and file hashes |

The capture implementation is [red/member1/lab/scripts/sniffer.py](red/member1/lab/scripts/sniffer.py). It writes `red/member1/data/raw/<session>/capture.pcap` and records packet-drop information. It captures headers only and does not retain payload content. The target's JSONL application log is `red/member1/data/raw/<session>/target_app.log.jsonl`. The run manifest is `red/member1/data/ground_truth/<session>/runs.jsonl`.

### 4. Normalize, label, and validate

The single pipeline invocation shown in the live workflow reads the pcap and application log, then:

1. Reads `red/member1/data/raw/<session>/capture.pcap`.
2. Reads `red/member1/data/raw/<session>/target_app.log.jsonl`.
3. Reconstructs TCP flows.
4. Normalizes timestamps to UTC.
5. Creates deterministic event IDs.
6. Flags duplicate content without deleting evidence.
7. Validates events against the JSON schema.
8. Moves invalid records to quarantine.
9. Associates events with executions and labels.
10. Aggregates observations per run.
11. Exports processed files and the quality report.

The main implementation is [red/member1/collection/normalization/pipeline.py](red/member1/collection/normalization/pipeline.py).

Supporting modules are:

| File | Purpose |
|---|---|
| [red/member1/collection/parsers/pcap_parser.py](red/member1/collection/parsers/pcap_parser.py) | Reads and validates pcap records |
| [red/member1/collection/parsers/app_log_parser.py](red/member1/collection/parsers/app_log_parser.py) | Parses the target application JSONL log |
| [red/member1/collection/normalization/flows.py](red/member1/collection/normalization/flows.py) | Reconstructs TCP flows and connection states |
| [red/member1/collection/normalization/timeutil.py](red/member1/collection/normalization/timeutil.py) | Normalizes timestamps |
| [red/member1/collection/normalization/labeling.py](red/member1/collection/normalization/labeling.py) | Associates events with runs and creates run summaries |
| [red/member1/collection/normalization/leakage.py](red/member1/collection/normalization/leakage.py) | Detects ground-truth fields and scenario-revealing values |

### 5. Use the generated files correctly

#### Raw evidence

Under [red/member1/data/raw/](red/member1/data/raw/):

- preserve original files;
- do not overwrite a previous session;
- use `red/member1/data/raw/<session>/capture.pcap` and `red/member1/data/raw/<session>/target_app.log.jsonl` to investigate collection failures;
- verify SHA-256 hashes from `red/member1/data/raw/<session>/session_meta.json`.

#### Ground truth

Under [red/member1/data/ground_truth/](red/member1/data/ground_truth/):

| File | Purpose |
|---|---|
| `red/member1/data/ground_truth/<session>/runs.jsonl` | Complete execution metadata, time window, scenario, variant and approved session |
| `red/member1/data/ground_truth/<session>/run_labels.csv` | One row per execution: run ID, scenario, variant and label |
| `red/member1/data/ground_truth/<session>/event_labels.csv` | Maps event ID to run, scenario, variant and label |
| `red/member1/data/ground_truth/<session>/event_labels.json` | JSON version of event labels |

Ground truth is a target and evaluation input only. It must not enter the feature matrix.

#### Processed evidence

Under [red/member1/data/processed/](red/member1/data/processed/):

| File | Purpose |
|---|---|
| `red/member1/data/processed/<session>/events.csv` / `red/member1/data/processed/<session>/events.json` | Complete normalized event table |
| `red/member1/data/processed/<session>/model_observations.csv` / `red/member1/data/processed/<session>/model_observations.json` | Event features without ground-truth columns |
| `red/member1/data/processed/<session>/run_summaries.csv` | One behavioral observation vector per execution |
| `red/member1/data/processed/<session>/quarantine.jsonl` | Invalid or malformed records |
| `red/member1/data/processed/<session>/dataset_card.json` | Dataset counts, completeness and limitations |
| `red/member1/data/processed/<session>/quality_report.json` | Quality gate, missing values, leakage checks and baseline metrics |

For Member 2, use [red/member1/data/processed/session_main/run_summaries.csv](red/member1/data/processed/session_main/run_summaries.csv) joined to [red/member1/data/ground_truth/session_main/run_labels.csv](red/member1/data/ground_truth/session_main/run_labels.csv). This is the primary representation because each example corresponds to one execution.

Do not randomly split `red/member1/data/processed/<session>/model_observations.csv` by row. Events from the same execution would cross into both training and testing.

### 6. Generated documentation

The docs-generation step in the main workflow regenerates:

- [red/member1/docs/data_dictionary.md](red/member1/docs/data_dictionary.md);
- [red/member1/docs/dataset_statistics.md](red/member1/docs/dataset_statistics.md);
- scenario documentation under [red/member1/docs/scenarios/](red/member1/docs/scenarios/);
- [red/member1/handoff/scenario_catalogue.json](red/member1/handoff/scenario_catalogue.json).

The data dictionary explains feature meaning, units and missing-value behavior. The schemas contain machine-readable field definitions:

- [red/member1/schemas/event_schema_v1.0.0.json](red/member1/schemas/event_schema_v1.0.0.json);
- [red/member1/schemas/ground_truth_schema_v1.0.0.json](red/member1/schemas/ground_truth_schema_v1.0.0.json).

### 7. Validate quality

The final test step in the main workflow verifies:

- laboratory scope and isolation;
- scenario approval;
- schema validity;
- event IDs and timestamps;
- duplicate handling;
- label coverage;
- run-window correctness;
- replay reproducibility;
- pipeline resilience;
- run-aware aggregation;
- leakage prevention;
- dataset completeness;
- capture completeness;
- quality-gate results.

The delivered main session currently has:

- 4436 events;
- 60 independent runs;
- 20 runs per scenario class;
- 12 variants;
- five runs per variant;
- zero duplicates;
- zero quarantined records;
- zero unlabeled events;
- zero detected leakage fields;
- complete 3995/3995 flow capture.

The quality gate is recorded in [red/member1/data/processed/session_main/quality_report.json](red/member1/data/processed/session_main/quality_report.json).

### 8. Handoff to Member 2

Member 2 should start with [red/member1/handoff/member2_recommendation_model.md](red/member1/handoff/member2_recommendation_model.md).

The recommended run-level features are:

| Feature | Meaning |
|---|---|
| `n_flows` | Number of observed TCP flows |
| `n_distinct_dst_ports` | Number of distinct destination ports |
| `n_rejected_flows` | Number of rejected TCP flows |
| `rejected_ratio` | Rejected flows divided by all flows |
| `mean_flow_duration_s` | Mean flow duration |
| `total_payload_bytes` | Total TCP payload bytes |
| `n_auth_attempts` | Authentication application events |
| `n_auth_failures` | Failed authentication events |
| `n_auth_successes` | Successful authentication events |
| `n_http_errors` | HTTP error responses |
| `observed_span_s` | First-to-last observed event duration |
| `flows_per_second` | Flow rate over observed time |

The model must exclude `run_id`, `label`, `scenario_id`, `scenario_reference`, `variant`, approved-by metadata and all other ground-truth fields from `X`. Split by `run_id` using grouped cross-validation.

## Minimal training example

The following joins the run features to targets without using labels as features:

```python
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

features = pd.read_csv("red/member1/data/processed/session_main/run_summaries.csv")
labels = pd.read_csv("red/member1/data/ground_truth/session_main/run_labels.csv")

data = features.merge(
    labels,
    on="run_id",
    validate="one_to_one"
)

X = data.drop(columns=[
    "run_id",
    "label",
    "scenario_id",
    "scenario_reference",
    "variant",
])
y = data["label"]
groups = data["run_id"]

splitter = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=1337
)
train_index, test_index = next(splitter.split(X, y, groups))

X_train = X.iloc[train_index]
X_test = X.iloc[test_index]
y_train = y.iloc[train_index]
y_test = y.iloc[test_index]
```

Fit imputation and scaling inside each training fold, never on the full dataset. The existing baseline can be found in `red/member1/data/processed/session_main/quality_report.json`.

## Resetting generated data

The optional reset control in [red/member1/lab/scripts/labctl.py](red/member1/lab/scripts/labctl.py) is destructive: it removes every generated session in `red/member1/data/raw/`, `red/member1/data/processed/` and `red/member1/data/ground_truth/`, not just one session. It preserves `red/member1/data/samples/`. Reset is not required for normal setup or replay; use it only when you intentionally want to delete all generated datasets.

## Troubleshooting

### `ModuleNotFoundError: fcntl`

The live laboratory uses Linux-only APIs. Native Windows Python cannot run live capture; use the WSL PowerShell workflow above for live collection, or use sample replay.

### `sniffer failed to start`

AF_PACKET is unavailable or the process lacks capture privileges. In WSL, rerun the documented isolation pre-check as root; if capture is still unavailable, do not run scenarios and use the replay command with the committed files under `red/member1/data/samples/`.

### `capture_completeness.complete=false`

Do not accept or train on the session. The pcap lost or did not collect all expected flows. A new Linux live run is required.

### `REFUSED: scenarios require explicit human approval`

The live orchestrator requires `--approved-by "NAME"`. Replay does not execute scenarios and does not require this flag.

### `FileExistsError`

A session directory already exists. Use a new session ID. Session directories are never overwritten.

### Port already in use

Check which process owns ports `12080`, `12222`, `12121` or `13306`. Stop it before generating a live session. The configured port definitions are in [red/member1/lab/configuration/lab.json](red/member1/lab/configuration/lab.json).

## Repository directory map

| Directory | Responsibility |
|---|---|
| [red/member1/lab/](red/member1/lab/) | Laboratory configuration, services, capture, isolation and orchestration |
| [red/member1/scenarios/](red/member1/scenarios/) | Approved benign, reconnaissance and failed-auth scenario implementations |
| [red/member1/collection/](red/member1/collection/) | Parsers, flow reconstruction, normalization, labeling and leakage detection |
| [red/member1/schemas/](red/member1/schemas/) | Versioned machine-readable observation and ground-truth schemas |
| [red/member1/data/raw/](red/member1/data/raw/) | Immutable session evidence |
| [red/member1/data/processed/](red/member1/data/processed/) | Normalized events, features and validation reports |
| [red/member1/data/ground_truth/](red/member1/data/ground_truth/) | Run and event labels, kept outside model feature exports |
| [red/member1/data/samples/](red/member1/data/samples/) | Replay-only sample with raw, ground-truth and processed data |
| [red/member1/docs/](red/member1/docs/) | Data dictionary, statistics, experiment journal and scenario specifications |
| [red/member1/handoff/](red/member1/handoff/) | Member 2, Member 3 and Blue Team handoff files |
| [red/member1/tests/](red/member1/tests/) | Automated schema, pipeline, isolation, reproducibility and leakage tests |

## Handoff files

- [red/member1/handoff/member2_recommendation_model.md](red/member1/handoff/member2_recommendation_model.md) - Member 2 scenario identification
- [red/member1/handoff/member3_dashboard.md](red/member1/handoff/member3_dashboard.md) - Member 3 dashboard and evaluation
- [red/member1/handoff/blue_team.md](red/member1/handoff/blue_team.md) - Blue Team event compatibility
- [red/member1/handoff/scenario_catalogue.json](red/member1/handoff/scenario_catalogue.json) - approved scenario catalogue

## Limitations

- All traffic is synthetic loopback traffic.
- The lab has one client and one target address.
- Repeated scenarios are regular and deterministic.
- Only 60 main-session runs are available: 20 per class.
- Only five repetitions exist per variant.
- No real enterprise packet loss, latency, routing or middlebox behavior exists.
- The run boundaries exist only in the laboratory; real-world telemetry will not provide them automatically.
- Perfect laboratory baseline scores do not imply real-world detection or recommendation performance.
