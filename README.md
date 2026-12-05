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

The complete laboratory configuration is at [lab.json](red/member1/lab/configuration/lab.json).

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

## Prerequisites

Use Python 3.10 or newer.

```powershell
cd C:\Users\Dell\cybersentinel-ai\red\member1
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Live Linux packet capture additionally requires:

- Linux;
- the `AF_PACKET` socket API;
- permission to capture loopback traffic, usually root or `CAP_NET_RAW`.

Windows and hosts without AF_PACKET can replay the committed sample. They cannot perform live packet capture.

## Choose how to use the project

### Option A - Replay the supplied sample

Use this option first. It requires no administrator permissions, external targets or live scenario execution.

From the repository root:

```powershell
cd C:\Users\Dell\cybersentinel-ai\red\member1
python -m collection.normalization.pipeline session_sample --raw-root data/samples/raw --truth-root data/samples/ground_truth --out-root data/samples/processed
python docs/build_docs.py session_sample
python -m pytest -q
```

This reads the committed sample capture and application log, reconstructs events, adds ground truth and rebuilds the processed files. The sample contains 12 runs and 887 events; it is for development and replay validation, not independent training volume.

### Option B - Run the authorized laboratory on Linux

Run the checks and generate a new session:

```bash
cd red/member1
python -m pip install -r requirements.txt
python -m lab.scripts.isolation
python -m lab.scripts.run_lab --dry-run
python -m lab.scripts.run_lab --session my_session --seed 1337 --reps 5 --approved-by "YOUR NAME"
python -m collection.normalization.pipeline my_session
python docs/build_docs.py my_session
python -m pytest -q
```

`run_lab.py` refuses execution if:

- `--approved-by` is absent;
- isolation checks fail;
- the target is not bound exclusively to loopback;
- live capture cannot start;
- an incomplete or dropped capture is later detected.

Never replace `127.0.0.1` or widen the port range without explicitly updating and auditing the laboratory design.

## Sequential project workflow

### Step 1 - Configure the laboratory

Start with [lab.json](red/member1/lab/configuration/lab.json). It defines:

- the loopback target;
- the authorized port range;
- the HTTP, SSH, FTP and database simulator ports;
- the maximum connection count;
- the synthetic account names.

Review [architecture.md](red/member1/lab/architecture/architecture.md) before changing the system.

### Step 2 - Inspect or start the target

The target implementation is [target_service.py](red/member1/lab/scripts/target_service.py). It implements four local TCP services:

| Port | Service | Behavior |
|---|---|---|
| 12080 | `http_sim` | GET pages, 404 responses and synthetic login |
| 12222 | `ssh_sim` | Banner and `AUTH user pass` protocol |
| 12121 | `ftp_sim` | Banner only |
| 13306 | `db_sim` | Banner only |

For normal data collection, do not start these manually. [run_lab.py](red/member1/lab/scripts/run_lab.py) starts, captures and stops everything.

For manual testing:

```powershell
python -m lab.scripts.labctl status
python -m lab.scripts.labctl start
```

`labctl start` is foreground mode and uses `Ctrl+C` to stop. It should remain loopback-only.

### Step 3 - Execute the scenario plan

Scenario implementations are under [scenarios/](red/member1/scenarios/):

- [benign_activity/scenario.py](red/member1/scenarios/benign_activity/scenario.py)
- [reconnaissance/scenario.py](red/member1/scenarios/reconnaissance/scenario.py)
- [failed_connections/scenario.py](red/member1/scenarios/failed_connections/scenario.py)

The scenarios share scope and connection-budget enforcement from [common.py](red/member1/scenarios/common.py).

The default plan contains 12 variants and five repetitions of each variant:

| Scenario | Variants |
|---|---|
| Benign | web browsing, valid login session, mixed routine, health check |
| Reconnaissance | narrow sweep, wide random, slow sweep, service probe |
| Failed authentication | single-account repeat, multi-account spray, slow failed, connect-and-drop |

Use `--dry-run` to inspect the plan without creating or running anything.

### Step 4 - Collect raw evidence

Live collection creates a session directory under [data/raw/](red/member1/data/raw/). Typical files are:

| File | Purpose |
|---|---|
| `capture.pcap` | Captured loopback TCP packets |
| `target_app.log.jsonl` | Authentication and HTTP application events |
| `isolation_report.json` | Isolation-check results |
| `session_meta.json` | Session ID, seed, approval, counts, packet drops and file hashes |

The capture implementation is [sniffer.py](red/member1/lab/scripts/sniffer.py). It writes a classic pcap file and records packet-drop information. It captures headers only and does not retain payload content.

### Step 5 - Run preprocessing

Run:

```powershell
python -m collection.normalization.pipeline my_session
```

The pipeline performs these operations in sequence:

1. Reads `capture.pcap`.
2. Reads `target_app.log.jsonl`.
3. Reconstructs TCP flows.
4. Normalizes timestamps to UTC.
5. Creates deterministic event IDs.
6. Flags duplicate content without deleting evidence.
7. Validates events against the JSON schema.
8. Moves invalid records to quarantine.
9. Associates events with executions and labels.
10. Aggregates observations per run.
11. Exports processed files and the quality report.

The main implementation is [pipeline.py](red/member1/collection/normalization/pipeline.py).

Supporting modules are:

| File | Purpose |
|---|---|
| [pcap_parser.py](red/member1/collection/parsers/pcap_parser.py) | Reads and validates pcap records |
| [app_log_parser.py](red/member1/collection/parsers/app_log_parser.py) | Parses the target application JSONL log |
| [flows.py](red/member1/collection/normalization/flows.py) | Reconstructs TCP flows and connection states |
| [timeutil.py](red/member1/collection/normalization/timeutil.py) | Normalizes timestamps |
| [labeling.py](red/member1/collection/normalization/labeling.py) | Associates events with runs and creates run summaries |
| [leakage.py](red/member1/collection/normalization/leakage.py) | Detects ground-truth fields and scenario-revealing values |

### Step 6 - Use the generated files correctly

#### Raw evidence

Under [data/raw/](red/member1/data/raw/):

- preserve original files;
- do not overwrite a previous session;
- use pcap and JSONL to investigate collection failures;
- verify SHA-256 hashes from `session_meta.json`.

#### Ground truth

Under [data/ground_truth/](red/member1/data/ground_truth/):

| File | Purpose |
|---|---|
| `runs.jsonl` | Complete execution metadata, time window, scenario, variant and approved session |
| `run_labels.csv` | One row per execution: run ID, scenario, variant and label |
| `event_labels.csv` | Maps event ID to run, scenario, variant and label |
| `event_labels.json` | JSON version of event labels |

Ground truth is a target and evaluation input only. It must not enter the feature matrix.

#### Processed evidence

Under [data/processed/](red/member1/data/processed/):

| File | Purpose |
|---|---|
| `events.csv` / `events.json` | Complete normalized event table |
| `model_observations.csv` / `.json` | Event features without ground-truth columns |
| `run_summaries.csv` | One behavioral observation vector per execution |
| `quarantine.jsonl` | Invalid or malformed records |
| `dataset_card.json` | Dataset counts, completeness and limitations |
| `quality_report.json` | Quality gate, missing values, leakage checks and baseline metrics |

For Member 2, use [run_summaries.csv](red/member1/data/processed/session_main/run_summaries.csv) joined to [run_labels.csv](red/member1/data/ground_truth/session_main/run_labels.csv). This is the primary representation because each example corresponds to one execution.

Do not randomly split `model_observations.csv` by row. Events from the same execution would cross into both training and testing.

### Step 7 - Generate or inspect documentation

```powershell
python docs/build_docs.py my_session
```

This regenerates:

- [data_dictionary.md](red/member1/docs/data_dictionary.md);
- [dataset_statistics.md](red/member1/docs/dataset_statistics.md);
- scenario documentation under [docs/scenarios/](red/member1/docs/scenarios/);
- [scenario_catalogue.json](red/member1/handoff/scenario_catalogue.json).

The data dictionary explains feature meaning, units and missing-value behavior. The schemas contain machine-readable field definitions:

- [event_schema_v1.0.0.json](red/member1/schemas/event_schema_v1.0.0.json);
- [ground_truth_schema_v1.0.0.json](red/member1/schemas/ground_truth_schema_v1.0.0.json).

### Step 8 - Validate quality

Run:

```powershell
python -m pytest -q
```

The test suite verifies:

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

The quality gate is recorded in [quality_report.json](red/member1/data/processed/session_main/quality_report.json).

### Step 9 - Handoff to Member 2

Member 2 should start with [member2_recommendation_model.md](red/member1/handoff/member2_recommendation_model.md).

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

Fit imputation and scaling inside each training fold, never on the full dataset. The existing baseline can be found in `quality_report.json`.

## Resetting generated data

To remove generated raw, processed and ground-truth sessions while preserving schemas and the replay sample:

```powershell
python -m lab.scripts.labctl reset --yes
```

The reset command will not delete `data/samples`.

## Troubleshooting

### `ModuleNotFoundError: fcntl`

The live laboratory uses Linux-only APIs. On Windows, use replay instead of live capture.

### `sniffer failed to start`

AF_PACKET is unavailable or the process lacks capture privileges. Use the replay command with `session_sample`.

### `capture_completeness.complete=false`

Do not accept or train on the session. The pcap lost or did not collect all expected flows. A new Linux live run is required.

### `REFUSED: scenarios require explicit human approval`

The live orchestrator requires `--approved-by "NAME"`. Replay does not execute scenarios and does not require this flag.

### `FileExistsError`

A session directory already exists. Use a new session ID. Session directories are never overwritten.

### Port already in use

Check which process owns ports `12080`, `12222`, `12121` or `13306`. Stop it before generating a live session.

## Repository directory map

| Directory | Responsibility |
|---|---|
| [lab/](red/member1/lab/) | Laboratory configuration, services, capture, isolation and orchestration |
| [scenarios/](red/member1/scenarios/) | Approved benign, reconnaissance and failed-auth scenario implementations |
| [collection/](red/member1/collection/) | Parsers, flow reconstruction, normalization, labeling and leakage detection |
| [schemas/](red/member1/schemas/) | Versioned machine-readable observation and ground-truth schemas |
| [data/raw/](red/member1/data/raw/) | Immutable session evidence |
| [data/processed/](red/member1/data/processed/) | Normalized events, features and validation reports |
| [data/ground_truth/](red/member1/data/ground_truth/) | Run and event labels, kept outside model feature exports |
| [data/samples/](red/member1/data/samples/) | Replay-only sample with raw, ground-truth and processed data |
| [docs/](red/member1/docs/) | Data dictionary, statistics, experiment journal and scenario specifications |
| [handoff/](red/member1/handoff/) | Member 2, Member 3 and Blue Team handoff files |
| [tests/](red/member1/tests/) | Automated schema, pipeline, isolation, reproducibility and leakage tests |

## Handoff files

- [Member 2 - scenario identification](red/member1/handoff/member2_recommendation_model.md)
- [Member 3 - dashboard and evaluation](red/member1/handoff/member3_dashboard.md)
- [Blue Team - event compatibility](red/member1/handoff/blue_team.md)
- [Approved scenario catalogue](red/member1/handoff/scenario_catalogue.json)

## Limitations

- All traffic is synthetic loopback traffic.
- The lab has one client and one target address.
- Repeated scenarios are regular and deterministic.
- Only 60 main-session runs are available: 20 per class.
- Only five repetitions exist per variant.
- No real enterprise packet loss, latency, routing or middlebox behavior exists.
- The run boundaries exist only in the laboratory; real-world telemetry will not provide them automatically.
- Perfect laboratory baseline scores do not imply real-world detection or recommendation performance.
