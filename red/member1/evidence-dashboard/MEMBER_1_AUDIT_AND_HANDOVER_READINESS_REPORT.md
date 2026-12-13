# Member 1 audit and handover readiness report

**CyberSentinel AI · EMSI engineering project · December 13, 2026**

## A. Executive summary

The verdict is **NOT READY — CRITICAL ISSUES** under the supplied rubric, because independent live reproducibility of the two required security scenarios remains unverified. The evidence handoff passed the receiver checks. The archive can be shared as a versioned integration sample and used to demonstrate preprocessing.

The final audited snapshot had **14 experiments, 189 valid normalized events, and 12 analytical rows**. All normalized source references resolved to the original collector records. All 49 payload hashes passed verification. The repository's existing feature CSV and JSON contain 8 consistent rows from an earlier build.

The readiness score is **76.4% (27.5 of 36 applicable points)**. The matrix records 25 passed, 5 partially passed, 1 failed, 5 unverified, and 2 outside Member 1's scope. Each matrix row contributes one point for PASS, half a point for PARTIAL, and zero for FAIL or NOT VERIFIED. The denominator excludes NOT APPLICABLE rows. The verdict follows the required acceptance gates independently of the percentage.

The initial read-only phase verified the receiver workflow and reproduced two evidence defects. Scoped exports could admit cross-experiment duplicates, and count mismatches could enter the analytical table. Corrections also added a normalized event browser, isolated pipeline test files, and covered transient Windows file-replacement errors. Existing evidence and stored datasets were left intact.

## B. Requirements compliance matrix

Statuses describe the final state. Severity reflects the outstanding gap when present. A dash means there is no outstanding defect for that row.

| ID | Requirement | Status | Evidence | Defect / gap | Severity |
|---|---|---|---|---|---|
| LAB-01 | Identify the lab, targets, services and authorization boundary | PASS | README, `docs/SAFETY.md`, scenario registry and target service | — | — |
| LAB-02 | Reproduce startup with documented dependencies | PASS | Windows entry point served Flask on a private test port using the existing loopback bind | WSL/Linux was outside the verified environment | Low |
| LAB-03 | Enforce approved target and explicit confirmation | PASS | API rejection cases for external and alternate addresses, hostname, and missing confirmation | Operator identity is outside the trusted single-user design | — |
| LAB-04 | Verify lab-level isolation independently | NOT VERIFIED | Bind and destination code inspected, loopback application listener observed | Host firewall, routing, packet capture, and isolation from other local processes were outside the available evidence | High |
| LAB-05 | Check prerequisites and enforce execution limits | PARTIAL | Worker handles failed setup, validates count and admits one run at a time | No preflight view, overall deadline or cancellation. Shared validation allows an event request beyond the reconnaissance collector's effective cap | Medium |
| SC-01 | Implement controlled reconnaissance and document its hypothesis | PASS | Registered worker, collector code, catalog and two archived traces | — | — |
| SC-02 | Implement controlled failed-authentication scenario and hypothesis | PASS | Registered worker, catalog and six archived traces containing denials | — | — |
| SC-03 | Independently reproduce live reconnaissance | NOT VERIFIED | One tracked complete archive and one legacy archive validated | No fresh live execution assessed | Critical |
| SC-04 | Independently reproduce live failed-authentication scenario | NOT VERIFIED | Four tracked complete archives and two legacy archives validated | No fresh live execution assessed | Critical |
| SC-05 | Record requested parameters, lifecycle and errors | PARTIAL | SQLite approval, start and terminal entries and reports, with successful and failure paths exercised for the baseline | Five legacy groups lack lifecycle records. A complete status alone does not establish that requested count was collected | Medium |
| SC-06 | Verify the benign reference workflow | PASS | Fresh three-event browser run, archive, inspection, validation and verified ZIP | — | — |
| TEL-01 | Capture application-level socket telemetry and identify the simulation | PASS | Live benign collector output and annotated archived event categories | — | — |
| TEL-02 | Independently corroborate security-scenario packet/service activity | NOT VERIFIED | Target-side packet and service logs absent from archive | The collector is application instrumentation and the security traces could only be corroborated against stored files and ledger records | High |
| TEL-03 | Preserve source files and correlate identities and UTC timestamps | PASS | 28 byte-matched source files, references, IDs and timezone checks | — | — |
| TEL-04 | Surface collector failures and missing telemetry | PASS | Two real partial baseline archives, failure tests, exclusions and bounded Windows replacement retry | Archived error details identify the exception type only | — |
| TEL-05 | Verify integrity and document trust limits | PASS | Package verifier, tamper regression, raw byte checks and SQLite package checksum | ZIP integrity is unsigned and does not authenticate archive origin | — |
| DATA-01 | Separate raw, normalized and analytical layers | PASS | ZIP manifest, `schema.json` and pandas-loaded tables | — | — |
| DATA-02 | Enforce schema, identifiers, timestamps and nullable fields | PASS | Validation fixtures and actual joins for all 189 events | — | — |
| DATA-03 | Detect duplicates and malformed records consistently | PASS | Full and scoped regression tests, quality findings and raw preservation | — | — |
| DATA-04 | Aggregate and trace eligible experiment features | PASS | One-to-one analytical join, ten documented features, count-mismatch and failed-run exclusions | — | — |
| EXP-01 | Export and verify full and selected evidence bundles | PASS | Full API ZIP, verification of each selected archive and benign browser ZIP | — | — |
| EXP-02 | Load and join outputs in pandas | PASS | Experiments, events and analytical CSV, legacy CSV/JSON equivalence and UTC parsing | — | — |
| EXP-03 | Provide reproducible preprocessing and distinguish snapshot freshness | PASS | Receiver instructions, qualified row comparison, stable payload checks and regenerated compatibility formats in scratch storage | — | — |
| INT-01 | Provide a usable Member 2 data contract and preprocessing guide | PASS | Schema, provenance, joins, dtypes and loading example in handoff documentation | — | — |
| INT-02 | Provide data sufficient for the recommendation objective | PARTIAL | Twelve experiment-level feature rows enable loading, integration and exploratory work | Small, imbalanced sample without comparative utility labels or matched contexts | High |
| INT-03 | Define the future inference boundary | PASS | `docs/MODEL_INTEGRATION.md` documents pending interface agreements and manual review | — | — |
| INT-04 | Check exported data for sensitive material | PARTIAL | Observed structured fields and exported scope inspected. The archive has no credential columns or separate credential files | Byte-preserved inputs require content review if the evidence source changes | Medium |
| UI-01 | Show overview, catalog and lab configuration | PASS | Dashboard, fixed target review and scenario catalog | — | — |
| UI-02 | Provide status, live progress, filters and run inspection | PARTIAL | Browser verified the baseline, history filter and actual progress | Fresh progress for both security scenarios remains unverified | High |
| UI-03 | Provide raw evidence, normalized events, reports, quality and export | PASS | Browser navigation and ZIP checks, plus normalized pagination and failure regression tests | — | — |
| UI-04 | Report progress and completion consistently for every accepted configuration | FAIL | Approved-count validation and scenario completion paths inspected | When the approved count exceeds the collector's effective cap, the runner can report completion with fewer recorded events | Medium |
| UI-05 | Record validation and export in the audit trail | PASS | Operational receipts, persisted entries and timestamped manifest | — | — |
| TEST-01 | Run isolated unit, pipeline, API and error coverage | PASS | Selected pytest suite passed with isolated output paths and regression tests | — | — |
| TEST-02 | Execute both required security workflows end to end | NOT VERIFIED | Five tests invoking the security scenarios were deselected | Independent live acceptance evidence remains open | Critical |
| DOC-01 | Document architecture, lab, schema, validation, handoff and integration | PASS | README and `docs/` plus this report | — | — |
| DOC-02 | Document known target, evidence and inference limitations | PASS | Safety, architecture, feature definitions and future interface boundary | — | — |
| SCOPE-01 | Deliver Member 2's trained model | NOT APPLICABLE | Assigned to Member 2 | — | — |
| SCOPE-02 | Deliver Member 3's final project dashboard | NOT APPLICABLE | Assigned to Member 3 | — | — |

## C. Architecture assessment

```mermaid
flowchart LR
    A[Operator review in Flask dashboard] --> B[Existing controlled scenario]
    B --> C[Per-run collector JSON and CSV]
    B --> D[SQLite lifecycle records]
    C --> E[Archived snapshot]
    D --> E
    E --> F[Event validation and normalization]
    F --> G[Normalized events and experiment reports]
    F --> H[Eligible experiment-level features]
    G --> I[Verified handoff ZIP]
    H --> I
    H --> J[Compatibility CSV and JSON]
    I --> K[Member 2 offline receiver]
```

The Flask process owns live state and the single-active-run lock. The collector retains JSON as the normalization source, CSV as its companion, and SQLite as lifecycle and operation history. Evidence snapshots capture file bytes and read execution records while dashboard admission is locked. The in-memory ZIP builder verifies membership and SHA-256 before handing the package to the browser.

The design is appropriate for a small single-operator archive. Multiple worker processes would not share the run lock. Full snapshots and ZIP building materialize evidence in memory. Direct file access and out-of-process modifications fall outside the process locks. The code and some descriptions keep both a legacy feature export and the richer ZIP. Use the ZIP for evidence and auditability.

## D. Scenario assessment

| Scenario | Archived observations | Runtime and provenance assessment |
|---|---|---|
| Controlled reconnaissance | 2 experiments, 40 TCP probe observations, all recorded as successful. One experiment has tracked completion and 20 requested events. | Sources implement loopback application socket observations. One archive predates the ledger. Fresh live reproduction and independent target-side corroboration remain open. The shared approved-count range exceeds the scenario's effective cap. |
| Simulated authentication failures | 6 experiments, 86 login observations, 74 failed and 12 successful. Four experiments have tracked completion. | Sources implement a disposable service with a simulated authentication protocol. Two archives lack lifecycle metadata. Recorded denials characterize the lab service. Fresh live reproduction remains open. |
| Benign baseline | 6 archived experiments, 63 successful connection observations. Four entered analytical export. | A separate fresh three-event browser run completed on the isolated server and was packaged successfully. Two earlier archived baseline runs ended in `PermissionError`, with 10 and 5 observed events from 12 requested for each. |

Scenario traces depend on scheduling and local host conditions. The repeatability criteria are consistent observable behavior and traceability. Individual timings and raw bytes can vary. The preserved lifecycle records show an exception class for the two historical Windows failures. A previous pipeline run reproduced a Windows access-denied error at collector JSON replacement. The retry regression simulated that class of transient sharing failure and a persistent failure. The archived ledger does not establish the exact filesystem operation behind both historical errors.

## E. Telemetry and evidence assessment

| Category | What the audit verified |
|---|---|
| Laboratory telemetry | Application observations from disposable loopback socket activity. The audit executed a benign reference and inspected archived security observations. Available fields include timestamps, outcomes, destination details and durations. |
| Application execution metadata | SQLite approval and lifecycle records, the fixed target, requested events, Python version where recorded, and per-export audit metadata. Reports retain nulls for unavailable legacy facts. |
| Synthetic test data | Temporary fixtures exercised duplicates, malformed JSON, mismatched counts, validation exclusions, tamper detection and transient Windows errors. They were kept out of the audited archive. |
| Intentional scenario simulation | The lab services and the authentication protocol are artificial. Socket observations are collected through application code. Ground-truth labels and some context originate with the scenario code. |

Original hashes were compared before and after each archive pass. The final archive check confirmed 58 source, derived and audit files were unchanged by that pass. Each of the 28 ZIP source members matched the copied original bytes and its experiment report hash. Each normalized JSONL row resolved to the expected event ID at the recorded raw JSON index. The archive contains no packet captures, host sensor feeds or independent service logs. Its integrity hashes establish byte consistency, while custody and origin require separate evidence.

## F. Dataset quality assessment

The initial read-only pass observed 10 experiments, 134 valid events and 9 analytical rows. Additional runs appeared in the existing workspace before the final capture. The following figures describe the **final captured archive**, independently of the benign run generated in scratch storage.

| Scenario | Experiments | Observed and valid events | Analytical rows |
|---|---:|---:|---:|
| Benign baseline | 6 | 63 | 4 |
| Reconnaissance | 2 | 40 | 2 |
| Authentication failures | 6 | 86 | 6 |
| **Total** | **14** | **189** | **12** |

- **Invalid records and duplicates** were both 0. The snapshot had 0 schema findings and 2 analytical exclusions for tracked runs that failed. Explicit regression fixtures exercised malformed and duplicate records separately.
- **Missing values** numbered 189 each for `source_port`, `service` and `tool`. All other normalized event fields were populated. Five legacy experiments lacked tracked launch metadata.
- **Analytical features** are `events_per_minute`, `unique_dest_ports`, `unique_dest_ips`, `failed_ratio`, `timeout_ratio`, `avg_payload_size`, `avg_duration_ms`, `protocol_diversity`, `inter_event_std_ms` and `off_hours_ratio`. The row also contains experiment ID, scenario ID and event count. Definitions are in [DATA_SCHEMA.md](docs/DATA_SCHEMA.md).
- **Verified files** included 49 manifest-covered payload members. pandas loaded experiments (14 × 18), normalized events (189 × 16) and analytical records (12 × 13). Unique event and experiment IDs, time parsing, raw references, and many-to-one and one-to-one joins passed.
- **Compatibility files** contain 8 rows and 13 columns in both CSV and JSON, with 4 authentication, 3 baseline and 1 reconnaissance row. Those two files matched each other. Four eligible experiment IDs in the final archive were absent from that earlier build.

## G. Member 2 handover assessment

1. **Can Member 2 load the dataset?** Yes. The documented pandas load and both joins worked with the audited ZIP.
2. **Can Member 2 understand the schema?** Yes. The versioned package defines tables, field meanings, null handling and relationships. The feature formulas and compatibility field names are documented.
3. **Can Member 2 trace observations to experiments?** Yes. Every verified event joined to one experiment, and its raw pointer resolved to the source event. Every analytical row joined to one experiment.
4. **Can Member 2 reproduce preprocessing?** Yes for this schema with the supplied Python code and traces. Eligibility, feature formulas, UTC normalization, and duplicate handling are documented. Release identifiers and timestamps vary between exports.
5. **Is the data sufficient to begin model development?** Yes for ingestion, schema tests, join checks and exploratory baselines. It cannot substantiate a recommendation model's relative utility, generalization, or prospective performance.
6. **Which limitations matter?** Small classes, correlated events within runs, toy services, missing sensor fields, incomplete legacy launch metadata, stale compatibility files, and historical scenario identity as an observation. Use an experiment-level split and agree on outcome definitions and a matched evaluation design before presenting model results.
7. **Which inference agreements remain?** Observation source and window, feature version and ordering, pre-inference field availability, handling of nulls and abstentions, output meaning, evaluation criteria, model interface ownership, and operator review. See [MODEL_INTEGRATION.md](docs/MODEL_INTEGRATION.md).

## H. Operational interface assessment

| Assessment | Observed or inspected behavior |
|---|---|
| Functional | Overview, catalog, fixed-target review, launch cancellation before admission, benign live progress, history and recorded event inspection, normalized event page, evidence links, snapshot validation receipt, experiment ZIP, compatibility rebuild/download, and audit entries. |
| Partial | Laboratory configuration is read-only to the operator. The interface has no end-to-end deadline or safe cancellation after launch. Live UI behavior for the two security scenarios was reviewed in source and archive, without fresh runs. |
| Known discrepancy | The launch form's generic count bound exceeds the effective reconnaissance cap. A run can finish with fewer recorded events than requested. The evidence pipeline now preserves the events and excludes the affected analytical row. |

## I. Test results

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
python -m pytest -q -p no:cacheprovider tests -k 'not test_recon_scenario_generates_events and not test_auth_failure_scenario_has_failures_then_success and not test_feature_extraction_shapes and not test_dataset_builder_produces_one_row_per_readable_run and not test_dataset_builder_writes_consistent_csv_and_json'
```

- **Initial suite** reported 23 passed and 5 deselected. **Final suite** reported 28 passed and 5 deselected. The five deselected cases execute the security scenarios directly or indirectly. The pipeline module now uses temporary output directories by default.
- **Functional test** used Python 3.14 on Windows, the documented entry point with a private loopback test port, and Microsoft Edge via Playwright. It verified a fresh benign baseline through normalized evidence review, validation and verified package download, feature CSV/JSON downloads, and run-history search. The production listener and archive were left in place.
- **Archive receiver test** used Flask's test client with scratch copies, Python archive and hash tooling, and pandas 3.0.3. The full and scoped packages passed integrity verification. The test followed every source pointer and checked the actual legacy exports and dataset.
- **Error cases** covered rejected targets, confirmation and invalid event counts, an occupied run slot, collector initialization failure, malformed and duplicate events, failed ZIP integrity, unknown and in-progress experiment exports, count mismatch, pagination bounds and Windows replacement failures. Browser downloads determine the final destination, so operating-system rejection of a user-selected download path was outside the application-level verification.

## J. Critical blockers

- Independent, complete execution evidence for the two required security scenarios is missing from this audit. Existing archives demonstrate the data path and show tracked successes. They do not independently establish repeatability or the live isolation boundary.
- The supplied feature data is ready for integration and limited exploration. It lacks the comparative outcomes and sample coverage needed to support a recommendation-quality claim.

## K. Recommended corrections

| Priority | File or component | Issue and correction | Verification |
|---|---|---|---|
| P0 | `core/evidence.py`, `dashboard/app.py`, `core/dataset_builder.py` | **Fixed.** Scope selection previously removed the comparison set for duplicate IDs. Scoped outputs now use archive-wide duplicate counts and include only their own source files. | Synthetic duplicate fixtures across two groups. Full and scoped archive ZIPs. |
| P1 | `core/evidence.py` and `docs/DATA_SCHEMA.md` | **Fixed.** Tracked executions with an approved/recorded count mismatch are excluded from analytics. Valid events and source files remain available. | Regression fixture for a completed run with one event and two approved. |
| P1 | `core/log_collector.py` and pipeline tests | **Fixed and tested for JSON replacement.** Handle transient Windows replacement errors within a bounded retry. Isolate all pipeline test files. | Inject a transient sharing error and persistent failure. Verify append on recovery and preservation of earlier evidence if retries fail. |
| P1 | Laboratory acceptance evidence and `docs/SAFETY.md` | **Open.** Record supervised live acceptance and independent evidence of the lab isolation boundary for both required scenarios. | Match signed-off run records, actual telemetry, source hashes and receiver checks for repeated runs. |
| P1 | Member 2 evaluation data | **Open.** Agree on the observation unit, comparison outcomes and evaluation design before model-quality claims. | Demonstrate reproducible grouped evaluation using prospectively agreed observations and quality criteria. |
| P2 | `dashboard/templates/normalized_events.html` and `dashboard/app.py` | **Fixed.** Add a read-only normalized event browser aligned with exported validation, separate from recorded events. | API fixture for pagination and source pointers, and browser baseline review. |
| P2 | Launch configuration and lifecycle reporting | **Open.** Align advertised configuration bounds and terminal reporting with the existing operational limit of each scenario. | Confirm consistency of approved count, operator feedback, report and analytical eligibility. |
| P2 | Existing `dataset/handoff_dataset.csv` and JSON | **Documented.** Compatibility files lag the audited archive. Deliver a new verified ZIP or build a new compatibility snapshot for the receiver. | Compare member counts and experiment IDs at delivery. |
| P3 | `docs/MODEL_INTEGRATION.md` and schema/handoff docs | **Fixed.** Document inference agreements, exact feature meanings and snapshot freshness. | Check documentation against pandas loading and current export schema. |

## L. Final handover decision

**NOT READY — CRITICAL ISSUES**

The audit verified the Member 2 data contract and repaired the evidence-validation defects it reproduced. The 14-experiment archive is usable for integration, preprocessing and exploratory analysis. Under the supplied rubric, final acceptance still requires independent live reproducibility and isolation evidence for the two required scenarios. Existing archived successes and a fresh benign demonstration do not establish that gate.
