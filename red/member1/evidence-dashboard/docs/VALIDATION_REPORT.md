# Member 1 validation report

This report records the earlier evidence implementation assessment. See the [current handover audit](../MEMBER_1_AUDIT_AND_HANDOVER_READINESS_REPORT.md) for the later archive capture and readiness decision.

## Initial assessment

The repository already had a single Flask entry point, a registry containing a benign baseline and two security scenarios, loopback disposable services, SSE, collector JSON/CSV, a run-history UI, and a flat Member 2 handoff. The saved workspace contained five archive envelopes. The existing handoff derived a scenario from the first usable event without checking the remainder of the run. Malformed typed fields could stop aggregation, and the flat export could not link features back to original event records. Execution status and request settings existed only in memory. There was no manifest, per-experiment report, or durable evidence-operation history.

## Requirements audit and final disposition

| Requirement | Initial | Final | Evidence, correction, and verification |
| --- | --- | --- | --- |
| A1 — two documented operational offensive scenarios | PARTIAL | PARTIAL | `recon` and `auth_failure` exist and appear in saved traces. The catalog and reports document their observations. Fresh execution of these two security scenarios was outside this verification. |
| A2 — structured records for future scenario selection | PARTIAL | PASS | Versioned experiment/event/analytical tables, scenario metadata, nullable fields, identifiers and provenance. Browser export loaded and joined in pandas. Historical launch parameters and tool versions are unavailable. |
| A3 — per-experiment documentation | FAIL | PASS for new runs | Downloadable JSON reports include hypothesis, event observations, validation findings, evidence hashes, approved configuration, Python version and lifecycle status. Tests verified successful and failed reports without process-local state. Legacy source files omit execution metadata. |
| A4 — history supporting independent baseline comparison | PARTIAL | PARTIAL | Historical categories, reference traffic and consistent outcomes are available. Supplied experiments lack matched comparison contexts and independent scenario-utility measurements. |
| Authorized target configuration and safety | PARTIAL | PARTIAL | The backend admits only explicitly confirmed runs against the fixed built-in loopback target, rejects invalid event counts, and allows one active run at a time. The browser shows the approved inputs. Configurable target authorization, independent service verification, a hard overall deadline, and safe cancellation remain absent. |
| Controlled execution and actual telemetry | PARTIAL | PARTIAL | A benign live baseline ran through the existing API. Existing archived security observations were processed and identified as archived. Offensive runs were not exercised here. |
| Raw evidence preservation | PARTIAL | PASS | Snapshots copy collector files byte-for-byte, including malformed evidence. An interrupted JSON replacement preserved the prior revision. Source download and archive hash checks verified preservation. |
| Structured normalization and validation | FAIL | PASS | UTC offsets, duplicates, mixed scenarios, foreign keys, missing values, invalid categories and types, malformed envelopes and empty snapshots checked. Automated fixtures exercised the failure paths. |
| Analytical aggregation with traceability | PARTIAL | PASS | Complete experiments reuse the existing feature extractor. Every experiment links to its report and source; normalized events resolve to original JSON array entries. pandas verified one-to-one and many-to-one joins. |
| Package export and SHA-256 verification | FAIL | PASS | Browser full download and automated experiment-package test. The CLI verified 22 archive payload members. An altered payload was rejected. |
| Member 2 integration contract | PARTIAL | PASS | Formats, keys, missing values and pandas examples documented in `MEMBER_2_DATA_HANDOFF.md`. |
| Member 1 operational UI | PARTIAL | PARTIAL | Dark overview and history plus evidence validation, catalog, downloads, audit history, and launch confirmation. Chrome covered historical workflow, narrow layout, and benign launch. Editable lab authorization and safe cancellation remain absent. |
| Accurate data and functional evidence controls | PARTIAL | PASS | Metrics derive from the snapshot, malformed data remains visible through findings, and downloads and validation use the same backend. Test fixtures are isolated from the dashboard's archive. |
| Durable audit trail | FAIL | PASS for new runs | SQLite records approval and configuration, start, completion or failure, validation and ZIP generation. Tests verified the terminal records after clearing the in-memory registry. Legacy runs predate the execution ledger. |
| Single-command startup | PARTIAL | PASS | `python main.py` started the Windows dashboard from an isolated copy with the shipped archive. Chrome connected successfully. WSL/Linux startup and automatic opening of a visible browser were not exercised. |
| Automated verification | PARTIAL | PARTIAL | 23 passed and 5 deselected. The deselected tests exercise the existing reconnaissance/authentication scenarios directly or through aggregation. No selected test failed. |
| Documentation and final audit | PARTIAL | PASS | README, architecture, scenario catalog, schema, Member 2 contract, safety and this validation report are available. |
| Member 2 model and Member 3 project dashboard | N/A | N/A | Team scope assigns these components to the respective members. |

## Verification evidence

- Windows Python 3.14, Flask 3.1.3, pytest 9.1.1, and pandas 3.0.3 were used in this verification. Chrome was driven headlessly with Playwright.
- The isolated test suite used temporary log directories. Its pytest selection deselected the five active security-scenario cases. The benign baseline ran through the existing launcher API and wrote collector evidence inside the test directory.
- Chrome opened overview and history, navigated to **Evidence & export**, validated the archive, expanded a run, downloaded its report and the full ZIP, and observed the SQLite audit result after reload. The evidence page fit a 390-pixel viewport without document-level horizontal overflow.
- Chrome dismissed and then accepted the review for a three-event benign baseline. The accepted run completed with a persisted lifecycle entry. Automated cases rejected an external address, alternate loopback address, hostname, unconfirmed launch, malformed or excessive counts, and a second active run. A collector initialization failure produced a downloadable report even without source event files.
- The supplied archive produced 5 experiments, 74 valid normalized events, 0 invalid events, 5 analytical rows, and 22 payload files. These counts describe the supplied evidence only. The verifier checked the ZIP and pandas joined all events and analytical rows to their experiments.

The evidence handoff is demonstrable. The complete Member 1 live execution acceptance criteria remain open.
