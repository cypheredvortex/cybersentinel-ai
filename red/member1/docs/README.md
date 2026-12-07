# Member 1 Documentation Index

Use the repository [README](../../../README.md) for setup, replay/live commands, the complete data lifecycle, and troubleshooting. This index helps operators and project contributors find the more detailed references.

## Start by role

| Audience | Read first | Then use |
|---|---|---|
| Operator or presenter | [Operator guide](operator_guide.md) | Repository README: graphical operator interface and presentation walkthrough |
| Lab maintainer | [Architecture](../lab/architecture/architecture.md) and [lab configuration](../lab/configuration/lab.json) | Scenario specifications and isolation tests |
| Data consumer / model developer | [Data dictionary](data_dictionary.md) | [Member 2 handoff](../handoff/member2_recommendation_model.md), dataset card, and quality report for the selected session |
| Blue Team integration | [Blue Team handoff](../handoff/blue_team.md) | Event schema and data dictionary |
| Dashboard / evaluation developer | [Member 3 handoff](../handoff/member3_dashboard.md) | Dataset statistics and session artifacts |
| Reviewer | [Architecture](../lab/architecture/architecture.md) | Schemas, experiment journal, quality reports, tests, and handoffs |

## Reference inventory

| Reference | Purpose |
|---|---|
| [Operator guide](operator_guide.md) | Interface map, workflows, method distinctions, data locations, safety, platform support, and troubleshooting |
| [Architecture](../lab/architecture/architecture.md) | Single-host topology, service and component inventory, isolation verification, and limitations |
| [Lab inventory](../lab/architecture/inventory.json) | Machine-readable lab component inventory |
| [Lab configuration](../lab/configuration/lab.json) | Loopback target, approved service ports, connection limits, and synthetic identities |
| [Event schema](../schemas/event_schema_v1.0.0.json) | Versioned normalized-observation contract |
| [Ground-truth schema](../schemas/ground_truth_schema_v1.0.0.json) | Versioned label and run-manifest contract |
| [Data dictionary](data_dictionary.md) | Field definitions, feature/label separation, units, missing-value policy, and constraints |
| [Scenario catalogue](../handoff/scenario_catalogue.json) | Approved scenario identifiers, variants, expected behavior, and labels |
| [S0 benign scenario](scenarios/S0_BENIGN.md) | Benign activity plan and expected observations |
| [S1 reconnaissance scenario](scenarios/S1_RECON.md) | Bounded local reconnaissance plan and expected observations |
| [S2 failed-auth scenario](scenarios/S2_FAILED_AUTH.md) | Synthetic authentication activity and expected observations |
| [Experiment journal](experiment_journal.md) | Session history and recorded experiment notes |
| [Dataset statistics](dataset_statistics.md) | Generated dataset counts and summary statistics; check the session-specific outputs for current values |
| [Member 2 handoff](../handoff/member2_recommendation_model.md) | Recommended observation/label joins, target definition, split guidance, and limitations |
| [Member 3 handoff](../handoff/member3_dashboard.md) | Dashboard integration boundaries and artifact contract |
| [Blue Team handoff](../handoff/blue_team.md) | Available telemetry and compatibility gaps for downstream detection |

## Data artifacts are session-specific

Raw evidence, ground truth, and processed outputs are stored in parallel session directories under `data/raw/`, `data/ground_truth/`, and `data/processed/`. Each processed session includes its own dataset card and quality report. Read those artifacts for the status of that session; documentation snapshots can become stale when new sessions are generated.

`data/samples/` is the committed replay fixture. The GUI creates new `gui_replay_*` sessions without modifying this fixture. Session output directories are retained as evidence; review generated files before committing or packaging them. Do not use `labctl reset` unless you intend to remove every generated session outside `data/samples/`.

## Change and delivery checks

When changing event or ground-truth fields, update the corresponding versioned schema, data dictionary, pipeline validation, and tests together. Do not move ground-truth columns into model-observation exports. Keep scenario scope loopback-only and review the isolation tests whenever lab configuration or execution changes.

From `red/member1`, run `python -m pytest -q`. On Windows, the Linux AF_PACKET capture check is expected to be unavailable; use the replay path. Review `git status` before delivery so generated session evidence and explicit exports are included or excluded intentionally.
