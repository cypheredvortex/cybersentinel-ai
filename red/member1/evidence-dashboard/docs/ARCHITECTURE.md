# Architecture

`main.py` starts the existing Flask dashboard on `127.0.0.1:5050`. It loads the app, initializes the audit database, and binds the server before opening the browser. Both the existing run history and the evidence workspace are served by the same process.

```mermaid
flowchart LR
    A[Existing scenario collectors] --> B[Per-run collector JSON and CSV]
    B --> C[Archived evidence snapshot]
    C --> D[Validation and normalization]
    D --> E[Experiment reports and event records]
    D --> F[Run-level analytical aggregates]
    C --> G[Handoff ZIP]
    E --> G
    F --> G
    G --> H[SHA-256 verification]
    D --> I[SQLite evidence audit]
    H --> I
```

| Component | Responsibility |
| --- | --- |
| `scenarios/` | Existing scenario registry, local target service, and application telemetry generation. |
| `core/log_collector.py` | Existing disk collector and consistent byte snapshots taken between collector writes. |
| `core/evidence.py` | Source envelope validation, event normalization, exclusions, experiment summaries, and aggregate eligibility. |
| `core/feature_extractor.py` | Existing calculation of experiment-level features from eligible events. |
| `core/handoff.py` | Scenario metadata, reports, ZIP assembly, checksum verification, and durable evidence-operation history. |
| `core/dataset_builder.py` | Compatibility CSV/JSON with legacy column names, rebuilt from validated analytical rows. |
| `dashboard/` | Existing operations UI and a server-rendered evidence workspace. |

The evidence snapshot excludes runs currently queued, running, or being finalized by the dashboard. JSON is the authoritative normalization input and the collector CSV is retained as companion evidence when present. The collector stages each new JSON revision before replacing the previous one. On Windows it retries access-denied and sharing-violation replacement errors up to three times. The prior JSON remains available if replacement fails. If CSV writing fails after JSON commits, the authoritative event remains available. The package copies both source formats as bytes, and the quality report identifies why normalized records or analytical rows were excluded.

The package uses experiment IDs to relate one experiment to many events. Every normalized event cites the member and array index of the original JSON record. ZIP downloads are assembled in memory, verified before response, and recorded in the audit database. SQLite holds operation summaries and checksums. Browser downloads hold the ZIP itself. This design targets a small single-operator laboratory.

The process-local registry still owns live progress and the single-active-run lock. SQLite persists the approved scenario, fixed target, requested count, Python version, and lifecycle transitions. Reports use these records after a restart. If a process exits before committing a terminal transition, the report shows an unconfirmed outcome. Older collector logs predate this ledger and retain unknown launch settings and execution outcome. Report event timestamps and event outcomes are observations with their own fields.
