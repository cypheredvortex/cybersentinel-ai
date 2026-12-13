# CyberSentinel AI — Red Team Member 1 engineering report

## Scope change

This repository previously bundled all three Red Team roles: scenario
execution and log collection (Member 1), a trained `RandomForestClassifier`
recommender (Member 2), and a dashboard (Member 3). It has been reduced to
**Member 1's scope only**, at the owner's request, since the other two
members build and own their own components separately.

Removed: `core/recommender.py`, `model/` (trained pickle + training
script), the `RECOMMENDATION_CLASSES` label vocabulary in `core/schema.py`,
`scikit-learn` from `requirements.txt`, and the old
`dataset/recon_training_data.csv` (synthetic training data for the
recommender — not a Member 1 artifact).

Added: `core/dataset_builder.py`, which is Member 1's actual deliverable to
Member 2 — it consolidates every run's real, already-collected logs into a
versioned feature dataset (never a label vocabulary or a trained model).
A scenario-launch panel and a dataset-handoff panel were added to the
dashboard; the previous iteration of the dashboard was read-only and had no
way to actually launch a scenario from the browser, which did not meet the
stated requirement that running the lab end-to-end take no command beyond
`python main.py`.

## Architecture

The Flask app in `dashboard/app.py` exposes the authorized scenario
registry, launches a scenario in a background thread per request, streams
its events live over Server-Sent Events, and persists every run as
versioned JSON/CSV under `data/logs/` (via `core/log_collector.py`). Feature
extraction (`core/feature_extractor.py`) never reads the ground-truth
`label` field, so the computed feature vector shown live and stored per run
is exactly what a real monitoring pipeline — or Member 2's model — would
see. `core/dataset_builder.py` rebuilds the consolidated handoff dataset
on demand from whatever runs currently exist on disk; it is intentionally
idempotent and non-destructive of the underlying per-run logs.

Current run state is held in process memory (`RUNS`, guarded by a lock),
with disk as the durable record — a restart does not lose history, only
in-flight run status. Archived (disk-only) runs are summarized the same
way live runs are.

`requirements.txt`: Flask and pytest only. Validated with Python 3.12.3,
Flask 3.1.3, pytest 9.2.0.

## Interface

| View | Components and interactions |
| --- | --- |
| Launch panel | Scenario picker (populated from `GET /api/scenarios`), event-count input, Launch button. On submit, opens an SSE connection and shows a live progress bar, an event counter, and a scrolling feed of the most recent generated events (outcome-colored). Disabled while a run is active. |
| Handoff dataset panel | Current row count and last-build timestamp, a breakdown by scenario, a "Rebuild from logs" button (`POST /api/dataset/rebuild`), and CSV/JSON download buttons, disabled until a dataset exists. |
| Overview | Four metric cards, run-activity bar chart, outcome donut and legend, and the five most recent matching runs — unchanged from the prior iteration. |
| Run history | Scenario/date filters, ID/scenario search, status filter, sortable paginated table — unchanged. |
| Run inspection | Modal with run summary, per-event outcome/duration, search, pagination, expandable fields, CSV/JSON export — unchanged. |

Visual language (dark navigation rail, violet accents, neutral surfaces,
outcome colors, card/table/empty-state conventions) is unchanged from the
existing design system; the new panels reuse its tokens rather than
introducing new ones.

## Data integrity

Every value the dashboard shows is read from an actually-executed run or
an actually-rebuilt dataset file:

- Launch panel figures (event count, outcomes) come from real socket
  connections against the lab's own disposable loopback listeners
  (`scenarios/dummy_target.py`), not generated numbers.
- The handoff dataset is never auto-populated with placeholder rows: an
  empty `data/logs/` produces an empty dataset, shown as such, and a run
  with unreadable or missing logs is skipped with a stated reason rather
  than silently dropped or guessed at.
- No recommendation, confidence score, or "next scenario" suggestion is
  shown anywhere — that computation does not exist in this repository by
  design, since it is Member 2's component.

## Verification

Automated: `python -m pytest tests/ -v` — 14 tests, all passing. Coverage
includes scenario event generation for all three authorized scenarios,
feature-vector shape, dataset-builder correctness (including the
unreadable/missing-run skip path and CSV/JSON consistency), the dashboard's
archived-run summarization and export error handling (unchanged from the
prior iteration), and the new endpoints: `/api/scenarios`, launching a run
through to completion via the real HTTP API, rejecting an unknown
scenario, and `/api/dataset` status/rebuild/export round-tripping against
a real launched run.

Manual: ran `python main.py` against the real Flask dev server and drove
the HTTP API directly (not the test client) for `recon`, `auth_failure`,
and `baseline` launches, confirmed the SSE stream delivers real per-event
payloads followed by a `done` message carrying the final feature vector,
and confirmed `POST /api/dataset/rebuild` produces a `handoff_dataset.csv`/
`.json` whose rows match the scenarios actually launched. Found and fixed
one real bug in the process: `GET /api/runs/<run_id>` was not including the
event-count/outcome summary for a live (in-memory) run, only for archived
ones — now fixed so both paths return the same shape.

## Known limitations

- No authentication — acceptable for a single-operator local lab, not for
  any networked deployment.
- One run at a time from the launch panel (the button disables itself
  while a run is active); nothing stops a second run being started via a
  direct API call while one is in flight, since this lab assumes a single
  human operator.
- Screenshots were not regenerated after this scope change; the previous
  set showed the recommendation panel that no longer exists and has been
  removed rather than left inaccurate.
