# Handoff -> Red Team Member 3 (dashboard / evaluation)

Member 1's local operator interface (`operator_app.py`, `operator_ui.html`; usage in `docs/operator_guide.md`) is scoped to lab operations and experiment evidence. It does not replace this project-level dashboard/evaluation responsibility or introduce a competing analytics model.

* **Scenario metadata:** `handoff/scenario_catalogue.json`, `docs/scenarios/*.md` (spec + measured observations), `data/ground_truth/<session>/runs.jsonl` (start/end UTC, parameters, approver, connection counts per run).
* **Structured logs:** `data/processed/<session>/events.json` (all events, schema v1.0.0), `quarantine.jsonl` (malformed records, empty for the delivered sessions).
* **Stable identifiers:** `event_id` = `evt_` + 16 hex of SHA-1 over event content + occurrence index; identical across replays of the same raw input (tested). `run_id` = `run_NNNN` (seed-shuffled order).
* **Statistics:** `data/processed/<session>/dataset_card.json`, `docs/dataset_statistics.md`.
* **Collection / replay:** the [repository-root README](../../../README.md); raw evidence per session in `red/member1/data/raw/<session>/` (`capture.pcap` opens in Wireshark, `target_app.log.jsonl`, `isolation_report.json`, `session_meta.json` with SHA-256 of raw files).
* Timestamps are UTC ISO-8601 with microseconds; flow events are stamped at their first packet, so a flow's end is `timestamp_utc + duration`.
* Show `capture_completeness` from the dataset card: expected flows must equal observed flows (3995/3995 in `session_main`).
