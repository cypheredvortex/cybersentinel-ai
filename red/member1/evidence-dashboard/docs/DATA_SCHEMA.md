# Evidence package schema 1.0.0

The package and legacy collector each use an independent schema version. This package reads collector envelopes with schema `1.0.0`. Every export includes `schema.json` for field types, categories, and relationships.

## Normalized events

| Fields | Type and meaning |
| --- | --- |
| `event_id` | Unique event identifier. All occurrences of repeated valid IDs are excluded from a snapshot. |
| `experiment_id`, `scenario_id` | Experiment identifier and scenario key. The legacy fields are `run_id` and `scenario`. |
| `timestamp` | Timezone-aware ISO 8601, normalized to UTC. |
| `event_type` | Recorded category such as `connection`, `port_probe` or `login_attempt`. |
| `source_ip`, `dest_ip` | Observed IP address or null. |
| `source_port`, `dest_port` | Integer from 0 to 65535 or null. |
| `protocol`, `service`, `tool` | Recorded protocol (`tcp` or `udp`), service, and tool identifier or null. |
| `status` | Recorded event outcome `success`, `failed` or `timeout`. |
| `payload_size`, `duration_ms` | Collector's nonnegative payload counter and measured duration in milliseconds, or null. The payload counter is collector-defined. |
| `raw_evidence_ref` | ZIP member path followed by a JSON pointer such as `raw_logs/0001/collector.json#/events/0`. The raw array index is zero-based. |

Missing optional fields remain JSON `null` and blank in CSV. Text fields that begin with spreadsheet formula prefixes receive a leading apostrophe in CSV. Use the JSON report for the exact experiment ID if a malformed source filename required presentation escaping. The source collector label remains in the original evidence.

## Experiments and analytical rows

`experiments.csv` has one row per discovered archived evidence group or audited run. The key is `experiment_id`, which is the source filename stem when collector files exist. `state` expresses the evidence review result (`observed`, `partial`, `empty` or `unreadable`). `first_event_at` and `last_event_at` summarize valid event timestamps. Audited runs include lifecycle timestamps, requested event count, and outcome (`complete`, `error`, or `unconfirmed` if a terminal transition was never committed). Legacy archives retain blanks in these fields. `observed_destinations` is a JSON array inside a CSV field. `report_path` resolves to the JSON experiment report. The report lists source files, checksums, observed counts and outcomes, validation findings, scenario metadata, and `approved_configuration` when available.

`analytical.csv` contains at most one row for each experiment eligible for aggregation. It has `experiment_id`, recorded `scenario_id`, `n_events`, and numerical features. Eligibility requires valid events and non-null destination port, destination IP address, protocol, payload size, and duration for every event. Tracked runs with an error, an unconfirmed terminal status, or an approved event count that differs from the observed count are excluded. Valid normalized events and original files remain available.

| Feature | Calculation |
| --- | --- |
| `events_per_minute` | Event count divided by elapsed minutes between the first and last event, using a minimum span of one millisecond |
| `unique_dest_ports`, `unique_dest_ips`, `protocol_diversity` | Distinct recorded destination ports, destination IP addresses, and protocols, respectively |
| `failed_ratio` | Fraction of events with outcome `failed` or `timeout` |
| `timeout_ratio` | Fraction of events with outcome `timeout` |
| `avg_payload_size`, `avg_duration_ms` | Mean of the collector-defined byte count and duration in milliseconds, respectively |
| `inter_event_std_ms` | Population standard deviation of elapsed milliseconds between consecutive UTC event timestamps, zero with fewer than two intervals |
| `off_hours_ratio` | Fraction of events before 06:00 or at or after 22:00 UTC |

`quality.json` has counts for observed, valid, invalid, and duplicate events, per-field missing-value counts, findings with source pointers, and analytical exclusions. Duplicate counts are a subset of invalid events. Missing counts include candidate event objects even when another field invalidates the event. A malformed envelope can yield a source-level finding and zero countable events. Duplicate detection always considers the full archived snapshot. A single-experiment export counts and includes only the selected experiment's records and files.
