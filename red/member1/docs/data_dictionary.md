# Data dictionary - event schema v1.0.0

One row per observed event (`events.csv` / `events.json`). `model_feature = True` columns are the ONLY columns in `model_observations.*`.
`scenario_reference`, `label`, `scenario_id`, `variant`, `run_id` are ground truth: they exist only under `data/ground_truth/` (schema `ground_truth_schema_v1.0.0.json`) and are joined by `event_id`. The brief's suggested `scenario_reference` field was deliberately moved there to prevent leakage.

CSV missing values = empty cell; JSON missing values = `null`.

| Field | Type | Unit | Mandatory | Model feature | Description | Missing-value policy | Validation | Justification |
|---|---|---|---|---|---|---|---|---|
| `event_id` | string | none | yes | no | Stable deterministic event identifier (sha1 of content + occurrence index) | never missing | pattern ^evt_[0-9a-f]{16}$ | Join key for ground truth, dashboard and replay |
| `timestamp_utc` | string | UTC datetime | yes | no | Event start time, UTC, ISO-8601 with microseconds and Z suffix | never missing; record quarantined if unparseable | regex ^YYYY-MM-DDTHH:MM:SS.ffffffZ$ | Needed for ordering and windowing; flow start time for flows |
| `source_address` | string | IPv4 | yes | no | IPv4 address of the connection initiator (client) | never missing | valid IPv4 | Observed in packet headers and app log |
| `destination_address` | string | IPv4 | yes | no | IPv4 address of the contacted host | never missing | valid IPv4 | Observed in packet headers and app log |
| `source_port` | integer | port | yes | no | TCP source (ephemeral) port | never missing | 0-65535 | Observed; needed to correlate pcap flows with app events |
| `destination_port` | integer | port | yes | yes | TCP destination port | never missing | 0-65535 | Observed; the key feature distinguishing sweeps from targeted use |
| `protocol` | string | none | yes | yes | Transport protocol | never missing | enum [tcp] | Only TCP is generated/observed in this lab |
| `event_type` | string | none | yes | yes | Kind of observation: network flow, authentication attempt, or HTTP request | never missing | enum | Separates network-level from application-level evidence |
| `connection_state` | string/null | category | conditional | yes | TCP flow outcome derived from flags: rejected (SYN answered by RST), established_closed (FIN seen), established_reset (RST after handshake), established_open (no FIN/RST captured), incomplete (SYN unanswered) | null for application events (not applicable) | enum or null; mandatory for tcp_flow | Observed from packet flags; core signal for port sweeps |
| `service` | string | category | yes | yes | Service name derived from the lab port map; 'unknown' if the port is not a configured service | 'unknown' when not mapped (never null) | enum | Derived (not directly observed on closed ports); documented as lab port-map lookup |
| `duration` | number/null | seconds | conditional | yes | Seconds between first and last captured packet of the flow | null for application events | number >= 0; mandatory for tcp_flow | Observed from packet timestamps (software timestamps, microsecond resolution) |
| `packet_count` | integer/null | packets | conditional | yes | Packets in the flow, both directions (outgoing loopback copy only) | null for application events | integer >= 1; mandatory for tcp_flow | Observed from pcap |
| `byte_count` | integer/null | bytes | conditional | yes | TCP payload bytes in the flow, both directions (headers excluded) | null for application events | integer >= 0; mandatory for tcp_flow | Observed from pcap orig_len minus headers |
| `auth_result` | string/null | category | conditional | yes | Outcome of an authentication attempt as logged by the target | null unless event_type == auth_attempt | enum or null; mandatory for auth_attempt | Observed in target application log |
| `http_status` | integer/null | HTTP status | conditional | yes | HTTP status code returned by the simulated web app | null unless the event comes from http_sim | integer 100-599 or null | Observed in target application log |
| `collection_source` | string | category | yes | no | Collector that produced the event | never missing | enum | Provenance |
| `is_duplicate` | boolean | none | yes | no | True when an identical earlier event exists (flagged, never deleted) | never missing; false by default | boolean | Duplicate handling without destroying evidence |
| `duplicate_of` | string/null | none | conditional | no | event_id of the first identical event when is_duplicate is true | null when is_duplicate is false | evt_ pattern or null | Traceability |

## Fields from the brief that are NOT provided

None of the 15 suggested fields is invented. `scenario_reference` is ground truth (see above). All others exist. Fields that are inherently unavailable at application level (`packet_count`, `byte_count`, `duration`, `connection_state`) are null for application events rather than estimated.

## Fields commonly present in other datasets but NOT observable here

TCP flag counts, TTL, window sizes, inter-arrival statistics, bidirectional byte split, payload content, MAC addresses, TLS metadata, geo/ASN information, process/host identity. See `handoff/blue_team.md` for compatibility gaps.
