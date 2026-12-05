# Handoff -> Blue Team

**Contract:** `schemas/event_schema_v1.0.0.json` (versioned; any change will bump the version, nothing is silently altered).
**Compatible samples:** `data/samples/processed/session_sample/events.csv|json` (887 events) and `data/processed/session_main/` (4436 events).
**Ground truth for evaluation:** `data/ground_truth/<session>/` - kept apart; use for scoring only.

## Features actually available (and units)
`destination_port` (port), `protocol` (tcp only), `event_type`, `connection_state` (flows), `service` (derived from port map), `duration` (s),
`packet_count` (packets, outgoing loopback copy of both directions), `byte_count` (TCP payload bytes), `auth_result`, `http_status`.
Not model features (identifiers/constant): event_id, timestamp_utc, addresses, source_port, collection_source, duplicate flags.

## Compatibility gaps - do NOT assume your dataset has the same schema
* No TCP flag counts, TTL, window size, inter-arrival times, forward/backward byte split, payload content, TLS data, user/host identity.
* All traffic is 127.0.0.1 <-> 127.0.0.1: address fields carry no signal; public datasets (CIC-IDS, UNSW-NB15, ...) have varied addresses and many more features, so a model trained on one will not transfer to the other without an explicit feature mapping.
* Flow-level fields exist only for `tcp_flow` events; application events (`auth_attempt`, `http_request`) have them null by design.
* Only 3 classes (benign, reconnaissance, failed_authentication) and one attack family each; no volumetric DoS, exploitation or exfiltration.
* Per-run unit (`run_summaries.csv`) exists only in the lab; real telemetry has no run boundaries.
* Traffic is synthetic and highly regular; do not report results on it as representative of enterprise networks.

Per the brief (R2), evaluate detectors on scenario variants **not used in training** (e.g. train on 3 variants per scenario, test on the 4th).
