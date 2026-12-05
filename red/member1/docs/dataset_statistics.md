# Dataset statistics - 1.0.0+redteam_20261205T162535Z_fdaf3a4de9f84a8e9893456ca2ca6df7

Generated: 2026-12-05  
Collection method: python AF_PACKET on lo, outgoing frames only, headers truncated to 80 bytes; plus target application JSONL log  
Scenario source: Scenarios S0_BENIGN, S1_RECON, S2_FAILED_AUTH executed in the loopback lab (see lab/ and scenarios/)

* Events: **4436** ({'tcp_flow': 3995, 'auth_attempt': 260, 'http_request': 181}); duplicates flagged: 0; quarantined: 0
* Capture completeness: {'expected_flows_from_client_attempts': 3995, 'observed_flows': 3995, 'missing_flows': 0, 'kernel_packet_drops': 0, 'complete': True}
* Event-level class distribution: {'reconnaissance': 3481, 'failed_authentication': 620, 'benign': 335}
* Run-level class distribution: {'failed_authentication': 20, 'reconnaissance': 20, 'benign': 20} (60 runs)
* Feature list (model input): ['destination_port', 'protocol', 'event_type', 'connection_state', 'service', 'duration', 'packet_count', 'byte_count', 'auth_result', 'http_status']

## Missing values per field (structural nulls, see policy)

| Field | Nulls |
|---|---|
| event_id | 0 |
| timestamp_utc | 0 |
| source_address | 0 |
| destination_address | 0 |
| source_port | 0 |
| destination_port | 0 |
| protocol | 0 |
| event_type | 0 |
| connection_state | 441 |
| service | 0 |
| duration | 441 |
| packet_count | 441 |
| byte_count | 441 |
| auth_result | 4176 |
| http_status | 4125 |
| collection_source | 0 |
| is_duplicate | 0 |
| duplicate_of | 4436 |

## Class imbalance warning
Event-level classes are imbalanced because reconnaissance emits one event per probed port (a sweep = ~300 events) whereas benign runs emit ~10-30. Run-level (`run_summaries.csv`) is balanced 20/20/20 and is the recommended unit for scenario-recommendation training. Evaluate by run, not by event, to avoid optimistic splits.

## Known limitations
* Synthetic loopback traffic from a Python simulator; not representative of real enterprise traffic.
* Software timestamps from a user-space capture; ordering accurate to ~ms, not NIC-level.
* Loopback has no packet loss, latency, MTU effects, or middleboxes.
* Single target, single client address (127.0.0.1): address fields carry no signal.
* destination_address of application events is the configured listen address.
* Payloads are not stored; packet headers truncated to 80 bytes.
