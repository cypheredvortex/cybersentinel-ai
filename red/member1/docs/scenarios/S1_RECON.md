# S1_RECON - Controlled network reconnaissance (TCP connect scan)

**Scenario ID:** `S1_RECON`  
**Label (ground truth):** `reconnaissance`  
**Dataset:** `redteam_20261205T162535Z_fdaf3a4de9f84a8e9893456ca2ca6df7` (schema v1.0.0)

## Objective
Generate observable reconnaissance against the single loopback target using bounded connect-only probing.

## Hypothesis
Reconnaissance produces many short flows to many distinct destination ports, dominated by `rejected` outcomes, with few or no application events.

## Environment
Loopback-only single-host lab (`lab/architecture/architecture.md`): simulated services on 127.0.0.1:{12080,12222,12121,13306}; capture = Python AF_PACKET on `lo` + target application log.

## Authorized scope
Target 127.0.0.1 only; ports 11000-13999; <=600 connections per run; synthetic identities only. Enforced in code by `assert_authorized`; violations raise `ScopeViolation`.

## Preconditions
1. `python -m lab.scripts.isolation` passes. 2. Explicit human approval given via `--approved-by`. 3. No other process uses ports 11000-13999.

## Execution procedure
`python -m lab.scripts.run_lab --session <id> --approved-by "NAME"` runs every variant (shuffled with seed, default 5 repetitions). Direct CLI runs preserve modeled delays by default; the Experiment Monitor scales them to 10% for its full 60-run batch and records the scale in session metadata. Variants:

- `narrow_sweep`: bounded 32-worker sweep of ports 12000-12299, no pacing
- `wide_random`: 320 random ports from 11000-13999, bounded 32-worker concurrency and no pacing
- `slow_sweep`: sequential sweep of ports 12100-12169 with 40-120 ms pacing
- `service_probe`: connect to HTTP and read banners from the three banner services

## Expected observations
High `n_flows` and `n_distinct_dst_ports`, `rejected_ratio` near 1 for sweeps; banner reads for `service_probe`; zero auth events.

## Actual observations (measured, `redteam_20261205T162535Z_fdaf3a4de9f84a8e9893456ca2ca6df7`)

| Variant | Runs | Mean flows/run | Mean distinct dst ports | Mean rejected ratio | Mean auth failures | Mean auth successes | Mean observed span (s) |
|---|---|---|---|---|---|---|---|
| `narrow_sweep` | 5 | 300.0 | 300.0 | 0.990 | 0.0 | 0.0 | 0.05 |
| `wide_random` | 5 | 320.0 | 320.0 | 0.999 | 0.0 | 0.0 | 0.04 |
| `slow_sweep` | 5 | 70.0 | 70.0 | 0.986 | 0.0 | 0.0 | 5.77 |
| `service_probe` | 5 | 4.0 | 4.0 | 0.000 | 0.0 | 0.0 | 1.06 |

Totals: 3481 events ({'tcp_flow': 3470, 'http_request': 11}); flow states {'rejected': 3429, 'established_reset': 26, 'established_closed': 15}; auth results {}.

## Limitations
Connect scan only (no SYN/stealth scan, no service fingerprinting beyond banner read); scan target is a simulator with 4 open ports; sweep sizes capped (<=320 ports/run, budget 600 connections). Ephemeral source ports and sub-millisecond timing differ between replays; counts per run are reproducible (verified by `test_scenarios_are_reproducible_across_independent_sessions`).

## Reproduction instructions
```
cd red/member1
pip install -r requirements.txt
python -m lab.scripts.isolation
python -m lab.scripts.run_lab --session my_session --seed 1337 --approved-by "YOUR NAME"
python -m collection.normalization.pipeline my_session
python -m pytest -q
```
Without capture privileges, replay `data/samples/raw/session_sample` with the pipeline command.
