# S0_BENIGN - Benign baseline activity

**Scenario ID:** `S0_BENIGN`  
**Label (ground truth):** `benign`  
**Dataset:** `redteam_20261205T162535Z_fdaf3a4de9f84a8e9893456ca2ca6df7` (schema v1.0.0)

## Objective
Provide ordinary, successful local client activity (plus realistic benign noise: a typo'd login, a 404) as the comparison class.

## Hypothesis
Benign sessions show established, normally closed flows, HTTP 200 responses and successful authentications; no rejected-port bursts and no sustained auth failures.

## Environment
Loopback-only single-host lab (`lab/architecture/architecture.md`): simulated services on 127.0.0.1:{12080,12222,12121,13306}; capture = Python AF_PACKET on `lo` + target application log.

## Authorized scope
Target 127.0.0.1 only; ports 11000-13999; <=600 connections per run; synthetic identities only. Enforced in code by `assert_authorized`; violations raise `ScopeViolation`.

## Preconditions
1. `python -m lab.scripts.isolation` passes. 2. Explicit human approval given via `--approved-by`. 3. No other process uses ports 11000-13999.

## Execution procedure
`python -m lab.scripts.run_lab --session <id> --approved-by "NAME"` runs every variant (shuffled with seed, default 5 repetitions). Direct CLI runs preserve modeled delays by default; the Experiment Monitor scales them to 10% for its full 60-run batch and records the scale in session metadata. Variants:

- `web_browsing`: page views of /, /items and /items/<n> with 50-300 ms think time
- `valid_login_session`: successful logins on http_sim and ssh_sim followed by page views
- `mixed_routine`: mix of page views, valid logins, one typo'd login and one 404
- `health_check`: periodic HTTP connect and service banner checks, 100-200 ms apart

## Expected observations
Mostly `established_closed` flows to the 4 service ports; `auth_result=success` events; `http_status=200`; at most one auth failure per run; zero `rejected` flows.

## Actual observations (measured, `redteam_20261205T162535Z_fdaf3a4de9f84a8e9893456ca2ca6df7`)

| Variant | Runs | Mean flows/run | Mean distinct dst ports | Mean rejected ratio | Mean auth failures | Mean auth successes | Mean observed span (s) |
|---|---|---|---|---|---|---|---|
| `web_browsing` | 5 | 11.0 | 1.0 | 0.000 | 0.0 | 0.0 | 1.63 |
| `valid_login_session` | 5 | 4.0 | 2.0 | 0.000 | 0.0 | 2.0 | 0.23 |
| `mixed_routine` | 5 | 11.0 | 2.0 | 0.000 | 1.0 | 2.0 | 0.93 |
| `health_check` | 5 | 12.0 | 4.0 | 0.000 | 0.0 | 0.0 | 4.67 |

Totals: 335 events ({'tcp_flow': 190, 'http_request': 120, 'auth_attempt': 25}); flow states {'established_closed': 175, 'established_reset': 15}; auth results {'success': 20, 'failure': 5}.

## Limitations
Client behaviour is scripted and far more regular than human or enterprise traffic; only 4 variants. Ephemeral source ports and sub-millisecond timing differ between replays; counts per run are reproducible (verified by `test_scenarios_are_reproducible_across_independent_sessions`).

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
