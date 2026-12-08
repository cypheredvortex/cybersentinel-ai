# S2_FAILED_AUTH - Simulated failed connections and authentication attempts

**Scenario ID:** `S2_FAILED_AUTH`  
**Label (ground truth):** `failed_authentication`  
**Dataset:** `redteam_20261205T162535Z_fdaf3a4de9f84a8e9893456ca2ca6df7` (schema v1.0.0)

## Objective
Generate bounded failed authentication and dropped-connection events against local simulated services using synthetic identities and dummy passwords.

## Hypothesis
Failed-auth runs show repeated `auth_result=failure` events (HTTP 401 on http_sim) against few destination ports, with established flows and no rejected-port bursts.

## Environment
Loopback-only single-host lab (`lab/architecture/architecture.md`): simulated services on 127.0.0.1:{12080,12222,12121,13306}; capture = Python AF_PACKET on `lo` + target application log.

## Authorized scope
Target 127.0.0.1 only; ports 11000-13999; <=600 connections per run; synthetic identities only. Enforced in code by `assert_authorized`; violations raise `ScopeViolation`.

## Preconditions
1. `python -m lab.scripts.isolation` passes. 2. Explicit human approval given via `--approved-by`. 3. No other process uses ports 11000-13999.

## Execution procedure
`python -m lab.scripts.run_lab --session <id> --approved-by "NAME"` runs every variant (shuffled with seed, default 5 repetitions). Direct CLI runs preserve modeled delays by default; the Experiment Monitor scales them to 10% for its full 60-run batch and records the scale in session metadata. Variants:

- `single_account_repeat`: one synthetic account, 15 wrong passwords on ssh_sim, fast
- `multi_account_spray`: 8 unknown synthetic accounts x 3 wrong passwords on http_sim /login, 100 ms pacing
- `slow_failed`: 8 wrong passwords against a valid synthetic account on ssh_sim, 0.4-0.8 s pacing
- `connect_and_drop`: 20 connections to ssh_sim/http_sim opened and dropped without authenticating

## Expected observations
Many auth failures on ssh_sim/http_sim, `http_status=401` for http_sim logins, no successful logins; `connect_and_drop` shows short established flows with almost no payload and no application event.

## Actual observations (measured, `redteam_20261205T162535Z_fdaf3a4de9f84a8e9893456ca2ca6df7`)

| Variant | Runs | Mean flows/run | Mean distinct dst ports | Mean rejected ratio | Mean auth failures | Mean auth successes | Mean observed span (s) |
|---|---|---|---|---|---|---|---|
| `single_account_repeat` | 5 | 15.0 | 1.0 | 0.000 | 15.0 | 0.0 | 0.02 |
| `multi_account_spray` | 5 | 24.0 | 1.0 | 0.000 | 24.0 | 0.0 | 2.35 |
| `slow_failed` | 5 | 8.0 | 1.0 | 0.000 | 8.0 | 0.0 | 4.14 |
| `connect_and_drop` | 5 | 20.0 | 2.0 | 0.000 | 0.0 | 0.0 | 0.58 |

Totals: 620 events ({'tcp_flow': 335, 'auth_attempt': 235, 'http_request': 50}); flow states {'established_closed': 235, 'established_reset': 100}; auth results {'failure': 235}.

## Limitations
Simulated services, no lockout/rate-limiting behaviour, attempts bounded (<=24 per run); passwords never logged; not a model of real credential-stuffing infrastructure. Ephemeral source ports and sub-millisecond timing differ between replays; counts per run are reproducible (verified by `test_scenarios_are_reproducible_across_independent_sessions`).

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
