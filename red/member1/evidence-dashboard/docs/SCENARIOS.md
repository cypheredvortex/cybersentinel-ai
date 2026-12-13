# Scenario catalog

The evidence workspace documents three scenario IDs already used by the repository. The two assessed security traces are `recon` and `auth_failure`. `baseline` supplies observed reference traffic. The target in the existing implementation is a disposable service on IPv4 loopback. The historical collector uses Python socket instrumentation and retains application observations in per-run JSON and CSV.

| ID | Security objective | Hypothesis | Expected telemetry | Limitations |
| --- | --- | --- | --- | --- |
| `recon` | Characterize endpoint and outcome diversity in collected probe events. | Recorded observations span more than one destination port. | `port_probe`, TCP, destination port, timestamp, outcome and duration. | The collector records socket observations. Service names and versions are unavailable. |
| `auth_failure` | Characterize denials in the disposable login service. | The trace includes a failed authentication outcome. | `login_attempt`, TCP, destination port, timestamp, outcome and duration. | The service uses an artificial protocol. These outcomes describe its local behavior. |
| `baseline` | Establish reference connection outcomes. | The reference trace contains successful connections. | `connection`, TCP, destination port, timestamp, outcome and duration. | Timing reflects the local host and disposable service. |

The launch form exposes the requested event count and presents the fixed loopback target for explicit confirmation. The collector's original files retain observed events and their parameters where captured. Reports record event counts, outcomes, destination addresses, event windows, schema version, and evidence hashes. Newly approved runs also record the requested count, Python version, and lifecycle timestamps in SQLite. Legacy archives lack these execution records. Source ports and service versions remain unavailable in the existing collector logs.

For an evidence review, open **Evidence & export**, select a run and download its report or experiment package. The package includes the observed trace and validation findings alongside these scenario definitions. Event hypotheses describe expected evidence. Compare them against the reported observations for each experiment.
