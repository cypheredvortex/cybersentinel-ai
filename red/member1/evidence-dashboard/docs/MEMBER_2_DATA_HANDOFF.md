# Member 2 data handoff

In the dashboard, open **Evidence & export** and review **Data quality**. Select **Validate snapshot** to record the validation in the audit trail, then **Download handoff ZIP** for cross-experiment analysis. For one experiment, open it in **Evidence explorer** and select **Download experiment ZIP**. Each action reads the latest archived logs when selected and excludes in-progress runs. The receiver can work independently of the dashboard.

| ZIP entry | Contents |
| --- | --- |
| `raw_logs/<group>/collector.json`, `.csv` | Byte-for-byte archived collector files when readable. Use JSON for event provenance. |
| `events.jsonl`, `events.csv` | Equivalent normalized event views with one row per valid event. JSON Lines retains nulls and native types. |
| `experiments.csv` | One row per archived group, including groups that fail validation. |
| `analytical.csv` | Observed numerical aggregates for eligible experiments. |
| `reports/<group>.json` | Experiment observations, associated scenario definition, evidence checksums, and validation findings. |
| `scenarios.json`, `schema.json` | Scenario definitions and the versioned field dictionary. |
| `quality.json` | Validation counts, exclusions, missing values, and issue references. |
| `manifest.json` | Export ID, UTC timestamp, schema version, scope, counts, and SHA-256 for every payload member. |

`experiments.experiment_id` joins to `events.experiment_id` (one-to-many) and `analytical.experiment_id` (zero or one). Join using the identifier rather than file order. `scenario_id` records which scenario produced an observation. Event outcomes describe the observed operation within an experiment. These fields supply historical context for Member 2's separate recommendation and baseline evaluation. The exports do not measure the utility of alternative scenario choices under identical conditions. The supplied archive is small and can support integration checks, while model evaluation needs a separately justified experimental design and more data.

Check archive integrity from this repository before using it:

```bash
python -m core.handoff path/to/cybersentinel-export.zip
```

The verifier checks ZIP membership and file digests against the internal manifest. The audit view also records the SHA-256 of the whole ZIP. Use the whole-file checksum from a trusted channel when sender authentication matters. The internal manifest alone establishes file consistency.

```python
from zipfile import ZipFile
import pandas as pd

with ZipFile("cybersentinel-export.zip") as archive:
    dtype = {"experiment_id": "string", "scenario_id": "string"}
    with archive.open("experiments.csv") as handle:
        experiments = pd.read_csv(handle, dtype=dtype)
    with archive.open("events.csv") as handle:
        events = pd.read_csv(handle, dtype=dtype | {"source_port": "Int64", "dest_port": "Int64"})
    with archive.open("analytical.csv") as handle:
        analytical = pd.read_csv(handle, dtype=dtype)

    observations = events.merge(experiments, on="experiment_id", validate="many_to_one")
    features_with_context = analytical.merge(experiments, on="experiment_id", validate="one_to_one")
    if not events.empty:
        member, pointer = events.iloc[0]["raw_evidence_ref"].split("#", 1)
        print(member, pointer)

print(observations.head())
print(features_with_context.head())
```

See [data schema](DATA_SCHEMA.md) for the complete field definitions and missing-value behavior. The legacy dashboard CSV/JSON retains `run_id` and `scenario` as compatibility columns. Use the ZIP when evidence, auditability or event joins are required.

The checked-in feature files describe their last build. New archived runs can change the eligible rows. Download a current ZIP for a new delivery, or use **Rebuild feature dataset** when only compatibility CSV and JSON are needed. The loading example uses pandas 3.0.3 and Python 3.14.3 as verified in this audit. Pandas is a receiver-side dependency and the dashboard uses the Python standard library for its exports.

See [future model integration](MODEL_INTEGRATION.md) for the feature boundary and the agreements still pending with Member 2.
