# Future model integration

Member 1 supplies replayable evidence packages and documented numerical features for offline data preparation. Each feature row describes one eligible experiment, with `experiment_id` for joins and `scenario_id` for the observed scenario. The scenario field describes which experiment produced the observation. The archive provides no independently measured utility for alternative scenarios.

The current interface is the versioned evidence package. Use `schema.json` for field names and types and the [feature definitions](DATA_SCHEMA.md) to reproduce preprocessing. Preserve experiment boundaries when evaluating a model. The aggregate fields describe complete experiment windows, so Member 2 must agree on what a prospective observation window contains and validate that it is available at the intended time of inference.

Before integration, Member 2 and the project supervisor need to agree on the source of new observations, input availability, feature version and ordering, missing-data policy, and what a valid recommendation or abstention means. The model owner must define the inference interface and evaluation criteria. The operator reviews any recommendation and remains responsible for approving any separate manual action in the local lab.

The dashboard currently has no model client and displays no recommendations. The evidence and export workflow operates independently of inference.
