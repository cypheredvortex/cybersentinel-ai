"""Runnable example for Red Team Member 2: train and evaluate a scenario recommender on this dataset.

    pip install -r requirements.txt
    python example_training.py

Uses only splits/*.csv and schema/feature_list.json. The label is `target_scenario`; it is never part of X.
This is a starting point (a sanity check that the data is learnable), not the final model.
"""
import json
import pathlib

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from sklearn.tree import DecisionTreeClassifier

HERE = pathlib.Path(__file__).resolve().parent
fl = json.loads((HERE / "schema" / "feature_list.json").read_text())
FEATURES, CAT, BOOL = fl["features"], fl["categorical"], fl["boolean"]
NUM = [c for c in FEATURES if c not in CAT + BOOL]
LABEL = fl["primary_target"]

train, val, test = (pd.read_csv(HERE / "splits" / f"{s}.csv") for s in ("train", "validation", "test"))
assert LABEL not in FEATURES and not any(c.startswith("target_") for c in FEATURES)


def X(df):
    out = df[FEATURES].copy()
    for c in BOOL:
        out[c] = out[c].astype(int)
    return out


def rule_baseline(row):
    """What a person would write after reading the scan: ignores rate limiting."""
    if pd.notna(row["http_login_page_status"]) and row["http_login_page_status"] == 200:
        return "multi_account_spray@http_sim"
    if row["port_12222_open"]:
        return "single_account_repeat@ssh_sim"
    if row["port_12121_open"]:
        return "single_account_repeat@ftp_sim"
    return "no_scenario_recommended"


def model(clf):
    pre = ColumnTransformer([("cat", OneHotEncoder(handle_unknown="ignore"), CAT),
                             ("num", SimpleImputer(strategy="constant", fill_value=-1), NUM + BOOL)])
    return Pipeline([("pre", pre), ("clf", clf)])


def report(name, y_true, y_pred):
    print(f"{name:28s} accuracy={accuracy_score(y_true, y_pred):.3f}  macro-F1={f1_score(y_true, y_pred, average='macro'):.3f}")


print(f"train={len(train)} validation={len(val)} test={len(test)} classes={train[LABEL].nunique()}")
for split_name, df in (("validation", val), ("test", test)):
    print(f"\n== {split_name} ==")
    report("majority class", df[LABEL], [train[LABEL].mode()[0]] * len(df))
    report("hand-written rule", df[LABEL], df.apply(rule_baseline, axis=1))
for name, clf in (("decision tree", DecisionTreeClassifier(random_state=0)), ("random forest", RandomForestClassifier(n_estimators=200, random_state=0))):
    m = model(clf).fit(X(train), train[LABEL])
    for split_name, df in (("validation", val), ("test", test)):
        report(f"{name} [{split_name}]", df[LABEL], m.predict(X(df)))
print("\nPer-class report for the random forest on the test split:")
print(classification_report(test[LABEL], m.predict(X(test)), zero_division=0))
