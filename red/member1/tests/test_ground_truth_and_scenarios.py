import json
import pandas as pd
import pytest
from conftest import ROOT, load
from collection.normalization.leakage import find_leaks, GROUND_TRUTH_COLUMNS


def test_model_observations_have_no_ground_truth(ds, schema):
    mo = pd.read_csv(ds["proc"] / "model_observations.csv")
    assert find_leaks(mo, schema) == []
    ev = load(ds)
    assert not (GROUND_TRUTH_COLUMNS & set(ev.columns)), "ground truth must not appear in events.csv"
    assert "scenario_reference" not in ev.columns


def test_leakage_detector_catches_injected_leaks(ds, schema):
    mo = pd.read_csv(ds["proc"] / "model_observations.csv")
    assert find_leaks(mo.assign(label="benign"), schema)
    assert find_leaks(mo.assign(service=mo["service"].astype(str) + "_S1_RECON"), schema)
    assert find_leaks(mo.drop(columns=["duration"]), schema)


def test_every_event_has_exactly_one_label_and_ground_truth_is_separate(ds):
    ev, lab = load(ds), pd.read_csv(ds["truth"] / "event_labels.csv")
    assert lab["event_id"].is_unique
    assert set(lab["event_id"]) == set(ev["event_id"])
    assert set(lab["label"]) == {"benign", "reconnaissance", "failed_authentication"}
    gt_dir = ds["truth"].resolve()
    assert ds["proc"].resolve() not in gt_dir.parents and gt_dir != ds["proc"].resolve()


def test_run_ids_do_not_reveal_scenarios(ds):
    runs = pd.read_csv(ds["truth"] / "run_labels.csv")
    assert runs["run_id"].str.match(r"^run_\d{4}$").all()
    order = runs.sort_values("run_id")["label"].tolist()
    assert order != sorted(order), "run order must be shuffled so that order cannot leak labels"


def test_each_scenario_produces_identifiable_observations(ds):
    ev, lab = load(ds), pd.read_csv(ds["truth"] / "event_labels.csv")
    m = ev.merge(lab, on="event_id")
    rec = m[m.label == "reconnaissance"]
    assert (rec.connection_state == "rejected").sum() > 20 and rec.destination_port.nunique() > 3
    fa = m[m.label == "failed_authentication"]
    assert (fa.auth_result == "failure").sum() >= 20
    assert (fa[fa.event_type == "auth_attempt"].auth_result == "success").sum() == 0
    be = m[m.label == "benign"]
    assert (be.auth_result == "success").sum() > 0 and (be.http_status == 200).sum() > 0
    assert (be.connection_state == "rejected").sum() == 0
    assert len(be) > 0


def test_benign_contains_realistic_noise(ds):
    ev, lab = load(ds), pd.read_csv(ds["truth"] / "event_labels.csv")
    be = ev.merge(lab, on="event_id").query("label == 'benign'")
    assert (be.auth_result == "failure").sum() > 0, "benign baseline should include occasional typo'd logins"


def test_http_health_checks_connect_without_waiting_for_a_banner():
    from scenarios.benign_activity import scenario as benign
    from scenarios.reconnaissance import scenario as recon

    class FakeContext:
        cfg = {"synthetic_identities": {"valid_accounts": {"user1": "pw1", "user2": "pw2"}}}
        svc_port = {"http_sim": 12080, "ssh_sim": 12222, "ftp_sim": 12121, "db_sim": 13306}

        def __init__(self):
            self.probes = []
            self.banners = []

        def probe(self, port):
            self.probes.append(port)

        def banner_grab(self, port):
            self.banners.append(port)

        def sleep(self, *args):
            pass

    ctx = FakeContext()
    benign.run("health_check", ctx)
    assert ctx.probes == [12080] * 3
    assert ctx.banners == [12121, 12222, 13306] * 3

    ctx.probes.clear()
    ctx.banners.clear()
    result = recon.run("service_probe", ctx)
    assert result == {"ports_probed": 4}
    assert ctx.probes == [12080]
    assert ctx.banners == [12121, 12222, 13306]


def test_labels_match_client_logged_ports(ds):
    runs = {r["run_id"]: r for r in map(json.loads, (ds["truth"] / "runs.jsonl").read_text().splitlines())}
    ev, lab = load(ds), pd.read_csv(ds["truth"] / "event_labels.csv")
    m = ev.merge(lab, on="event_id")
    assert all(row.source_port in runs[row.run_id]["client_ports"] for row in m.itertuples())


def test_run_summaries_are_observation_only(ds):
    rs = pd.read_csv(ds["proc"] / "run_summaries.csv")
    assert not ({"label", "scenario_id", "variant", "scenario_reference"} & set(rs.columns))
    assert len(rs) == len(pd.read_csv(ds["truth"] / "run_labels.csv"))


def test_run_label_windows_cannot_overlap(ds):
    from collection.normalization.labeling import GRACE_S, _plus
    runs = sorted(map(json.loads, (ds["truth"] / "runs.jsonl").read_text().splitlines()), key=lambda r: r["start_utc"])
    for a, b in zip(runs, runs[1:]):
        assert _plus(a["end_utc"], GRACE_S) < b["start_utc"], (a["run_id"], b["run_id"])
