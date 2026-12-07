import hashlib, json, shutil, struct
import pandas as pd
import pytest
from conftest import ROOT, SAMPLE, af_packet_available
from collection.normalization import pipeline
from collection.normalization.flows import assemble_flows
from collection.normalization.timeutil import to_utc_iso


def _sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_timestamp_normalization():
    assert to_utc_iso("2026-12-05T13:03:25.5+01:00") == "2026-12-05T12:03:25.500000Z"
    assert to_utc_iso("2026-12-05 13:03:25") == "2026-12-05T13:03:25.000000Z"
    assert to_utc_iso(1796475893.5) == "2026-12-05T13:04:53.500000Z"
    assert to_utc_iso(1796475893500) == "2026-12-05T13:04:53.500000Z"
    for bad in ("yesterday", "", None, 12, "2026-13-45T00:00:00Z", True):
        with pytest.raises(ValueError):
            to_utc_iso(bad)


def _pkt(ts, s, sp, d, dp, flags, payload=0):
    return {"ts_us": ts, "src": s, "dst": d, "sport": sp, "dport": dp, "flags": flags, "payload": payload}


def test_flow_assembly_states_and_port_reuse():
    c, s = "127.0.0.1", "127.0.0.1"
    pk = [_pkt(1, c, 40000, s, 12000, 0x02), _pkt(2, s, 12000, c, 40000, 0x14),                      # rejected
          _pkt(3, c, 40001, s, 12080, 0x02), _pkt(4, s, 12080, c, 40001, 0x12), _pkt(5, c, 40001, s, 12080, 0x10),
          _pkt(6, c, 40001, s, 12080, 0x18, 30), _pkt(7, s, 12080, c, 40001, 0x11), _pkt(8, c, 40001, s, 12080, 0x11),
          _pkt(9, c, 40001, s, 12080, 0x02), _pkt(10, s, 12080, c, 40001, 0x14),                      # port reuse -> new flow
          _pkt(11, c, 40002, s, 12080, 0x02)]                                                       # unanswered SYN
    flows, orphans = assemble_flows(pk)
    assert [f["state"] for f in flows] == ["rejected", "established_closed", "rejected", "incomplete"]
    assert flows[1]["bytes"] == 30 and orphans == 0
    assert assemble_flows([_pkt(1, c, 1, s, 2, 0x10)])[1] == 1  # mid-stream packet counted as orphan, not fatal


def test_pipeline_is_deterministic_on_replay(tmp_path):
    outs = []
    for i in range(2):
        card = pipeline.run(SAMPLE, ROOT / "data/samples/raw", ROOT / "data/samples/ground_truth", tmp_path / f"o{i}")
        outs.append(tmp_path / f"o{i}" / SAMPLE)
    for f in ("events.csv", "events.json", "model_observations.csv", "run_summaries.csv"):
        assert _sha(outs[0] / f) == _sha(outs[1] / f), f
    assert _sha(outs[0] / "events.csv") == _sha(ROOT / "data/samples/processed" / SAMPLE / "events.csv")


def test_single_scenario_baseline_is_reported_as_unavailable_not_pipeline_error():
    summaries = pd.DataFrame([{"run_id": "run_0", "n_flows": 4}, {"run_id": "run_1", "n_flows": 5}])
    labels = pd.DataFrame([{"run_id": "run_0", "label": "benign"}, {"run_id": "run_1", "label": "benign"}])
    result = pipeline._run_level_baseline(summaries, labels)
    assert result == {"executed": False, "reason": "run-level baseline requires at least two scenario classes"}


def _clone_raw(tmp_path):
    raw, truth = tmp_path / "raw" / "s", tmp_path / "truth" / "s"
    shutil.copytree(ROOT / "data/samples/raw" / SAMPLE, raw)
    shutil.copytree(ROOT / "data/samples/ground_truth" / SAMPLE, truth)
    return raw, truth


def test_malformed_input_is_quarantined_not_fatal(tmp_path):
    raw, truth = _clone_raw(tmp_path)
    good = (raw / "target_app.log.jsonl").read_text().splitlines()
    bad = ["{not json", "[]", json.dumps({"ts": "2026-12-05T00:00:00Z", "event": "auth_attempt"}),
           json.dumps({"ts": "not-a-time", "event": "http_request", "service": "http_sim", "peer_addr": "127.0.0.1", "peer_port": 40000, "local_port": 12080}),
           json.dumps({"ts": "2026-12-05T00:00:00Z", "event": "auth_attempt", "service": "ssh_sim", "peer_addr": "127.0.0.1", "peer_port": 40000, "local_port": 12222, "auth_result": "maybe"})]
    (raw / "target_app.log.jsonl").write_text("\n".join(good + bad + [good[0]]) + "\n")  # + one exact duplicate
    pcap = (raw / "capture.pcap").read_bytes()
    (raw / "capture.pcap").write_bytes(pcap[:-37] + b"")  # truncate mid-record
    card = pipeline.run("s", tmp_path / "raw", tmp_path / "truth", tmp_path / "out")
    q = [json.loads(l) for l in (tmp_path / "out/s/quarantine.jsonl").read_text().splitlines()]
    assert len(q) >= 6 and card["pcap_stats"]["packet_problems"] >= 1
    assert card["duplicates_flagged"] >= 1
    ev = pd.read_csv(tmp_path / "out/s/events.csv")
    dup = ev[ev.is_duplicate]
    assert len(dup) >= 1 and dup["duplicate_of"].isin(ev["event_id"]).all()  # flagged, original evidence kept
    assert (ROOT / "data/samples/raw" / SAMPLE / "capture.pcap").read_bytes() == pcap  # source evidence untouched


def test_garbage_pcap_does_not_crash(tmp_path):
    raw, truth = _clone_raw(tmp_path)
    (raw / "capture.pcap").write_bytes(b"garbage")
    card = pipeline.run("s", tmp_path / "raw", tmp_path / "truth", tmp_path / "out")
    assert card["pcap_stats"]["packet_problems"] == 1


def _signature(proc, truth):
    ev = pd.read_csv(proc / "events.csv")
    lab = pd.read_csv(truth / "event_labels.csv")
    m = ev.merge(lab, on="event_id")
    g = m.groupby(["run_id"])
    rows = {}
    for rid, d in g:
        rows[(d.scenario_id.iloc[0], d.variant.iloc[0])] = (
            len(d[d.event_type == "tcp_flow"]), d.destination_port.nunique(), int((d.connection_state == "rejected").sum()),
            int((d.auth_result == "failure").sum()), int((d.auth_result == "success").sum()), int((d.http_status == 200).sum()))
    return rows


@pytest.mark.skipif(not af_packet_available(), reason="AF_PACKET capture not available; use replay of data/samples")
def test_scenarios_are_reproducible_across_independent_sessions(tmp_path):
    from lab.scripts import run_lab
    sigs = []
    for i in range(2):
        rc = run_lab.main(["--session", f"r{i}", "--reps", "1", "--seed", "7", "--approved-by", "pytest", "--raw-root", str(tmp_path / "raw"), "--truth-root", str(tmp_path / "truth")])
        assert rc == 0
        pipeline.run(f"r{i}", tmp_path / "raw", tmp_path / "truth", tmp_path / "proc")
        sigs.append(_signature(tmp_path / "proc" / f"r{i}", tmp_path / "truth" / f"r{i}"))
    assert sigs[0] == sigs[1] and len(sigs[0]) == 12
    # and identical to the committed sample generated with the same seed
    assert sigs[0] == _signature(ROOT / "data/samples/processed" / SAMPLE, ROOT / "data/samples/ground_truth" / SAMPLE)


def test_scenarios_refuse_to_run_without_approval(tmp_path, capsys):
    from lab.scripts import run_lab
    assert run_lab.main(["--raw-root", str(tmp_path), "--truth-root", str(tmp_path)]) == 2
    assert not any(tmp_path.iterdir())
