import json, socket, pathlib
import pytest
from conftest import ROOT, af_packet_available
from lab.scripts.labconfig import load_config, assert_authorized, ScopeViolation
from lab.scripts import isolation
from lab.scripts.target_service import TargetLab
from scenarios.common import ScenarioContext


def test_inventory_matches_config_and_architecture_doc():
    cfg = load_config()
    inv = json.loads((ROOT / "lab/architecture/inventory.json").read_text())
    assert inv["target_address"] == cfg["target_address"]
    assert {k: v["port"] for k, v in cfg["services"].items()} == {k: v["port"] for k, v in inv["services"].items()}
    doc = (ROOT / "lab/architecture/architecture.md").read_text()
    for name, spec in cfg["services"].items():
        assert name in doc and str(spec["port"]) in doc


def test_static_isolation_checks_pass():
    rep = isolation.check(load_config())
    failed = [c for c in rep["checks"] if not c["passed"] and c["check"] != "packet_capture_available"]
    assert not failed, failed


def test_scope_guard_rejects_external_and_out_of_range():
    cfg = load_config()
    for host, port in (("8.8.8.8", 53), ("192.0.2.2", 12080), ("127.0.0.2", 12080), ("example.com", 80), ("127.0.0.1", 22)):
        with pytest.raises(ScopeViolation):
            assert_authorized(cfg, host, port)
    assert_authorized(cfg, "127.0.0.1", 12080)


def test_connection_budget_enforced(tmp_path):
    cfg = dict(load_config(), max_connections_per_run=3)
    ctx = ScenarioContext(cfg, 1)
    for _ in range(3):
        ctx.probe(12000)  # refused (nothing listening) but counted
    with pytest.raises(ScopeViolation):
        ctx.probe(12000)


def test_live_isolation_with_target_running(tmp_path):
    cfg = load_config()
    t = TargetLab(cfg, tmp_path / "app.log")
    t.start()
    try:
        rep = isolation.check(cfg, target_running=True)
        by = {c["check"]: c for c in rep["checks"]}
        assert by["services_bound_to_loopback_only"]["passed"], by
        assert by["target_unreachable_via_non_loopback_interfaces"]["passed"], by
    finally:
        t.stop()


def test_recorded_isolation_report_of_main_session(ds):
    rep = json.loads((ds["raw"] / "isolation_report.json").read_text())
    assert rep["all_passed"]
