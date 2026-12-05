import json, pathlib, sys
import pandas as pd
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SAMPLE = "session_sample"


def _paths(kind):
    if kind == "sample":
        return ROOT / "data/samples/raw", ROOT / "data/samples/ground_truth", ROOT / "data/samples/processed", SAMPLE
    return ROOT / "data/raw", ROOT / "data/ground_truth", ROOT / "data/processed", "session_main"


@pytest.fixture(params=["sample", "main"])
def ds(request):
    raw, truth, proc, name = _paths(request.param)
    if not (proc / name / "events.csv").exists():
        pytest.skip(f"{request.param} dataset not generated here")
    return {"name": name, "raw": raw / name, "truth": truth / name, "proc": proc / name}


def load(ds):
    ev = pd.read_csv(ds["proc"] / "events.csv", dtype={"event_id": str})
    return ev


@pytest.fixture
def schema():
    return json.loads((ROOT / "schemas/event_schema_v1.0.0.json").read_text())


def af_packet_available():
    import socket
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3)).close()
        return True
    except (OSError, AttributeError):
        return False
