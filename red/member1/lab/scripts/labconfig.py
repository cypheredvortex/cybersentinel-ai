"""Lab configuration loader and the single authorization guard used by every client."""
import ipaddress, json, pathlib

MEMBER1 = pathlib.Path(__file__).resolve().parents[2]
CONFIG_PATH = MEMBER1 / "lab" / "configuration" / "lab.json"


class ScopeViolation(RuntimeError):
    """Raised when any code tries to touch something outside the authorized lab scope."""


def load_config(path=CONFIG_PATH):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def port_to_service(cfg):
    return {v["port"]: k for k, v in cfg["services"].items()}


def assert_authorized(cfg, host, port):
    """Refuse anything that is not the configured loopback target on an authorized port."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ScopeViolation(f"target {host!r} is not an IP literal") from exc
    if ip not in ipaddress.ip_network(cfg["authorized_network"]):
        raise ScopeViolation(f"{host} is outside {cfg['authorized_network']}")
    if host != cfg["target_address"]:
        raise ScopeViolation(f"{host} is not the configured target {cfg['target_address']}")
    lo, hi = cfg["authorized_port_range"]
    if not (lo <= int(port) <= hi):
        raise ScopeViolation(f"port {port} outside authorized range {lo}-{hi}")
