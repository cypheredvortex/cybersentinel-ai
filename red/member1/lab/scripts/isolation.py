"""Isolation verification. Every check is local; nothing is ever sent to a non-loopback host."""
import ipaddress, json, socket, struct, sys, datetime as dt
try:
    import fcntl
except ImportError:  # Windows: this module provides replay/static checks, not live AF_PACKET
    fcntl = None

from lab.scripts.labconfig import load_config, assert_authorized, ScopeViolation, MEMBER1


def _iface_ipv4(name):
    if fcntl is None:
        return None
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        return socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))[20:24])
    except OSError:
        return None
    finally:
        s.close()


def _listening_binds():
    """Return {port: local_ip} for IPv4 listening sockets (parsed from /proc/net/tcp)."""
    out = {}
    try:
        with open("/proc/net/tcp") as fh:
            next(fh)
            for line in fh:
                f = line.split()
                if f[3] == "0A":
                    ip_hex, port_hex = f[1].split(":")
                    ip = socket.inet_ntoa(struct.pack("<I", int(ip_hex, 16)))
                    out[int(port_hex, 16)] = ip
    except (FileNotFoundError, PermissionError, OSError):
        pass
    return out


def check(cfg=None, target_running=False, capture_required=True):
    cfg = cfg or load_config()
    res = []

    def add(name, ok, detail, required=True):
        res.append({"check": name, "passed": bool(ok), "required": required, "detail": detail})

    net = ipaddress.ip_network(cfg["authorized_network"])
    add("target_in_loopback_network", ipaddress.ip_address(cfg["target_address"]) in net and net.is_loopback,
        f"{cfg['target_address']} in {net}")
    try:
        assert_authorized(cfg, "8.8.8.8", 53)
        guard_ok = False
    except ScopeViolation:
        guard_ok = True
    try:
        assert_authorized(cfg, cfg["target_address"], 22)
        guard_ok = False
    except ScopeViolation:
        pass
    add("scope_guard_rejects_external_and_out_of_range", guard_ok, "guard raised ScopeViolation for 8.8.8.8:53 and 127.0.0.1:22 (no packet sent)")
    lo, hi = cfg["authorized_port_range"]
    ports = [v["port"] for v in cfg["services"].values()]
    add("service_ports_in_authorized_range", all(lo <= p <= hi for p in ports), f"{ports} within {lo}-{hi}")
    try:
        with open("/proc/sys/net/ipv4/ip_local_port_range") as fh:
            elo, ehi = map(int, fh.read().split())
        ephemeral_ok = ehi < lo or elo > hi
        detail = f"ephemeral {elo}-{ehi} vs lab {lo}-{hi}"
    except (FileNotFoundError, PermissionError, OSError):
        ephemeral_ok = True
        detail = "ephemeral range unavailable outside Linux; loopback address and lab port range still enforce scope"
    add("ephemeral_range_disjoint_from_lab_range", ephemeral_ok, detail)
    add("capture_interface_is_loopback", cfg["capture_interface"] == "lo", cfg["capture_interface"])
    try:
        af_packet = getattr(socket, "AF_PACKET", None)
        if af_packet is None:
            raise OSError("AF_PACKET is unavailable on this platform")
        s = socket.socket(af_packet, socket.SOCK_RAW, socket.ntohs(3))
        s.close()
        add("packet_capture_available", True, "AF_PACKET socket opened")
    except (OSError, AttributeError) as exc:
        add("packet_capture_available", False,
            f"{exc} -> this run can use simulator application logs only" if not capture_required
            else f"{exc} -> packet capture is required for this mode", required=capture_required)
    if target_running:
        binds = _listening_binds()
        if not binds and sys.platform.startswith("win"):
            binds = {}
            for p in ports:
                s = socket.socket()
                s.settimeout(0.25)
                if s.connect_ex((cfg["target_address"], p)) == 0:
                    binds[p] = cfg["target_address"]
                s.close()
        bad = {p: binds.get(p) for p in ports if binds.get(p) != cfg["target_address"]}
        add("services_bound_to_loopback_only", not bad, f"binds={ {p: binds.get(p) for p in ports} }")
        reach = {}
        for name, idx in ((n, i) for i, n in socket.if_nameindex()):
            if name == "lo":
                continue
            ip = _iface_ipv4(name)
            if not ip:
                continue
            for p in ports:
                c = socket.socket()
                c.settimeout(1)
                # connecting to this host's own non-loopback address is routed internally; it never leaves the host
                reach[f"{ip}:{p}"] = c.connect_ex((ip, p)) == 0
                c.close()
        add("target_unreachable_via_non_loopback_interfaces", not any(reach.values()), f"reachable={reach or 'no non-loopback IPv4 interface'}")
    required_passed = all(r["passed"] for r in res if r.get("required", True))
    return {"generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "all_passed": required_passed, "checks": res}


def main():
    rep = check()
    print(json.dumps(rep, indent=2))
    return 0 if rep["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
