"""Assemble TCP flows from parsed packets (client = sender of the SYN without ACK)."""
SYN, FIN, RST, ACK = 0x02, 0x01, 0x04, 0x10


def _new(p):
    return {"client": (p["src"], p["sport"]), "server": (p["dst"], p["dport"]), "first": p["ts_us"], "last": p["ts_us"],
            "packets": 0, "bytes": 0, "synack": False, "fin": False, "rst_s": False, "rst_c": False}


def _state(f):
    if not f["synack"]:
        return "rejected" if f["rst_s"] else "incomplete"
    if f["rst_s"] or f["rst_c"]:
        return "established_reset"
    return "established_closed" if f["fin"] else "established_open"


def assemble_flows(packets):
    """Return (flows, orphan_packet_count). Port reuse after FIN/RST starts a fresh flow."""
    active, done, orphans = {}, [], 0
    for p in sorted(packets, key=lambda x: x["ts_us"]):
        k1, k2 = (p["src"], p["sport"], p["dst"], p["dport"]), (p["dst"], p["dport"], p["src"], p["sport"])
        is_syn = (p["flags"] & (SYN | ACK)) == SYN
        f, from_client = None, True
        if k1 in active:
            f = active[k1]
            if is_syn and (f["fin"] or f["rst_s"] or f["rst_c"]):
                done.append(f)
                f = active[k1] = _new(p)
        elif k2 in active:
            f, from_client = active[k2], False
        elif is_syn:
            f = active[k1] = _new(p)
        else:
            orphans += 1
            continue
        f["last"] = p["ts_us"]
        f["packets"] += 1
        f["bytes"] += p["payload"]
        if p["flags"] & FIN:
            f["fin"] = True
        if p["flags"] & RST:
            f["rst_c" if from_client else "rst_s"] = True
        if not from_client and (p["flags"] & (SYN | ACK)) == (SYN | ACK):
            f["synack"] = True
    done.extend(active.values())
    for f in done:
        f["state"] = _state(f)
    return sorted(done, key=lambda f: (f["first"], f["client"][1])), orphans
