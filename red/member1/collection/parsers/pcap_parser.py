"""Minimal libpcap (Ethernet/IPv4/TCP) reader. Truncated or inconsistent records are reported, never fatal."""
import socket, struct


def read_pcap(path):
    """Return (packets, problems). packets: list of dicts; problems: list of {offset, reason}."""
    packets, problems = [], []
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 24:
        return [], [{"offset": 0, "reason": "file shorter than pcap global header"}]
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return [], [{"offset": 0, "reason": "bad pcap magic"}]
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype != 1:
        return [], [{"offset": 20, "reason": f"unsupported linktype {linktype}"}]
    off = 24
    while off < len(data):
        if off + 16 > len(data):
            problems.append({"offset": off, "reason": "truncated record header"})
            break
        sec, usec, caplen, origlen = struct.unpack(endian + "IIII", data[off:off + 16])
        body = data[off + 16:off + 16 + caplen]
        rec_off, off = off, off + 16 + caplen
        if len(body) < caplen:
            problems.append({"offset": rec_off, "reason": "truncated packet body"})
            break
        if len(body) < 14 or body[12:14] != b"\x08\x00":
            problems.append({"offset": rec_off, "reason": "not IPv4 over Ethernet", "kind": "skipped"})
            continue
        if len(body) < 34 or body[14] >> 4 != 4:
            problems.append({"offset": rec_off, "reason": "bad IPv4 header"})
            continue
        ihl = (body[14] & 0x0F) * 4
        if ihl < 20 or len(body) < 14 + ihl + 20:
            problems.append({"offset": rec_off, "reason": "truncated IP/TCP header"})
            continue
        if body[23] != 6:
            problems.append({"offset": rec_off, "reason": "not TCP", "kind": "skipped"})
            continue
        total = struct.unpack("!H", body[16:18])[0]
        t = 14 + ihl
        sport, dport = struct.unpack("!HH", body[t:t + 4])
        thl = (body[t + 12] >> 4) * 4
        if thl < 20 or total < ihl + thl:
            problems.append({"offset": rec_off, "reason": "inconsistent TCP header length"})
            continue
        packets.append({"ts_us": sec * 1_000_000 + usec, "src": socket.inet_ntoa(body[26:30]),
                        "dst": socket.inet_ntoa(body[30:34]), "sport": sport, "dport": dport,
                        "flags": body[t + 13], "payload": total - ihl - thl})
    return packets, problems
