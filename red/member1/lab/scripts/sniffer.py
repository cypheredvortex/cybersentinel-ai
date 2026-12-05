"""Pure-Python loopback packet capture (AF_PACKET) writing a classic libpcap file.

tshark/tcpdump are not available in the build environment; this produces a standard .pcap that
tshark/Wireshark can open. Only the outgoing copy of each loopback frame is stored (Linux delivers
each loopback frame twice), and only frames touching the lab port range are kept. Frames are
truncated to the headers (SNAPLEN); the true length is preserved in orig_len so payload sizes are
known without storing payload content.
"""
import socket, struct, threading, time

SNAPLEN = 80
PACKET_OUTGOING = 4


class Sniffer:
    def __init__(self, interface, port_range, pcap_path):
        self.interface, self.port_range, self.path = interface, port_range, pcap_path
        self._stop, self.packets, self.error = threading.Event(), 0, None
        self.kernel_packets = self.kernel_drops = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name="sniffer")

    def start(self):
        self._thread.start()
        if not self._ready.wait(5) or self.error:
            raise RuntimeError(f"sniffer failed to start: {self.error}")

    def stop(self):
        time.sleep(0.4)  # drain in-flight frames
        self._stop.set()
        self._thread.join(5)

    def _run(self):
        lo, hi = self.port_range
        try:
            af_packet = getattr(socket, "AF_PACKET", None)
            if af_packet is None:
                raise OSError("AF_PACKET is unavailable on this platform")
            s = socket.socket(af_packet, socket.SOCK_RAW, socket.ntohs(3))
            for opt in (getattr(socket, "SO_RCVBUFFORCE", 33), socket.SO_RCVBUF):  # large kernel buffer: fast sweeps otherwise overflow it
                try:
                    s.setsockopt(socket.SOL_SOCKET, opt, 256 * 1024 * 1024)
                    break
                except OSError:
                    continue
            s.bind((self.interface, 0))
            s.settimeout(0.2)
        except OSError as exc:
            self.error = exc
            self._ready.set()
            return
        with open(self.path, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            self._ready.set()
            while not self._stop.is_set():
                try:
                    data, addr = s.recvfrom(65535)
                except socket.timeout:
                    continue
                ts = time.time_ns() // 1000
                if addr[2] != PACKET_OUTGOING or len(data) < 54 or data[12:14] != b"\x08\x00" or data[23] != 6:
                    continue
                ihl = (data[14] & 0x0F) * 4
                sport, dport = struct.unpack("!HH", data[14 + ihl:18 + ihl])
                if not (lo <= sport <= hi or lo <= dport <= hi):
                    continue
                cap = data[:SNAPLEN]
                fh.write(struct.pack("<IIII", ts // 1_000_000, ts % 1_000_000, len(cap), len(data)) + cap)
                self.packets += 1
        try:  # PACKET_STATISTICS: (tp_packets, tp_drops) since the last read
            self.kernel_packets, self.kernel_drops = struct.unpack("II", s.getsockopt(263, 6, 8))
        except OSError:
            self.kernel_packets = self.kernel_drops = None
        s.close()
