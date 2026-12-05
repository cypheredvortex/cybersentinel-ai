# Experiment journal (kept per brief item L2, including failures)

| # | What happened | Cause | Resolution |
|---|---|---|---|
| 1 | tshark/tcpdump/docker/nmap missing in the build environment | sandbox without system packages | Architecture changed to loopback-only Python lab; packet capture implemented with `AF_PACKET` + own pcap writer/reader. |
| 2 | First 60-run session: 3995 connection attempts but only 3204 flows captured, 15 orphan packets | Python sniffer's default socket buffer overflowed during fast 300-port sweeps (silent packet loss) | Raised `SO_RCVBUF` (force) to 256 MB, added `PACKET_STATISTICS` drop counter, added `capture_completeness` (expected vs observed flows) to the dataset card and a test. Re-ran: 3995/3995, 0 drops. The lossy session was discarded, not used. |
| 3 | Reproducibility test showed one scan flow labelled as the *next/previous* run | Ground-truth labeling grace window (0.5 s) overlapped the 0.3 s gap between runs while an ephemeral port was reused | Exact window containment first, grace reduced to 0.25 s, test that windows cannot overlap; labels regenerated. |
| 4 | Leakage detector missed an injected leak | pandas 3 uses a `str` dtype, my check only looked at `object` | Check non-numeric dtypes; detector now tested with injected leaks. |
| 5 | `SO_RCVBUFFORCE` missing from Python's `socket` module | constant not exposed | use numeric value 33. |
| 6 | `established_reset` flows appear in all classes | clients close with unread data / server timeouts | Documented; it is not a discriminating feature. |
