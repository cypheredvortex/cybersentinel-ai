"""S1_RECON - bounded TCP connect reconnaissance against the single loopback target.
Connect-only: no payload, no exploitation. Every connection is capped by the scope guard."""
from concurrent.futures import ThreadPoolExecutor

SCENARIO_ID = "S1_RECON"
LABEL = "reconnaissance"
MAX_CONCURRENT_PROBES = 32
VARIANTS = {
    "narrow_sweep":  "bounded concurrent sweep of ports 12000-12299, no pacing",
    "wide_random":   "320 random ports from 11000-13999, bounded concurrency and no pacing",
    "slow_sweep":    "sequential sweep of ports 12100-12169 with 40-120 ms pacing",
    "service_probe": "connect to HTTP and read banners from the three banner services",
}


def run(variant, ctx):
    found = []
    if variant == "narrow_sweep":
        ports, pace = list(range(12000, 12300)), (0, 0)
    elif variant == "wide_random":
        ports, pace = ctx.rng.sample(range(11000, 14000), 320), (0, 0)
    elif variant == "slow_sweep":
        ports, pace = list(range(12100, 12170)), (0.04, 0.08)
    elif variant == "service_probe":
        for name, p in sorted(ctx.svc_port.items(), key=lambda item: item[1]):
            if name == "http_sim":
                ctx.probe(p)
            else:
                ctx.banner_grab(p)
            ctx.sleep(0.02)
        return {"ports_probed": 4}
    else:
        raise ValueError(variant)
    if pace == (0, 0):
        with ThreadPoolExecutor(max_workers=MAX_CONCURRENT_PROBES) as pool:
            outcomes = pool.map(ctx.probe, ports)
            found = [p for p, outcome in zip(ports, outcomes) if outcome == "open"]
        return {"ports_probed": len(ports), "open_ports_found": sorted(found)}
    for p in ports:
        if ctx.probe(p) == "open":
            found.append(p)
        ctx.sleep(*pace)
    return {"ports_probed": len(ports), "open_ports_found": sorted(found)}
