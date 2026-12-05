"""S1_RECON - bounded TCP connect reconnaissance against the single loopback target.
Connect-only: no payload, no exploitation. Every connection is capped by the scope guard."""
SCENARIO_ID = "S1_RECON"
LABEL = "reconnaissance"
VARIANTS = {
    "narrow_sweep":  "sequential sweep of ports 12000-12299, no pacing",
    "wide_random":   "320 random ports from 11000-13999, no pacing",
    "slow_sweep":    "sequential sweep of ports 12100-12169 with 40-120 ms pacing",
    "service_probe": "targeted connect + banner read on the four service ports only",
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
        for p in sorted(ctx.svc_port.values()):
            ctx.banner_grab(p)
            ctx.sleep(0.02)
        return {"ports_probed": 4}
    else:
        raise ValueError(variant)
    for p in ports:
        if ctx.probe(p) == "open":
            found.append(p)
        ctx.sleep(*pace)
    return {"ports_probed": len(ports), "open_ports_found": sorted(found)}
