"""S2_FAILED_AUTH - bounded failed authentication / failed connection attempts against the
local simulator, using synthetic identities and dummy passwords only."""
SCENARIO_ID = "S2_FAILED_AUTH"
LABEL = "failed_authentication"
VARIANTS = {
    "single_account_repeat": "one synthetic account, 15 wrong passwords on ssh_sim, fast",
    "multi_account_spray":   "8 unknown synthetic accounts x 3 wrong passwords on http_sim /login, 100 ms pacing",
    "slow_failed":           "8 wrong passwords against a valid synthetic account on ssh_sim, 0.4-0.8 s pacing",
    "connect_and_drop":      "20 connections to ssh_sim/http_sim opened and dropped without authenticating",
}


def run(variant, ctx):
    ids = ctx.cfg["synthetic_identities"]
    valid, unknown = list(ids["valid_accounts"]), ids["unknown_accounts"]
    n = 0
    if variant == "single_account_repeat":
        for i in range(15):
            ctx.login_ssh(valid[0], f"dummy-wrong-{ctx.rng.randrange(10**6):06d}")
            n += 1
    elif variant == "multi_account_spray":
        for user in unknown:
            for _ in range(3):
                ctx.login_http(user, f"dummy-wrong-{ctx.rng.randrange(10**6):06d}")
                n += 1
                ctx.sleep(0.1)
    elif variant == "slow_failed":
        for i in range(8):
            ctx.login_ssh(valid[1], f"dummy-wrong-{ctx.rng.randrange(10**6):06d}")
            n += 1
            ctx.sleep(0.4, 0.4)
    elif variant == "connect_and_drop":
        for i in range(20):
            s, _ = ctx.connect(ctx.svc_port["ssh_sim" if i % 2 else "http_sim"])
            if s:
                s.close()
            n += 1
            ctx.sleep(0.03)
    else:
        raise ValueError(variant)
    return {"attempts": n}
