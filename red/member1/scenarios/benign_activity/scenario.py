"""S0_BENIGN - ordinary controlled-client activity used as the comparison baseline.
Includes realistic noise: occasional typo'd logins and 404s are benign by construction."""
SCENARIO_ID = "S0_BENIGN"
LABEL = "benign"
VARIANTS = {
    "web_browsing":         "page views of /, /items and /items/<n> with 50-300 ms think time",
    "valid_login_session":  "successful logins on http_sim and ssh_sim followed by page views",
    "mixed_routine":        "mix of page views, valid logins, one typo'd login and one 404",
    "health_check":         "periodic HTTP connect and service banner checks, 100-200 ms apart",
}


def run(variant, ctx):
    valid = ctx.cfg["synthetic_identities"]["valid_accounts"]
    u1, p1 = list(valid.items())[0]
    u2, p2 = list(valid.items())[1]
    if variant == "web_browsing":
        ctx.http("GET", "/")
        for _ in range(10):
            ctx.sleep(0.05, 0.25)
            ctx.http("GET", ctx.rng.choice(["/items", f"/items/{ctx.rng.randrange(1, 50)}"]))
    elif variant == "valid_login_session":
        ctx.login_http(u1, p1)
        ctx.http("GET", "/items")
        ctx.sleep(0.1, 0.2)
        ctx.login_ssh(u2, p2)
        ctx.http("GET", "/")
    elif variant == "mixed_routine":
        ctx.http("GET", "/")
        ctx.login_http(u1, p1)
        for _ in range(6):
            ctx.sleep(0.05, 0.2)
            ctx.http("GET", f"/items/{ctx.rng.randrange(1, 50)}")
        ctx.login_ssh(u2, "dummy-typo")
        ctx.login_ssh(u2, p2)
        ctx.http("GET", "/missing-page")
    elif variant == "health_check":
        for _ in range(3):
            for name, p in sorted(ctx.svc_port.items(), key=lambda item: item[1]):
                if name == "http_sim":
                    ctx.probe(p)
                else:
                    ctx.banner_grab(p)
                ctx.sleep(0.1, 0.1)
    else:
        raise ValueError(variant)
    return {}
