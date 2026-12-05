import datetime as dt, re

_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")


def to_utc_iso(value):
    """Normalize ISO-8601 strings (any offset; naive = assumed UTC) or epoch seconds/ms to
    'YYYY-MM-DDTHH:MM:SS.ffffffZ'. Raises ValueError on anything else."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"unparseable timestamp {value!r}")
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e11:  # epoch milliseconds
            v /= 1000.0
        if not (946684800 <= v <= 4102444800):  # 2000-01-01 .. 2100-01-01
            raise ValueError(f"epoch out of range {value!r}")
        d = dt.datetime.fromtimestamp(v, dt.timezone.utc)
    elif isinstance(value, str) and _ISO.match(value.strip()):
        s = value.strip().replace(" ", "T").replace("Z", "+00:00")
        d = dt.datetime.fromisoformat(s)
        d = d.replace(tzinfo=dt.timezone.utc) if d.tzinfo is None else d.astimezone(dt.timezone.utc)
    else:
        raise ValueError(f"unparseable timestamp {value!r}")
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond:06d}Z"


def us_to_iso(us):
    d = dt.datetime.fromtimestamp(us // 1_000_000, dt.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{us % 1_000_000:06d}Z"
