import re

_UNITS = {
    "h":  3600,
    "m":  60,
    "s":  1,
    "ms": 1e-3,
    "us": 1e-6,
    "µs": 1e-6,
    "ns": 1e-9,
}
_PART = r'(\d+\.?\d*|\.\d+)(ns|µs|us|ms|[hms])'
_DURATION = re.compile(rf'([+-]?)((?:{_PART})+)')


def parse_go_duration(s: str) -> float:
    """
    Parse a Go time.ParseDuration string into seconds (float).
    Supports: h, m, s, ms, us (µs), ns, and one sign in front of the whole duration.
    Examples: "24h", "2h45m", "300ms", "1.5h", "-1h30m" (-5400.0)
    """
    if s in ("0", "+0", "-0"):
        return 0.0

    match = _DURATION.fullmatch(s)

    if not match:
        raise ValueError(f"Invalid duration string: {s!r}")

    total = sum(float(value) * _UNITS[unit] for value, unit in re.findall(_PART, match[2]))
    return -total if match[1] == "-" else total


def days_to_go_duration(days: int) -> str:
    val = days * 24
    return f"{val}h"
