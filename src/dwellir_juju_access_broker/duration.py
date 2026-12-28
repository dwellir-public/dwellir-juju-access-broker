"""Parse short operator-facing lease durations into seconds."""

from __future__ import annotations

import re

DURATION = re.compile(r"([1-9][0-9]*)([smhd])\Z")
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_ttl(value: str | None) -> int | None:
    """Accept positive whole seconds, minutes, hours or days; None means forever."""
    if value is None:
        return None
    if not isinstance(value, str) or (match := DURATION.fullmatch(value)) is None:
        raise ValueError("ttl must use a positive duration such as 30s, 5m, 2h or 1d")
    return int(match.group(1)) * SECONDS[match.group(2)]


def format_ttl(seconds: int) -> str:
    """Render a positive whole-second duration using the largest exact unit."""
    if type(seconds) is not int or seconds < 1:
        raise ValueError("seconds must be a positive integer")
    for suffix, unit in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % unit == 0:
            return f"{seconds // unit}{suffix}"
    return f"{seconds}s"
