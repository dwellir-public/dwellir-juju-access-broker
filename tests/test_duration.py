"""Operator-facing lease duration syntax."""

import pytest

from dwellir_juju_access_broker.duration import format_ttl, parse_ttl


@pytest.mark.parametrize(
    ("value", "expected"),
    [("30s", 30), ("5m", 300), ("2h", 7200), ("1d", 86400), (None, None)],
)
def test_duration_units(value: str | None, expected: int | None) -> None:
    assert parse_ttl(value) == expected


@pytest.mark.parametrize("value", ["300", "0s", "-1h", "1w", "1.5h", " 5m", "5m ", "1H"])
def test_invalid_duration(value: str) -> None:
    with pytest.raises(ValueError, match="ttl must use"):
        parse_ttl(value)


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [(1, "1s"), (45, "45s"), (300, "5m"), (5400, "90m"), (3600, "1h"), (7200, "2h"), (86400, "1d")],
)
def test_format_ttl_round_trips_through_parse_ttl(seconds: int, expected: str) -> None:
    formatted = format_ttl(seconds)
    assert formatted == expected
    assert parse_ttl(formatted) == seconds


@pytest.mark.parametrize("seconds", [0, -60, True])
def test_format_ttl_rejects_non_positive_or_boolean(seconds: int) -> None:
    with pytest.raises(ValueError, match="positive integer"):
        format_ttl(seconds)
