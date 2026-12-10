"""Operator-facing lease duration syntax."""

import pytest

from dwellir_juju_access_broker.duration import parse_ttl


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
