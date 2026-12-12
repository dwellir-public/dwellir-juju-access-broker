"""The scrape cannot expose subjects, models or free-text audit details."""

import stat
from pathlib import Path

from dwellir_juju_access_broker.metrics import render_metrics
from dwellir_juju_access_broker.store import Store


def test_metrics_are_durable_counts_without_audit_details(tmp_path: Path) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    store.audit("lease_requested", subject="private-operator", detail={"reason": "private-reason"})
    text = render_metrics(store)
    assert 'juju_access_broker_audit_events_total{event="lease_requested"} 1' in text
    assert "private-operator" not in text
    assert "private-reason" not in text


def test_audit_file_permissions_follow_explicit_collector_setting(tmp_path: Path) -> None:
    database = tmp_path / "private" / "broker.sqlite3"
    audit = tmp_path / "audit" / "audit.jsonl"
    private = Store(database, audit)
    private.initialize()
    assert stat.S_IMODE(audit.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(audit.stat().st_mode) == 0o600

    readable = Store(database, audit, audit_public_read=True)
    readable.initialize()
    assert stat.S_IMODE(audit.parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(audit.stat().st_mode) == 0o644

    audit.chmod(0o600)
    audit.parent.chmod(0o700)
    private.initialize()
    assert stat.S_IMODE(audit.stat().st_mode) == 0o600
