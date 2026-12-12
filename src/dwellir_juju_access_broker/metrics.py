"""Prometheus exposition of bounded broker state, without identities or reasons."""

from __future__ import annotations

import re

from .store import Store

SAFE_LABEL = re.compile(r"[A-Za-z0-9_]{1,64}\Z")


def render_metrics(store: Store) -> str:
    snapshot = store.metric_snapshot()
    lines = [
        "# HELP juju_access_broker_up Broker metrics collection succeeded.",
        "# TYPE juju_access_broker_up gauge",
        "juju_access_broker_up 1",
    ]
    for metric, source, kind in (
        ("juju_access_broker_leases", "leases", "gauge"),
        ("juju_access_broker_targets", "targets", "gauge"),
        ("juju_access_broker_audit_events_total", "events", "counter"),
    ):
        lines.extend((f"# TYPE {metric} {kind}",))
        label_name = "event" if source == "events" else "state"
        for label, count in sorted(snapshot[source].items()):
            if SAFE_LABEL.fullmatch(label):
                lines.append(f'{metric}{{{label_name}="{label}"}} {count}')
    lines.extend(
        (
            "# TYPE juju_access_broker_last_audit_timestamp_seconds gauge",
            f"juju_access_broker_last_audit_timestamp_seconds {snapshot['last_audit_at']}",
        )
    )
    return "\n".join(lines) + "\n"
