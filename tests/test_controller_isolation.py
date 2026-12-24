"""One unusable controller must not stop lease expiry on the others."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest

from dwellir_juju_access_broker.broker import Broker
from dwellir_juju_access_broker.config import Config, ControllerConfig, SubjectPolicy
from dwellir_juju_access_broker.juju import JujuClient
from dwellir_juju_access_broker.store import Store


def make_broker(
    tmp_path: Path, monkeypatch, *controllers: ControllerConfig
) -> tuple[Broker, Store, dict[str, str]]:
    """Use the real JujuClient; every controller but `healthy` asks for a new login."""
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    configured = {item.name: item for item in (*controllers, ControllerConfig("healthy", tmp_path))}
    config = Config(
        database=store.path,
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers=configured,
        subjects={
            "sample": SubjectPolicy(
                "sample",
                frozenset({"*"}),
                frozenset(),
                frozenset(configured),
                tuple(f"{name}:operator/*" for name in configured),
                frozenset({"read"}),
                3600,
            )
        },
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    roles = {"alice": "read"}
    client = JujuClient(config)

    def execute(controller, _env, *args, input_text=None):
        if controller != "healthy":
            return subprocess.CompletedProcess([], 1, "", "please enter password for access-broker")
        if args[0] == "revoke":
            roles["alice"] = "none"
        output = {
            "models": {"models": [{"name": "operator/model", "model-uuid": "uuid-healthy"}]},
            "show-user": {"user-name": "alice", "access": "login"},
            "show-model": {
                "model": {
                    "name": "operator/model",
                    "model-uuid": "uuid-healthy",
                    "users": {user: {"access": role} for user, role in roles.items()},
                }
            },
            "revoke": {},
        }[args[0]]
        return subprocess.CompletedProcess([], 0, json.dumps(output), "")

    monkeypatch.setattr(client, "_execute", execute)
    return Broker(config, store, client), store, roles


def add_expired_lease(store: Store, controller: str) -> None:
    now = time.time()
    uuid = f"uuid-{controller}"
    store.put_target(controller, uuid, "operator/model", "alice", "read")
    store.put_lease(
        (
            f"lease-{controller}",
            "sample",
            "key-1",
            f"request-{controller}",
            controller,
            uuid,
            "operator/model",
            "alice",
            "read",
            "isolated test",
            now - 600,
            now - 300,
            "active",
        )
    )


@pytest.mark.parametrize("fault", ["missing", "not-a-file"])
def test_unusable_password_file_does_not_stop_expiry_elsewhere(
    tmp_path: Path, monkeypatch, fault: str
) -> None:
    password_file = tmp_path / "password"
    if fault == "not-a-file":
        password_file.mkdir(mode=0o700)
    broker, store, roles = make_broker(
        tmp_path, monkeypatch, ControllerConfig("broken", tmp_path, password_file)
    )
    add_expired_lease(store, "broken")
    add_expired_lease(store, "healthy")
    broker.reconcile(full=False)
    assert roles["alice"] == "none"
    assert store.get_lease("lease-healthy")["state"] == "closed"
    assert store.get_lease("lease-broken")["state"] == "active"
    assert store.get_target("broken", "uuid-broken", "alice")["state"] == "unavailable"
    assert broker.unhealthy_targets() == 1


def test_removed_controller_with_open_grant_stays_visible_without_stopping_expiry(
    tmp_path: Path, monkeypatch
) -> None:
    broker, store, roles = make_broker(tmp_path, monkeypatch)
    add_expired_lease(store, "removed")
    add_expired_lease(store, "healthy")
    broker.reconcile(full=False)
    assert roles["alice"] == "none"
    assert store.get_lease("lease-healthy")["state"] == "closed"
    assert store.get_lease("lease-removed")["state"] == "active"
    target = store.get_target("removed", "uuid-removed", "alice")
    assert (target["state"], target["expected_role"]) == ("unavailable", "read")
    assert broker.unhealthy_targets() == 1


def test_idle_target_on_removed_controller_is_retired(tmp_path: Path, monkeypatch) -> None:
    broker, store, _ = make_broker(tmp_path, monkeypatch)
    store.put_target("removed", "uuid-removed", "operator/model", "alice", "none")
    broker.reconcile(full=False)
    assert store.get_target("removed", "uuid-removed", "alice") is None
    assert [event["event"] for event in store.audit_after(0)] == ["target_controller_removed"]
    assert broker.unhealthy_targets() == 0


def test_unverified_grant_on_removed_controller_is_not_retired(tmp_path: Path, monkeypatch) -> None:
    broker, store, _ = make_broker(tmp_path, monkeypatch)
    add_expired_lease(store, "removed")
    # The grant may have reached Juju before the broker could record its role.
    store.put_target("removed", "uuid-removed", "operator/model", "alice", "none")
    store.set_lease_state("lease-removed", "requested")
    broker.reconcile(full=False)
    assert store.get_target("removed", "uuid-removed", "alice")["state"] == "unavailable"
    assert store.get_lease("lease-removed")["state"] == "requested"
    assert broker.unhealthy_targets() == 1
