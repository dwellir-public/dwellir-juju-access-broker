from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from pathlib import Path

from starlette.testclient import TestClient

from dwellir_juju_access_broker.broker import Broker
from dwellir_juju_access_broker.config import Config, ControllerConfig, SubjectPolicy
from dwellir_juju_access_broker.juju import ModelRef
from dwellir_juju_access_broker.server import LocalKeyVerifier, create_app
from dwellir_juju_access_broker.store import Store


class EmptyJuju:
    def resolve_model(self, controller: str, model_name: str):
        raise AssertionError("Authentication test must not reach Juju")


class UnregisteredJuju:
    def resolve_model(self, controller: str, model_name: str) -> ModelRef:
        return ModelRef(controller, model_name, "model-123", False)

    def require_registered_user(self, controller: str, juju_user: str) -> None:
        raise PermissionError("Juju user is not registered with controller login access")


def test_mcp_requires_a_valid_bearer_key(tmp_path: Path) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    policy = SubjectPolicy(
        "sample",
        frozenset({"sample"}),
        frozenset(),
        frozenset({"example-controller"}),
        ("example-controller:operator/example-model",),
        frozenset({"read"}),
        300,
    )
    config = Config(
        database=store.path,
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"example-controller": ControllerConfig("example-controller", tmp_path)},
        subjects={"sample": policy},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    _, token = store.create_key("sample", "sample-client")
    app = create_app(config, store, Broker(config, store, EmptyJuju()))
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    }
    headers = {"Accept": "application/json, text/event-stream"}
    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "juju_access_broker_up 1" in metrics.text
        assert client.post("/mcp", json=message, headers=headers).status_code == 401
        headers["Authorization"] = f"Bearer {token}"
        response = client.post("/mcp", json=message, headers=headers)
        assert response.status_code == 200
        assert response.json()["result"]["serverInfo"]["name"] == "dwellir-juju-access-broker"
        store.revoke_key(token.split(".")[1])
        assert client.post("/mcp", json=message, headers=headers).status_code == 401

    tailnet_config = replace(config, resource_url="https://broker.example.ts.net/mcp")
    tailnet_app = create_app(tailnet_config, store, Broker(tailnet_config, store, EmptyJuju()))
    with TestClient(tailnet_app, base_url="https://broker.example.ts.net") as client:
        _, tailnet_token = store.create_key("sample", "tailnet-client")
        headers["Authorization"] = f"Bearer {tailnet_token}"
        assert client.post("/mcp", json=message, headers=headers).status_code == 200


def test_app_start_removes_keys_for_subjects_missing_from_policy(tmp_path: Path) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    kept_id, kept_token = store.create_key("kept", "kept-client")
    removed_id, removed_token = store.create_key("removed", "removed-client")
    old_id, _ = store.create_key("removed", "old-client")
    store.revoke_key(old_id)
    config = Config(
        database=store.path,
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"example-controller": ControllerConfig("example-controller", tmp_path)},
        subjects={
            "kept": SubjectPolicy(
                "kept",
                frozenset({"*"}),
                frozenset(),
                frozenset({"example-controller"}),
                ("example-controller:operator/example-model",),
                frozenset({"read"}),
                300,
            )
        },
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    create_app(config, store, Broker(config, store, EmptyJuju()))
    assert store.authenticate(removed_token) is None
    assert store.authenticate(kept_token) == ("kept", kept_id)
    assert {key["key_id"] for key in store.list_keys()} == {kept_id}
    removed = [event for event in store.audit_after(0) if event["event"] == "key_removed"]
    assert {event["key_id"] for event in removed} == {removed_id, old_id}
    assert all(event["detail"]["reason"] == "subject_removed" for event in removed)
    create_app(config, store, Broker(config, store, EmptyJuju()))
    assert len([event for event in store.audit_after(0) if event["event"] == "key_removed"]) == 2


def test_request_reports_missing_controller_user(tmp_path: Path) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    policy = SubjectPolicy(
        "operator",
        frozenset({"*"}),
        frozenset(),
        frozenset({"example-controller"}),
        ("example-controller:operator/example-model",),
        frozenset({"read"}),
        300,
    )
    config = Config(
        database=store.path,
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"example-controller": ControllerConfig("example-controller", tmp_path)},
        subjects={"operator": policy},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    _, token = store.create_key("operator", "operator-client")
    app = create_app(config, store, Broker(config, store, UnregisteredJuju()))
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "request_access",
            "arguments": {
                "request_id": "missing-user-001",
                "controller": "example-controller",
                "recipient_user": "typo@external",
                "model": "operator/example-model",
                "role": "read",
                "reason": "Check enrollment",
                "ttl": "1m",
            },
        },
    }
    headers = {
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
    }
    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        result = client.post("/mcp", json=message, headers=headers).json()["result"]
    assert result["isError"] is True
    assert "not registered with controller login access" in result["content"][0]["text"]


def test_failed_reconciliation_keeps_worker_alive_and_degrades_health(tmp_path: Path) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    policy = SubjectPolicy(
        "operator",
        frozenset({"example-user"}),
        frozenset(),
        frozenset({"example"}),
        ("example:admin/workload",),
        frozenset({"read"}),
        300,
    )
    config = Config(
        database=store.path,
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=5,
        controllers={"example": ControllerConfig("example", tmp_path)},
        subjects={"operator": policy},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    broker = Broker(config, store, EmptyJuju())

    def fail(*, full: bool) -> None:
        assert full is False
        raise RuntimeError("reconcile failed")

    broker.reconcile = fail
    with TestClient(create_app(config, store, broker), base_url="http://127.0.0.1:8765") as client:
        for _ in range(20):
            if client.get("/healthz").status_code == 503:
                break
            time.sleep(0.01)
        assert client.get("/healthz").status_code == 503


def test_failed_logins_write_at_most_one_audit_row_per_second(tmp_path: Path, monkeypatch) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    verifier = LocalKeyVerifier(store, "http://127.0.0.1:8765/mcp", frozenset({"sample"}))
    clock = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])

    async def fail(count: int) -> None:
        for _ in range(count):
            assert await verifier.verify_token("jab.not-a-real-key") is None

    asyncio.run(fail(50))
    clock[0] += 1
    asyncio.run(fail(1))
    denied = [e for e in store.audit_after(0) if e["event"] == "authentication_denied"]
    assert [e["detail"] for e in denied] == [{}, {"suppressed": 49}]
