from __future__ import annotations

import json
from pathlib import Path

import pytest

from dwellir_juju_access_broker.config import Config, ControllerConfig, SubjectPolicy
from dwellir_juju_access_broker.juju import JujuClient, JujuError, ModelRef


def test_juju_admin_downgrades_use_verified_single_step_revokes(
    tmp_path: Path, monkeypatch
) -> None:
    config = Config(
        database=tmp_path / "db",
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"example-controller": ControllerConfig("example-controller", tmp_path)},
        subjects={
            "sample": SubjectPolicy(
                "sample",
                frozenset({"sample"}),
                frozenset(),
                frozenset({"example-controller"}),
                ("example-controller:operator/example-model",),
                frozenset({"admin"}),
                300,
            )
        },
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    client = JujuClient(config)
    model = ModelRef("example-controller", "operator/example-model", "uuid", False)
    role = "none"
    changes = []

    def fake_run(controller: str, *args: str) -> str:
        nonlocal role
        assert controller == "example-controller"
        if args[0] == "show-model":
            assert args == (
                "show-model",
                "example-controller:operator/example-model",
                "--format=json",
            )
            users = {} if role == "none" else {"sample@external": {"access": role}}
            return json.dumps(
                {"example-model": {"name": model.name, "model-uuid": model.uuid, "users": users}}
            )
        changes.append((args[0], args[4]))
        if args[0] == "grant":
            role = args[4]
        elif args[4] == "admin":
            role = "write"
        elif args[4] == "write":
            role = "read"
        else:
            role = "none"
        return ""

    monkeypatch.setattr(client, "_run", fake_run)
    for before, desired in (
        ("none", "admin"),
        ("admin", "write"),
        ("write", "admin"),
        ("admin", "read"),
        ("read", "admin"),
        ("admin", "none"),
    ):
        assert role == before
        client.change_access(model, "sample@external", before, desired)
        assert role == desired
    assert changes == [
        ("grant", "admin"),
        ("revoke", "admin"),
        ("grant", "admin"),
        ("revoke", "write"),
        ("grant", "admin"),
        ("revoke", "read"),
    ]


def test_model_access_check_rejects_replaced_model(tmp_path: Path, monkeypatch) -> None:
    config = Config(
        database=tmp_path / "db",
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"example-controller": ControllerConfig("example-controller", tmp_path)},
        subjects={},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    client = JujuClient(config)
    model = ModelRef("example-controller", "operator/example-model", "expected-uuid", False)
    monkeypatch.setattr(
        client,
        "_run",
        lambda *_: json.dumps(
            {
                "example-model": {
                    "name": model.name,
                    "model-uuid": "replacement",
                    "users": {"sample": {"access": "read"}},
                }
            }
        ),
    )
    with pytest.raises(JujuError, match="Model identity changed"):
        client.current_access(model, "sample")


def test_juju_adapter_never_changes_broker_or_admin_user(tmp_path: Path, monkeypatch) -> None:
    config = Config(
        database=tmp_path / "db",
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"example-controller": ControllerConfig("example-controller", tmp_path)},
        subjects={},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    client = JujuClient(config)
    monkeypatch.setattr(client, "_run", lambda *_: pytest.fail("Juju must not be called"))
    model = ModelRef("example-controller", "operator/example-model", "uuid", False)
    for user in ("admin", "admin@local", "access-broker", "access-broker@local"):
        for before, desired in (("none", "read"), ("read", "none")):
            with pytest.raises(JujuError, match="cannot be changed"):
                client.change_access(model, user, before, desired)


def test_controller_user_requires_exact_enabled_login(tmp_path: Path, monkeypatch) -> None:
    config = Config(
        database=tmp_path / "db",
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"example-controller": ControllerConfig("example-controller", tmp_path)},
        subjects={},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    client = JujuClient(config)
    users = {
        "second-user": {"user-name": "second-user", "access": "login"},
        "sample-operator@external": {
            "user-name": "sample-operator@external",
            "access": "superuser",
        },
        "incomplete@external": {"user-name": "incomplete@external", "access": ""},
    }

    def fake_run(controller: str, *args: str) -> str:
        assert controller == "example-controller"
        assert args == ("show-user", "-c", "example-controller", args[3], "--format=json")
        return json.dumps(users.get(args[3], {"user-name": args[3], "access": ""}))

    monkeypatch.setattr(client, "_run", fake_run)
    client.require_registered_user("example-controller", "second-user")
    client.require_registered_user("example-controller", "sample-operator@external")
    for user in ("third-user", "sample-operator-typo@external", "incomplete@external"):
        with pytest.raises(PermissionError, match="not registered"):
            client.require_registered_user("example-controller", user)
