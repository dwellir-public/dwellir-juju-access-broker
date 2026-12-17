from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from dwellir_juju_access_broker.config import Config, ControllerConfig, SubjectPolicy
from dwellir_juju_access_broker.juju import (
    AccessVerificationUnavailable,
    JujuClient,
    JujuError,
    ModelRef,
)


@pytest.mark.parametrize(
    "error",
    ["permission denied (unauthorized access)", "please enter password for access-broker"],
)
def test_expired_cookie_uses_private_password_file_and_retries(
    tmp_path: Path, monkeypatch, error: str
) -> None:
    password_file = tmp_path / "password"
    password_file.write_text("lab-secret\n")
    password_file.chmod(0o600)
    config = Config(
        database=tmp_path / "db",
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={
            "example-controller": ControllerConfig("example-controller", tmp_path, password_file)
        },
        subjects={
            "sample": SubjectPolicy(
                "sample",
                frozenset({"sample"}),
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
    client = JujuClient(config)
    results = iter(
        [
            subprocess.CompletedProcess([], 1, "", error),
            subprocess.CompletedProcess([], 0, "logged in", ""),
            subprocess.CompletedProcess([], 0, "model-list", ""),
        ]
    )
    calls = []

    def fake_execute(controller, env, *args, input_text=None):
        calls.append((controller, args, input_text))
        return next(results)

    monkeypatch.setattr(client, "_execute", fake_execute)
    assert client._run("example-controller", "models", "-c", "example-controller") == "model-list"
    assert calls[0][2] is None
    assert calls[1][1] == (
        "login",
        "-c",
        "example-controller",
        "-u",
        "access-broker",
        "--no-prompt",
    )
    assert calls[1][2] == "lab-secret\n"
    assert calls[2][2] is None


def test_timeout_names_the_juju_command(tmp_path: Path, monkeypatch) -> None:
    config = Config(
        database=tmp_path / "db",
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"tor": ControllerConfig("tor", tmp_path)},
        subjects={},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )

    def timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(["juju", "show-model"], 20)

    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(JujuError, match="Juju show-model timed out for tor after 20s"):
        JujuClient(config)._execute("tor", {}, "show-model", "tor:owner/model")
    model = ModelRef("tor", "owner/model", "model-123", False)
    with pytest.raises(AccessVerificationUnavailable) as failure:
        JujuClient(config).current_access(model, "sample")
    assert isinstance(failure.value.__cause__, JujuError)


def test_model_uuid_inventory_distinguishes_removed_and_renamed(
    tmp_path: Path, monkeypatch
) -> None:
    config = Config(
        database=tmp_path / "db",
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"tor": ControllerConfig("tor", tmp_path)},
        subjects={},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    client = JujuClient(config)
    inventory = {"models": [{"name": "owner/renamed", "model-uuid": "model-123"}]}
    monkeypatch.setattr(client, "_run", lambda *_args: json.dumps(inventory))

    assert client.model_by_uuid("tor", "model-123") == ModelRef(
        "tor", "owner/renamed", "model-123", False
    )
    assert client.model_by_uuid("tor", "removed-456") is None
    with pytest.raises(ValueError, match="not found uniquely"):
        client.resolve_model("tor", "owner/old-name")

    inventory["models"] = "invalid"
    with pytest.raises(JujuError, match="Could not parse Juju model inventory"):
        client.model_by_uuid("tor", "model-123")
