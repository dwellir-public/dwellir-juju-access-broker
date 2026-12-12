"""Operator CLI boundaries: private defaults, Juju identity and broker calls."""

from __future__ import annotations

import sys
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from dwellir_juju_access_broker import jab


def config_file(tmp_path: Path, *, defaults: str = "") -> Path:
    path = tmp_path / "config.toml"
    path.write_text(
        '[broker]\nurl = "https://broker.example.net/mcp"\n'
        'token_file = "~/jab.token"\n\n[defaults]\n' + defaults
    )
    path.chmod(0o600)
    return path


def lease(state: str = "active") -> dict:
    return {
        "state": state,
        "role": "read",
        "juju_user": "alice@external",
        "controller": "frej",
        "model_name": "owner/example",
        "expires_at": 1_800_000_000,
        "lease_id": "lease-123",
    }


def test_local_config_requires_owner_only_file(tmp_path: Path) -> None:
    path = config_file(tmp_path, defaults='ttl = "1h"\n')
    parsed = jab.load_local_config(path)
    assert parsed.url == "https://broker.example.net/mcp"
    assert parsed.token_file == Path.home() / "jab.token"
    assert parsed.ttl == "1h"
    path.chmod(0o644)
    with pytest.raises(PermissionError, match="owner-only"):
        jab.load_local_config(path)


def test_short_request_uses_current_juju_login_and_local_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = config_file(tmp_path, defaults='ttl = "1h"\n')
    juju_calls = []
    broker_calls = []

    def juju(*args: str) -> dict:
        juju_calls.append(args)
        return {"controller": "frej"} if args[0] == "whoami" else {"user-name": "alice@external"}

    def broker(url: str, token_file: Path, tool: str, arguments: dict) -> dict:
        broker_calls.append((url, token_file, tool, arguments))
        return lease()

    monkeypatch.setattr(jab, "_juju_json", juju)
    monkeypatch.setattr(jab, "call_tool", broker)
    monkeypatch.setattr(
        sys, "argv", ["jab", "--config", str(path), "r", "owner/example", "-r", "check something"]
    )
    jab.main()
    assert juju_calls == [("whoami",), ("show-user", "-c", "frej")]
    assert broker_calls[0][2] == "request_access"
    assert broker_calls[0][3]["role"] == "read"
    assert broker_calls[0][3]["ttl"] == "1h"
    assert broker_calls[0][3]["recipient_user"] == "alice@external"
    assert broker_calls[0][3]["model"] == "owner/example"
    assert "lease-123" in capsys.readouterr().out


def test_explicit_target_and_recipient_skip_juju_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = config_file(tmp_path)
    calls = []
    monkeypatch.setattr(jab, "_juju_json", lambda *_: pytest.fail("Juju lookup was unnecessary"))
    monkeypatch.setattr(
        jab, "call_tool", lambda *args: calls.append(args) or {**lease(), "role": "write"}
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "jab",
            "--config",
            str(path),
            "w",
            "frej:owner/example",
            "1h",
            "-r",
            "repair",
            "--recipient-user",
            "alice@external",
        ],
    )
    jab.main()
    assert calls[0][3]["controller"] == "frej"
    assert calls[0][3]["role"] == "write"
    assert calls[0][3]["ttl"] == "1h"


def test_pending_grant_reports_lease_without_claiming_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = config_file(
        tmp_path, defaults='controller = "frej"\nrecipient_user = "alice@external"\n'
    )
    monkeypatch.setattr(jab, "call_tool", lambda *_: lease("requested"))
    monkeypatch.setattr(
        sys, "argv", ["jab", "--config", str(path), "read", "owner/example", "-r", "check"]
    )
    with pytest.raises(SystemExit, match="not in the expected state"):
        jab.main()
    assert "lease-123" in capsys.readouterr().out


def test_controller_mismatch_is_rejected_before_broker_call(tmp_path: Path) -> None:
    config = jab.load_local_config(config_file(tmp_path))
    with pytest.raises(ValueError, match="conflicts"):
        jab._target("frej:owner/example", "tor", config)


def test_juju_login_lookup_uses_supported_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    commands = []

    def run(command: list[str], **_kwargs: object) -> CompletedProcess[str]:
        commands.append(command)
        return CompletedProcess(command, 0, '{"user-name":"alice@external"}', "")

    monkeypatch.setattr(jab.shutil, "which", lambda _: "/usr/bin/juju")
    monkeypatch.setattr(jab.subprocess, "run", run)
    assert jab._juju_json("show-user", "-c", "frej")["user-name"] == "alice@external"
    assert commands == [["/usr/bin/juju", "show-user", "-c", "frej", "--format=json"]]
