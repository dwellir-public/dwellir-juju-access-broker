"""Operator CLI boundaries: private defaults, Juju identity and broker calls."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from dwellir_juju_access_broker import __version__, jab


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
        "issued_at": 1_799_999_900,
        "expires_at": 1_800_000_000,
        "reason": "check something",
        "lease_id": "lease-123",
    }


def test_version_runs_without_a_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        jab._parser().parse_args(["--version"])
    assert exited.value.code == 0
    assert capsys.readouterr().out.strip() == f"jab {__version__}"


def test_local_config_requires_owner_only_file(tmp_path: Path) -> None:
    path = config_file(tmp_path, defaults='ttl = "1h"\n')
    parsed = jab.load_local_config(path)
    assert parsed.url == "https://broker.example.net/mcp"
    assert parsed.token_file == Path.home() / "jab.token"
    assert parsed.ttl == "1h"
    path.chmod(0o644)
    with pytest.raises(PermissionError, match="owner-only"):
        jab.load_local_config(path)


def test_short_request_uses_local_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = config_file(
        tmp_path, defaults='controller = "frej"\nrecipient_user = "alice@external"\nttl = "1h"\n'
    )
    broker_calls = []

    def broker(url: str, token_file: Path, tool: str, arguments: dict) -> dict:
        broker_calls.append((url, token_file, tool, arguments))
        return lease()

    monkeypatch.setattr(jab, "call_tool", broker)
    monkeypatch.setattr(
        sys, "argv", ["jab", "--config", str(path), "r", "owner/example", "-r", "check something"]
    )
    jab.main()
    assert broker_calls[0][2] == "request_access"
    assert broker_calls[0][3]["role"] == "read"
    assert broker_calls[0][3]["ttl"] == "1h"
    assert broker_calls[0][3]["recipient_user"] == "alice@external"
    assert broker_calls[0][3]["model"] == "owner/example"
    assert "lease-123" in capsys.readouterr().out


def test_explicit_target_and_recipient_need_no_local_juju(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = config_file(tmp_path)
    calls = []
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


def test_missing_local_defaults_fail_before_broker_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("JUJU_MODEL", "JUJU_CONTROLLER", "JAB_RECIPIENT_USER"):
        monkeypatch.delenv(name, raising=False)
    config = jab.load_local_config(config_file(tmp_path))
    with pytest.raises(ValueError, match="controller is required"):
        jab._target("owner/example", None, config)
    with pytest.raises(ValueError, match="recipient user is required"):
        jab._recipient(None, config)


def test_environment_supplies_model_controller_user_and_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = config_file(tmp_path, defaults='controller = "tor"\nrecipient_user = "old@external"\n')
    monkeypatch.setenv("JUJU_MODEL", "owner/example")
    monkeypatch.setenv("JUJU_CONTROLLER", "frej")
    monkeypatch.setenv("JAB_RECIPIENT_USER", "alice@external")
    monkeypatch.setenv("JAB_TTL", "1h")
    calls = []
    monkeypatch.setattr(jab, "call_tool", lambda *args: calls.append(args) or lease())
    monkeypatch.setattr(sys, "argv", ["jab", "--config", str(path), "r", "-r", "check"])
    jab.main()
    arguments = calls[0][3]
    assert arguments["controller"] == "frej"
    assert arguments["model"] == "owner/example"
    assert arguments["recipient_user"] == "alice@external"
    assert arguments["ttl"] == "1h"


def test_explicit_options_override_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = jab.load_local_config(config_file(tmp_path))
    monkeypatch.setenv("JUJU_MODEL", "tor:owner/other")
    monkeypatch.setenv("JUJU_CONTROLLER", "tor")
    monkeypatch.setenv("JAB_RECIPIENT_USER", "old@external")
    assert jab._target("frej:owner/example", None, config) == ("frej", "owner/example")
    assert jab._recipient("alice@external", config) == "alice@external"


def test_leases_show_local_offset_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = config_file(tmp_path)
    monkeypatch.setattr(jab, "call_tool", lambda *_: [lease()])
    monkeypatch.setattr(sys, "argv", ["jab", "--config", str(path), "leases"])
    jab.main()
    shown = json.loads(capsys.readouterr().out)[0]
    assert shown["issued_at"].startswith("2027-")
    assert shown["issued_at"].endswith(")")
    assert "+" in shown["issued_at"] or "-" in shown["issued_at"][10:]
    assert isinstance(shown["expires_at"], str)


def test_leases_utc_and_raw_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = config_file(tmp_path)
    monkeypatch.setattr(jab, "call_tool", lambda *_: [lease()])
    monkeypatch.setattr(sys, "argv", ["jab", "--config", str(path), "leases", "--utc"])
    jab.main()
    shown = json.loads(capsys.readouterr().out)[0]
    assert shown["issued_at"].endswith("+00:00 (UTC)")
    assert shown["expires_at"].endswith("+00:00 (UTC)")
    monkeypatch.setattr(sys, "argv", ["jab", "--config", str(path), "leases", "--raw"])
    jab.main()
    assert json.loads(capsys.readouterr().out)[0] == lease()


def test_timestamp_display_and_forever_lease() -> None:
    assert jab._time_text(None, utc=True) == "never"
    assert jab._time_text(0, utc=True) == "1970-01-01T00:00:00+00:00 (UTC)"
    assert jab._time_text(1796949297.5510557, utc=True) == "2026-12-11T00:34:57+00:00 (UTC)"


def test_recent_closed_option_and_close_time_are_displayed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = config_file(tmp_path)
    calls = []
    closed = {**lease("closed"), "closed_at": 1_800_000_100}
    monkeypatch.setattr(jab, "call_tool", lambda *args: calls.append(args) or [closed])
    monkeypatch.setattr(
        sys, "argv", ["jab", "--config", str(path), "leases", "--recent-closed", "1", "--utc"]
    )
    jab.main()
    assert calls[0][3] == {"recent_closed": 1}
    shown = json.loads(capsys.readouterr().out)[0]
    assert shown["closed_at"].endswith("+00:00 (UTC)")
