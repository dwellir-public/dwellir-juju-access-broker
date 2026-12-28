"""Tests for autonomous MCP feedback storage, prompting, rate limits, and Linear delivery."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from dwellir_juju_access_broker import cli, jab
from dwellir_juju_access_broker.broker import Broker
from dwellir_juju_access_broker.config import (
    Config,
    ControllerConfig,
    FeedbackConfig,
    LinearFeedbackConfig,
    SubjectPolicy,
    load_config,
)
from dwellir_juju_access_broker.juju import JujuError, ModelRef
from dwellir_juju_access_broker.server import create_app
from dwellir_juju_access_broker.store import Store


class FailingUserJuju:
    def resolve_model(self, controller: str, model_name: str) -> ModelRef:
        if model_name == "operator/timeout-model":
            raise JujuError("Juju models timed out for example-controller after 20s")
        return ModelRef(controller, model_name, "model-123", False)

    def require_registered_user(self, controller: str, juju_user: str) -> None:
        raise PermissionError("Juju user is not registered with controller login access")


def _base_config_toml(tmp_path: Path, extra: str = "") -> Path:
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
[server]
database = "{tmp_path / "private" / "broker.sqlite3"}"

[controllers.example-controller]
juju_data = "{tmp_path / "juju"}"
login_user = "access-broker"

[[subjects]]
name = "operator"
controllers = ["example-controller"]
model_patterns = ["example-controller:operator/*"]
roles = ["read"]
max_ttl_seconds = 300
{extra}
"""
    )
    return path


def _make_server(
    tmp_path: Path,
    feedback: FeedbackConfig | None,
) -> tuple[Store, str, Any]:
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
        linear_feedback=feedback,
    )
    _, token = store.create_key("operator", "agent-key")
    app = create_app(config, store, Broker(config, store, FailingUserJuju()))
    return store, token, app


def _mcp_post(test_client: TestClient, token: str, method: str, params: dict[str, Any]) -> dict:
    response = test_client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        headers={
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {token}",
        },
    )
    assert response.status_code == 200
    return response.json()["result"]


def _tool_json(result: dict[str, Any]) -> dict[str, Any]:
    if "structuredContent" in result:
        return result["structuredContent"]
    return json.loads(result["content"][0]["text"])


def _start_linear_stub(
    handler_cls: type[BaseHTTPRequestHandler],
) -> tuple[HTTPServer, str, threading.Thread]:
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/graphql", thread


def test_load_config_feedback_settings_and_validation(tmp_path: Path) -> None:
    assert load_config(_base_config_toml(tmp_path)).linear_feedback is None

    local_only = load_config(_base_config_toml(tmp_path, "[linear_feedback]\nenabled = true\n"))
    assert local_only.linear_feedback == FeedbackConfig(enabled=True, max_per_hour=20, linear=None)

    key_file = tmp_path / "linear.key"
    loaded = load_config(
        _base_config_toml(
            tmp_path,
            f"""
[linear_feedback]
enabled = true
max_per_hour = 15
api_key_file = "{key_file}"
team_id = "11111111-1111-1111-1111-111111111111"
project_id = "22222222-2222-2222-2222-222222222222"
assignee_id = "33333333-3333-3333-3333-333333333333"
label_ids = ["lbl-1", "lbl-1", "lbl-2"]
state_id = "state-1"
""",
        )
    )
    assert loaded.linear_feedback == FeedbackConfig(
        enabled=True,
        max_per_hour=15,
        linear=LinearFeedbackConfig(
            api_key_file=key_file,
            team_id="11111111-1111-1111-1111-111111111111",
            api_url="https://api.linear.app/graphql",
            project_id="22222222-2222-2222-2222-222222222222",
            assignee_id="33333333-3333-3333-3333-333333333333",
            label_ids=("lbl-1", "lbl-2"),
            state_id="state-1",
        ),
    )

    for bad_extra in (
        "[linear_feedback]\nunknown_option = 1\n",
        "[linear_feedback]\nmax_per_hour = 0\n",
        "[linear_feedback]\nmax_per_hour = true\n",
        '[linear_feedback]\nproject_id = "proj-without-key"\n',
        '[linear_feedback]\napi_key_file = "relative.key"\nteam_id = "team-1"\n',
        f'[linear_feedback]\napi_key_file = "{key_file}"\nteam_id = "team-1"\n'
        'api_url = "http://api.linear.app/graphql"\n',
        f'[linear_feedback]\napi_key_file = "{key_file}"\nteam_id = "bad id!"\n',
    ):
        with pytest.raises(ValueError):
            load_config(_base_config_toml(tmp_path, bad_extra))


def test_feedback_disabled_omits_tool_instructions_and_error_hints(tmp_path: Path) -> None:
    _, token, app = _make_server(tmp_path, FeedbackConfig(enabled=False))
    with TestClient(app, base_url="http://127.0.0.1:8765") as test_client:
        init = _mcp_post(
            test_client,
            token,
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        )
        assert not init.get("instructions")
        tools = _mcp_post(test_client, token, "tools/list", {})["tools"]
        assert "submit_feedback" not in {tool["name"] for tool in tools}
        error = _mcp_post(
            test_client,
            token,
            "tools/call",
            {"name": "diagnostics", "arguments": {"model": "operator/example-model"}},
        )
        assert error["isError"] is True
        assert "submit_feedback" not in error["content"][0]["text"]


def test_feedback_prompts_agent_stores_locally_and_enforces_rate_limit(tmp_path: Path) -> None:
    store, token, app = _make_server(tmp_path, FeedbackConfig(enabled=True, max_per_hour=2))
    _, second_token = store.create_key("operator", "second-agent")
    with TestClient(app, base_url="http://127.0.0.1:8765") as test_client:
        init = _mcp_post(
            test_client,
            token,
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        )
        assert "submit_feedback" in init["instructions"]

        tools = {
            tool["name"]: tool for tool in _mcp_post(test_client, token, "tools/list", {})["tools"]
        }
        assert "submit_feedback" in tools
        assert "automatically" in tools["submit_feedback"]["description"].lower()
        schema = tools["submit_feedback"]["inputSchema"]
        assert schema["required"] == ["message"]
        assert set(schema["properties"]) == {
            "message",
            "category",
            "tool_name",
            "severity",
            "user_requested",
        }

        # Errors from other broker tools (including Juju timeouts) carry the feedback hint.
        for model_name, req_id in (
            ("operator/example-model", "req-feedback-01"),
            ("operator/timeout-model", "req-feedback-02"),
        ):
            err = _mcp_post(
                test_client,
                token,
                "tools/call",
                {
                    "name": "request_access",
                    "arguments": {
                        "request_id": req_id,
                        "controller": "example-controller",
                        "recipient_user": "typo@external",
                        "model": model_name,
                        "role": "read",
                        "reason": "Check model",
                        "ttl": "1m",
                    },
                },
            )
            assert err["isError"] is True
            assert "submit_feedback" in err["content"][0]["text"]

        # Validation errors on submit_feedback itself must not include the feedback hint.
        bad = _mcp_post(
            test_client,
            token,
            "tools/call",
            {"name": "submit_feedback", "arguments": {"message": "   "}},
        )
        assert bad["isError"] is True
        assert "call submit_feedback" not in bad["content"][0]["text"]

        # Valid submissions store locally and do not leak free-text message into the audit JSONL.
        for idx in range(2):
            res = _mcp_post(
                test_client,
                token,
                "tools/call",
                {
                    "name": "submit_feedback",
                    "arguments": {
                        "message": f"Secret-free friction report #{idx}",
                        "category": "confusing_output",
                        "tool_name": "request_access",
                        "severity": "low",
                    },
                },
            )
            assert res.get("isError") is not True
            payload = _tool_json(res)
            assert payload["status"] == "submitted"
            assert payload["delivery"] == "local"
            assert payload["feedback_id"]

        # Third submission for the same key hits the per-key hourly limit.
        limited = _mcp_post(
            test_client,
            token,
            "tools/call",
            {"name": "submit_feedback", "arguments": {"message": "Third report"}},
        )
        assert limited["isError"] is True
        assert "rate limit" in limited["content"][0]["text"].lower()

        # A distinct key is unaffected by the first key's limit.
        other = _mcp_post(
            test_client,
            second_token,
            "tools/call",
            {"name": "submit_feedback", "arguments": {"message": "Report from second key"}},
        )
        assert other.get("isError") is not True

    stored = store.list_feedback(10)
    assert len(stored) == 3
    assert stored[0]["delivery_status"] == "stored_only"
    assert {row["message"] for row in stored} == {
        "Secret-free friction report #0",
        "Secret-free friction report #1",
        "Report from second key",
    }
    audit_text = store.audit_log.read_text()
    assert "feedback_submitted" in audit_text
    assert "Secret-free friction report" not in audit_text


def test_linear_delivery_creates_issue_with_enrichment_and_routing(tmp_path: Path) -> None:
    captured: list[dict[str, Any]] = []

    class LinearOK(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers["Content-Length"])
            captured.append(
                {
                    "auth": self.headers["Authorization"],
                    "body": json.loads(self.rfile.read(length)),
                }
            )
            reply = json.dumps(
                {
                    "data": {
                        "issueCreate": {
                            "success": True,
                            "issue": {
                                "id": "lin-uuid-1",
                                "identifier": "ENG-9999",
                                "url": "https://linear.app/example/issue/ENG-9999",
                            },
                        }
                    }
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *_args: object) -> None:
            pass

    key_file = tmp_path / "linear.key"
    key_file.write_text("lin_api_test_secret_value\n")
    key_file.chmod(0o600)

    server, url, thread = _start_linear_stub(LinearOK)
    try:
        feedback_cfg = FeedbackConfig(
            enabled=True,
            linear=LinearFeedbackConfig(
                api_key_file=key_file,
                api_url=url,
                team_id="team-eng",
                project_id="proj-jab",
                assignee_id="user-maintainer",
                label_ids=("lbl-agent",),
                state_id="state-triage",
            ),
        )
        store, token, app = _make_server(tmp_path, feedback_cfg)
        with TestClient(app, base_url="http://127.0.0.1:8765") as test_client:
            res = _mcp_post(
                test_client,
                token,
                "tools/call",
                {
                    "name": "submit_feedback",
                    "arguments": {
                        "message": "request_access should explain which controller aliases exist.",
                        "category": "missing_capability",
                        "tool_name": "request_access",
                        "severity": "high",
                    },
                },
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert res.get("isError") is not True
    payload = _tool_json(res)
    assert payload["delivery"] == "linear"
    assert payload["linear_issue"] == "ENG-9999"
    assert payload["linear_url"] == "https://linear.app/example/issue/ENG-9999"

    assert len(captured) == 1
    assert captured[0]["auth"] == "lin_api_test_secret_value"
    issue_input = captured[0]["body"]["variables"]["input"]
    assert issue_input["teamId"] == "team-eng"
    assert issue_input["projectId"] == "proj-jab"
    assert issue_input["assigneeId"] == "user-maintainer"
    assert issue_input["labelIds"] == ["lbl-agent"]
    assert issue_input["stateId"] == "state-triage"
    assert issue_input["priority"] == 2
    assert issue_input["title"].startswith("[JAB feedback][missing_capability]")
    assert (
        "request_access should explain which controller aliases exist."
        in issue_input["description"]
    )
    assert "agent-key" in issue_input["description"]
    assert "`agent`" in issue_input["description"]

    rows = store.list_feedback(5)
    assert len(rows) == 1
    assert rows[0]["delivery_status"] == "sent"
    assert rows[0]["linear_issue_identifier"] == "ENG-9999"
    assert any(event["event"] == "feedback_delivered" for event in store.audit_after(0))


def test_linear_delivery_refuses_redirects_and_falls_back_locally(tmp_path: Path) -> None:
    paths_hit: list[str] = []

    class RedirectingLinear(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            paths_hit.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/stolen")
            self.end_headers()

        def log_message(self, *_args: object) -> None:
            pass

    key_file = tmp_path / "linear.key"
    key_file.write_text("lin_api_never_redirect\n")
    key_file.chmod(0o600)

    server, url, thread = _start_linear_stub(RedirectingLinear)
    try:
        feedback_cfg = FeedbackConfig(
            enabled=True,
            linear=LinearFeedbackConfig(api_key_file=key_file, api_url=url, team_id="team-eng"),
        )
        store, token, app = _make_server(tmp_path, feedback_cfg)
        with TestClient(app, base_url="http://127.0.0.1:8765") as test_client:
            res = _mcp_post(
                test_client,
                token,
                "tools/call",
                {"name": "submit_feedback", "arguments": {"message": "Redirect safety check"}},
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert paths_hit == ["/graphql"]
    assert res.get("isError") is not True
    assert _tool_json(res)["delivery"] == "local_fallback"
    row = store.list_feedback(1)[0]
    assert row["delivery_status"] == "failed"
    assert "redirect" in row["delivery_error"].lower()
    assert "lin_api_never_redirect" not in (row["delivery_error"] or "")


@pytest.mark.parametrize("mode", ["truncated", "graphql_echo"])
def test_linear_delivery_handles_truncated_and_echoed_graphql_errors_safely(
    tmp_path: Path, mode: str
) -> None:
    class FaultyLinear(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if mode == "truncated":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "500")
                self.end_headers()
                self.wfile.write(b'{"data":')
                return
            title = body["variables"]["input"]["title"]
            reply = json.dumps({"errors": [{"message": f"Rejected: {title}"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *_args: object) -> None:
            pass

    key_file = tmp_path / "linear.key"
    key_file.write_text("lin_api_secret\n")
    key_file.chmod(0o600)

    server, url, thread = _start_linear_stub(FaultyLinear)
    try:
        feedback_cfg = FeedbackConfig(
            enabled=True,
            linear=LinearFeedbackConfig(api_key_file=key_file, api_url=url, team_id="team-eng"),
        )
        store, token, app = _make_server(tmp_path, feedback_cfg)
        with TestClient(app, base_url="http://127.0.0.1:8765") as test_client:
            res = _mcp_post(
                test_client,
                token,
                "tools/call",
                {
                    "name": "submit_feedback",
                    "arguments": {"message": "Sensitive-report-marker-xyz"},
                },
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert res.get("isError") is not True
    assert _tool_json(res)["delivery"] == "local_fallback"
    row = store.list_feedback(1)[0]
    assert row["delivery_status"] == "failed"
    assert "Sensitive-report-marker-xyz" not in store.audit_log.read_text()


def test_linear_delivery_rejects_world_readable_api_key_file(tmp_path: Path) -> None:
    key_file = tmp_path / "linear.key"
    key_file.write_text("lin_api_secret\n")
    key_file.chmod(0o644)

    feedback_cfg = FeedbackConfig(
        enabled=True,
        linear=LinearFeedbackConfig(
            api_key_file=key_file,
            api_url="http://127.0.0.1:1/graphql",
            team_id="team-eng",
        ),
    )
    store, token, app = _make_server(tmp_path, feedback_cfg)
    with TestClient(app, base_url="http://127.0.0.1:8765") as test_client:
        res = _mcp_post(
            test_client,
            token,
            "tools/call",
            {"name": "submit_feedback", "arguments": {"message": "Permissions check"}},
        )
    assert res.get("isError") is not True
    assert _tool_json(res)["delivery"] == "local_fallback"
    row = store.list_feedback(1)[0]
    assert row["delivery_status"] == "failed"
    assert "owner-only" in row["delivery_error"].lower()


def test_cli_feedback_listing_and_jab_submission(tmp_path: Path, monkeypatch, capsys) -> None:
    broker_config = _base_config_toml(tmp_path)
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    store.put_feedback(
        feedback_id="fb-1",
        created_at=1700000000.0,
        subject="operator",
        key_id="key-1",
        category="tool_error",
        severity="high",
        tool_name="request_access",
        user_requested=False,
        message="Example feedback",
        server_version="0.1.20",
        delivery_status="stored_only",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "dwellir-juju-access-broker",
            "--config",
            str(broker_config),
            "linear-feedback",
            "--last",
            "10",
        ],
    )
    cli.main()
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1
    assert listed[0]["feedback_id"] == "fb-1"
    assert listed[0]["created_at"].endswith("+00:00")

    jab_calls: list[tuple[Any, ...]] = []
    config_file = tmp_path / "jab.toml"
    config_file.write_text(
        '[broker]\nurl = "http://127.0.0.1:8765/mcp"\ntoken_file = "/private/key"\n'
    )
    config_file.chmod(0o600)
    monkeypatch.setattr(
        jab,
        "call_tool",
        lambda *args: jab_calls.append(args) or {"feedback_id": "fb-3", "status": "submitted"},
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "jab",
            "--config",
            str(config_file),
            "linear-feedback",
            "Confusing TTL error",
            "--category",
            "confusing_output",
        ],
    )
    jab.main()
    assert jab_calls[0][2:] == (
        "submit_feedback",
        {
            "message": "Confusing TTL error",
            "category": "confusing_output",
            "severity": "medium",
            "user_requested": True,
        },
    )
