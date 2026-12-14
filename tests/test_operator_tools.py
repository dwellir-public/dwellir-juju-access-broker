from __future__ import annotations

import io
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from dwellir_juju_access_broker import client
from dwellir_juju_access_broker.cli import _show_audit
from dwellir_juju_access_broker.store import Store


def test_full_client_requests_only_a_bounded_closed_history(monkeypatch, capsys) -> None:
    calls = []
    monkeypatch.setattr(client, "call_tool", lambda *args: calls.append(args) or [])
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "dwellir-juju-access-broker-client",
            "--token-file",
            "/private/key",
            "leases",
            "--recent-closed",
            "3",
        ],
    )
    client.main()
    assert calls[0][2:] == ("my_leases", {"recent_closed": 3})
    assert capsys.readouterr().out.strip() == "[]"


def test_audit_stream_has_sequence_time_and_details(tmp_path: Path, capsys) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    store.audit("lease_requested", subject="sample", detail={"role": "admin"})
    _show_audit(store, last=1, follow=False)
    event = json.loads(capsys.readouterr().out)
    assert event["sequence"] == 1
    assert event["event"] == "lease_requested"
    assert event["detail"] == {"role": "admin"}
    assert event["timestamp"].endswith("+00:00")
    mirrored = json.loads(store.audit_log.read_text().splitlines()[0])
    assert mirrored["sequence"] == event["sequence"]
    assert mirrored["detail"] == event["detail"]
    assert mirrored["timestamp"].endswith("+00:00")
    assert store.audit_log.stat().st_mode & 0o077 == 0


def test_client_reads_private_token_and_rejects_plain_remote_http(
    tmp_path: Path, monkeypatch
) -> None:
    token_file = tmp_path / "sample.token"
    token_file.write_text("secret-token\n")
    token_file.chmod(0o600)
    with pytest.raises(ValueError, match="HTTPS"):
        client.call_tool("http://broker.example/mcp", token_file, "my_leases", {})

    def fake_open(request, timeout):
        assert request.get_header("Authorization") == "Bearer secret-token"
        assert json.loads(request.data)["params"]["name"] == "my_leases"
        return io.BytesIO(json.dumps({"result": {"content": [{"text": "[]"}]}}).encode())

    monkeypatch.setattr(client, "urlopen", fake_open)
    assert client.call_tool("http://127.0.0.1:8765/mcp", token_file, "my_leases", {}) == []


def test_client_unwraps_mcp_structured_list(tmp_path: Path, monkeypatch) -> None:
    token_file = tmp_path / "sample.token"
    token_file.write_text("secret-token\n")
    token_file.chmod(0o600)
    leases = [{"lease_id": "lease-123", "state": "active"}]

    def fake_open(_request, timeout):
        return io.BytesIO(
            json.dumps({"result": {"structuredContent": {"result": leases}}}).encode()
        )

    monkeypatch.setattr(client, "urlopen", fake_open)
    assert client.call_tool("http://127.0.0.1:8765/mcp", token_file, "my_leases", {}) == leases


def test_client_does_not_follow_redirects_with_the_bearer_key(tmp_path: Path) -> None:
    token_file = tmp_path / "sample.token"
    token_file.write_text("secret-token\n")
    token_file.chmod(0o600)
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{server.server_port}/elsewhere")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(RuntimeError, match="HTTP 302"):
            client.call_tool(
                f"http://127.0.0.1:{server.server_port}/mcp", token_file, "my_leases", {}
            )
    finally:
        server.shutdown()
        server.server_close()
    assert seen == []
