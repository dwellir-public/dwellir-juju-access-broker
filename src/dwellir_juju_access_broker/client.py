"""Small MCP client for operators; keeps bearer keys out of command arguments."""

from __future__ import annotations

import argparse
import json
import stat
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .feedback import FEEDBACK_CATEGORIES, FEEDBACK_SEVERITIES


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dwellir-juju-access-broker-client")
    parser.add_argument("--url", default="http://127.0.0.1:8765/mcp")
    parser.add_argument("--token-file", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    request = commands.add_parser("request")
    request.add_argument("--request-id", default=None)
    request.add_argument("--controller", required=True)
    request.add_argument("--recipient-user", required=True)
    request.add_argument("--model", required=True)
    request.add_argument(
        "--role",
        required=True,
        choices=("read", "write", "admin"),
        help=(
            "Juju model role: read, write (deploy, configure, and juju run actions; "
            "not juju exec or juju ssh), or admin (required for juju exec and juju ssh)"
        ),
    )
    request.add_argument("--ttl", default="5m")
    request.add_argument(
        "--forever",
        action="store_true",
        help="Request an indefinite lease (only when requester policy enables allow_forever)",
    )
    request.add_argument("--reason", required=True)
    renew = commands.add_parser("renew")
    renew.add_argument("--lease-id", required=True)
    renew.add_argument("--ttl", required=True)
    release = commands.add_parser("release")
    release.add_argument("--lease-id", required=True)
    leases = commands.add_parser("leases")
    leases.add_argument(
        "--recent-closed",
        type=int,
        default=0,
        metavar="N",
        help="Include up to 10 recently closed leases (0 to 10)",
    )
    diagnose = commands.add_parser("diagnose")
    diagnose.add_argument("--controller")
    diagnose.add_argument("--model")
    linear_feedback = commands.add_parser("linear-feedback")
    linear_feedback.add_argument("--message", required=True)
    linear_feedback.add_argument("--category", choices=FEEDBACK_CATEGORIES, default="other")
    linear_feedback.add_argument("--tool")
    linear_feedback.add_argument("--severity", choices=FEEDBACK_SEVERITIES, default="medium")
    return parser


def _check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.path != "/mcp" or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("Broker URL must be a plain /mcp endpoint")
    if parts.scheme == "http" and parts.hostname in {"127.0.0.1", "localhost"}:
        return
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("Use HTTPS, or HTTP on loopback only")


def _read_token(path: Path) -> str:
    metadata = path.stat()
    if stat.S_IMODE(metadata.st_mode) & 0o077:
        raise PermissionError("Token file must be owner-only")
    token = path.read_text().strip()
    if not token:
        raise ValueError("Token file is empty")
    return token


def call_tool(url: str, token_file: Path, name: str, arguments: dict) -> object:
    _check_url(url)
    token = _read_token(token_file)
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": str(uuid.uuid4()),
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    ).encode()
    request = Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=30) as response:
            message = json.loads(response.read())
    except HTTPError as exc:
        raise RuntimeError(f"Broker returned HTTP {exc.code}") from exc
    except URLError as exc:
        raise RuntimeError("Could not reach the broker") from exc
    if "error" in message:
        raise RuntimeError(f"MCP error: {message['error'].get('message', 'unknown')}")
    result = message.get("result", {})
    if result.get("isError"):
        content = result.get("content", [])
        detail = content[0].get("text", "Tool failed") if content else "Tool failed"
        raise RuntimeError(detail)
    if "structuredContent" in result:
        structured = result["structuredContent"]
        if isinstance(structured, dict) and set(structured) == {"result"}:
            if isinstance(structured["result"], list):
                return structured["result"]
        return structured
    content = result.get("content", [])
    if not content:
        raise RuntimeError("Broker returned no tool result")
    return json.loads(content[0]["text"])


def main() -> None:
    args = _parser().parse_args()
    if args.command == "request":
        name = "request_access"
        arguments = {
            "request_id": args.request_id or uuid.uuid4().hex,
            "controller": args.controller,
            "recipient_user": args.recipient_user,
            "model": args.model,
            "role": args.role,
            "ttl": None if args.forever else args.ttl,
            "reason": args.reason,
        }
    elif args.command == "renew":
        name = "renew_access"
        arguments = {"lease_id": args.lease_id, "ttl": args.ttl}
    elif args.command == "release":
        name = "release_access"
        arguments = {"lease_id": args.lease_id}
    elif args.command == "diagnose":
        name = "diagnostics"
        arguments = {"controller": args.controller, "model": args.model}
    elif args.command == "linear-feedback":
        name = "submit_feedback"
        arguments = {
            "message": args.message,
            "category": args.category,
            "severity": args.severity,
            "user_requested": True,
        }
        if args.tool is not None:
            arguments["tool_name"] = args.tool
    else:
        name = "my_leases"
        arguments = {"recent_closed": args.recent_closed} if args.recent_closed else {}
    try:
        print(json.dumps(call_tool(args.url, args.token_file, name, arguments), indent=2))
    except (OSError, PermissionError, ValueError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
