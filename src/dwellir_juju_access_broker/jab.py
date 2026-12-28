"""Short operator CLI for requesting Juju access through the broker."""

from __future__ import annotations

import argparse
import json
import os
import stat
import tomllib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .client import _check_url, call_tool
from .config import CONTROLLER, JUJU_USER, MODEL
from .duration import parse_ttl
from .feedback import FEEDBACK_CATEGORIES, FEEDBACK_SEVERITIES

ROLES = {
    "r": "read",
    "read": "read",
    "w": "write",
    "write": "write",
    "a": "admin",
    "admin": "admin",
}


@dataclass(frozen=True)
class LocalConfig:
    url: str
    token_file: Path
    controller: str | None
    recipient_user: str | None
    ttl: str


def default_config_path() -> Path:
    """Use XDG_CONFIG_HOME when it is absolute, otherwise the home directory."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg and Path(xdg).is_absolute() else Path.home() / ".config"
    return base / "jab" / "config.toml"


def load_local_config(path: Path) -> LocalConfig:
    """Read private local defaults; the bearer value stays in a separate file."""
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise PermissionError("jab config must be a regular file owned by the current user")
    if stat.S_IMODE(metadata.st_mode) & 0o077:
        raise PermissionError("jab config must be owner-only (chmod 600)")
    data = tomllib.loads(path.read_text())
    if set(data) - {"broker", "defaults"}:
        raise ValueError("Unknown jab config section")
    broker = data.get("broker", {})
    defaults = data.get("defaults", {})
    if not isinstance(broker, dict) or set(broker) != {"url", "token_file"}:
        raise ValueError("[broker] needs only url and token_file")
    if not isinstance(defaults, dict) or set(defaults) - {"controller", "recipient_user", "ttl"}:
        raise ValueError("Unknown [defaults] setting")
    url, token_path = broker["url"], broker["token_file"]
    if not isinstance(url, str) or not isinstance(token_path, str) or not token_path:
        raise ValueError("Broker URL and token file must be strings")
    _check_url(url)
    token_file = Path(token_path).expanduser()
    if not token_file.is_absolute():
        raise ValueError("token_file must be an absolute path or start with ~")
    controller = defaults.get("controller")
    recipient_user = defaults.get("recipient_user")
    ttl = defaults.get("ttl", "5m")
    if controller is not None and (
        not isinstance(controller, str) or not CONTROLLER.fullmatch(controller)
    ):
        raise ValueError("Invalid default controller")
    if recipient_user is not None and (
        not isinstance(recipient_user, str) or not JUJU_USER.fullmatch(recipient_user)
    ):
        raise ValueError("Invalid default recipient_user")
    if not isinstance(ttl, str) or parse_ttl(ttl) is None:
        raise ValueError("Default ttl must be finite, such as 5m or 1h")
    return LocalConfig(url, token_file, controller, recipient_user, ttl)


def _target(
    value: str | None, explicit_controller: str | None, config: LocalConfig
) -> tuple[str, str]:
    value = value or os.environ.get("JUJU_MODEL")
    if not value:
        raise ValueError("A model is required; pass owner/model or set JUJU_MODEL")
    if ":" in value:
        controller, model = value.split(":", 1)
        if explicit_controller and explicit_controller != controller:
            raise ValueError("--controller conflicts with the model's controller")
    else:
        model = value
        controller = explicit_controller or os.environ.get("JUJU_CONTROLLER") or config.controller
    if not isinstance(controller, str) or not CONTROLLER.fullmatch(controller):
        raise ValueError("A controller is required; use controller:owner/model or set a default")
    if not MODEL.fullmatch(model):
        raise ValueError("Use an exact owner/model name")
    return controller, model


def _recipient(explicit_user: str | None, config: LocalConfig) -> str:
    user = explicit_user or os.environ.get("JAB_RECIPIENT_USER") or config.recipient_user
    if not isinstance(user, str) or not JUJU_USER.fullmatch(user):
        raise ValueError(
            "A recipient user is required; set recipient_user, JAB_RECIPIENT_USER, "
            "or --recipient-user"
        )
    return user


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="jab", description="Request expiring Juju model access")
    parser.add_argument("--version", action="version", version=f"jab {__version__}")
    parser.add_argument("--config", type=Path, default=default_config_path())
    commands = parser.add_subparsers(dest="command", required=True)
    role_help = {
        "read": "Request read access (inspect status and models)",
        "write": (
            "Request write access (deploy, configure, and juju run actions; "
            "not juju exec or juju ssh)"
        ),
        "admin": ("Request admin access (required for juju exec, juju ssh, and model permissions)"),
    }
    for role, alias in (("read", "r"), ("write", "w"), ("admin", "a")):
        request = commands.add_parser(role, aliases=[alias], help=role_help[role])
        request.add_argument("model", nargs="?", help="controller:owner/model or owner/model")
        request.add_argument("ttl", nargs="?", help="Duration such as 5m or 1h")
        request.add_argument("--ttl", dest="ttl_option", help="Duration when using JUJU_MODEL")
        request.add_argument("-r", "--reason", required=True)
        request.add_argument("--controller")
        request.add_argument("--recipient-user")
        request.add_argument("--request-id")
        request.add_argument("--utc", action="store_true", help="Display expiry in UTC")
    leases = commands.add_parser("leases")
    lease_display = leases.add_mutually_exclusive_group()
    lease_display.add_argument("--utc", action="store_true", help="Display times in UTC")
    lease_display.add_argument("--raw", action="store_true", help="Keep MCP epoch timestamps")
    leases.add_argument(
        "--recent-closed",
        type=int,
        default=0,
        metavar="N",
        help="Include up to 10 recently closed leases (0 to 10)",
    )
    renew = commands.add_parser("renew")
    renew.add_argument("lease_id")
    renew.add_argument("ttl")
    renew.add_argument("--utc", action="store_true", help="Display expiry in UTC")
    release = commands.add_parser("release")
    release.add_argument("lease_id")
    release.add_argument("--utc", action="store_true", help="Display expiry in UTC")
    diagnose = commands.add_parser("diagnose")
    diagnose.add_argument("model", nargs="?")
    diagnose.add_argument("--controller")
    linear_feedback = commands.add_parser("linear-feedback")
    linear_feedback.add_argument("message", help="Bug report, friction note, or feature request")
    linear_feedback.add_argument("--category", choices=FEEDBACK_CATEGORIES, default="other")
    linear_feedback.add_argument("--tool", help="Broker tool involved, if any")
    linear_feedback.add_argument("--severity", choices=FEEDBACK_SEVERITIES, default="medium")
    return parser


def _time_text(value: object, utc: bool) -> str:
    """Render a UTC epoch as an offset-aware local or UTC time."""
    if value is None:
        return "never"
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Broker returned an invalid timestamp")
    try:
        instant = datetime.fromtimestamp(value, UTC)
    except (OSError, OverflowError, ValueError) as exc:
        raise ValueError("Broker returned an invalid timestamp") from exc
    shown = instant if utc else instant.astimezone()
    return f"{shown.isoformat(timespec='seconds')} ({shown.tzname()})"


def _show_lease(result: object, expected_state: str, utc: bool) -> None:
    if not isinstance(result, dict):
        raise ValueError("Broker returned an invalid lease")
    expiry = (
        "forever" if result.get("expires_at") is None else _time_text(result["expires_at"], utc)
    )
    print(
        f"{result['state']}: {result['role']} for {result['juju_user']} on "
        f"{result['controller']}:{result['model_name']} until {expiry}"
    )
    print(f"lease_id: {result['lease_id']}")
    if result["state"] != expected_state:
        raise SystemExit(
            "Lease is not in the expected state; check 'jab leases' before using access"
        )


def _show_leases(result: object, utc: bool, raw: bool) -> None:
    """Show readable dates for people while preserving the original MCP JSON on request."""
    if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
        raise ValueError("Broker returned an invalid lease list")
    if raw:
        print(json.dumps(result, indent=2))
        return
    displayed = []
    for item in result:
        if "issued_at" not in item:
            raise ValueError("Broker returned a lease without issued_at")
        row = {
            **item,
            "issued_at": _time_text(item["issued_at"], utc),
            "expires_at": _time_text(item.get("expires_at"), utc),
        }
        if "closed_at" in row:
            row["closed_at"] = (
                "unknown" if row["closed_at"] is None else _time_text(row["closed_at"], utc)
            )
        displayed.append(row)
    print(json.dumps(displayed, indent=2))


def main() -> None:
    args = _parser().parse_args()
    try:
        config = load_local_config(args.config.expanduser())
        if args.command in ROLES:
            controller, model = _target(args.model, args.controller, config)
            user = _recipient(args.recipient_user, config)
            ttl = args.ttl_option or args.ttl or os.environ.get("JAB_TTL") or config.ttl
            if parse_ttl(ttl) is None:
                raise ValueError("A finite duration is required")
            result = call_tool(
                config.url,
                config.token_file,
                "request_access",
                {
                    "request_id": args.request_id or uuid.uuid4().hex,
                    "controller": controller,
                    "recipient_user": user,
                    "model": model,
                    "role": ROLES[args.command],
                    "ttl": ttl,
                    "reason": args.reason,
                },
            )
            _show_lease(result, "active", args.utc)
        elif args.command in {"renew", "release"}:
            tool = "renew_access" if args.command == "renew" else "release_access"
            arguments = {"lease_id": args.lease_id}
            if args.command == "renew":
                arguments["ttl"] = args.ttl
            expected = "active" if args.command == "renew" else "closed"
            _show_lease(
                call_tool(config.url, config.token_file, tool, arguments), expected, args.utc
            )
        elif args.command == "linear-feedback":
            arguments: dict[str, object] = {
                "message": args.message,
                "category": args.category,
                "severity": args.severity,
                "user_requested": True,
            }
            if args.tool is not None:
                arguments["tool_name"] = args.tool
            result = call_tool(config.url, config.token_file, "submit_feedback", arguments)
            print(json.dumps(result, indent=2))
        else:
            arguments = {}
            if args.command == "diagnose":
                controller = args.controller
                if args.model:
                    controller, model = _target(args.model, controller, config)
                    arguments["model"] = model
                arguments["controller"] = controller
            elif args.recent_closed:
                arguments["recent_closed"] = args.recent_closed
            tool = "my_leases" if args.command == "leases" else "diagnostics"
            result = call_tool(config.url, config.token_file, tool, arguments)
            if args.command == "leases":
                _show_leases(result, args.utc, args.raw)
            else:
                print(json.dumps(result, indent=2))
    except (OSError, PermissionError, ValueError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
