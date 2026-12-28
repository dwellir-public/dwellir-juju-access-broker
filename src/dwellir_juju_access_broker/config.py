"""Validated, secret-free broker policy configuration."""

from __future__ import annotations

import fnmatch
import logging
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .duration import format_ttl

CONTROLLER = re.compile(r"[a-z][a-z0-9-]*\Z")
MODEL = re.compile(r"[A-Za-z0-9_.@-]+/[A-Za-z0-9_.-]+\Z")
ROLES = frozenset({"read", "write", "admin"})
JUJU_USER = re.compile(r"[A-Za-z0-9_.@-]+\Z")
LINEAR_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
DEFAULT_LINEAR_API_URL = "https://api.linear.app/graphql"
logger = logging.getLogger(__name__)
SERVER_KEYS = frozenset(
    {
        "host",
        "port",
        "database",
        "audit_log",
        "audit_public_read",
        "juju_bin",
        "resource_url",
        "reconcile_seconds",
    }
)
CONTROLLER_KEYS = frozenset({"juju_data", "password_file", "login_user"})
LINEAR_FEEDBACK_ROUTING_KEYS = frozenset(
    {"api_key_file", "api_url", "team_id", "project_id", "assignee_id", "label_ids", "state_id"}
)
LINEAR_FEEDBACK_KEYS = frozenset({"enabled", "max_per_hour"}) | LINEAR_FEEDBACK_ROUTING_KEYS
SUBJECT_KEYS = frozenset(
    {
        "name",
        "allow_users",
        "deny_users",
        "controllers",
        "model_patterns",
        "deny_model_patterns",
        "roles",
        "max_ttl_seconds",
        "allow_forever",
    }
)


@dataclass(frozen=True)
class ControllerConfig:
    name: str
    juju_data: Path
    password_file: Path | None = None
    login_user: str = "access-broker"


@dataclass(frozen=True)
class SubjectPolicy:
    name: str
    allow_users: frozenset[str]
    deny_users: frozenset[str]
    controllers: frozenset[str]
    model_patterns: tuple[str, ...]
    roles: frozenset[str]
    max_ttl_seconds: int
    allow_forever: bool = False
    deny_model_patterns: tuple[str, ...] = ()

    def permits_model(self, full_name: str) -> bool:
        """Apply subject model denials after the positive allow patterns."""
        allowed = any(fnmatch.fnmatchcase(full_name, pattern) for pattern in self.model_patterns)
        denied = any(
            fnmatch.fnmatchcase(full_name, pattern) for pattern in self.deny_model_patterns
        )
        return allowed and not denied


@dataclass(frozen=True)
class LinearFeedbackConfig:
    api_key_file: Path
    team_id: str
    api_url: str = DEFAULT_LINEAR_API_URL
    project_id: str | None = None
    assignee_id: str | None = None
    label_ids: tuple[str, ...] = ()
    state_id: str | None = None


@dataclass(frozen=True)
class FeedbackConfig:
    enabled: bool = True
    max_per_hour: int = 20
    linear: LinearFeedbackConfig | None = None


@dataclass(frozen=True)
class Config:
    database: Path
    juju_bin: Path
    host: str
    port: int
    resource_url: str
    reconcile_seconds: int
    controllers: dict[str, ControllerConfig]
    subjects: dict[str, SubjectPolicy]
    blacklist_names: tuple[str, ...]
    blacklist_uuids: frozenset[str]
    audit_log: Path | None = None
    audit_public_read: bool = False
    missing_controller_denies: tuple[str, ...] = ()
    linear_feedback: FeedbackConfig | None = None

    def protected_user(self, controller: str, juju_user: str) -> bool:
        """Never let this broker change its own login or Juju's admin account."""
        client = self.controllers.get(controller)
        local_name = juju_user.split("@", 1)[0]
        return (
            juju_user == "everyone@external"
            or local_name == "admin"
            or (client is not None and local_name == client.login_user.split("@", 1)[0])
        )

    def authorize(
        self,
        subject: str,
        controller: str,
        juju_user: str,
        model_name: str,
        model_uuid: str,
        is_controller: bool,
        role: str,
        ttl_seconds: int | None,
    ) -> SubjectPolicy:
        policy = self.subjects.get(subject)
        full_name = f"{controller}:{model_name}"
        if controller not in self.controllers or policy is None:
            raise PermissionError("Unknown controller or requester")
        if not JUJU_USER.fullmatch(juju_user) or self.protected_user(controller, juju_user):
            raise PermissionError("Juju user is protected or invalid")
        if juju_user in policy.deny_users or (
            "*" not in policy.allow_users and juju_user not in policy.allow_users
        ):
            raise PermissionError("Juju user is outside requester policy")
        if (
            is_controller
            or model_uuid in self.blacklist_uuids
            or any(fnmatch.fnmatchcase(full_name, pattern) for pattern in self.blacklist_names)
        ):
            raise PermissionError("Model is protected")
        if controller not in policy.controllers or role not in policy.roles:
            raise PermissionError("Controller or role is outside requester policy")
        if not policy.permits_model(full_name):
            raise PermissionError("Model is outside requester policy")
        if ttl_seconds is None:
            if not policy.allow_forever:
                max_ttl = format_ttl(policy.max_ttl_seconds)
                raise PermissionError(
                    "Indefinite access (ttl=null) is not allowed for this requester; "
                    f"specify a finite ttl up to {max_ttl} ({policy.max_ttl_seconds}s)"
                )
        elif type(ttl_seconds) is not int or not 1 <= ttl_seconds <= policy.max_ttl_seconds:
            max_ttl = format_ttl(policy.max_ttl_seconds)
            raise PermissionError(
                "Requested duration is outside requester policy "
                f"(allowed: 1s to {max_ttl}, max {policy.max_ttl_seconds}s)"
            )
        return policy


def _absolute_path(value: object, field: str) -> Path:
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError(f"{field} must be an absolute path")
    return Path(value)


def _strings(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{field} must be a list of strings")
    return tuple(value)


def _known_keys(value: object, allowed: frozenset[str], field: str) -> dict:
    if not isinstance(value, dict):
        raise TypeError(f"{field} must be a table")
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"Unknown {field} field: {min(unknown)}")
    return value


def _linear_id(value: object, field: str) -> str:
    if not isinstance(value, str) or not LINEAR_ID.fullmatch(value):
        raise ValueError(f"{field} must be a valid Linear identifier")
    return value


def _optional_linear_id(value: object, field: str) -> str | None:
    if value is None:
        return None
    return _linear_id(value, field)


def check_linear_api_url(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("linear_feedback.api_url must be a URL")
    url = urlsplit(value)
    if (
        not url.hostname
        or url.username
        or url.password
        or url.query
        or url.fragment
        or not (
            url.scheme == "https"
            or (url.scheme == "http" and url.hostname in {"127.0.0.1", "localhost"})
        )
    ):
        raise ValueError("linear_feedback.api_url must be HTTPS or loopback HTTP")
    return value


def _load_linear_feedback(raw: object) -> FeedbackConfig | None:
    if raw is None:
        return None
    item = _known_keys(raw, LINEAR_FEEDBACK_KEYS, "linear_feedback")
    enabled = item.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("linear_feedback.enabled must be boolean")
    max_per_hour = item.get("max_per_hour", 20)
    if type(max_per_hour) is not int or not 1 <= max_per_hour <= 1000:
        raise ValueError("linear_feedback.max_per_hour must be between 1 and 1000")
    linear: LinearFeedbackConfig | None = None
    if any(key in item for key in LINEAR_FEEDBACK_ROUTING_KEYS):
        label_ids = tuple(
            dict.fromkeys(
                _linear_id(label, "linear_feedback.label_ids")
                for label in _strings(item.get("label_ids", []), "linear_feedback.label_ids")
            )
        )
        linear = LinearFeedbackConfig(
            api_key_file=_absolute_path(item.get("api_key_file"), "linear_feedback.api_key_file"),
            team_id=_linear_id(item.get("team_id"), "linear_feedback.team_id"),
            api_url=check_linear_api_url(item.get("api_url", DEFAULT_LINEAR_API_URL)),
            project_id=_optional_linear_id(item.get("project_id"), "linear_feedback.project_id"),
            assignee_id=_optional_linear_id(item.get("assignee_id"), "linear_feedback.assignee_id"),
            label_ids=label_ids,
            state_id=_optional_linear_id(item.get("state_id"), "linear_feedback.state_id"),
        )
    return FeedbackConfig(enabled=enabled, max_per_hour=max_per_hour, linear=linear)


def load_config(path: Path) -> Config:
    data = _known_keys(
        tomllib.loads(path.read_text()),
        frozenset({"server", "controllers", "subjects", "blacklist", "linear_feedback"}),
        "config",
    )
    server = _known_keys(data.get("server", {}), SERVER_KEYS, "server")
    host = server.get("host", "127.0.0.1")
    if host != "127.0.0.1":
        raise ValueError("Broker must bind to loopback; use Tailscale Serve for remote access")
    port = server.get("port", 8765)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be a TCP port")
    controllers: dict[str, ControllerConfig] = {}
    controller_items = data.get("controllers", {})
    if not isinstance(controller_items, dict):
        raise TypeError("controllers must be a table")
    for name, raw_item in controller_items.items():
        if not CONTROLLER.fullmatch(name):
            raise ValueError("Invalid controller definition")
        item = _known_keys(raw_item, CONTROLLER_KEYS, f"controllers.{name}")
        password_file = item.get("password_file")
        login_user = item.get("login_user", "access-broker")
        if not isinstance(login_user, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]+", login_user):
            raise ValueError("Invalid broker login user")
        controllers[name] = ControllerConfig(
            name,
            _absolute_path(item.get("juju_data"), f"controllers.{name}.juju_data"),
            None if password_file is None else _absolute_path(password_file, "password_file"),
            login_user,
        )
    if not controllers:
        raise ValueError("At least one controller is required")
    subjects: dict[str, SubjectPolicy] = {}
    subject_items = data.get("subjects", [])
    if not isinstance(subject_items, list):
        raise TypeError("subjects must be a list of tables")
    for raw_item in subject_items:
        item = _known_keys(raw_item, SUBJECT_KEYS | {"juju_user"}, "subject")
        name = item.get("name")
        if not isinstance(name, str) or not name or name in subjects:
            raise ValueError("Subject names must be distinct")
        if "juju_user" in item:
            raise ValueError("Use allow_users instead of juju_user")
        allow_users = frozenset(_strings(item.get("allow_users", ["*"]), "allow_users"))
        deny_users = frozenset(_strings(item.get("deny_users", []), "deny_users"))
        if not allow_users or ("*" in allow_users and len(allow_users) != 1):
            raise ValueError("allow_users must contain exact users or only '*'")
        if not all(JUJU_USER.fullmatch(user) for user in allow_users - {"*"}):
            raise ValueError("Invalid allow_users entry")
        if not all(JUJU_USER.fullmatch(user) for user in deny_users):
            raise ValueError("Invalid deny_users entry")
        allowed = frozenset(_strings(item.get("controllers"), "controllers"))
        roles = frozenset(_strings(item.get("roles"), "roles"))
        patterns = _strings(item.get("model_patterns"), "model_patterns")
        denied_patterns = _strings(item.get("deny_model_patterns", []), "deny_model_patterns")
        ttl = item.get("max_ttl_seconds")
        if not allowed or not allowed <= controllers.keys() or not roles or not roles <= ROLES:
            raise ValueError("Invalid subject controller or role policy")
        if not patterns or not all(":" in pattern for pattern in patterns):
            raise ValueError("Model patterns must include a controller prefix")
        if not all(":" in pattern for pattern in denied_patterns):
            raise ValueError("Denied model patterns must include a controller prefix")
        if not isinstance(ttl, int) or not 1 <= ttl <= 86400:
            raise ValueError("max_ttl_seconds must be between 1 and 86400")
        subjects[name] = SubjectPolicy(
            name,
            allow_users,
            deny_users,
            allowed,
            patterns,
            roles,
            ttl,
            item.get("allow_forever", False) is True,
            denied_patterns,
        )
    if not subjects:
        raise ValueError("At least one subject is required")
    blacklist = _known_keys(data.get("blacklist", {}), frozenset({"names", "uuids"}), "blacklist")
    names = _strings(blacklist.get("names", []), "blacklist.names")
    required_names = tuple(f"{controller}:admin/controller" for controller in controllers)
    missing_names = tuple(name for name in required_names if name not in names)
    for protected_name in missing_names:
        logger.warning(
            "Controller model %s missing from blacklist; adding default deny", protected_name
        )
    names = tuple(dict.fromkeys((*names, "*:admin/*", *required_names)))
    uuids = frozenset(_strings(blacklist.get("uuids", []), "blacklist.uuids"))
    resource_url = server.get("resource_url", f"http://127.0.0.1:{port}/mcp")
    if not isinstance(resource_url, str):
        raise TypeError("resource_url must be a URL")
    url = urlsplit(resource_url)
    if (
        url.path != "/mcp"
        or not url.hostname
        or url.username
        or url.password
        or url.query
        or url.fragment
        or not (
            url.scheme == "https"
            or (url.scheme == "http" and url.hostname in {"127.0.0.1", "localhost"})
        )
    ):
        raise ValueError("resource_url must be HTTPS or loopback HTTP at /mcp")
    seconds = server.get("reconcile_seconds", 30)
    if not isinstance(seconds, int) or not 5 <= seconds <= 3600:
        raise ValueError("reconcile_seconds must be between 5 and 3600")
    database = _absolute_path(server.get("database"), "server.database")
    audit_log = _absolute_path(
        server.get("audit_log", str(database.with_suffix(".audit.jsonl"))),
        "server.audit_log",
    )
    if audit_log == database:
        raise ValueError("Audit log and database must use different files")
    audit_public_read = server.get("audit_public_read", False)
    if not isinstance(audit_public_read, bool):
        raise ValueError("audit_public_read must be boolean")
    linear_feedback = _load_linear_feedback(data.get("linear_feedback"))
    return Config(
        database=database,
        juju_bin=_absolute_path(server.get("juju_bin", "/usr/local/bin/juju"), "server.juju_bin"),
        host=host,
        port=port,
        resource_url=resource_url,
        reconcile_seconds=seconds,
        controllers=controllers,
        subjects=subjects,
        blacklist_names=names,
        blacklist_uuids=uuids,
        audit_log=audit_log,
        audit_public_read=audit_public_read,
        missing_controller_denies=missing_names,
        linear_feedback=linear_feedback,
    )
