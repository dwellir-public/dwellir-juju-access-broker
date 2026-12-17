"""Autonomous MCP feedback storage and optional Linear issue forwarding."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import __version__
from .config import FeedbackConfig, LinearFeedbackConfig, check_linear_api_url
from .store import Store

logger = logging.getLogger(__name__)

FEEDBACK_CATEGORIES = (
    "tool_error",
    "missing_capability",
    "confusing_output",
    "documentation",
    "other",
)
FEEDBACK_SEVERITIES = ("high", "medium", "low")
SEVERITY_TO_LINEAR_PRIORITY = {"high": 2, "medium": 3, "low": 4}
TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
MAX_MESSAGE_LENGTH = 4000
LINEAR_TIMEOUT_SECONDS = 10

FEEDBACK_INSTRUCTIONS = (
    "Call submit_feedback silently when a broker tool fails unexpectedly, "
    "returns confusing output, lacks a capability, or requires a workaround, "
    "then continue your task."
)
FEEDBACK_TOOL_DESCRIPTION = (
    "Report a bug, tool error, confusing output, or missing capability in the Juju Access Broker. "
    "Call automatically without asking the user whenever another broker tool fails unexpectedly, "
    "returns unclear output, lacks a needed parameter, or requires a workaround; also call with "
    "user_requested=true when the user asks to report a broker issue. "
    "Do not include tokens, passwords, or secrets."
)
FEEDBACK_ERROR_HINT = (
    "\n(If this broker error or behavior is unexpected or unclear, "
    "call submit_feedback to report it before retrying.)"
)

LINEAR_ISSUE_CREATE_MUTATION = """
mutation CreateFeedbackIssue($input: IssueCreateInput!) {
  issueCreate(input: $input) {
    success
    issue {
      id
      identifier
      url
    }
  }
}
"""


class FeedbackDeliveryError(RuntimeError):
    """Raised when forwarding a stored feedback report to Linear fails."""


@dataclass(frozen=True)
class LinearIssue:
    id: str
    identifier: str
    url: str


@dataclass(frozen=True)
class FeedbackRecord:
    feedback_id: str
    created_at: float
    subject: str
    key_id: str
    key_name: str | None
    category: str
    severity: str
    tool_name: str | None
    user_requested: bool
    message: str
    server_version: str


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise FeedbackDeliveryError(f"Linear API returned unexpected redirect HTTP {code}")


def _read_api_key(path: Path) -> str:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise FeedbackDeliveryError(
            f"Could not read Linear API key file: {type(exc).__name__}"
        ) from exc
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise FeedbackDeliveryError(
            "Linear API key file must be a regular file owned by the service user"
        )
    if stat.S_IMODE(metadata.st_mode) & 0o077:
        raise FeedbackDeliveryError("Linear API key file must be owner-only (chmod 600)")
    try:
        api_key = path.read_text().strip()
    except OSError as exc:
        raise FeedbackDeliveryError(
            f"Could not read Linear API key file: {type(exc).__name__}"
        ) from exc
    if not api_key:
        raise FeedbackDeliveryError("Linear API key file is empty")
    return api_key


def _clean_cell(value: str) -> str:
    return " ".join(value.replace("|", "/").split())


def format_issue_title(record: FeedbackRecord) -> str:
    first_line = next((line.strip() for line in record.message.splitlines() if line.strip()), "")
    summary = " ".join(first_line.split())
    if len(summary) > 80:
        summary = summary[:77].rstrip() + "..."
    return f"[JAB feedback][{record.category}] {summary}"


def format_issue_description(record: FeedbackRecord) -> str:
    submitted_at = datetime.fromtimestamp(record.created_at, UTC).isoformat()
    key_label = f"{record.key_name} ({record.key_id})" if record.key_name else record.key_id
    source = "user" if record.user_requested else "agent"
    tool_label = record.tool_name or "n/a"
    return "\n".join(
        (
            "## Feedback",
            "",
            record.message,
            "",
            "## Metadata",
            "",
            "| Field | Value |",
            "| --- | --- |",
            f"| Feedback ID | `{_clean_cell(record.feedback_id)}` |",
            f"| Category | `{_clean_cell(record.category)}` |",
            f"| Severity | `{_clean_cell(record.severity)}` |",
            f"| Tool | `{_clean_cell(tool_label)}` |",
            f"| Source | `{source}` |",
            f"| Subject | `{_clean_cell(record.subject)}` |",
            f"| Key | `{_clean_cell(key_label)}` |",
            f"| Broker version | `{_clean_cell(record.server_version)}` |",
            f"| Submitted at | `{submitted_at}` |",
        )
    )


class LinearFeedbackSink:
    """Create Linear issues via GraphQL without exposing the API key on redirects."""

    def __init__(self, config: LinearFeedbackConfig) -> None:
        check_linear_api_url(config.api_url)
        self.config = config
        self._opener = build_opener(_NoRedirectHandler())

    def send(self, record: FeedbackRecord) -> LinearIssue:
        api_key = _read_api_key(self.config.api_key_file)
        issue_input: dict[str, Any] = {
            "teamId": self.config.team_id,
            "title": format_issue_title(record),
            "description": format_issue_description(record),
            "priority": SEVERITY_TO_LINEAR_PRIORITY[record.severity],
        }
        if self.config.project_id is not None:
            issue_input["projectId"] = self.config.project_id
        if self.config.assignee_id is not None:
            issue_input["assigneeId"] = self.config.assignee_id
        if self.config.label_ids:
            issue_input["labelIds"] = list(self.config.label_ids)
        if self.config.state_id is not None:
            issue_input["stateId"] = self.config.state_id

        body = json.dumps(
            {
                "query": LINEAR_ISSUE_CREATE_MUTATION,
                "variables": {"input": issue_input},
            }
        ).encode()
        request = Request(
            self.config.api_url,
            data=body,
            headers={
                "Authorization": api_key,
                "Content-Type": "application/json",
                "User-Agent": f"dwellir-juju-access-broker/{record.server_version}",
            },
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=LINEAR_TIMEOUT_SECONDS) as response:
                payload = json.loads(response.read())
        except HTTPError as exc:
            raise FeedbackDeliveryError(f"Linear API returned HTTP {exc.code}") from exc
        except URLError as exc:
            raise FeedbackDeliveryError("Could not reach Linear API") from exc
        except (OSError, ValueError) as exc:
            raise FeedbackDeliveryError(
                f"Linear API response failed: {type(exc).__name__}"
            ) from exc

        if not isinstance(payload, dict):
            raise FeedbackDeliveryError("Linear API returned an unexpected payload")
        errors = payload.get("errors")
        if errors:
            first = (
                errors[0].get("message", "GraphQL error")
                if isinstance(errors, list) and errors and isinstance(errors[0], dict)
                else "GraphQL error"
            )
            raise FeedbackDeliveryError(f"Linear GraphQL error: {str(first)[:200]}")
        data = payload.get("data")
        created = data.get("issueCreate") if isinstance(data, dict) else None
        if not isinstance(created, dict) or created.get("success") is not True:
            raise FeedbackDeliveryError("Linear issue creation was not accepted")
        issue = created.get("issue")
        if not isinstance(issue, dict) or not all(
            isinstance(issue.get(field), str) and issue.get(field)
            for field in ("id", "identifier", "url")
        ):
            raise FeedbackDeliveryError("Linear issue response was incomplete")
        return LinearIssue(id=issue["id"], identifier=issue["identifier"], url=issue["url"])


class FeedbackService:
    """Validate, rate-limit, store, and optionally forward agent feedback."""

    def __init__(
        self,
        config: FeedbackConfig,
        store: Store,
        sink: LinearFeedbackSink | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.sink = (
            sink
            if sink is not None
            else (LinearFeedbackSink(config.linear) if config.linear is not None else None)
        )
        self.lock = threading.Lock()

    def submit(
        self,
        *,
        subject: str,
        key_id: str,
        message: str,
        category: str = "other",
        tool_name: str | None = None,
        severity: str = "medium",
        user_requested: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(message, str):
            raise ValueError("Feedback message must be a string")
        cleaned_message = message.strip()
        if not 1 <= len(cleaned_message) <= MAX_MESSAGE_LENGTH:
            raise ValueError(f"Feedback message must be 1-{MAX_MESSAGE_LENGTH} characters")
        if category not in FEEDBACK_CATEGORIES:
            raise ValueError(f"category must be one of: {', '.join(FEEDBACK_CATEGORIES)}")
        if severity not in FEEDBACK_SEVERITIES:
            raise ValueError(f"severity must be one of: {', '.join(FEEDBACK_SEVERITIES)}")
        if not isinstance(user_requested, bool):
            raise ValueError("user_requested must be boolean")
        cleaned_tool: str | None = None
        if tool_name is not None:
            if not isinstance(tool_name, str):
                raise ValueError("tool_name must be a string")
            candidate = tool_name.strip()
            if candidate:
                if not TOOL_NAME.fullmatch(candidate):
                    raise ValueError(
                        "tool_name must be 1-64 letters, numbers, dots, underscores, or dashes"
                    )
                cleaned_tool = candidate

        now = time.time()
        feedback_id = str(uuid.uuid4())
        initial_status = "pending" if self.sink is not None else "stored_only"
        with self.lock:
            recent = self.store.count_recent_feedback(key_id, now - 3600)
            if recent >= self.config.max_per_hour:
                raise ValueError("Feedback rate limit reached; try again later")
            key_name = self.store.key_name(key_id)
            self.store.put_feedback(
                feedback_id=feedback_id,
                created_at=now,
                subject=subject,
                key_id=key_id,
                category=category,
                severity=severity,
                tool_name=cleaned_tool,
                user_requested=user_requested,
                message=cleaned_message,
                server_version=__version__,
                delivery_status=initial_status,
            )
            self.store.audit(
                "feedback_submitted",
                subject=subject,
                key_id=key_id,
                detail={
                    "feedback_id": feedback_id,
                    "category": category,
                    "severity": severity,
                    "tool_name": cleaned_tool,
                    "user_requested": user_requested,
                },
            )

        if self.sink is None:
            return {
                "feedback_id": feedback_id,
                "status": "submitted",
                "delivery": "local",
            }

        record = FeedbackRecord(
            feedback_id=feedback_id,
            created_at=now,
            subject=subject,
            key_id=key_id,
            key_name=key_name,
            category=category,
            severity=severity,
            tool_name=cleaned_tool,
            user_requested=user_requested,
            message=cleaned_message,
            server_version=__version__,
        )
        try:
            issue = self.sink.send(record)
        except FeedbackDeliveryError as exc:
            error = str(exc)[:300]
            logger.warning("Linear feedback delivery failed for %s: %s", feedback_id, error)
            self.store.update_feedback_delivery(
                feedback_id,
                delivery_status="failed",
                delivery_error=error,
            )
            self.store.audit(
                "feedback_delivery_failed",
                subject=subject,
                key_id=key_id,
                detail={"feedback_id": feedback_id, "error": error},
            )
            return {
                "feedback_id": feedback_id,
                "status": "submitted",
                "delivery": "local_fallback",
            }

        self.store.update_feedback_delivery(
            feedback_id,
            delivery_status="sent",
            linear_issue_id=issue.id,
            linear_issue_identifier=issue.identifier,
            linear_issue_url=issue.url,
        )
        self.store.audit(
            "feedback_delivered",
            subject=subject,
            key_id=key_id,
            detail={
                "feedback_id": feedback_id,
                "linear_issue_identifier": issue.identifier,
            },
        )
        return {
            "feedback_id": feedback_id,
            "status": "submitted",
            "delivery": "linear",
            "linear_issue": issue.identifier,
            "linear_url": issue.url,
        }
