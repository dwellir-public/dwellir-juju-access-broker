"""Private MCP interface. Authorization is checked before tool execution."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Annotated
from urllib.parse import urlsplit

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl, Field
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse

from . import __version__
from .broker import Broker, ConflictError
from .config import Config
from .duration import parse_ttl
from .feedback import (
    FEEDBACK_ERROR_HINT,
    FEEDBACK_INSTRUCTIONS,
    FEEDBACK_TOOL_DESCRIPTION,
    FeedbackCategory,
    FeedbackService,
    FeedbackSeverity,
)
from .juju import AccessVerificationUnavailable, JujuError
from .metrics import render_metrics
from .store import Store

logger = logging.getLogger(__name__)


class LocalKeyVerifier(TokenVerifier):
    def __init__(self, store: Store, resource_url: str, subjects: frozenset[str]) -> None:
        self.store = store
        self.resource_url = resource_url
        self.subjects = subjects

    async def verify_token(self, token: str) -> AccessToken | None:
        identity = await asyncio.to_thread(self.store.authenticate, token)
        if identity is None or identity[0] not in self.subjects:
            await asyncio.to_thread(self.store.audit, "authentication_denied")
            return None
        subject, key_id = identity
        return AccessToken(
            token=token,
            client_id=key_id,
            subject=subject,
            scopes=["access:request"],
            resource=self.resource_url,
        )


def _identity() -> tuple[str, str]:
    token = get_access_token()
    if token is None or token.subject is None:
        raise PermissionError("Authenticated requester identity is required")
    return token.subject, token.client_id


def create_app(config: Config, store: Store, broker: Broker):
    store.prune_removed_subject_keys(set(config.subjects))
    parts = urlsplit(config.resource_url)
    issuer = f"{parts.scheme}://{parts.netloc}/"
    sweep_failed = False
    active_feedback = (
        FeedbackService(config.linear_feedback, store)
        if config.linear_feedback is not None and config.linear_feedback.enabled
        else None
    )

    def _tool_error(message: str) -> ToolError:
        if active_feedback is not None:
            return ToolError(f"{message}{FEEDBACK_ERROR_HINT}")
        return ToolError(message)

    @asynccontextmanager
    async def lifespan(_server):
        async def sweep() -> None:
            nonlocal sweep_failed
            while True:
                try:
                    await asyncio.to_thread(broker.reconcile, full=False)
                    sweep_failed = False
                except Exception:
                    sweep_failed = True
                    logger.exception("Lease reconciliation sweep failed")
                await asyncio.sleep(config.reconcile_seconds)

        task = asyncio.create_task(sweep())
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    mcp = MCPServer(
        name="dwellir-juju-access-broker",
        version=__version__,
        instructions=FEEDBACK_INSTRUCTIONS if active_feedback is not None else None,
        lifespan=lifespan,
        token_verifier=LocalKeyVerifier(store, config.resource_url, frozenset(config.subjects)),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(issuer),
            resource_server_url=AnyHttpUrl(config.resource_url),
            required_scopes=["access:request"],
            validate_token_resource=True,
        ),
    )

    @mcp.tool(
        description=(
            "Request a policy-bound Juju model access lease. No arbitrary Juju commands. "
            "Juju model roles: read (inspect status and models), write (deploy, configure, "
            "and run charm actions via juju run; does not permit juju exec or juju ssh), "
            "admin (full model administration, including juju exec, juju ssh, and model "
            "permissions). Call diagnostics to inspect your allowed controllers, roles, "
            "and max_ttl."
        )
    )
    async def request_access(
        request_id: Annotated[
            str,
            Field(
                description=(
                    "Caller-generated idempotency ID (8 to 80 letters, numbers, underscores, "
                    "or hyphens)."
                )
            ),
        ],
        controller: Annotated[
            str,
            Field(description="Configured Juju controller alias (see diagnostics)."),
        ],
        recipient_user: Annotated[
            str,
            Field(
                description=(
                    "Exact registered Juju controller username receiving the grant, "
                    "such as operator@external."
                )
            ),
        ],
        model: Annotated[
            str,
            Field(description="Exact owner/model name on the controller."),
        ],
        role: Annotated[
            str,
            Field(
                description=(
                    "Juju model role: read (status and inspection), write (deploy, configure, "
                    "and juju run actions; not juju exec or juju ssh), or admin (required for "
                    "juju exec, juju ssh, and managing model permissions)."
                )
            ),
        ],
        reason: Annotated[
            str,
            Field(description="Short audit reason for the lease (1 to 500 characters)."),
        ],
        ttl: Annotated[
            str | None,
            Field(
                description=(
                    "Lease duration such as 30s, 5m, 1h, or 1d within your policy max_ttl "
                    "(check diagnostics). Passing null requests an indefinite (non-expiring) "
                    "lease, which is rejected unless your policy enables allow_forever; "
                    "pass a finite duration for timed access."
                )
            ),
        ],
    ) -> dict:
        subject, key_id = _identity()
        try:
            return await asyncio.to_thread(
                broker.request,
                subject=subject,
                key_id=key_id,
                request_id=request_id,
                controller=controller,
                juju_user=recipient_user,
                model_name=model,
                role=role,
                reason=reason,
                ttl_seconds=parse_ttl(ttl),
            )
        except AccessVerificationUnavailable as exc:
            raise _tool_error(
                f"Access verification unavailable for {controller}:{model} "
                f"(request {request_id}). No broker lease or grant was issued. "
                "If you already have model access, use your Juju client. "
                "Otherwise ask a model administrator or controller superuser for a direct grant."
            ) from exc
        except (PermissionError, ValueError, ConflictError, JujuError) as exc:
            raise _tool_error(str(exc)) from exc

    @mcp.tool(description="Extend one active timed lease within the caller's policy.")
    async def renew_access(
        lease_id: Annotated[str, Field(description="Active timed lease ID to extend.")],
        ttl: Annotated[
            str,
            Field(
                description=(
                    "New finite duration from now, such as 5m, 30m, or 1h, within your "
                    "policy max_ttl (check diagnostics)."
                )
            ),
        ],
    ) -> dict:
        subject, key_id = _identity()
        try:
            seconds = parse_ttl(ttl)
            if seconds is None:
                raise ValueError("Renewal requires a finite ttl")
            return await asyncio.to_thread(
                broker.renew,
                subject=subject,
                key_id=key_id,
                lease_id=lease_id,
                ttl_seconds=seconds,
            )
        except (PermissionError, ValueError, ConflictError, JujuError) as exc:
            raise _tool_error(str(exc)) from exc

    @mcp.tool(description="Release one of the caller's leases and verify Juju revocation.")
    async def release_access(
        lease_id: Annotated[str, Field(description="Lease ID to release.")],
    ) -> dict:
        subject, key_id = _identity()
        try:
            return await asyncio.to_thread(
                broker.release,
                subject=subject,
                key_id=key_id,
                lease_id=lease_id,
            )
        except (PermissionError, ValueError) as exc:
            raise _tool_error(str(exc)) from exc

    @mcp.tool(description="List the caller's open leases and up to 10 recently closed leases.")
    async def my_leases(
        recent_closed: Annotated[
            int,
            Field(
                ge=0,
                le=10,
                description="Number of recently closed leases to include (0 to 10, default 0).",
            ),
        ] = 0,
    ) -> list[dict]:
        subject, _ = _identity()
        try:
            return await asyncio.to_thread(broker.list_leases, subject, recent_closed)
        except ValueError as exc:
            raise _tool_error(str(exc)) from exc

    @mcp.tool(
        description=(
            "Inspect broker health, your requester policy bounds (allowed controllers, "
            "roles, max_ttl, and allow_forever), controller access, and optional model access."
        )
    )
    async def diagnostics(
        controller: Annotated[
            str | None,
            Field(description="Optional controller alias to inspect (defaults to all allowed)."),
        ] = None,
        model: Annotated[
            str | None,
            Field(description="Optional exact owner/model name (requires controller)."),
        ] = None,
    ) -> dict:
        subject, _ = _identity()
        try:
            return await asyncio.to_thread(broker.diagnostics, subject, controller, model)
        except (PermissionError, ValueError) as exc:
            raise _tool_error(str(exc)) from exc

    if active_feedback is not None:

        @mcp.tool(description=FEEDBACK_TOOL_DESCRIPTION)
        async def submit_feedback(
            message: Annotated[
                str,
                Field(
                    description=(
                        "What you were trying to accomplish, what actually happened, "
                        "and what you expected. Never include tokens or secrets."
                    )
                ),
            ],
            category: Annotated[
                FeedbackCategory,
                Field(description="Type of friction encountered."),
            ] = "other",
            tool_name: Annotated[
                str | None,
                Field(description="Broker MCP tool involved, if applicable."),
            ] = None,
            severity: Annotated[
                FeedbackSeverity,
                Field(
                    description=(
                        "high (blocked), medium (worked around), or low (minor annoyance)."
                    )
                ),
            ] = "medium",
            user_requested: Annotated[
                bool,
                Field(
                    description="True only when the human user explicitly asked to file feedback."
                ),
            ] = False,
        ) -> dict:
            subject, key_id = _identity()
            try:
                return await asyncio.to_thread(
                    active_feedback.submit,
                    subject=subject,
                    key_id=key_id,
                    message=message,
                    category=category,
                    tool_name=tool_name,
                    severity=severity,
                    user_requested=user_requested,
                )
            except ValueError as exc:
                raise ToolError(str(exc)) from exc

    @mcp.custom_route("/healthz", methods=["GET"])
    async def health(_request: Request) -> JSONResponse:
        try:
            unhealthy = await asyncio.to_thread(broker.unhealthy_targets)
        except Exception:
            logger.exception("Lease health check failed")
            unhealthy = 1
        return JSONResponse(
            {"status": "ok" if unhealthy == 0 and not sweep_failed else "degraded"},
            status_code=200 if unhealthy == 0 and not sweep_failed else 503,
        )

    @mcp.custom_route("/metrics", methods=["GET"])
    async def metrics(_request: Request) -> PlainTextResponse:
        body = await asyncio.to_thread(render_metrics, store)
        return PlainTextResponse(body, media_type="text/plain; version=0.0.4")

    allowed_hosts = [
        "127.0.0.1",
        f"127.0.0.1:{config.port}",
        "localhost",
        f"localhost:{config.port}",
        parts.netloc,
    ]
    allowed_origins = [
        f"http://127.0.0.1:{config.port}",
        f"http://localhost:{config.port}",
        issuer.rstrip("/"),
    ]
    security = TransportSecuritySettings(
        allowed_hosts=list(dict.fromkeys(allowed_hosts)),
        allowed_origins=list(dict.fromkeys(allowed_origins)),
    )
    return mcp.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=security,
    )
