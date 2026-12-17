"""Private MCP interface. Authorization is checked before tool execution."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Annotated, Literal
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
    FeedbackService,
)
from .juju import AccessVerificationUnavailable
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


def create_app(
    config: Config,
    store: Store,
    broker: Broker,
    feedback_service: FeedbackService | None = None,
):
    store.prune_removed_subject_keys(set(config.subjects))
    parts = urlsplit(config.resource_url)
    issuer = f"{parts.scheme}://{parts.netloc}/"
    sweep_failed = False
    active_feedback = (
        feedback_service
        if feedback_service is not None
        else (
            FeedbackService(config.feedback, store)
            if config.feedback is not None and config.feedback.enabled
            else None
        )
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
        description="Request a policy-bound Juju model access lease. No arbitrary Juju commands."
    )
    async def request_access(
        request_id: str,
        controller: str,
        recipient_user: str,
        model: str,
        role: str,
        reason: str,
        ttl: str | None,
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
        except (PermissionError, ValueError, ConflictError) as exc:
            raise _tool_error(str(exc)) from exc

    @mcp.tool(description="Extend one active timed lease within the caller's policy.")
    async def renew_access(lease_id: str, ttl: str) -> dict:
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
        except (PermissionError, ValueError) as exc:
            raise _tool_error(str(exc)) from exc

    @mcp.tool(description="Release one of the caller's leases and verify Juju revocation.")
    async def release_access(lease_id: str) -> dict:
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
    async def my_leases(recent_closed: int = 0) -> list[dict]:
        subject, _ = _identity()
        try:
            return await asyncio.to_thread(broker.list_leases, subject, recent_closed)
        except ValueError as exc:
            raise _tool_error(str(exc)) from exc

    @mcp.tool(description="Inspect broker health, controller access and optional model access.")
    async def diagnostics(controller: str | None = None, model: str | None = None) -> dict:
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
                Literal[
                    "tool_error",
                    "missing_capability",
                    "confusing_output",
                    "documentation",
                    "other",
                ],
                Field(description="Type of friction encountered."),
            ] = "other",
            tool_name: Annotated[
                str | None,
                Field(description="Broker MCP tool involved, if applicable."),
            ] = None,
            severity: Annotated[
                Literal["high", "medium", "low"],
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
