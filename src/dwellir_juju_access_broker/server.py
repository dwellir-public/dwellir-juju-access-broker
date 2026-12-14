"""Private MCP interface. Authorization is checked before tool execution."""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse

from . import __version__
from .broker import Broker
from .config import Config
from .duration import parse_ttl
from .metrics import render_metrics
from .store import Store

logger = logging.getLogger(__name__)


class LocalKeyVerifier(TokenVerifier):
    def __init__(self, store: Store, resource_url: str, subjects: frozenset[str]) -> None:
        self.store = store
        self.resource_url = resource_url
        self.subjects = subjects
        self._denied_at = float("-inf")
        self._denied_suppressed = 0

    async def verify_token(self, token: str) -> AccessToken | None:
        identity = await asyncio.to_thread(self.store.authenticate, token)
        if identity is None or identity[0] not in self.subjects:
            # Anyone who can reach /mcp can fail login, so write at most one row per second
            # and count the rest; otherwise a flood could fill the disk that expiry needs.
            now = time.monotonic()
            if now - self._denied_at < 1:
                self._denied_suppressed += 1
                return None
            detail = {"suppressed": self._denied_suppressed} if self._denied_suppressed else None
            self._denied_at, self._denied_suppressed = now, 0
            await asyncio.to_thread(self.store.audit, "authentication_denied", detail=detail)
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
        except (PermissionError, ValueError) as exc:
            raise ToolError(str(exc)) from exc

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
            raise ToolError(str(exc)) from exc

    @mcp.tool(description="Release one of the caller's leases and verify Juju revocation.")
    async def release_access(lease_id: str) -> dict:
        subject, key_id = _identity()
        return await asyncio.to_thread(
            broker.release,
            subject=subject,
            key_id=key_id,
            lease_id=lease_id,
        )

    @mcp.tool(description="List the caller's open leases and up to 10 recently closed leases.")
    async def my_leases(recent_closed: int = 0) -> list[dict]:
        subject, _ = _identity()
        try:
            return await asyncio.to_thread(broker.list_leases, subject, recent_closed)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(description="Inspect broker health, controller access and optional model access.")
    async def diagnostics(controller: str | None = None, model: str | None = None) -> dict:
        subject, _ = _identity()
        try:
            return await asyncio.to_thread(broker.diagnostics, subject, controller, model)
        except (PermissionError, ValueError) as exc:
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
