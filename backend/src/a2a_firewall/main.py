from __future__ import annotations

import asyncio
import logging
import os
import socket
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from importlib.metadata import version as _pkg_version
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from a2a_firewall.api.routes import (
    agents,
    api_keys,
    audit,
    auth,
    billing,
    compliance,
    cve,
    delegation,
    demo,
    dlp,
    evidence,
    firewall,
    identity,
    ips,
    memory,
    network,
    policies,
    rbac,
    retention,
    review,
    schemas,
    scim,
    simulation,
    soc,
    spend,
    stats,
    tasks,
    taxii,
    telemetry,
    violations,
    workflows,
    workspaces,
)
from a2a_firewall.api.routes import (
    settings as settings_routes,
)
from a2a_firewall.core.actor import set_client_ip
from a2a_firewall.core.config import settings
from a2a_firewall.core.jwt_auth import decode_access_token
from a2a_firewall.core.network_security import check_ip_allowlist, extract_client_ip
from a2a_firewall.core.rate_limit import check_workspace, check_workspace_async, get_backend
from a2a_firewall.core.rate_limit import configure as configure_rate_limit
from a2a_firewall.core.retention_engine import run_daily_cleanup
from a2a_firewall.core.security import hash_api_key
from a2a_firewall.core.sentry import setup_sentry
from a2a_firewall.core.telemetry import setup_telemetry
from a2a_firewall.core.threat_intel_consumer import run_feed_polling
from a2a_firewall.db.database import AsyncSessionLocal, engine, is_db_disconnect_error
from a2a_firewall.db.models import Agent, APIKeyRecord, Workspace

logger = logging.getLogger("a2a_firewall")

# Single source of truth: version comes from pyproject.toml via importlib.metadata.
try:
    __version__ = _pkg_version("a2a-firewall-backend")
except Exception:
    __version__ = "0.0.0-dev"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    # Production and non-debug security check: fail-closed if default secrets are in use
    is_production = (
        getattr(settings, "SENTRY_ENVIRONMENT", "").lower() == "production"
        or os.environ.get("ENVIRONMENT", "").lower() == "production"
    )
    is_testing = os.environ.get("TESTING") == "1" or "PYTEST_CURRENT_TEST" in os.environ

    if is_production and settings.ENABLE_DEMO_PERSONAS and not is_testing:
        msg = (
            "FATAL: ENABLE_DEMO_PERSONAS is enabled in production. "
            "Demo personas must only be enabled in local development or demo environments."
        )
        logger.critical(msg)
        raise RuntimeError(msg)

    if is_production and settings.ENABLE_DEMO_BILLING and not is_testing:
        msg = "FATAL: ENABLE_DEMO_BILLING is enabled in production; paid tiers would be free."
        logger.critical(msg)
        raise RuntimeError(msg)

    insecure_defaults = []
    # "change-this..." are the public placeholders shipped in .env.example
    if settings.SECRET_KEY in ("test-secret-key", "secret", "") or settings.SECRET_KEY.startswith(
        "change-"
    ):
        insecure_defaults.append("SECRET_KEY")
    if settings.API_KEY_SALT in ("test-salt", "salt", "") or settings.API_KEY_SALT.startswith(
        "change-"
    ):
        insecure_defaults.append("API_KEY_SALT")

    if insecure_defaults:
        if is_production or (not settings.DEBUG and not is_testing):
            env_name = "production" if is_production else "non-debug environment"
            msg = (
                f"FATAL: Insecure default credentials detected in {env_name}: "
                f"{', '.join(insecure_defaults)}. Set strong, random values in your environment."
            )
            logger.critical(msg)
            raise RuntimeError(msg)
        else:
            logger.warning(
                "Running with default test SECRET_KEY / API_KEY_SALT (%s). "
                "Do not use these defaults in production or non-debug environments!",
                ", ".join(insecure_defaults),
            )
    background = [asyncio.create_task(run_daily_cleanup())]
    if settings.TAXII_ENABLED:
        background.append(asyncio.create_task(run_feed_polling()))
    yield
    for task in background:
        task.cancel()
    await asyncio.gather(*background, return_exceptions=True)
    # Clean up database connection pool on shutdown before event loop closes
    try:
        await engine.dispose()
    except Exception as e:
        logger.debug("Database engine cleanup on shutdown: %s", e)


app = FastAPI(title="A2A Firewall", version=__version__, lifespan=lifespan)

# Initialize rate limiters from settings BEFORE middleware setup.
if settings.RATE_LIMIT_ENABLED:
    configure_rate_limit(
        workspace_max_per_min=settings.WORKSPACE_RATE_LIMIT_PER_MIN,
        agent_max_per_min=settings.AGENT_INSPECT_RATE_LIMIT_PER_MIN,
        backend=settings.RATE_LIMIT_BACKEND,
    )
    logger.info("Rate limiter: backend=%s", settings.RATE_LIMIT_BACKEND)


async def _ip_allowlist_denial(
    request: Request, client_ip: str, bearer_ws_id: Any, bearer_scope: str
) -> JSONResponse | None:
    """Return a 403 if any workspace this request can act on excludes the client IP.

    A workspace can be selected by API key, session token or header, so all of
    them are checked: covering only the bearer key would leave a way around.

    The credential decides which entries apply. Agent and API keys are "api".
    Signed-in people and the workspace key, which the dashboard uses, are
    "dashboard", so an allowlist meant for agents cannot lock out the admin.
    """
    headers = request.headers
    candidates: set[tuple[uuid.UUID, str]] = set()
    session_payload = decode_access_token(
        headers.get("x-session-token", "").removeprefix("Bearer ").strip()
    )
    bearer_is_session = headers.get("authorization", "").count(".") == 2
    # X-Workspace-Id only selects a workspace when a session token is present
    header_ws_id = headers.get("x-workspace-id") if session_payload or bearer_is_session else None
    for raw, scope in (
        (bearer_ws_id, bearer_scope),
        (header_ws_id, "dashboard"),
        ((session_payload or {}).get("workspace_id"), "dashboard"),
    ):
        try:
            if raw:
                candidates.add((uuid.UUID(str(raw)), scope))
        except ValueError:
            continue  # malformed ids are rejected by the auth dependency
    ws_key = headers.get("x-workspace-key", "").strip()
    if not candidates and not ws_key:
        return None

    try:
        async with AsyncSessionLocal() as session:
            if ws_key:
                res = await session.execute(
                    select(Workspace.id).where(Workspace.api_key_hash == hash_api_key(ws_key))
                )
                key_ws = res.scalar_one_or_none()
                if key_ws:
                    candidates.add((key_ws, "dashboard"))
            for ws_id, scope in candidates:
                check = await check_ip_allowlist(client_ip, ws_id, scope, session)
                if check.get("enforced") and not check.get("allowed"):
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": {
                                "code": "IP_FORBIDDEN",
                                "message": f"Access denied: client IP {client_ip} is not in the workspace allowlist",
                                "client_ip": client_ip,
                            },
                        },
                    )
    except Exception as exc:
        # The route needs the same database, so it will fail on its own.
        logger.warning("Database error during IP allowlist check: %s", exc)
    return None


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next: Any) -> Any:
    """Per-workspace API rate limit & IP allowlist enforcement. Skipped on /health and /docs."""
    path = request.url.path
    if not (path.startswith("/v1/") or path.startswith("/scim/v2/")):
        return await call_next(request)

    # Exclude open registration, demo bootstrap & dev auth from IP allowlist blocking
    is_public_endpoint = path in (
        "/v1/workspaces/register",
        "/v1/auth/register",
        "/v1/auth/login",
        "/v1/auth/invite",
        "/v1/auth/invite/accept",
        "/v1/auth/oauth/github/url",
        "/v1/auth/oauth/github/callback",
        "/v1/network/my-ip",
        "/v1/demo/bootstrap",
        "/v1/demo/delegation-bootstrap",
    )

    client_ip = extract_client_ip(request)
    set_client_ip(client_ip)
    auth_header = request.headers.get("authorization", "")
    key: str | None = f"ip:{client_ip}"
    ws_id = None
    scope = "api"

    if auth_header.startswith("Bearer "):
        raw_key = auth_header.removeprefix("Bearer ").strip()

        # Fast-path 1: dummy tokens, in the test suite only. Real workspace keys
        # start with "ws_", so this must never apply to live traffic.
        if os.environ.get("TESTING") == "1" and raw_key.startswith(("test_", "mock_")):
            key = f"test:{raw_key}"
        # Fast-path 2: JWT session tokens (header.payload.signature)
        elif raw_key.count(".") == 2:
            payload = decode_access_token(raw_key)
            if payload:
                token_ws = payload.get("workspace_id")
                token_sub = payload.get("sub")
                if token_ws:
                    key = f"ws:{token_ws}"
                    ws_id = token_ws
                    scope = "dashboard"
                elif token_sub:
                    key = f"user:{token_sub}"
        else:
            # Standard API Key resolution (Workspace, Multi-Key, Agent)
            key_hash = hash_api_key(raw_key)
            try:
                async with AsyncSessionLocal() as session:
                    ws = await session.execute(
                        select(Workspace).where(Workspace.api_key_hash == key_hash)
                    )
                    ws_row = ws.scalar_one_or_none()
                    if ws_row is not None:
                        key = f"ws:{ws_row.id}"
                        ws_id = ws_row.id
                        scope = "dashboard"
                    else:
                        ak = await session.execute(
                            select(APIKeyRecord).where(
                                APIKeyRecord.key_hash == key_hash,
                                APIKeyRecord.is_revoked.is_(False),
                            )
                        )
                        ak_row = ak.scalar_one_or_none()
                        if ak_row is not None:
                            key = f"ws:{ak_row.workspace_id}"
                            ws_id = ak_row.workspace_id
                        else:
                            ag = await session.execute(
                                select(Agent).where(Agent.api_key_hash == key_hash)
                            )
                            ag_row = ag.scalar_one_or_none()
                            if ag_row is not None:
                                key = f"ws:{ag_row.workspace_id}"
                                ws_id = ag_row.workspace_id

            except Exception as exc:
                logger.warning(
                    "Database error during auth rate-limit/allowlist resolution: %s", exc
                )
                key = f"ip:{client_ip}"

    if not is_public_endpoint:
        denied = await _ip_allowlist_denial(request, client_ip, ws_id, scope)
        if denied is not None:
            return denied

    if settings.RATE_LIMIT_ENABLED:
        limit_key = key if key is not None else "anon"
        if get_backend() == "postgres":
            try:
                async with AsyncSessionLocal() as session:
                    allowed, count = await check_workspace_async(limit_key, session)
            except Exception as exc:
                logger.warning("Shared rate limiter unavailable, using local one: %s", exc)
                allowed, count = check_workspace(limit_key)
        else:
            allowed, count = check_workspace(limit_key)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "error": {
                        "code": "RATE_LIMIT_EXCEEDED",
                        "message": "Workspace rate limit exceeded",
                        "details": {
                            "current_count": count,
                            "limit_per_min": settings.WORKSPACE_RATE_LIMIT_PER_MIN,
                        },
                    }
                },
            )

    try:
        return await call_next(request)
    except Exception as exc:
        # Catch ALL database disconnect variants — asyncpg's
        # ConnectionDoesNotExistError is not an OSError or DBAPIError,
        # and Starlette BaseHTTPMiddleware re-raises app_exc before
        # FastAPI's registered exception_handlers can intercept.
        if is_db_disconnect_error(exc):
            logger.error(
                "Database connection failure during downstream request processing (%s %s): %s",
                request.method,
                request.url.path,
                exc,
            )
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "code": "DATABASE_UNAVAILABLE",
                        "message": "Database connection was temporarily interrupted. Please retry your request.",
                    }
                },
                headers={"Retry-After": "1"},
            )
        raise


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS.split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

setup_telemetry(app)

# Error tracking (Sentry, free tier) — no-op unless SENTRY_DSN is configured.
setup_sentry()


@app.exception_handler(DBAPIError)
async def dbapi_exception_handler(request: Request, exc: DBAPIError) -> JSONResponse:
    if is_db_disconnect_error(exc):
        logger.error(
            "Database connection closed/dropped during request (%s %s): %s",
            request.method,
            request.url.path,
            exc,
        )
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "DATABASE_UNAVAILABLE",
                    "message": "Database connection was temporarily interrupted while the database was reconnecting. Please retry your request.",
                }
            },
            headers={"Retry-After": "1"},
        )
    logger.exception(
        "Database error occurred during request (%s %s): %s",
        request.method,
        request.url.path,
        exc,
    )
    return JSONResponse(
        status_code=500,
        content={"error": {"code": "DATABASE_ERROR", "message": "A database error occurred."}},
    )


@app.exception_handler(ConnectionAbortedError)
async def connection_aborted_handler(request: Request, exc: ConnectionAbortedError) -> JSONResponse:
    """Handle Windows WinError 1236 and similar OS-level connection aborts.

    These bypass SQLAlchemy's DBAPIError wrapper when asyncpg fails during
    SSL/socket-level connection establishment (common with Neon serverless).
    """
    logger.error(
        "OS-level connection abort during request (%s %s): %s",
        request.method,
        request.url.path,
        exc,
    )
    return JSONResponse(
        status_code=503,
        content={
            "error": {
                "code": "DATABASE_UNAVAILABLE",
                "message": "Database connection was temporarily interrupted. Please retry your request.",
            }
        },
        headers={"Retry-After": "1"},
    )


@app.exception_handler(ConnectionResetError)
async def connection_reset_handler(request: Request, exc: ConnectionResetError) -> JSONResponse:
    """Handle OS-level connection resets (WinError 10054, ECONNRESET)."""
    logger.error(
        "OS-level connection reset during request (%s %s): %s",
        request.method,
        request.url.path,
        exc,
    )
    return JSONResponse(
        status_code=503,
        content={
            "error": {
                "code": "DATABASE_UNAVAILABLE",
                "message": "Database connection was temporarily interrupted. Please retry your request.",
            }
        },
        headers={"Retry-After": "1"},
    )


@app.exception_handler(socket.gaierror)
async def gaierror_handler(request: Request, exc: socket.gaierror) -> JSONResponse:
    """Handle DNS resolution failures when connecting to remote database poolers (e.g. Neon, AWS RDS)."""
    logger.error(
        "DNS resolution failure during request (%s %s): %s",
        request.method,
        request.url.path,
        exc,
    )
    return JSONResponse(
        status_code=503,
        content={
            "error": {
                "code": "DATABASE_UNAVAILABLE",
                "message": "Database host resolution was temporarily interrupted. Please retry your request.",
            }
        },
        headers={"Retry-After": "1"},
    )


@app.exception_handler(OSError)
async def os_error_handler(request: Request, exc: OSError) -> JSONResponse:
    """Catch-all for remaining OS-level network errors (BrokenPipeError, etc.).

    Only returns 503 if the error looks like a database disconnect; re-raises
    other OSError subclasses as 500 to avoid masking unrelated I/O failures.
    """
    if is_db_disconnect_error(exc):
        logger.error(
            "OS-level network error during request (%s %s): %s",
            request.method,
            request.url.path,
            exc,
        )
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "DATABASE_UNAVAILABLE",
                    "message": "Database connection was temporarily interrupted. Please retry your request.",
                }
            },
            headers={"Retry-After": "1"},
        )
    logger.exception(
        "Unhandled OS error during request (%s %s): %s",
        request.method,
        request.url.path,
        exc,
    )
    return JSONResponse(
        status_code=500,
        content={"error": {"code": "INTERNAL_ERROR", "message": "An internal error occurred."}},
    )


# Startup status logging
_otel_disabled = os.environ.get("OTEL_SDK_DISABLED", "").lower() == "true"
logger.info("OpenTelemetry: %s", "DISABLED" if _otel_disabled else "ACTIVE")
logger.info(
    "Auth mode: %s",
    "DEV (email-only login enabled)" if settings.DEBUG else "PRODUCTION (password required)",
)

app.include_router(workspaces.router, prefix="/v1/workspaces", tags=["workspaces"])
app.include_router(auth.router, prefix="/v1/auth", tags=["auth"])
app.include_router(agents.router, prefix="/v1/agents", tags=["agents"])
app.include_router(schemas.router, prefix="/v1/schemas", tags=["schemas"])
app.include_router(firewall.router, prefix="/v1/firewall", tags=["firewall"])
app.include_router(tasks.router, prefix="/v1/tasks", tags=["tasks"])
app.include_router(violations.router, prefix="/v1/violations", tags=["violations"])
app.include_router(review.router, prefix="/v1/review", tags=["review"])
app.include_router(policies.router, prefix="/v1/policies", tags=["policies"])
app.include_router(stats.router, prefix="/v1/stats", tags=["stats"])
app.include_router(demo.router, prefix="/v1/demo", tags=["demo"])
app.include_router(identity.router, prefix="/v1/identity", tags=["identity"])
app.include_router(delegation.router, prefix="/v1/delegation", tags=["delegation"])
app.include_router(telemetry.router, prefix="/v1/telemetry", tags=["telemetry"])
app.include_router(simulation.router, prefix="/v1/simulation", tags=["simulation"])
app.include_router(audit.router, prefix="/v1/audit", tags=["audit"])
# Security & Governance Expansion routes
app.include_router(soc.router, prefix="/v1/soc", tags=["soc"])
app.include_router(cve.router, prefix="/v1/cve", tags=["cve"])
app.include_router(compliance.router, prefix="/v1/compliance", tags=["compliance"])
app.include_router(ips.router, prefix="/v1/ips", tags=["ips"])
app.include_router(spend.router, prefix="/v1/spend", tags=["spend"])
app.include_router(rbac.router, prefix="/v1/rbac", tags=["rbac"])
app.include_router(scim.router, prefix="/scim/v2", tags=["scim"])
app.include_router(retention.router, prefix="/v1/retention", tags=["retention"])
app.include_router(network.router, prefix="/v1/network", tags=["network"])
app.include_router(evidence.router, prefix="/v1/evidence", tags=["evidence"])
app.include_router(workflows.router, prefix="/v1/workflows", tags=["workflows"])
app.include_router(memory.router, prefix="/v1/memory", tags=["memory"])
app.include_router(dlp.router, prefix="/v1/dlp", tags=["dlp"])
app.include_router(settings_routes.router, prefix="/v1/settings", tags=["settings"])
app.include_router(api_keys.router, prefix="/v1/api-keys", tags=["api-keys"])
app.include_router(billing.router, prefix="/v1/billing", tags=["billing"])
app.include_router(taxii.router, prefix="/v1/taxii", tags=["taxii"])


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "version": __version__, "service": "a2a-firewall"}


@app.get("/ready")
async def readiness() -> JSONResponse:
    """Readiness probe: returns 200 only when the database is reachable.

    UptimeRobot monitors ``/health`` for uptime (a stable liveness target);
    this endpoint is the real readiness signal — it exercises a DB round-trip
    so a silently broken database connection pool is surfaced instead of
    returning 200 while requests fail downstream.
    """
    try:
        async with AsyncSessionLocal() as session:
            await session.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable", "checks": {"database": "down"}},
        )
    return JSONResponse(
        status_code=200,
        content={"status": "ready", "checks": {"database": "ok"}},
    )
