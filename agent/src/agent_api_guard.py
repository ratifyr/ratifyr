"""Fail-closed shared-secret guard for the agent's whole HTTP API (design spec 2026-10-04, T6).

Every agent endpoint is meant to be called only by the Next.js server, never by the browser or
an LLM-driven sandbox. That covers the /sessions and settings routers, the health-report router,
AND the AG-UI graph endpoint at "/", which resumes interrupts (i.e. approves gates). The guard is
the `x-aidw-secret` header carrying AIDW_AGENT_SHARED_SECRET.

Fail-CLOSED: an unset secret is a 503 on every guarded path, never a silent pass. The exempt list
is explicit and tiny:
- `GET /healthz`: the container HEALTHCHECK (agent/Dockerfile, docker-compose.yml); it answers before
  the database is reachable and reveals only whether it is.
- `GET /openapi.json`: kept exempt for older images whose HEALTHCHECK still calls it.
- `POST /admin/shutdown`: has its own loopback + one-time-token check in main.py.

The secret is read at call time (never snapshotted), so a rotated value applies on the next
request.

Offline self-check: `cd agent && uv run python -m src.agent_api_guard`.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
from typing import Any

SHARED_SECRET_HEADER = "x-aidw-secret"
_SECRET_ENV = "AIDW_AGENT_SHARED_SECRET"
_EXEMPT = frozenset({("GET", "/healthz"), ("GET", "/openapi.json"), ("POST", "/admin/shutdown")})
# scripts/seed-config-vault.sh seeds AIDW-AGENT-SHARED-SECRET with this exact placeholder when no
# CONFIG_AIDW_AGENT_SHARED_SECRET was supplied -- both the agent and the frontend then read and
# match it, so a deployment that never set a real secret would otherwise pass the guard (M4,
# 2026-10-04). Treated as unconfigured, same as an empty string.
_PLACEHOLDER_SECRET = "REPLACE-ME"
_UNCONFIGURED_DETAIL = (
    "AIDW_AGENT_SHARED_SECRET is not configured on the agent, so it refuses every API call. Set the "
    "same value on the agent and the frontend."
)
_MISMATCH_DETAIL = (
    f"missing or invalid {SHARED_SECRET_HEADER} header: the caller (the Next.js frontend) must send "
    "AIDW_AGENT_SHARED_SECRET, set to the same value as on the agent"
)


class GuardError(Exception):
    """A request the shared-secret guard refuses: the HTTP status to answer with and the detail to show."""
    def __init__(self, status: int, detail: str) -> None:
        """Keeps the status and detail the middleware answers with."""
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _configured_secret() -> str:
    """The configured secret, or "" when unset or still the published seed placeholder (M4,
    2026-10-04) -- both read as "not configured"."""
    secret = (os.environ.get(_SECRET_ENV) or "").strip()
    if secret == _PLACEHOLDER_SECRET:
        return ""
    return secret


def check(presented: str | None) -> None:
    """Raises GuardError(503) when the agent has no secret configured, GuardError(401) when the
    caller's header doesn't match. Constant-time comparison."""
    secret = _configured_secret()
    if not secret:
        raise GuardError(503, _UNCONFIGURED_DETAIL)
    if not hmac.compare_digest((presented or "").encode("utf-8"), secret.encode("utf-8")):
        raise GuardError(401, _MISMATCH_DETAIL)


class SharedSecretMiddleware:
    """Pure ASGI (not BaseHTTPMiddleware) so the AG-UI SSE stream at "/" passes through
    unbuffered once the guard accepts the request."""

    def __init__(self, app: Any) -> None:
        """Wraps the ASGI app the guard protects."""
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        """ASGI entry: lifespan events and the exempt routes pass straight through; any other request must
        carry the shared secret, else it gets the guard's JSON error (a websocket is closed with 1008)."""
        if scope["type"] == "lifespan" or (scope.get("method"), scope.get("path")) in _EXEMPT:
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        try:
            check(headers.get(SHARED_SECRET_HEADER))
        except GuardError as exc:
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            body = json.dumps({"detail": exc.detail}).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": exc.status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
            })
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


def warn_if_unconfigured(logger: logging.Logger) -> None:
    """Called once at startup: an operator should learn about a missing secret from the boot log,
    not from the first user's failed page load."""
    if not _configured_secret():
        logger.error("%s Every request will be answered 503 until it is set.", _UNCONFIGURED_DETAIL)


def _demo() -> None:
    """`cd agent && uv run python -m src.agent_api_guard`."""
    from unittest.mock import patch

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()

    @app.get("/thing")
    async def thing() -> dict[str, bool]:
        """A protected route for the self-check."""
        return {"ok": True}

    @app.get("/healthz")
    async def healthz() -> dict[str, bool]:
        """The exempt health route for the self-check."""
        return {"ok": True}

    app.add_middleware(SharedSecretMiddleware)
    client = TestClient(app)

    with patch.dict(os.environ, {_SECRET_ENV: ""}):
        resp = client.get("/thing")
        assert resp.status_code == 503 and _SECRET_ENV in resp.json()["detail"], resp.text
        assert client.get("/openapi.json").status_code == 200, "the container HEALTHCHECK path stays exempt"
        assert client.get("/healthz").status_code == 200, "the container HEALTHCHECK path stays exempt"
        logs: list[str] = []

        class _Capture(logging.Handler):
            """Log handler that collects the warning warn_if_unconfigured emits."""
            def emit(self, record: logging.LogRecord) -> None:
                """Appends the formatted log message to the captured list."""
                logs.append(record.getMessage())

        capture_logger = logging.getLogger("agent_api_guard.demo")
        capture_logger.addHandler(_Capture())
        warn_if_unconfigured(capture_logger)
        assert logs and _SECRET_ENV in logs[0], logs

    # M4: the seed script's published placeholder must read as "not configured", not as a real
    # secret both sides happen to agree on -- whitespace around it still counts.
    for placeholder_value in ("REPLACE-ME", "  REPLACE-ME  "):
        with patch.dict(os.environ, {_SECRET_ENV: placeholder_value}):
            placeholder_resp = client.get("/thing")
            assert placeholder_resp.status_code == 503 and _SECRET_ENV in placeholder_resp.json()["detail"], (
                placeholder_value, placeholder_resp.text,
            )
            placeholder_logs: list[str] = []

            class _CapturePlaceholder(logging.Handler):
                """Log handler that collects the warning emitted for the published placeholder secret."""
                def emit(self, record: logging.LogRecord) -> None:
                    """Appends the formatted log message to the captured list."""
                    placeholder_logs.append(record.getMessage())

            placeholder_logger = logging.getLogger("agent_api_guard.demo.placeholder")
            placeholder_logger.addHandler(_CapturePlaceholder())
            warn_if_unconfigured(placeholder_logger)
            assert placeholder_logs and _SECRET_ENV in placeholder_logs[0], placeholder_logs
            try:
                check("REPLACE-ME")
                raise AssertionError("a presented header equal to the placeholder must still 503, not match")
            except GuardError as exc:
                assert exc.status == 503, exc.status

    with patch.dict(os.environ, {_SECRET_ENV: "s3cret"}):
        no_header_resp = client.get("/thing")
        assert no_header_resp.status_code == 401
        no_header_detail = no_header_resp.json()["detail"]
        assert SHARED_SECRET_HEADER in no_header_detail and _SECRET_ENV in no_header_detail, no_header_detail
        wrong_header_resp = client.get("/thing", headers={SHARED_SECRET_HEADER: "wrong"})
        assert wrong_header_resp.status_code == 401
        wrong_header_detail = wrong_header_resp.json()["detail"]
        assert SHARED_SECRET_HEADER in wrong_header_detail and _SECRET_ENV in wrong_header_detail, wrong_header_detail
        assert client.get("/thing", headers={SHARED_SECRET_HEADER: "s3cret"}).json() == {"ok": True}
        # Passing the guard hands off to the app untouched (405 = the app's own routing answer).
        assert client.post("/thing", headers={SHARED_SECRET_HEADER: "s3cret"}).status_code == 405
        check("s3cret")
        for bad in (None, "", "s3cre", "s3cret ", "S3CRET"):
            try:
                check(bad)
                raise AssertionError(f"{bad!r} must be rejected")
            except GuardError as exc:
                assert exc.status == 401, (bad, exc.status)
    print("agent_api_guard self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.agent_api_guard
    _demo()
