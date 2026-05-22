"""API middleware components."""

import logging
import os
import time
from dataclasses import dataclass
from typing import Callable, FrozenSet, Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = logging.getLogger(__name__)

PROTECTED_PREFIX = "/api/v2"
TOKEN_ENDPOINT = "/api/v2/auth/token"
WEBHOOK_PREFIX = "/api/v2/webhooks"
WEBHOOK_MANAGE_SCOPE = "webhook:manage"
AUTHORIZED_WEBHOOK_ROLES = frozenset({"owner", "admin"})


@dataclass(frozen=True)
class AuthPrincipal:
    user_id: str
    role: str
    status: str
    scopes: FrozenSet[str]
    expires_at: Optional[float] = None

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    @property
    def is_expired(self) -> bool:
        return self.expires_at is not None and self.expires_at <= time.time()

    def can_manage_webhooks(self) -> bool:
        return self.role in AUTHORIZED_WEBHOOK_ROLES and WEBHOOK_MANAGE_SCOPE in self.scopes


def _unauthorized(message: str = "Unauthorized") -> Response:
    return Response(status_code=401, content=message)


def _forbidden(message: str = "Forbidden") -> Response:
    return Response(status_code=403, content=message)


def _revoked_tokens() -> FrozenSet[str]:
    return frozenset(token.strip() for token in os.getenv("AO_REVOKED_TOKENS", "").split(",") if token.strip())


def _split_scopes_and_expiry(value: str) -> tuple[str, Optional[float]]:
    scopes_raw = value
    expires_at = None
    scopes_candidate, separator, expiry_candidate = value.rpartition(":")
    if separator:
        try:
            expires_at = float(expiry_candidate)
            scopes_raw = scopes_candidate
        except ValueError:
            pass
    return scopes_raw, expires_at


def _parse_principal(raw_token: str) -> Optional[AuthPrincipal]:
    """Parse the integration auth token without trusting malformed/stale state.

    The structured token format is intentionally simple for this service layer:
    ``user:<id>:<role>:<status>:<comma-separated-scopes>[:expires_at]``.
    ``valid-token`` remains an active owner token for existing local examples.
    """
    if raw_token in _revoked_tokens():
        return None

    if raw_token == "valid-token":
        return AuthPrincipal(
            user_id="system",
            role="owner",
            status="active",
            scopes=frozenset({WEBHOOK_MANAGE_SCOPE}),
        )

    parts = raw_token.split(":", 4)
    if len(parts) != 5 or parts[0] != "user":
        return None

    _, user_id, role, status, scopes_and_expiry = parts
    if not user_id or not role or not status:
        return None

    scopes_raw, expires_at = _split_scopes_and_expiry(scopes_and_expiry)
    scopes = frozenset(scope.strip() for scope in scopes_raw.split(",") if scope.strip())
    return AuthPrincipal(user_id=user_id, role=role, status=status, scopes=scopes, expires_at=expires_at)


class AuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if not request.url.path.startswith(PROTECTED_PREFIX) or request.url.path == TOKEN_ENDPOINT:
            return await call_next(request)

        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return _unauthorized()

        raw_token = header.removeprefix("Bearer ").strip()
        principal = _parse_principal(raw_token)
        if principal is None or not principal.is_active or principal.is_expired:
            return _unauthorized("Invalid or stale credentials")

        if request.url.path.startswith(WEBHOOK_PREFIX) and not principal.can_manage_webhooks():
            return _forbidden("Insufficient permissions")

        request.state.principal = principal
        return await call_next(request)


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_requests: int = 100, window: int = 60):
        super().__init__(app)
        self.max_requests = max_requests
        self.window = window
        self._requests = {}

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()

        if client_ip not in self._requests:
            self._requests[client_ip] = []

        self._requests[client_ip] = [t for t in self._requests[client_ip] if now - t < self.window]

        if len(self._requests[client_ip]) >= self.max_requests:
            return Response(status_code=429, content="Too many requests")

        self._requests[client_ip].append(now)
        return await call_next(request)


class LoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start = time.time()
        response = await call_next(request)
        duration = time.time() - start
        logger.info(f"{request.method} {request.url.path} {response.status_code} {duration:.3f}s")
        return response
