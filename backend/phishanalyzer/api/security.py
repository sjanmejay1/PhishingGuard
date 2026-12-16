"""HTTP security controls: body-size limit, security headers, API keys, rate limiting."""

from __future__ import annotations

import hmac
import ipaddress
import json
import time
import uuid
from collections import deque

from fastapi import HTTPException, Request, status
from starlette.types import ASGIApp, Message, Receive, Scope, Send

SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"pragma", b"no-cache"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
)
DOCS_CSP = (
    b"default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    b"style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    b"frame-ancestors 'none'"
)


class SecurityHeadersMiddleware:
    """Adds hardening headers and an ``X-Request-ID`` to every HTTP response."""

    def __init__(self, app: ASGIApp, docs_enabled: bool = False) -> None:
        self.app = app
        self.docs_enabled = docs_enabled

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        is_docs = self.docs_enabled and scope.get("path", "") in ("/docs", "/docs/oauth2-redirect")

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"server"]
                existing = {k.lower() for k, _ in headers}
                for key, value in SECURITY_HEADERS:
                    if key == b"content-security-policy" and is_docs:
                        value = DOCS_CSP
                    if key not in existing:
                        headers.append((key, value))
                headers.append((b"x-request-id", request_id.encode()))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


class BodySizeLimitMiddleware:
    """Rejects bodies over ``max_bytes`` — checks Content-Length *and* counts streamed bytes."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for key, value in scope.get("headers", []):
            if key == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    await _send_json(send, 400, {"detail": "Invalid Content-Length header."})
                    return
                if declared > self.max_bytes:
                    await _send_json(send, 413, {"detail": "Request body too large."})
                    return
        received = 0
        started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise HTTPException(status_code=413, detail="Request body too large.")
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except HTTPException as exc:
            if exc.status_code != 413 or started:
                raise
            await _send_json(send, 413, {"detail": "Request body too large."})


async def _send_json(send: Send, status_code: int, payload: dict) -> None:
    body = json.dumps(payload).encode()
    await send({
        "type": "http.response.start",
        "status": status_code,
        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
    })
    await send({"type": "http.response.body", "body": body})


class SlidingWindowRateLimiter:
    """Per-client sliding-window limiter with bounded memory."""

    def __init__(self, limit: int, window_seconds: float = 60.0, max_clients: int = 10_000) -> None:
        self.limit = limit
        self.window = window_seconds
        self.max_clients = max_clients
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        window_start = now - self.window
        hits = self._hits.get(key)
        if hits is None:
            if len(self._hits) >= self.max_clients:
                self._evict(window_start)
            hits = self._hits[key] = deque()
        while hits and hits[0] <= window_start:
            hits.popleft()
        if len(hits) >= self.limit:
            retry_after = max(1, int(hits[0] - window_start) + 1)
            return False, retry_after
        hits.append(now)
        return True, 0

    def _evict(self, window_start: float) -> None:
        for key in [k for k, v in self._hits.items() if not v or v[-1] <= window_start]:
            del self._hits[key]
        while len(self._hits) >= self.max_clients:  # still full: drop oldest client
            self._hits.pop(next(iter(self._hits)))


def client_ip(request: Request, trusted_proxies: list[str]) -> str:
    """Peer address; ``X-Forwarded-For`` is only honoured when the peer is a trusted proxy."""
    peer = request.client.host if request.client else "unknown"
    if peer not in trusted_proxies:
        return peer
    forwarded = request.headers.get("x-forwarded-for", "")
    for candidate in reversed([p.strip() for p in forwarded.split(",")][:20]):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if candidate not in trusted_proxies:
            return candidate
    return peer


async def require_api_key(request: Request) -> None:
    keys: list[str] = request.app.state.settings.api_key_list
    if not keys:
        return
    provided = request.headers.get("x-api-key", "")
    # Compare against every key in constant time; never short-circuit on the first match.
    valid = False
    for key in keys:
        valid |= hmac.compare_digest(provided.encode("utf-8", "replace"), key.encode("utf-8"))
    if not valid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing or invalid API key.",
                            headers={"WWW-Authenticate": "API-Key"})


async def rate_limit(request: Request) -> None:
    limiter: SlidingWindowRateLimiter = request.app.state.rate_limiter
    key = client_ip(request, request.app.state.settings.trusted_proxy_list)
    allowed, retry_after = limiter.check(key)
    if not allowed:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Rate limit exceeded. Please wait before analyzing more emails.",
                            headers={"Retry-After": str(retry_after)})
