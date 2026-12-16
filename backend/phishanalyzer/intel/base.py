"""Common building blocks for threat-intelligence providers."""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx

from ..models import IntelHit, ProviderStatus

USER_AGENT = "phishing-email-analyzer/1.0 (+self-hosted)"


@dataclass
class Indicators:
    urls: list[str] = field(default_factory=list)      # ordered by local risk, highest first
    hosts: list[str] = field(default_factory=list)     # URL hosts + sender domains
    domains: list[str] = field(default_factory=list)   # registrable domains
    ips: list[str] = field(default_factory=list)       # public sender IPs
    hashes: list[str] = field(default_factory=list)    # attachment SHA-256


class TTLCache:
    """Small LRU cache with per-entry expiry (single event loop -> no locking needed)."""

    def __init__(self, ttl_seconds: int, maxsize: int = 20_000) -> None:
        self.ttl = ttl_seconds
        self.maxsize = maxsize
        self._data: OrderedDict[str, tuple[float, Any]] = OrderedDict()

    def get(self, key: str) -> tuple[bool, Any]:
        if self.ttl <= 0:
            return False, None
        item = self._data.get(key)
        if item is None:
            return False, None
        expires, value = item
        if expires < time.monotonic():
            self._data.pop(key, None)
            return False, None
        self._data.move_to_end(key)
        return True, value

    def set(self, key: str, value: Any) -> None:
        if self.ttl <= 0:
            return
        self._data[key] = (time.monotonic() + self.ttl, value)
        self._data.move_to_end(key)
        while len(self._data) > self.maxsize:
            self._data.popitem(last=False)


class RateLimiter:
    """Token bucket. ``acquire`` gives up instead of waiting longer than ``max_wait``."""

    def __init__(self, per_minute: int) -> None:
        self.capacity = max(1, per_minute)
        self.tokens = float(self.capacity)
        self.rate = self.capacity / 60.0
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, max_wait: float = 0.0) -> bool:
        async with self._lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
            self.updated = now
            if self.tokens >= 1:
                self.tokens -= 1
                return True
            wait = (1 - self.tokens) / self.rate
            if wait > max_wait:
                return False
            await asyncio.sleep(wait)
            self.tokens = 0
            self.updated = time.monotonic()
            return True


class Provider(ABC):
    name: str = "provider"
    kind: Literal["feed", "dnsbl", "api"] = "api"

    def __init__(self) -> None:
        self.last_error: str | None = None

    @abstractmethod
    def is_enabled(self) -> bool: ...

    def disabled_reason(self) -> str:
        return "Not configured"

    @abstractmethod
    async def lookup(self, indicators: Indicators) -> list[IntelHit]: ...

    def status(self) -> ProviderStatus:
        if not self.is_enabled():
            return ProviderStatus(name=self.name, kind=self.kind, enabled=False, status="disabled",
                                  detail=self.disabled_reason())
        if self.last_error:
            return ProviderStatus(name=self.name, kind=self.kind, enabled=True, status="error", detail=self.last_error)
        return ProviderStatus(name=self.name, kind=self.kind, enabled=True, status="ok", detail=self.describe())

    def describe(self) -> str:
        return ""


def build_http_client(timeout: float) -> httpx.AsyncClient:
    """HTTPS client for threat-intel APIs: TLS verified, no redirects, bounded pool."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=min(10.0, timeout)),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        follow_redirects=False,
        verify=True,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        trust_env=True,
    )


def safe_error(exc: BaseException) -> str:
    """Error text that never contains URLs/keys (httpx messages may include request URLs)."""
    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    if isinstance(exc, httpx.HTTPError):
        return type(exc).__name__
    return type(exc).__name__
