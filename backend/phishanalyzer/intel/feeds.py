"""Free, keyless phishing feeds downloaded to local disk and matched offline.

Feeds are untrusted input: they are fetched over HTTPS only, size-capped, parsed as plain
lines, validated and written atomically.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ..analysis.brands import BRANDS, FILE_SHARING_SUFFIXES, FREE_HOSTING_SUFFIXES, URL_SHORTENERS
from ..analysis.domains import is_ip, is_valid_hostname, normalize_host, registrable_domain
from ..config import Settings
from ..models import IntelHit
from .base import Indicators, Provider, safe_error

log = logging.getLogger(__name__)
_SHARED_ROOTS = frozenset(FREE_HOSTING_SUFFIXES) | frozenset(FILE_SHARING_SUFFIXES) | URL_SHORTENERS
# Brand domains are registrable (apex) domains, so an exact set lookup replaces a PSL query per feed
# line — that query made loading the ~400k-entry domain feed take over a minute.
_NEVER_FLAG = _SHARED_ROOTS | frozenset(domain for brand in BRANDS for domain in brand.domains)
_MAX_LINE = 2048


@dataclass(frozen=True)
class FeedSpec:
    key: str
    name: str
    url: str
    kind: str  # "url" | "domain"
    max_bytes: int


def normalize_url_for_match(url: str) -> str | None:
    try:
        parts = urlsplit(url.strip())
        host = normalize_host(parts.hostname)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host:
        return None
    path = parts.path.rstrip("/")
    query = f"?{parts.query}" if parts.query else ""
    return f"{host}{path}{query}"


def _never_flag(candidate: str) -> bool:
    """Shared platforms and brand apex domains: a feed entry for them would flag everyone."""
    return candidate in _NEVER_FLAG


class FeedStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.dir: Path = settings.feeds_dir
        self.specs: list[FeedSpec] = [
            FeedSpec("openphish", "OpenPhish", settings.feed_openphish_url, "url", 20 * 1024 * 1024),
        ]
        if settings.feed_phishing_database_enabled:
            self.specs.append(
                FeedSpec("phishing_database", "Phishing.Database", settings.feed_phishing_database_url,
                         "domain", 80 * 1024 * 1024)
            )
        self.urls: dict[str, set[str]] = {}
        self.hosts: dict[str, set[str]] = {}
        self.meta: dict[str, dict] = {}
        self.errors: dict[str, str] = {}
        self._refresh_lock = asyncio.Lock()

    # ------------------------------------------------------------------ persistence
    def _path(self, spec: FeedSpec) -> Path:
        return self.dir / f"{spec.key}.txt"

    def _meta_path(self, spec: FeedSpec) -> Path:
        return self.dir / f"{spec.key}.meta.json"

    def load_from_disk(self) -> None:
        for spec in self.specs:
            path = self._path(spec)
            if not path.is_file():
                continue
            try:
                if path.stat().st_size > spec.max_bytes:
                    raise ValueError("feed file exceeds size cap")
                text = path.read_text(encoding="utf-8", errors="replace")
                self._ingest(spec, text)
                meta_path = self._meta_path(spec)
                if meta_path.is_file():
                    self.meta[spec.key] = json.loads(meta_path.read_text(encoding="utf-8"))
                else:
                    self.meta[spec.key] = {"fetched_at": path.stat().st_mtime}
                self.meta[spec.key]["count"] = len(self.urls.get(spec.key, ())) + len(self.hosts.get(spec.key, ()))
            except (OSError, ValueError) as exc:
                self.errors[spec.key] = f"could not load cached feed ({type(exc).__name__})"

    def _ingest(self, spec: FeedSpec, text: str) -> None:
        urls: set[str] = set()
        hosts: set[str] = set()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith(("#", "!", ";")) or len(line) > _MAX_LINE:
                continue
            if spec.kind == "url":
                norm = normalize_url_for_match(line)
                if norm:
                    urls.add(norm)
                    host = norm.split("/", 1)[0].split("?", 1)[0]
                    if host and not _never_flag(host) and not is_ip(host):
                        hosts.add(host)
            else:
                host = normalize_host(line.split()[0] if " " in line else line)
                if is_valid_hostname(host) and "." in host and not _never_flag(host):
                    hosts.add(host)
        self.urls[spec.key] = urls
        self.hosts[spec.key] = hosts

    def is_stale(self, spec: FeedSpec) -> bool:
        fetched = self.meta.get(spec.key, {}).get("fetched_at", 0)
        return (time.time() - float(fetched)) > self.settings.feed_refresh_hours * 3600

    # ------------------------------------------------------------------ download
    async def refresh(self, client: httpx.AsyncClient, force: bool = False) -> dict[str, str]:
        results: dict[str, str] = {}
        async with self._refresh_lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            for spec in self.specs:
                if not force and not self.is_stale(spec) and spec.key in self.hosts:
                    results[spec.key] = "fresh"
                    continue
                try:
                    text = await self._download(client, spec)
                    await asyncio.to_thread(self._write_and_ingest, spec, text)
                    self.errors.pop(spec.key, None)
                    results[spec.key] = f"updated ({self.meta[spec.key]['count']} entries)"
                except Exception as exc:  # noqa: BLE001
                    self.errors[spec.key] = f"update failed: {safe_error(exc)}"
                    results[spec.key] = self.errors[spec.key]
                    log.warning("Feed %s update failed: %s", spec.key, safe_error(exc))
        return results

    async def _download(self, client: httpx.AsyncClient, spec: FeedSpec) -> str:
        if not spec.url.lower().startswith("https://"):
            raise ValueError("feeds must use https")
        chunks: list[bytes] = []
        size = 0
        async with client.stream("GET", spec.url, timeout=httpx.Timeout(120.0, connect=15.0),
                                 headers={"Accept": "text/plain"}) as response:
            response.raise_for_status()
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > spec.max_bytes:
                    raise ValueError("feed exceeds size cap")
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _write_and_ingest(self, spec: FeedSpec, text: str) -> None:
        self._ingest(spec, text)
        count = len(self.urls.get(spec.key, ())) + len(self.hosts.get(spec.key, ()))
        if count == 0:
            raise ValueError("feed was empty")
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=f".{spec.key}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp, self._path(spec))
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        self.meta[spec.key] = {"fetched_at": time.time(), "count": count}
        self._meta_path(spec).write_text(json.dumps(self.meta[spec.key]), encoding="utf-8")

    # ------------------------------------------------------------------ matching
    def match(self, spec: FeedSpec, indicators: Indicators) -> list[IntelHit]:
        hits: list[IntelHit] = []
        urls = self.urls.get(spec.key, set())
        hosts = self.hosts.get(spec.key, set())
        if not urls and not hosts:
            return hits
        matched_hosts: set[str] = set()
        for url in indicators.urls:
            norm = normalize_url_for_match(url)
            if norm and norm in urls:
                hits.append(IntelHit(provider=spec.name, indicator=url, indicator_type="url", verdict="malicious",
                                     detail="URL is listed in the phishing feed"))
        for host in indicators.hosts:
            for candidate in _host_and_parents(host):
                if candidate in hosts and not _never_flag(candidate) and candidate not in matched_hosts:
                    matched_hosts.add(candidate)
                    hits.append(IntelHit(provider=spec.name, indicator=host, indicator_type="domain",
                                         verdict="malicious", detail=f"Domain '{candidate}' is listed as phishing"))
                    break
        return hits


def _host_and_parents(host: str) -> list[str]:
    host = normalize_host(host)
    if not host or is_ip(host):
        return []
    reg = registrable_domain(host)
    labels = host.split(".")
    out = []
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        out.append(candidate)
        if candidate == reg:
            break
    return out


class FeedProvider(Provider):
    kind = "feed"

    def __init__(self, store: FeedStore, spec: FeedSpec, enabled: bool) -> None:
        super().__init__()
        self.store, self.spec, self.enabled = store, spec, enabled
        self.name = spec.name

    def is_enabled(self) -> bool:
        return self.enabled

    def disabled_reason(self) -> str:
        return "Disabled in settings"

    async def lookup(self, indicators: Indicators) -> list[IntelHit]:
        return self.store.match(self.spec, indicators)

    def status(self):  # type: ignore[override]
        status = super().status()
        if not self.enabled:
            return status
        meta = self.store.meta.get(self.spec.key)
        error = self.store.errors.get(self.spec.key)
        if not meta:
            status.status = "error" if error else "not_loaded"
            status.detail = error or "Feed not downloaded yet (it refreshes automatically in the background)."
            return status
        age_h = (time.time() - float(meta.get("fetched_at", 0))) / 3600
        status.detail = f"{meta.get('count', 0):,} entries, updated {age_h:.1f} h ago"
        if error:
            status.detail += f"; last {error}"
        if age_h > self.store.settings.feed_refresh_hours * 4:
            status.status = "stale"
        return status


def is_url_like(value: str) -> bool:
    return bool(re.match(r"(?i)^https?://", value))
