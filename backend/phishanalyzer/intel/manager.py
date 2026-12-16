"""Coordinates all threat-intel providers and folds their results into the report."""

from __future__ import annotations

import asyncio
import logging

import httpx

from ..analysis.findings import FindingCollector
from ..config import Settings
from ..models import AttachmentInfo, IntelHit, ProviderStatus, UrlInfo
from .apis import AbuseIpdbProvider, MalwareBazaarProvider, SafeBrowsingProvider, UrlhausProvider, VirusTotalProvider
from .base import Indicators, Provider, build_http_client
from .dnsbl import DnsblProvider
from .feeds import FeedProvider, FeedStore

log = logging.getLogger(__name__)


class IntelManager:
    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self.client = client
        self.feeds = FeedStore(settings)
        self.providers: list[Provider] = [
            FeedProvider(self.feeds, spec, settings.feeds_enabled) for spec in self.feeds.specs
        ]
        self.providers += [
            DnsblProvider(settings),
            UrlhausProvider(settings, client),
            MalwareBazaarProvider(settings, client),
            SafeBrowsingProvider(settings, client),
            VirusTotalProvider(settings, client),
            AbuseIpdbProvider(settings, client),
        ]
        self._refresh_task: asyncio.Task | None = None

    # ------------------------------------------------------------------ lifecycle
    async def start(self, background_refresh: bool = True) -> None:
        """Load cached feeds. With ``background_refresh`` the API starts immediately and feeds are
        loaded (then kept fresh) in the background; the CLI waits for them instead."""
        if not self.settings.feeds_enabled:
            return
        if background_refresh:
            self._refresh_task = asyncio.create_task(self._load_then_refresh())
        else:
            await asyncio.to_thread(self.feeds.load_from_disk)

    async def _load_then_refresh(self) -> None:
        try:
            await asyncio.to_thread(self.feeds.load_from_disk)
        except Exception as exc:  # noqa: BLE001
            log.warning("Loading cached feeds failed: %s", type(exc).__name__)
        await self._refresh_loop()

    async def stop(self) -> None:
        if self._refresh_task:
            self._refresh_task.cancel()
            try:
                await self._refresh_task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001, S110 - shutting down
                pass

    async def _refresh_loop(self) -> None:
        while True:
            try:
                client = self.client or build_http_client(self.settings.intel_timeout_seconds)
                try:
                    await self.feeds.refresh(client)
                finally:
                    if client is not self.client:
                        await client.aclose()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                log.warning("Feed refresh loop error: %s", type(exc).__name__)
            await asyncio.sleep(max(1800.0, self.settings.feed_refresh_hours * 3600 / 4))

    async def refresh_feeds(self, force: bool = True) -> dict[str, str]:
        client = self.client or build_http_client(self.settings.intel_timeout_seconds)
        try:
            return await self.feeds.refresh(client, force=force)
        finally:
            if client is not self.client:
                await client.aclose()

    def statuses(self) -> list[ProviderStatus]:
        return [p.status() for p in self.providers]

    # ------------------------------------------------------------------ lookups
    async def lookup(self, indicators: Indicators) -> tuple[list[IntelHit], list[str]]:
        enabled = [p for p in self.providers if p.is_enabled()]
        warnings: list[str] = []

        async def run(provider: Provider) -> list[IntelHit]:
            try:
                return await asyncio.wait_for(provider.lookup(indicators), timeout=self.settings.intel_timeout_seconds)
            except TimeoutError:
                warnings.append(f"{provider.name}: lookup timed out")
            except Exception as exc:  # noqa: BLE001 - one provider must never break the analysis
                log.info("Provider %s failed: %s", provider.name, type(exc).__name__)
                warnings.append(f"{provider.name}: lookup failed")
            return []

        results = await asyncio.gather(*(run(p) for p in enabled))
        hits = [hit for batch in results for hit in batch]
        return hits, warnings


def apply_hits(
    hits: list[IntelHit],
    urls: list[UrlInfo],
    attachments: list[AttachmentInfo],
    findings: FindingCollector,
) -> bool:
    """Attach hits to URLs/attachments, emit findings. Returns True if a confirmed-malicious hit exists."""
    confirmed = False
    by_url = {u.url: u for u in urls}
    for hit in hits:
        if hit.indicator_type == "url" and hit.indicator in by_url:
            by_url[hit.indicator].intel.append(hit)
        elif hit.indicator_type == "domain":
            for u in urls:
                if hit.indicator in (u.host, u.registrable_domain):
                    u.intel.append(hit)
        elif hit.indicator_type == "hash":
            for a in attachments:
                if a.sha256 == hit.indicator:
                    a.intel.append(hit)

        if hit.verdict == "malicious":
            evidence = f"{hit.provider}: {hit.indicator} — {hit.detail}"
            if hit.indicator_type == "url":
                confirmed = True
                findings.add("INTEL_URL_MALICIOUS", "threat_intel", "critical", 50, "Link is a known threat",
                             "At least one link in this email is listed as phishing or malware by threat intelligence.",
                             evidence)
            elif hit.indicator_type == "domain":
                in_urls = any(hit.indicator in (u.host, u.registrable_domain) for u in urls)
                if in_urls:
                    confirmed = True
                    findings.add("INTEL_DOMAIN_MALICIOUS", "threat_intel", "critical", 45, "Linked domain is blacklisted",
                                 "A domain used in this email's links is listed on a phishing/malware block list.",
                                 evidence)
                else:
                    findings.add("INTEL_SENDER_DOMAIN_LISTED", "threat_intel", "high", 30, "Sender domain is blacklisted",
                                 "The sender or reply-to domain is listed on a domain block list.", evidence)
            elif hit.indicator_type == "hash":
                confirmed = True
                findings.add("INTEL_HASH_MALICIOUS", "threat_intel", "critical", 60, "Attachment is known malware",
                             "An attachment's SHA-256 hash matches known malware.", evidence)
            elif hit.indicator_type == "ip":
                findings.add("INTEL_IP_LISTED", "threat_intel", "medium", 15, "Sending server has a bad reputation",
                             "The IP address that sent this email is listed for spam/abuse.", evidence)
        elif hit.verdict == "suspicious":
            evidence = f"{hit.provider}: {hit.indicator} — {hit.detail}"
            if hit.indicator_type == "ip":
                findings.add("INTEL_IP_SUSPICIOUS", "threat_intel", "low", 5, "Sending IP has a questionable reputation",
                             "The sending IP has some abuse reports or is a residential/dynamic address.", evidence)
            else:
                findings.add("INTEL_SUSPICIOUS", "threat_intel", "medium", 15, "Indicator flagged as suspicious",
                             "A threat-intel source flagged an indicator from this email as suspicious.", evidence)
    return confirmed
