"""Optional online threat-intel APIs. All have free tiers; all are lookup-only.

Nothing is ever *submitted* for scanning (no file uploads, no URL submissions), so
attachments and private links never leave your machine — only hashes and the URLs
themselves are looked up.
"""

from __future__ import annotations

import asyncio
import base64
import logging

import httpx

from ..analysis.domains import is_public_ip
from ..config import Settings
from ..models import IntelHit
from .base import Indicators, Provider, RateLimiter, TTLCache, safe_error

log = logging.getLogger(__name__)


class _ApiProvider(Provider):
    kind = "api"

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None) -> None:
        super().__init__()
        self.settings = settings
        self.client = client
        self.cache = TTLCache(settings.intel_cache_ttl_seconds)

    def _key(self) -> str:
        return ""

    def is_enabled(self) -> bool:
        return bool(self._key()) and self.settings.intel_online_lookups and self.client is not None

    def disabled_reason(self) -> str:
        if not self.settings.intel_online_lookups:
            return "Online lookups disabled (INTEL_ONLINE_LOOKUPS=false)"
        return "No API key configured (free key available)"

    def _record_error(self, exc: BaseException) -> None:
        self.last_error = f"last request failed: {safe_error(exc)}"
        log.info("%s lookup failed: %s", self.name, safe_error(exc))


# =============================================================================== VirusTotal
class VirusTotalProvider(_ApiProvider):
    name = "VirusTotal"
    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None) -> None:
        super().__init__(settings, client)
        self.limiter = RateLimiter(settings.virustotal_requests_per_minute)

    def _key(self) -> str:
        return self.settings.virustotal_api_key.get_secret_value()

    def describe(self) -> str:
        return f"up to {self.settings.virustotal_max_lookups_per_analysis} lookups per email (free tier limits)"

    @staticmethod
    def _verdict(stats: dict) -> tuple[str, str]:
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values() if isinstance(v, int))
        detail = f"{malicious} malicious / {suspicious} suspicious of {total} engines"
        if malicious >= 2:
            return "malicious", detail
        if malicious == 1 or suspicious >= 2:
            return "suspicious", detail
        return "clean", detail

    async def _get(self, path: str) -> dict | None:
        found, cached = self.cache.get(path)
        if found:
            return cached
        if not await self.limiter.acquire(max_wait=2.0):
            return {"_skipped": True}
        if self.client is None:
            return {"_skipped": True}
        resp = await self.client.get(f"{self.BASE}{path}", headers={"x-apikey": self._key()})
        if resp.status_code == 404:
            self.cache.set(path, None)
            return None
        resp.raise_for_status()
        data = resp.json()
        self.cache.set(path, data)
        return data

    async def lookup(self, indicators: Indicators) -> list[IntelHit]:
        budget = self.settings.virustotal_max_lookups_per_analysis
        jobs: list[tuple[str, str, str]] = []
        for sha in indicators.hashes[:budget]:
            jobs.append(("hash", sha, f"/files/{sha}"))
        for url in indicators.urls[: max(0, budget - len(jobs))]:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            jobs.append(("url", url, f"/urls/{url_id}"))
        hits: list[IntelHit] = []
        for kind, indicator, path in jobs:
            try:
                data = await self._get(path)
            except (httpx.HTTPError, ValueError) as exc:
                self._record_error(exc)
                break
            if data is None:
                hits.append(IntelHit(provider=self.name, indicator=indicator, indicator_type=kind,  # type: ignore[arg-type]
                                     verdict="unknown", detail="Not seen by VirusTotal"))
                continue
            if data.get("_skipped"):
                hits.append(IntelHit(provider=self.name, indicator=indicator, indicator_type=kind,  # type: ignore[arg-type]
                                     verdict="unknown", detail="Skipped: free-tier rate limit"))
                continue
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}) or {}
            verdict, detail = self._verdict(stats)
            ident = data.get("data", {}).get("id", "")
            ref = f"https://www.virustotal.com/gui/{'file' if kind == 'hash' else 'url'}/{ident}" if ident else None
            hits.append(IntelHit(provider=self.name, indicator=indicator, indicator_type=kind,  # type: ignore[arg-type]
                                 verdict=verdict, detail=detail, reference=ref))  # type: ignore[arg-type]
        else:
            self.last_error = None
        return hits


# ======================================================================= Google Safe Browsing
class SafeBrowsingProvider(_ApiProvider):
    name = "Google Safe Browsing"
    ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    def _key(self) -> str:
        return self.settings.google_safe_browsing_api_key.get_secret_value()

    async def lookup(self, indicators: Indicators) -> list[IntelHit]:
        urls = [u for u in indicators.urls[:500] if u.lower().startswith(("http://", "https://"))]
        if not urls:
            return []
        pending = []
        hits: list[IntelHit] = []
        for url in urls:
            found, cached = self.cache.get(url)
            if found:
                if cached:
                    hits.append(cached)
            else:
                pending.append(url)
        if not pending:
            return hits
        body = {
            "client": {"clientId": "phishing-email-analyzer", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in pending],
            },
        }
        if self.client is None:
            return []
        try:
            resp = await self.client.post(self.ENDPOINT, json=body, headers={"X-Goog-Api-Key": self._key()})
            resp.raise_for_status()
            matches = resp.json().get("matches", []) or []
        except (httpx.HTTPError, ValueError) as exc:
            self._record_error(exc)
            return hits
        self.last_error = None
        matched: dict[str, IntelHit] = {}
        for match in matches[:500]:
            url = (match.get("threat") or {}).get("url")
            if url in pending and url not in matched:
                matched[url] = IntelHit(provider=self.name, indicator=url, indicator_type="url", verdict="malicious",
                                        detail=str(match.get("threatType", "listed")).replace("_", " ").lower())
        for url in pending:
            self.cache.set(url, matched.get(url))
        return hits + list(matched.values())


# =============================================================================== AbuseIPDB
class AbuseIpdbProvider(_ApiProvider):
    name = "AbuseIPDB"
    ENDPOINT = "https://api.abuseipdb.com/api/v2/check"

    def _key(self) -> str:
        return self.settings.abuseipdb_api_key.get_secret_value()

    async def lookup(self, indicators: Indicators) -> list[IntelHit]:
        hits = []
        if self.client is None:
            return []
        for ip in [i for i in indicators.ips if is_public_ip(i)][:2]:
            found, cached = self.cache.get(ip)
            if not found:
                try:
                    resp = await self.client.get(self.ENDPOINT, params={"ipAddress": ip, "maxAgeInDays": "90"},
                                                 headers={"Key": self._key()})
                    resp.raise_for_status()
                    cached = resp.json().get("data", {}) or {}
                    self.cache.set(ip, cached)
                    self.last_error = None
                except (httpx.HTTPError, ValueError) as exc:
                    self._record_error(exc)
                    break
            score = int(cached.get("abuseConfidenceScore", 0) or 0)
            reports = int(cached.get("totalReports", 0) or 0)
            verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
            hits.append(IntelHit(provider=self.name, indicator=ip, indicator_type="ip", verdict=verdict,
                                 detail=f"abuse confidence {score}% ({reports} reports, ISP: {str(cached.get('isp', '?'))[:60]})",
                                 reference=f"https://www.abuseipdb.com/check/{ip}"))
        return hits


# =============================================================================== abuse.ch
class UrlhausProvider(_ApiProvider):
    name = "URLhaus (abuse.ch)"
    ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"

    def _key(self) -> str:
        return self.settings.abusech_auth_key.get_secret_value()

    async def lookup(self, indicators: Indicators) -> list[IntelHit]:
        urls = [u for u in indicators.urls if u.lower().startswith(("http://", "https://"))][:10]
        if self.client is None:
            return []

        async def one(url: str) -> IntelHit | None:
            found, cached = self.cache.get(url)
            if not found:
                resp = await self.client.post(self.ENDPOINT, data={"url": url}, headers={"Auth-Key": self._key()})  # type: ignore[union-attr]
                resp.raise_for_status()
                cached = resp.json()
                self.cache.set(url, cached)
            if cached.get("query_status") != "ok":
                return None
            status = cached.get("url_status", "unknown")
            threat = cached.get("threat", "malware")
            return IntelHit(provider=self.name, indicator=url, indicator_type="url", verdict="malicious",
                            detail=f"{threat} ({status})", reference=cached.get("urlhaus_reference"))

        results = await asyncio.gather(*(one(u) for u in urls), return_exceptions=True)
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            self._record_error(errors[0])
        else:
            self.last_error = None
        return [r for r in results if isinstance(r, IntelHit)]


class MalwareBazaarProvider(_ApiProvider):
    name = "MalwareBazaar (abuse.ch)"
    ENDPOINT = "https://mb-api.abuse.ch/api/v1/"

    def _key(self) -> str:
        return self.settings.abusech_auth_key.get_secret_value()

    async def lookup(self, indicators: Indicators) -> list[IntelHit]:
        hits = []
        if self.client is None:
            return []
        for sha in indicators.hashes[:10]:
            found, cached = self.cache.get(sha)
            if not found:
                try:
                    resp = await self.client.post(self.ENDPOINT, data={"query": "get_info", "hash": sha},
                                                  headers={"Auth-Key": self._key()})
                    resp.raise_for_status()
                    cached = resp.json()
                    self.cache.set(sha, cached)
                    self.last_error = None
                except (httpx.HTTPError, ValueError) as exc:
                    self._record_error(exc)
                    break
            if cached.get("query_status") == "ok":
                data = (cached.get("data") or [{}])[0]
                signature = data.get("signature") or "known malware"
                hits.append(IntelHit(provider=self.name, indicator=sha, indicator_type="hash", verdict="malicious",
                                     detail=f"{signature} ({data.get('file_type', '?')})",
                                     reference=f"https://bazaar.abuse.ch/sample/{sha}/"))
        return hits
