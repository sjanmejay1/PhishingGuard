"""DNS-based block lists (free for low-volume, non-commercial use).

Return codes are interpreted per list documentation. Spamhaus answers queries coming
from large public resolvers (8.8.8.8, 1.1.1.1 ...) with 127.255.255.x error codes; those
are reported as errors and are never treated as a listing.
"""

from __future__ import annotations

import asyncio
import ipaddress

import dns.asyncresolver
import dns.exception
import dns.resolver

from ..analysis.domains import is_ip, is_public_ip, is_valid_hostname
from ..config import Settings
from ..models import IntelHit
from .base import Indicators, Provider, TTLCache

IP_LISTS = (
    ("Spamhaus ZEN", "zen.spamhaus.org"),
    ("SpamCop", "bl.spamcop.net"),
)
DOMAIN_LISTS = (
    ("Spamhaus DBL", "dbl.spamhaus.org"),
    ("SURBL", "multi.surbl.org"),
)
MAX_DOMAINS = 15
MAX_IPS = 3


def interpret(zone: str, answer: str) -> tuple[str, str] | None:
    """Map an A-record answer to (verdict, detail); ``None`` means not listed."""
    try:
        ip = ipaddress.IPv4Address(answer)
    except ValueError:
        return None
    if not str(ip).startswith("127."):
        return ("error", f"unexpected answer {answer} (resolver may be hijacking NXDOMAIN)")
    last = int(str(ip).rsplit(".", 1)[1])
    if str(ip).startswith("127.255.255."):
        reason = {252: "typing error in query", 254: "query refused: public/open resolver blocked",
                  255: "query refused: excessive number of queries"}.get(last, "query refused")
        return ("error", reason)
    if zone == "zen.spamhaus.org":
        if last in (2, 3, 9):
            return ("malicious", "SBL/CSS: known spam or malicious source")
        if 4 <= last <= 7:
            return ("malicious", "XBL: compromised / botnet host")
        if last in (10, 11):
            return ("suspicious", "PBL: end-user IP that should not send mail directly")
        return ("suspicious", f"listed ({answer})")
    if zone == "dbl.spamhaus.org":
        detail = {2: "spam domain", 4: "phishing domain", 5: "malware domain", 6: "botnet C&C domain"}
        if last in detail:
            return ("malicious", detail[last])
        if 102 <= last <= 106:
            return ("suspicious", "abused legitimate domain")
        return ("suspicious", f"listed ({answer})")
    if zone == "multi.surbl.org":
        if last == 1:
            return ("error", "query refused by SURBL (access blocked)")
        tags = [name for bit, name in ((8, "phishing"), (16, "malware"), (64, "abuse"), (128, "cracked site")) if last & bit]
        if tags:
            return ("malicious", "SURBL: " + ", ".join(tags))
        return None
    if zone == "bl.spamcop.net":
        return ("suspicious", "SpamCop: reported spam source")
    return ("suspicious", f"listed ({answer})")


class DnsblProvider(Provider):
    name = "DNS block lists"
    kind = "dnsbl"

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self.cache = TTLCache(settings.intel_cache_ttl_seconds)
        self._resolver: dns.asyncresolver.Resolver | None = None
        self._refused: set[str] = set()

    def is_enabled(self) -> bool:
        return self.settings.dnsbl_enabled and self.settings.dns_checks

    def disabled_reason(self) -> str:
        return "DNS checks disabled in settings"

    def describe(self) -> str:
        base = "Spamhaus ZEN/DBL, SURBL, SpamCop"
        if self._refused:
            base += f" — refused by: {', '.join(sorted(self._refused))} (use a non-public DNS resolver)"
        return base

    @property
    def resolver(self) -> dns.asyncresolver.Resolver:
        if self._resolver is None:
            servers = self.settings.dns_nameserver_list
            resolver = dns.asyncresolver.Resolver(configure=not servers)
            if servers:
                resolver.nameservers = servers
            resolver.timeout = self.settings.dns_timeout_seconds
            resolver.lifetime = self.settings.dns_timeout_seconds
            self._resolver = resolver
        return self._resolver

    async def _query(self, name: str) -> list[str] | None:
        found, cached = self.cache.get(name)
        if found:
            return cached
        try:
            answer = await self.resolver.resolve(name, "A")
            result = [r.to_text() for r in answer][:5]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            result = []
        except (dns.exception.DNSException, OSError, ValueError):
            return None
        self.cache.set(name, result)
        return result

    async def lookup(self, indicators: Indicators) -> list[IntelHit]:
        jobs: list[tuple[str, str, str, str]] = []  # (list name, zone, indicator, type)
        for ip in [i for i in indicators.ips if is_public_ip(i)][:MAX_IPS]:
            addr = ipaddress.ip_address(ip)
            if addr.version != 4:
                continue
            reversed_ip = ".".join(reversed(ip.split(".")))
            for list_name, zone in IP_LISTS:
                jobs.append((list_name, zone, ip, f"{reversed_ip}.{zone}"))
        for domain in [d for d in indicators.domains if d and not is_ip(d) and is_valid_hostname(d)][:MAX_DOMAINS]:
            for list_name, zone in DOMAIN_LISTS:
                jobs.append((list_name, zone, domain, f"{domain}.{zone}"))

        semaphore = asyncio.Semaphore(10)

        async def run(job: tuple[str, str, str, str]) -> IntelHit | None:
            list_name, zone, indicator, qname = job
            async with semaphore:
                answers = await self._query(qname)
            if not answers:
                return None
            for answer in answers:
                verdict = interpret(zone, answer)
                if verdict is None:
                    continue
                if verdict[0] == "error":
                    self._refused.add(list_name)
                    return None
                return IntelHit(provider=list_name, indicator=indicator,
                                indicator_type="ip" if is_ip(indicator) else "domain",
                                verdict=verdict[0], detail=verdict[1])  # type: ignore[arg-type]
            return None

        results = await asyncio.gather(*(run(j) for j in jobs), return_exceptions=True)
        return [r for r in results if isinstance(r, IntelHit)]
