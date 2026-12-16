from __future__ import annotations

import asyncio
import time

from phishanalyzer.analysis.findings import FindingCollector
from phishanalyzer.analysis.scoring import compute_verdict, level_for
from phishanalyzer.intel.apis import VirusTotalProvider
from phishanalyzer.intel.base import Indicators, RateLimiter, TTLCache
from phishanalyzer.intel.dnsbl import interpret
from phishanalyzer.intel.feeds import FeedStore, normalize_url_for_match
from phishanalyzer.intel.manager import IntelManager, apply_hits
from phishanalyzer.models import AttachmentInfo, Finding, IntelHit, UrlInfo

from .conftest import offline_settings, rule_ids


# ------------------------------------------------------------------ scoring
def f(rule: str, severity: str, score: int) -> Finding:
    return Finding(rule_id=rule, category="content", severity=severity, score=score, title=rule, description="")


def test_thresholds():
    assert [level_for(s) for s in (0, 19, 20, 44, 45, 69, 70, 100)] == [
        "safe", "safe", "suspicious", "suspicious", "likely_phishing", "likely_phishing", "malicious", "malicious"]


def test_trust_signal_only_softens_weak_findings():
    weak = [f("A", "low", 8), f("B", "medium", 15), f("AUTH_DMARC_PASS", "info", -10)]
    assert compute_verdict(weak, False).score == 13
    strong = [f("A", "high", 25), f("AUTH_DMARC_PASS", "info", -10)]
    assert compute_verdict(strong, False).score == 25


def test_intel_confirmation_forces_malicious():
    verdict = compute_verdict([f("X", "low", 5)], True)
    assert verdict.level == "malicious" and verdict.score >= 90


def test_score_capped():
    assert compute_verdict([f(str(i), "high", 30) for i in range(10)], False).score == 100


# ------------------------------------------------------------------ feeds
def test_feed_ingest_and_match(tmp_path):
    store = FeedStore(offline_settings(tmp_path))
    url_spec, domain_spec = store.specs
    store._ingest(url_spec, "https://evil-login.example.top/path/\nhttps://sites.google.com/view/phish\n# comment\n")
    store._ingest(domain_spec, "bad-domain.example\nsites.google.com\ngoogle.com\nnot a domain!!\n")
    assert "evil-login.example.top/path" in store.urls["openphish"]
    assert "sites.google.com" not in store.hosts["openphish"]          # shared platform never host-matched
    assert store.hosts["phishing_database"] == {"bad-domain.example"}  # brand apex + shared host dropped

    indicators = Indicators(urls=["https://evil-login.example.top/path", "https://sites.google.com/view/other"],
                            hosts=["evil-login.example.top", "a.b.bad-domain.example", "sites.google.com"])
    hits = store.match(url_spec, indicators) + store.match(domain_spec, indicators)
    found = {(h.provider, h.indicator) for h in hits}
    assert ("OpenPhish", "https://evil-login.example.top/path") in found
    assert ("OpenPhish", "evil-login.example.top") in found
    assert ("Phishing.Database", "a.b.bad-domain.example") in found
    assert not any("sites.google.com" in h.indicator for h in hits)


def test_normalize_url_for_match():
    assert normalize_url_for_match("HTTPS://Evil.Example/Path/?q=1") == "evil.example/Path?q=1"
    assert normalize_url_for_match("ftp://x.example/") is None


def test_feed_persistence_roundtrip(tmp_path):
    settings = offline_settings(tmp_path)
    store = FeedStore(settings)
    store.dir.mkdir(parents=True)
    store._write_and_ingest(store.specs[1], "phish-one.example\nphish-two.example\n")
    fresh = FeedStore(settings)
    fresh.load_from_disk()
    assert fresh.hosts["phishing_database"] == {"phish-one.example", "phish-two.example"}
    assert fresh.meta["phishing_database"]["count"] == 2


# ------------------------------------------------------------------ DNSBL
def test_dnsbl_interpretation():
    assert interpret("zen.spamhaus.org", "127.0.0.2")[0] == "malicious"
    assert interpret("zen.spamhaus.org", "127.0.0.11")[0] == "suspicious"
    assert interpret("zen.spamhaus.org", "127.255.255.254")[0] == "error"   # public resolver refused
    assert interpret("dbl.spamhaus.org", "127.0.1.4") == ("malicious", "phishing domain")
    assert interpret("multi.surbl.org", "127.0.0.8") == ("malicious", "SURBL: phishing")
    assert interpret("multi.surbl.org", "127.0.0.1")[0] == "error"
    assert interpret("zen.spamhaus.org", "93.184.216.34")[0] == "error"     # NXDOMAIN hijacking resolver


# ------------------------------------------------------------------ plumbing
def test_ttl_cache_and_rate_limiter():
    cache = TTLCache(ttl_seconds=60, maxsize=2)
    cache.set("a", 1)
    cache.set("b", 2)
    cache.set("c", 3)
    assert cache.get("a") == (False, None) and cache.get("c") == (True, 3)

    async def bucket():
        limiter = RateLimiter(per_minute=2)
        results = [await limiter.acquire(max_wait=0) for _ in range(3)]
        return results

    assert asyncio.run(bucket()) == [True, True, False]


def test_virustotal_verdict_mapping():
    assert VirusTotalProvider._verdict({"malicious": 5, "harmless": 60})[0] == "malicious"
    assert VirusTotalProvider._verdict({"malicious": 1, "harmless": 60})[0] == "suspicious"
    assert VirusTotalProvider._verdict({"malicious": 0, "harmless": 60})[0] == "clean"


def test_providers_disabled_without_keys_or_when_offline(tmp_path):
    manager = IntelManager(offline_settings(tmp_path, virustotal_api_key="x"), client=None)
    statuses = {s.name: s for s in manager.statuses()}
    assert statuses["VirusTotal"].enabled is False
    assert "x" not in statuses["VirusTotal"].detail  # secrets never surface in status text
    hits, warnings = asyncio.run(manager.lookup(Indicators(urls=["https://example.com"])))
    assert hits == [] and warnings == []


def test_apply_hits_maps_and_confirms():
    urls = [UrlInfo(url="https://evil.example/a", defanged="", host="evil.example", registrable_domain="evil.example")]
    atts = [AttachmentInfo(filename="a.exe", sha256="ab" * 32)]
    findings = FindingCollector()
    hits = [
        IntelHit(provider="P", indicator="https://evil.example/a", indicator_type="url", verdict="malicious"),
        IntelHit(provider="P", indicator="ab" * 32, indicator_type="hash", verdict="malicious"),
        IntelHit(provider="P", indicator="8.8.4.4", indicator_type="ip", verdict="malicious"),
    ]
    assert apply_hits(hits, urls, atts, findings) is True
    assert urls[0].intel and atts[0].intel
    assert {"INTEL_URL_MALICIOUS", "INTEL_HASH_MALICIOUS", "INTEL_IP_LISTED"} <= rule_ids(findings)

    only_ip = FindingCollector()
    assert apply_hits([hits[2]], [], [], only_ip) is False  # a bad sending IP alone is not "confirmed"


def test_slow_provider_times_out(tmp_path):
    from phishanalyzer.intel.base import Provider

    class Slow(Provider):
        name = "slow"

        def is_enabled(self):
            return True

        async def lookup(self, indicators):
            await asyncio.sleep(10)
            return []

    manager = IntelManager(offline_settings(tmp_path, intel_timeout_seconds=1), client=None)
    manager.providers = [Slow()]
    start = time.perf_counter()
    hits, warnings = asyncio.run(manager.lookup(Indicators()))
    assert hits == [] and warnings == ["slow: lookup timed out"]
    assert time.perf_counter() - start < 3
