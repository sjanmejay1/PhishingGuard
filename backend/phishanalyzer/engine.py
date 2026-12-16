"""Analysis pipeline orchestrator shared by the REST API and the CLI."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .analysis.attachments import analyze_attachment
from .analysis.auth import DnsClient, analyze_authentication, connecting_ip, run_authentication
from .analysis.brands import is_known_brand_domain
from .analysis.content import analyze_bec_pattern, analyze_content
from .analysis.domains import is_freemail, is_public_ip
from .analysis.findings import FindingCollector
from .analysis.headers import analyze_headers, build_header_report
from .analysis.html_utils import HtmlReport, analyze_html
from .analysis.parser import ParsedEmail, parse_email
from .analysis.scoring import compute_verdict
from .analysis.urls import UrlCandidate, analyze_urls, extract_text_urls, resolve_href
from .config import Settings
from .intel.base import Indicators
from .intel.manager import IntelManager, apply_hits
from .models import (
    AnalysisReport,
    AttachmentInfo,
    AuthenticationReport,
    BodyInfo,
    HeaderReport,
    MessageSummary,
    UrlInfo,
)

log = logging.getLogger(__name__)
MAX_ATTACHMENTS = 50
_IMAGE_TYPES = {"png", "jpeg", "gif", "webp", "bmp"}


@dataclass
class _Static:
    findings: FindingCollector
    headers: HeaderReport
    urls: list[UrlInfo]
    attachments: list[AttachmentInfo]
    body: BodyInfo
    indicators: Indicators
    warnings: list[str] = field(default_factory=list)


class Analyzer:
    def __init__(self, settings: Settings, intel: IntelManager | None = None) -> None:
        self.settings = settings
        self.intel = intel
        self.dns = (
            DnsClient(settings.dns_nameserver_list or None, settings.dns_timeout_seconds)
            if settings.dns_checks else None
        )

    async def analyze(self, raw: bytes) -> AnalysisReport:
        report, _ = await self._analyze(raw, depth=0)
        return report

    # ------------------------------------------------------------------ pipeline
    async def _analyze(self, raw: bytes, depth: int) -> tuple[AnalysisReport, bool]:
        started = time.perf_counter()
        parsed = await asyncio.to_thread(parse_email, raw, self.settings.max_email_bytes)
        static = await asyncio.to_thread(self._static_analysis, parsed)
        warnings = list(parsed.warnings) + static.warnings

        auth_task = asyncio.create_task(self._authenticate(parsed, static.headers, warnings))
        intel_task = asyncio.create_task(self._threat_intel(static.indicators, warnings))
        auth_report, hits = await asyncio.gather(auth_task, intel_task)

        findings = static.findings
        analyze_authentication(auth_report, parsed, findings)
        confirmed = apply_hits(hits, static.urls, static.attachments, findings)
        for url in static.urls:
            if any(h.verdict == "malicious" for h in url.intel):
                url.risk = 100
        for att in static.attachments:
            if any(h.verdict == "malicious" for h in att.intel):
                att.risk = 100

        embedded_reports: list[AnalysisReport] = []
        if depth < self.settings.max_embedded_depth:
            for inner_raw in parsed.embedded:
                try:
                    inner, inner_confirmed = await self._analyze(inner_raw, depth + 1)
                except Exception as exc:  # noqa: BLE001 - an embedded message must not break the outer report
                    warnings.append(f"An attached email could not be analyzed ({type(exc).__name__}).")
                    continue
                embedded_reports.append(inner)
                confirmed = confirmed or inner_confirmed
                if inner.verdict.score >= 20:
                    severity = {"suspicious": "medium", "likely_phishing": "high", "malicious": "critical"}[inner.verdict.level]
                    findings.add("EMBEDDED_MESSAGE_RISK", "attachment", severity, inner.verdict.score,  # type: ignore[arg-type]
                                 f"Attached email is {inner.verdict.label.lower()}",
                                 "An email attached to this message was analyzed separately and scored "
                                 f"{inner.verdict.score}/100.", inner.message.subject or "(no subject)")

        finding_list = findings.to_list()
        verdict = compute_verdict(finding_list, confirmed)
        report = AnalysisReport(
            id=str(uuid.uuid4()),
            analyzed_at=datetime.now(UTC),
            duration_ms=int((time.perf_counter() - started) * 1000),
            input_sha256=hashlib.sha256(raw).hexdigest(),
            verdict=verdict,
            message=self._summary(parsed),
            headers=static.headers,
            authentication=auth_report,
            urls=static.urls,
            attachments=static.attachments,
            body=static.body,
            findings=finding_list,
            intel_providers=self.intel.statuses() if self.intel else [],
            embedded_reports=embedded_reports,
            warnings=_dedupe(warnings),
        )
        return report, confirmed

    def _static_analysis(self, parsed: ParsedEmail) -> _Static:
        findings = FindingCollector()
        warnings: list[str] = []

        headers = build_header_report(parsed)
        analyze_headers(parsed, headers, findings)

        candidates: list[UrlCandidate] = []
        attachments: list[AttachmentInfo] = []
        if len(parsed.attachments) > MAX_ATTACHMENTS:
            warnings.append(f"Only the first {MAX_ATTACHMENTS} attachments were analyzed.")
        for att in parsed.attachments[:MAX_ATTACHMENTS]:
            try:
                result = analyze_attachment(att, findings)
            except Exception as exc:  # noqa: BLE001
                log.debug("attachment analysis failed: %s", exc)
                warnings.append(f"Attachment '{att.filename[:80]}' could not be fully analyzed.")
                continue
            attachments.append(result.info)
            candidates.extend(result.urls)

        html: HtmlReport | None = analyze_html(parsed.html) if parsed.html_bodies else None
        if html and html.truncated:
            warnings.append("The HTML body was truncated for analysis.")
        candidates[:0] = extract_text_urls(parsed.text, "body:text")
        if html:
            html_candidates = []
            for link in html.links:
                resolved = resolve_href(link.url, html.base_href)
                if resolved:
                    html_candidates.append(UrlCandidate(url=resolved, source=f"body:html <{link.tag}>", anchor_text=link.text))
            html_candidates.extend(extract_text_urls(html.text, "body:html text"))
            candidates[:0] = html_candidates

        urls = analyze_urls(candidates, findings, warnings)

        has_images = any(a.detected_type in _IMAGE_TYPES for a in attachments)
        body = analyze_content(parsed.subject, parsed.text, html, parsed.from_address.domain, has_images, findings,
                               has_attachments=any(not a.is_inline for a in attachments))
        analyze_bec_pattern(parsed.from_address.display_name, parsed.from_address.domain, findings)

        indicators = self._indicators(parsed, headers, urls, attachments)
        return _Static(findings, headers, urls, attachments, body, indicators, warnings)

    @staticmethod
    def _indicators(parsed: ParsedEmail, headers: HeaderReport, urls: list[UrlInfo],
                    attachments: list[AttachmentInfo]) -> Indicators:
        web_urls = [u for u in urls if u.scheme in ("http", "https") and u.host]
        hosts: list[str] = []
        domains: list[str] = []
        sender_domains = [parsed.from_address.domain] + [r.domain for r in parsed.reply_to]
        for host in [u.host for u in web_urls] + sender_domains:
            if host and host not in hosts:
                hosts.append(host)
        for dom in [u.registrable_domain for u in web_urls] + sender_domains:
            if dom and dom not in domains and not is_known_brand_domain(dom) and not is_freemail(dom):
                domains.append(dom)
        ips: list[str] = []
        ip, _, _ = connecting_ip(parsed, headers)
        for candidate in (ip, headers.originating_ip):
            if candidate and is_public_ip(candidate) and candidate not in ips:
                ips.append(candidate)
        hashes = [a.sha256 for a in attachments if a.size > 0 and a.content_type != "message/rfc822"]
        return Indicators(
            urls=[u.url for u in web_urls][:100],
            hosts=hosts[:100],
            domains=domains[:50],
            ips=ips,
            hashes=list(dict.fromkeys(hashes))[:20],
        )

    async def _authenticate(self, parsed: ParsedEmail, headers: HeaderReport, warnings: list[str]) -> AuthenticationReport:
        if self.dns is None:
            return run_authentication(parsed, headers, None)
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(run_authentication, parsed, headers, self.dns),
                timeout=self.settings.dns_timeout_seconds * 6 + 5,
            )
        except TimeoutError:
            warnings.append("Live SPF/DKIM/DMARC checks timed out; using the receiving server's results only.")
            return run_authentication(parsed, headers, None)

    async def _threat_intel(self, indicators: Indicators, warnings: list[str]):
        if self.intel is None:
            return []
        hits, intel_warnings = await self.intel.lookup(indicators)
        warnings.extend(intel_warnings)
        return hits

    @staticmethod
    def _summary(parsed: ParsedEmail) -> MessageSummary:
        return MessageSummary(
            subject=parsed.subject,
            from_address=parsed.from_address,
            sender=parsed.sender,
            reply_to=parsed.reply_to[:20],
            return_path=parsed.return_path,
            to=parsed.to[:50],
            cc=parsed.cc[:50],
            date=parsed.date,
            message_id=parsed.message_id,
            x_mailer=(parsed.first_header("X-Mailer") or parsed.first_header("User-Agent") or None),
            size_bytes=len(parsed.raw),
        )


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))
