"""Pydantic models that make up the analysis report (the public API contract)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
Category = Literal["header", "authentication", "url", "attachment", "content", "threat_intel"]
VerdictLevel = Literal["safe", "suspicious", "likely_phishing", "malicious"]
IndicatorType = Literal["url", "domain", "ip", "hash"]
IntelVerdict = Literal["malicious", "suspicious", "clean", "unknown", "error"]


class Finding(BaseModel):
    rule_id: str
    category: Category
    severity: Severity
    score: int
    title: str
    description: str
    evidence: list[str] = Field(default_factory=list)


class Address(BaseModel):
    display_name: str = ""
    address: str = ""
    domain: str = ""


class Hop(BaseModel):
    index: int
    from_host: str | None = None
    from_ip: str | None = None
    by_host: str | None = None
    protocol: str | None = None
    timestamp: datetime | None = None
    delay_seconds: float | None = None
    raw: str = ""


class HeaderField(BaseModel):
    name: str
    value: str


class HeaderReport(BaseModel):
    hops: list[Hop] = Field(default_factory=list)
    originating_ip: str | None = None
    x_originating_ip: str | None = None
    total_delay_seconds: float | None = None
    raw: list[HeaderField] = Field(default_factory=list)


class IntelHit(BaseModel):
    provider: str
    indicator: str
    indicator_type: IndicatorType
    verdict: IntelVerdict
    detail: str = ""
    reference: str | None = None


class SpfResult(BaseModel):
    result: str = "not_checked"
    domain: str | None = None
    ip: str | None = None
    helo: str | None = None
    explanation: str = ""


class DkimSignatureResult(BaseModel):
    domain: str | None = None
    selector: str | None = None
    algorithm: str | None = None
    result: str = "not_checked"
    reason: str = ""
    aligned: bool = False


class DmarcResult(BaseModel):
    result: str = "not_checked"
    from_domain: str | None = None
    record_domain: str | None = None
    policy: str | None = None
    subdomain_policy: str | None = None
    pct: int | None = None
    adkim: str = "r"
    aspf: str = "r"
    record: str | None = None
    spf_aligned: bool = False
    dkim_aligned: bool = False


class ReportedAuth(BaseModel):
    """Results written into the message by the *receiving* mail server."""

    authserv_id: str | None = None
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    dmarc_policy: str | None = None
    arc: str | None = None
    compauth: str | None = None
    smtp_mailfrom: str | None = None
    header_from: str | None = None
    raw: str | None = None


class AuthenticationReport(BaseModel):
    spf: SpfResult = Field(default_factory=SpfResult)
    dkim: list[DkimSignatureResult] = Field(default_factory=list)
    dmarc: DmarcResult = Field(default_factory=DmarcResult)
    reported: ReportedAuth | None = None
    connecting_ip: str | None = None
    ip_source: str | None = None
    checked_live: bool = False
    from_domain_resolves: bool | None = None
    effective_spf: str = "unknown"
    effective_dkim: str = "unknown"
    effective_dmarc: str = "unknown"


class UrlInfo(BaseModel):
    url: str
    defanged: str
    scheme: str = ""
    host: str = ""
    registrable_domain: str = ""
    sources: list[str] = Field(default_factory=list)
    anchor_texts: list[str] = Field(default_factory=list)
    unwrapped_from: str | None = None
    flags: list[str] = Field(default_factory=list)
    intel: list[IntelHit] = Field(default_factory=list)
    risk: int = 0


class ArchiveEntry(BaseModel):
    name: str
    size: int = 0
    compressed_size: int = 0
    encrypted: bool = False
    flags: list[str] = Field(default_factory=list)


class AttachmentInfo(BaseModel):
    filename: str
    content_type: str = ""
    detected_type: str = "unknown"
    extension: str = ""
    size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    entropy: float = 0.0
    is_inline: bool = False
    flags: list[str] = Field(default_factory=list)
    archive_entries: list[ArchiveEntry] = Field(default_factory=list)
    intel: list[IntelHit] = Field(default_factory=list)
    risk: int = 0


class BodyInfo(BaseModel):
    text_preview: str = ""
    text_length: int = 0
    html_length: int = 0
    has_text: bool = False
    has_html: bool = False
    link_count: int = 0
    image_count: int = 0
    form_count: int = 0
    script_count: int = 0
    hidden_text_chars: int = 0


class MessageSummary(BaseModel):
    subject: str = ""
    from_address: Address = Field(default_factory=Address)
    sender: Address | None = None
    reply_to: list[Address] = Field(default_factory=list)
    return_path: str | None = None
    to: list[Address] = Field(default_factory=list)
    cc: list[Address] = Field(default_factory=list)
    date: str | None = None
    message_id: str | None = None
    x_mailer: str | None = None
    size_bytes: int = 0


class ProviderStatus(BaseModel):
    name: str
    kind: Literal["feed", "dnsbl", "api"]
    enabled: bool
    status: Literal["ok", "disabled", "error", "stale", "not_loaded"]
    detail: str = ""


class Verdict(BaseModel):
    level: VerdictLevel
    label: str
    score: int
    summary: str
    top_reasons: list[str] = Field(default_factory=list)


class AnalysisReport(BaseModel):
    id: str
    analyzed_at: datetime
    duration_ms: int
    input_sha256: str
    verdict: Verdict
    message: MessageSummary
    headers: HeaderReport
    authentication: AuthenticationReport
    urls: list[UrlInfo] = Field(default_factory=list)
    attachments: list[AttachmentInfo] = Field(default_factory=list)
    body: BodyInfo = Field(default_factory=BodyInfo)
    findings: list[Finding] = Field(default_factory=list)
    intel_providers: list[ProviderStatus] = Field(default_factory=list)
    embedded_reports: list[AnalysisReport] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class RawAnalysisRequest(BaseModel):
    raw: str = Field(min_length=1)


class ProvidersResponse(BaseModel):
    providers: list[ProviderStatus]
    dns_checks: bool
    online_lookups: bool
    max_email_bytes: int
