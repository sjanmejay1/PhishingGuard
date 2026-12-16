"""Header analysis: Received chain, sender consistency, spoofing indicators."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime

from ..models import Address, HeaderField, HeaderReport, Hop
from .brands import brand_owns_domain, brand_token_in_domain, brands_mentioned, lookalike_brand
from .domains import (
    decode_idn,
    domain_of_address,
    is_freemail,
    is_public_ip,
    organizational_domain,
    parse_ip,
)
from .findings import FindingCollector
from .parser import ParsedEmail

_FROM_RE = re.compile(r"\bfrom\s+(?P<host>[^\s;()]{1,255})(?:\s+\((?P<detail>[^)]{0,1000})\))?", re.IGNORECASE)
_BY_RE = re.compile(r"\bby\s+(?P<host>[^\s;()]{1,255})", re.IGNORECASE)
_WITH_RE = re.compile(r"\bwith\s+(?P<proto>[A-Za-z0-9_-]{1,40})", re.IGNORECASE)
_BRACKET_IP_RE = re.compile(r"\[(?:IPv6:)?(?P<ip>[0-9A-Fa-f:.]{3,45})\]")
_IPV4_RE = re.compile(r"(?<![\d.])(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+'-]{1,64}@(?P<domain>[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63})")

SUSPICIOUS_MAILERS = (
    "phpmailer", "microsoft cdo", "the bat!", "gammadyne", "atomic mail sender", "sendblaster",
    "turbo-mailer", "turbomailer", "leaf phpmailer", "mass mailer", "massmail", "smtp2go mailer",
    "emkei", "anonymousemail", "send-safe", "darkmailer", "wp mail smtp",
)
MAX_HOPS = 60


def _parse_date(value: str) -> datetime | None:
    try:
        dt = parsedate_to_datetime(value.strip()[:200])
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def parse_received(value: str) -> dict:
    """Extract from/by/with/ip/date from a single Received header value."""
    value = value[:4000]
    body, _, date_part = value.rpartition(";")
    if not body:
        body, date_part = value, ""
    result: dict = {"from_host": None, "from_ip": None, "by_host": None, "protocol": None, "timestamp": None}
    from_match = _FROM_RE.search(body)
    if from_match:
        result["from_host"] = from_match.group("host").strip("[]")[:255]
        detail = from_match.group("detail") or ""
        ip_match = _BRACKET_IP_RE.search(detail) or _BRACKET_IP_RE.search(from_match.group(0))
        if not ip_match:
            ip_match = _IPV4_RE.search(detail)
        if ip_match and parse_ip(ip_match.group("ip")):
            result["from_ip"] = str(parse_ip(ip_match.group("ip")))
        elif parse_ip(result["from_host"]):
            result["from_ip"] = str(parse_ip(result["from_host"]))
    by_match = _BY_RE.search(body)
    if by_match:
        result["by_host"] = by_match.group("host")[:255]
    with_match = _WITH_RE.search(body)
    if with_match:
        result["protocol"] = with_match.group("proto").upper()
    if date_part:
        result["timestamp"] = _parse_date(date_part)
    return result


def build_header_report(parsed: ParsedEmail) -> HeaderReport:
    received = parsed.header_values("Received")[:MAX_HOPS]
    hops: list[Hop] = []
    # Received headers are prepended: the last one is the first hop. Present origin -> destination.
    for index, value in enumerate(reversed(received), 1):
        info = parse_received(value)
        hops.append(Hop(index=index, raw=value[:2000], **info))
    previous: datetime | None = None
    for hop in hops:
        if hop.timestamp and previous:
            hop.delay_seconds = round((hop.timestamp - previous).total_seconds(), 1)
        if hop.timestamp:
            previous = hop.timestamp
    stamps = [h.timestamp for h in hops if h.timestamp]
    total = round((stamps[-1] - stamps[0]).total_seconds(), 1) if len(stamps) >= 2 else None

    originating = next((h.from_ip for h in hops if h.from_ip and is_public_ip(h.from_ip)), None)
    x_orig = parsed.first_header("X-Originating-IP")
    x_orig_ip = None
    if x_orig:
        match = _BRACKET_IP_RE.search(x_orig) or _IPV4_RE.search(x_orig)
        ip = parse_ip(match.group("ip")) if match else parse_ip(x_orig.strip())
        x_orig_ip = str(ip) if ip else None

    raw_fields = [HeaderField(name=n, value=v[:4000]) for n, v in parsed.headers[:300]]
    return HeaderReport(
        hops=hops,
        originating_ip=x_orig_ip if x_orig_ip and is_public_ip(x_orig_ip) else originating,
        x_originating_ip=x_orig_ip,
        total_delay_seconds=total,
        raw=raw_fields,
    )


def _org(domain: str) -> str:
    return organizational_domain(domain) if domain else ""


def analyze_headers(parsed: ParsedEmail, report: HeaderReport, findings: FindingCollector) -> None:
    if not parsed.has_headers:
        return
    sender = parsed.from_address
    from_domain = sender.domain
    from_org = _org(from_domain)

    if not sender.address:
        findings.add("HDR_FROM_MISSING", "header", "medium", 15, "Missing or unparseable From address",
                     "The From header is missing or could not be parsed. Legitimate mail always has a valid sender.",
                     parsed.first_header("From") or "(no From header)")

    if parsed.from_count > 1:
        findings.add("HDR_MULTIPLE_FROM", "header", "high", 20, "Multiple From addresses",
                     "The message has more than one From address/header. This is used to make different mail "
                     "clients and filters see different senders.", parsed.header_values("From"))

    # ---------------------------------------------------------- display-name spoofing
    if sender.display_name:
        name = sender.display_name
        embedded = _EMAIL_IN_TEXT_RE.search(name)
        if embedded:
            shown_domain = embedded.group("domain").lower()
            if _org(shown_domain) != from_org:
                findings.add("HDR_DISPLAY_NAME_SPOOF", "header", "high", 25,
                             "Display name shows a different email address",
                             "The sender's display name contains an email address on a different domain than the "
                             "real sending address — a classic trick to make the email look like it comes from "
                             "someone else.", f'"{name}" <{sender.address}>')

        brands = brands_mentioned(name)
        for brand in brands[:1]:
            owner = brand_owns_domain(from_domain) if from_domain else None
            if owner is None or owner.name != brand.name or is_freemail(from_domain):
                findings.add("HDR_BRAND_IMPERSONATION", "header", "high", 25,
                             f"Sender name claims to be {brand.name}",
                             f"The display name mentions {brand.name}, but the email was sent from "
                             f"'{from_domain or 'an unknown domain'}', which is not a {brand.name} domain.",
                             f'"{name}" <{sender.address}>')

    # ---------------------------------------------------------- look-alike sender domain
    if from_domain:
        look = lookalike_brand(from_domain)
        if look:
            severity, score = ("medium", 15) if look.kind == "other_tld" else ("high", 35)
            shown = decode_idn(from_domain)
            displayed_as = f" (displayed as '{shown}')" if shown != from_domain else ""
            findings.add("HDR_LOOKALIKE_DOMAIN", "header", severity, score,
                         f"Sender domain imitates {look.brand.name}",
                         f"'{from_domain}'{displayed_as} closely resembles the legitimate domain '{look.legit_domain}' "
                         f"({look.kind.replace('_', ' ')}). Attackers register look-alike domains to pass "
                         "authentication checks while appearing trustworthy.", from_domain)
        else:
            token_brand = brand_token_in_domain(from_domain)
            if token_brand:
                findings.add("HDR_BRAND_IN_SENDER_DOMAIN", "header", "medium", 15,
                             f"Sender domain contains the {token_brand.name} name",
                             f"'{from_domain}' includes the {token_brand.name} brand but is not a {token_brand.name} "
                             "domain — a common way to make a phishing domain look official.", from_domain)
        if is_freemail(from_domain):
            findings.add("HDR_FREEMAIL_SENDER", "header", "info", 0, "Sent from a free email provider",
                         "The sender uses a free webmail address. Organisations rarely send official "
                         "notices from free webmail accounts.", sender.address)

    # ---------------------------------------------------------- Reply-To
    for reply in parsed.reply_to[:5]:
        if not reply.domain or not from_domain:
            continue
        if _org(reply.domain) != from_org:
            if is_freemail(reply.domain) and not is_freemail(from_domain):
                findings.add("HDR_REPLYTO_FREEMAIL", "header", "high", 20,
                             "Replies go to a free webmail account",
                             "Replies are redirected to a free webmail address that differs from the sender. "
                             "This is typical of business-email-compromise and advance-fee scams.",
                             f"From: {sender.address} → Reply-To: {reply.address}")
            else:
                findings.add("HDR_REPLYTO_MISMATCH", "header", "medium", 12,
                             "Reply-To domain differs from sender",
                             "Replies to this email go to a different domain than the one it came from.",
                             f"From: {sender.address} → Reply-To: {reply.address}")

    # ---------------------------------------------------------- Return-Path
    if parsed.return_path and from_domain:
        rp_domain = domain_of_address(parsed.return_path)
        if rp_domain and _org(rp_domain) != from_org:
            findings.add("HDR_RETURN_PATH_MISMATCH", "header", "low", 3,
                         "Envelope sender (Return-Path) differs from From",
                         "The bounce address belongs to another domain. Common with bulk-mail services, but "
                         "also used when spoofing the visible sender.",
                         f"Return-Path: {parsed.return_path} / From: {sender.address}")

    # ---------------------------------------------------------- Message-ID / Date / misc
    if not parsed.message_id:
        findings.add("HDR_MISSING_MESSAGE_ID", "header", "low", 5, "Missing Message-ID",
                     "Every message sent through a standards-compliant mail server carries a Message-ID.")
    else:
        mid_domain = parsed.message_id.strip("<> ").rpartition("@")[2].lower()
        if mid_domain and from_org and "." in mid_domain and _org(mid_domain) not in (from_org, _org(domain_of_address(parsed.return_path or ""))):
            findings.add("HDR_MESSAGE_ID_MISMATCH", "header", "info", 0, "Message-ID domain differs from sender",
                         "The Message-ID was generated by a different domain. Informational: mailing services "
                         "do this too.", parsed.message_id)

    date = _parse_date(parsed.date) if parsed.date else None
    if not parsed.date:
        findings.add("HDR_MISSING_DATE", "header", "low", 5, "Missing Date header",
                     "The required Date header is absent.")
    elif date:
        first_hop = next((h.timestamp for h in report.hops if h.timestamp), None)
        reference = report.hops[-1].timestamp if report.hops and report.hops[-1].timestamp else datetime.now(UTC)
        if date - reference > timedelta(hours=24):
            findings.add("HDR_DATE_FUTURE", "header", "low", 5, "Date header is in the future",
                         "The claimed sending date is later than the time the message was received.", parsed.date)
        elif first_hop and first_hop - date > timedelta(days=7):
            findings.add("HDR_DATE_STALE", "header", "low", 3, "Date header much older than delivery",
                         "The message claims to have been written long before it was delivered.", parsed.date)

    out_of_order = [h for h in report.hops if h.delay_seconds is not None and h.delay_seconds < -3600]
    if out_of_order:
        findings.add("HDR_RECEIVED_TIME_ANOMALY", "header", "low", 3, "Received timestamps out of order",
                     "Relay timestamps go backwards by more than an hour, which can indicate forged Received headers.",
                     [f"hop {h.index}: {h.delay_seconds:+.0f}s" for h in out_of_order[:5]])

    mailer = parsed.first_header("X-Mailer") or parsed.first_header("User-Agent") or ""
    if mailer and any(m in mailer.lower() for m in SUSPICIOUS_MAILERS):
        findings.add("HDR_SUSPICIOUS_MAILER", "header", "low", 8, "Bulk / scripted mailer software",
                     "The message was produced by mailer software that is frequently used by phishing kits "
                     "and spam tools.", mailer[:200])

    to_values = " ".join(parsed.header_values("To")).lower()
    if not parsed.to or "undisclosed" in to_values:
        findings.add("HDR_UNDISCLOSED_RECIPIENTS", "header", "low", 5, "No visible recipients",
                     "The To header is empty or 'undisclosed-recipients', so the message was likely sent to many "
                     "people via BCC.", to_values[:200] or "(no To header)")

    subject = parsed.subject.strip().lower()
    if re.match(r"^(re|fw|fwd|aw|tr)\s*:", subject) and not parsed.first_header("In-Reply-To") and not parsed.first_header("References"):
        findings.add("HDR_FAKE_REPLY", "header", "low", 8, "Fake reply / forward",
                     "The subject starts with RE:/FW: but there is no In-Reply-To or References header, so this "
                     "is not actually part of an existing conversation.", parsed.subject[:200])

    if not report.hops:
        findings.add("HDR_NO_RECEIVED", "header", "info", 0, "No Received headers",
                     "The message has no relay trace. Typical for drafts or hand-crafted samples — "
                     "authentication and routing analysis is limited.")


def summarize_addresses(addresses: list[Address]) -> list[Address]:
    return addresses[:50]
