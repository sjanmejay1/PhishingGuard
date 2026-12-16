"""Email authentication: SPF, DKIM and DMARC.

Two sources are combined:

1. ``reported`` — the topmost ``Authentication-Results`` / ``Received-SPF`` headers, written
   by the recipient's own mail provider at delivery time (most reliable).
2. ``live`` — an independent re-evaluation performed now with DNS (``pyspf``, ``dkimpy``
   and our DMARC implementation). DNS may have changed since delivery and mail clients
   sometimes modify messages, so live results are weighted lower when both exist.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import dkim
import dns.exception
import dns.resolver
import spf

from ..models import AuthenticationReport, DkimSignatureResult, DmarcResult, HeaderReport, ReportedAuth, SpfResult
from .domains import domain_of_address, is_public_ip, organizational_domain, parse_ip
from .findings import FindingCollector
from .parser import ParsedEmail

log = logging.getLogger(__name__)
_DKIM_LOG = logging.getLogger("phishanalyzer.dkim")
_DKIM_LOG.addHandler(logging.NullHandler())
_DKIM_LOG.propagate = False

MAX_DKIM_SIGNATURES = 5
_METHOD_RE = re.compile(r"(?:^|[;\s])(spf|dkim|dmarc|arc|compauth)\s*=\s*([A-Za-z]+)", re.IGNORECASE)
_PROP_RE = re.compile(r"\b(smtp\.mailfrom|header\.from|header\.d|header\.i)\s*=\s*([^\s;]+)", re.IGNORECASE)
_SENDER_IP_RE = re.compile(
    r"(?:sender IP is|designates|client-ip\s*=)\s*\[?(?P<ip>[0-9A-Fa-f:.]{3,45})\]?", re.IGNORECASE
)
_DMARC_POLICY_RE = re.compile(r"dmarc\s*=\s*\w+\s*\([^)]{0,200}?\bp=(\w{1,20})", re.IGNORECASE)
_NO_AUTHSERV_RE = re.compile(r"\s*(?:spf|dkim|dmarc|arc|compauth|iprev|auth|bimi)\s*=", re.IGNORECASE)
_DKIM_RESULT_ORDER = ("pass", "fail", "permerror", "temperror", "neutral", "policy", "none")


# ======================================================================= DNS plumbing
class DnsClient:
    """Small synchronous wrapper around dnspython with strict timeouts."""

    def __init__(self, nameservers: list[str] | None = None, timeout: float = 4.0) -> None:
        self.resolver = dns.resolver.Resolver(configure=not nameservers)
        if nameservers:
            self.resolver.nameservers = nameservers
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
        self.timeout = timeout

    def txt(self, name: str) -> list[str] | None:
        """TXT strings for ``name``; ``[]`` for NXDOMAIN/NODATA; ``None`` on error."""
        try:
            answer = self.resolver.resolve(name, "TXT", lifetime=self.timeout)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.exception.DNSException, OSError, ValueError):
            return None
        records = []
        for rdata in list(answer)[:20]:
            try:
                records.append(b"".join(rdata.strings).decode("utf-8", "replace")[:4000])
            except (AttributeError, UnicodeError):
                continue
        return records

    def exists(self, domain: str) -> bool | None:
        """True if the domain has MX or A/AAAA records, False on NXDOMAIN, None if unknown."""
        for rtype in ("MX", "A", "AAAA"):
            try:
                self.resolver.resolve(domain, rtype, lifetime=self.timeout)
                return True
            except dns.resolver.NXDOMAIN:
                return False
            except dns.resolver.NoAnswer:
                continue
            except (dns.exception.DNSException, OSError, ValueError):
                return None
        return None



def _dkim_key_lookup(dns_client: DnsClient) -> tuple[Callable[..., bytes | None], dict[str, str]]:
    """dnsfunc for dkimpy that also records *why* a key lookup returned nothing."""
    state: dict[str, str] = {}

    def dnsfunc(name: bytes | str, timeout: float = 5) -> bytes | None:
        qname = name.decode("ascii", "replace") if isinstance(name, bytes) else str(name)
        if len(qname) > 254 or "._domainkey." not in qname.lower():
            state["key"] = "invalid"
            return None
        records = dns_client.txt(qname)
        if records is None:
            state["key"] = "dns_error"
            return None
        dkim_records = [r for r in records if "p=" in r]
        if not dkim_records:
            state["key"] = "missing"
            return None
        state["key"] = "found"
        return dkim_records[0].encode("utf-8")

    return dnsfunc, state


# ================================================================== reported results
def parse_authentication_results(value: str) -> ReportedAuth:
    value = value[:8000]
    authserv, _, rest = value.partition(";")
    if _NO_AUTHSERV_RE.match(authserv):
        # Microsoft 365 omits the authserv-id and starts directly with "spf=..."
        authserv, rest = "", value
    reported = ReportedAuth(authserv_id=authserv.strip()[:200] or None, raw=value[:2000])
    dkim_results: list[str] = []
    for method, result in _METHOD_RE.findall(rest):
        method, result = method.lower(), result.lower()
        if method == "dkim":
            dkim_results.append(result)
        elif getattr(reported, method) is None:
            setattr(reported, method, result)
    if dkim_results:
        reported.dkim = next((r for r in _DKIM_RESULT_ORDER if r in dkim_results), dkim_results[0])
    policy = _DMARC_POLICY_RE.search(rest)
    if policy:
        reported.dmarc_policy = policy.group(1).lower()
    for prop, val in _PROP_RE.findall(rest):
        prop = prop.lower()
        if prop == "smtp.mailfrom" and not reported.smtp_mailfrom:
            reported.smtp_mailfrom = val.strip('"<>')[:320]
        elif prop == "header.from" and not reported.header_from:
            reported.header_from = val.strip('"<>')[:253]
    return reported


def reported_auth(parsed: ParsedEmail) -> ReportedAuth | None:
    """Topmost Authentication-Results (added last, i.e. by the recipient's provider)."""
    values = parsed.header_values("Authentication-Results")
    reported = parse_authentication_results(values[0]) if values else None
    received_spf = parsed.first_header("Received-SPF")
    if received_spf:
        word = received_spf.strip().split(None, 1)[0].lower().strip(";") if received_spf.strip() else ""
        if reported is None:
            reported = ReportedAuth(raw=received_spf[:2000])
        if reported.spf is None and word:
            reported.spf = word
    if reported is None:
        arc = parsed.first_header("ARC-Authentication-Results")
        if arc:
            reported = parse_authentication_results(arc.split(";", 1)[-1] if arc.lower().startswith("i=") else arc)
            reported.authserv_id = (reported.authserv_id or "") + " (from ARC)"
    return reported


def connecting_ip(parsed: ParsedEmail, headers: HeaderReport) -> tuple[str | None, str | None, str | None]:
    """(ip, helo, source) of the server that handed the message to the recipient's provider."""
    for name in ("Received-SPF", "Authentication-Results"):
        value = parsed.first_header(name)
        if value:
            match = _SENDER_IP_RE.search(value)
            if match and is_public_ip(match.group("ip")):
                helo = re.search(r"helo\s*=\s*([^\s;]+)", value, re.IGNORECASE)
                return str(parse_ip(match.group("ip"))), helo.group(1) if helo else None, name
    # Fall back to the Received chain: newest public "from" IP.
    for hop in reversed(headers.hops):
        if hop.from_ip and is_public_ip(hop.from_ip):
            return hop.from_ip, hop.from_host, "Received"
    return None, None, None


# ======================================================================= live checks
def check_spf(ip: str | None, mail_from: str | None, helo: str | None, timeout: float) -> SpfResult:
    if not ip:
        return SpfResult(result="not_checked", explanation="No connecting IP address could be determined.")
    sender = mail_from or (f"postmaster@{helo}" if helo else "")
    domain = domain_of_address(sender) if sender else None
    if not domain:
        return SpfResult(result="not_checked", ip=ip, helo=helo, explanation="No envelope sender domain.")
    try:
        result, explanation = spf.check2(i=ip, s=sender, h=helo or domain, querytime=timeout)
    except Exception as exc:  # noqa: BLE001 - pyspf raises a variety of errors on bad input
        log.debug("SPF evaluation error: %s", exc)
        return SpfResult(result="temperror", domain=domain, ip=ip, helo=helo, explanation="SPF evaluation failed.")
    return SpfResult(result=str(result).lower(), domain=domain, ip=ip, helo=helo, explanation=str(explanation)[:300])


def _signature_tags(value: str) -> dict[str, str]:
    tags = {}
    for part in value.split(";"):
        key, sep, val = part.partition("=")
        if sep:
            tags[key.strip().lower()] = re.sub(r"\s+", "", val)[:300]
    return tags


def check_dkim(parsed: ParsedEmail, dns_client: DnsClient) -> list[DkimSignatureResult]:
    signatures = parsed.header_values("DKIM-Signature")
    results: list[DkimSignatureResult] = []
    if not signatures:
        return results
    raw = parsed.raw
    if b"\r\n" not in raw:
        raw = raw.replace(b"\n", b"\r\n")
    for idx, value in enumerate(signatures[:MAX_DKIM_SIGNATURES]):
        tags = _signature_tags(value)
        res = DkimSignatureResult(domain=tags.get("d", "").lower() or None, selector=tags.get("s") or None,
                                  algorithm=tags.get("a") or None)
        dnsfunc, lookup = _dkim_key_lookup(dns_client)
        try:
            verifier = dkim.DKIM(raw, logger=_DKIM_LOG, timeout=int(dns_client.timeout) or 1)
            ok = verifier.verify(idx=idx, dnsfunc=dnsfunc)
            if ok:
                res.result = "pass"
            elif lookup.get("key") == "dns_error":
                res.result, res.reason = "temperror", "The DKIM public key could not be fetched (DNS error)."
            elif lookup.get("key") in ("missing", "invalid"):
                res.result, res.reason = "permerror", "No DKIM public key is published for this selector."
            else:
                res.result = "fail"
                res.reason = "Signature did not verify (message altered, or key changed since delivery)."
        except dkim.KeyFormatError as exc:
            res.result, res.reason = "permerror", f"Public key problem: {str(exc)[:200]}"
        except dkim.ValidationError as exc:
            if "body hash mismatch" in str(exc).lower():
                # The signature is well-formed but the body changed after signing: a verification failure.
                res.result, res.reason = "fail", "Body was modified after signing (body hash mismatch)."
            else:
                res.result, res.reason = "permerror", f"Invalid signature: {str(exc)[:200]}"
        except dkim.DKIMException as exc:
            res.result, res.reason = "temperror", f"DKIM error: {str(exc)[:200]}"
        except Exception as exc:  # noqa: BLE001
            log.debug("DKIM verification error: %s", exc)
            res.result, res.reason = "temperror", "DKIM verification could not be completed."
        results.append(res)
    return results


def _parse_dmarc(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, val = part.partition("=")
        if sep:
            tags[key.strip().lower()] = val.strip()[:200]
    return tags


def lookup_dmarc(from_domain: str, dns_client: DnsClient) -> DmarcResult:
    result = DmarcResult(from_domain=from_domain, result="none")
    candidates = [from_domain]
    org = organizational_domain(from_domain)
    if org and org != from_domain:
        candidates.append(org)
    for idx, domain in enumerate(candidates):
        records = dns_client.txt(f"_dmarc.{domain}")
        if records is None:
            result.result = "temperror"
            return result
        dmarc_records = [r for r in records if r.strip().lower().startswith("v=dmarc1")]
        if len(dmarc_records) > 1:
            result.result = "permerror"
            result.record = " | ".join(dmarc_records)[:1000]
            return result
        if dmarc_records:
            tags = _parse_dmarc(dmarc_records[0])
            result.record = dmarc_records[0][:1000]
            result.record_domain = domain
            policy = tags.get("p", "").lower()
            sub_policy = tags.get("sp", "").lower() or None
            result.policy = policy or "none"
            result.subdomain_policy = sub_policy
            if idx > 0 and sub_policy:  # policy inherited from the organizational domain
                result.policy = sub_policy
            try:
                result.pct = max(0, min(100, int(tags.get("pct", "100"))))
            except ValueError:
                result.pct = 100
            result.adkim = "s" if tags.get("adkim", "r").lower() == "s" else "r"
            result.aspf = "s" if tags.get("aspf", "r").lower() == "s" else "r"
            result.result = "pending"
            return result
    return result


def _aligned(domain: str | None, from_domain: str, mode: str) -> bool:
    if not domain or not from_domain:
        return False
    domain, from_domain = domain.lower().strip("."), from_domain.lower().strip(".")
    if mode == "s":
        return domain == from_domain
    return organizational_domain(domain) == organizational_domain(from_domain)


def evaluate_dmarc(dmarc: DmarcResult, spf_result: SpfResult, dkim_results: list[DkimSignatureResult]) -> DmarcResult:
    from_domain = dmarc.from_domain or ""
    for sig in dkim_results:
        sig.aligned = _aligned(sig.domain, from_domain, dmarc.adkim)
    dmarc.dkim_aligned = any(s.result == "pass" and s.aligned for s in dkim_results)
    dmarc.spf_aligned = spf_result.result == "pass" and _aligned(spf_result.domain, from_domain, dmarc.aspf)
    if dmarc.result == "pending":
        if dmarc.dkim_aligned or dmarc.spf_aligned:
            dmarc.result = "pass"
        elif spf_result.result == "not_checked":
            # Without the connecting IP, SPF (and therefore DMARC) cannot be judged: indeterminate, not "fail".
            dmarc.result = "not_checked"
        elif spf_result.result == "temperror" or any(s.result == "temperror" for s in dkim_results):
            dmarc.result = "temperror"
        else:
            dmarc.result = "fail"
    return dmarc


# ======================================================================= orchestration
def run_authentication(
    parsed: ParsedEmail,
    headers: HeaderReport,
    dns_client: DnsClient | None,
) -> AuthenticationReport:
    report = AuthenticationReport(reported=reported_auth(parsed))
    ip, helo, source = connecting_ip(parsed, headers)
    report.connecting_ip, report.ip_source = ip, source
    from_domain = parsed.from_address.domain

    if dns_client is not None and parsed.has_headers:
        report.checked_live = True
        mail_from = parsed.return_path or (report.reported.smtp_mailfrom if report.reported else None)
        if mail_from and "@" not in mail_from:
            mail_from = f"postmaster@{mail_from}"
        # The four lookups are independent: run them in parallel so slow DNS costs one timeout, not the sum.
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="auth-dns") as pool:
            spf_future = pool.submit(check_spf, ip, mail_from, helo, dns_client.timeout)
            dkim_future = pool.submit(check_dkim, parsed, dns_client)
            dmarc_future = pool.submit(lookup_dmarc, from_domain, dns_client) if from_domain else None
            exists_future = pool.submit(dns_client.exists, from_domain) if from_domain else None
            report.spf = spf_future.result()
            report.dkim = dkim_future.result()
            if dmarc_future is not None and exists_future is not None:
                report.dmarc = evaluate_dmarc(dmarc_future.result(), report.spf, report.dkim)
                report.from_domain_resolves = exists_future.result()
            else:
                report.dmarc = DmarcResult(result="none", from_domain=None)
    else:
        for sig_value in parsed.header_values("DKIM-Signature")[:MAX_DKIM_SIGNATURES]:
            tags = _signature_tags(sig_value)
            d = tags.get("d", "").lower() or None
            report.dkim.append(DkimSignatureResult(domain=d, selector=tags.get("s"), algorithm=tags.get("a"),
                                                   result="not_checked", aligned=_aligned(d, from_domain, "r")))
        report.dmarc = DmarcResult(from_domain=from_domain or None)

    _effective(report)
    return report


def _effective(report: AuthenticationReport) -> None:
    rep = report.reported
    live_dkim = "none"
    if report.dkim:
        results = [s.result for s in report.dkim]
        live_dkim = next((r for r in _DKIM_RESULT_ORDER if r in results), results[0])
    if rep and rep.spf:
        report.effective_spf = rep.spf
    elif report.checked_live:
        report.effective_spf = report.spf.result
    if rep and rep.dkim:
        report.effective_dkim = rep.dkim
    elif report.checked_live:
        report.effective_dkim = live_dkim
    if rep and rep.dmarc:
        report.effective_dmarc = rep.dmarc
    elif report.checked_live:
        report.effective_dmarc = report.dmarc.result


def analyze_authentication(report: AuthenticationReport, parsed: ParsedEmail, findings: FindingCollector) -> None:
    if not parsed.has_headers:
        return
    rep = report.reported
    source = f"reported by {rep.authserv_id}" if rep and rep.authserv_id else (
        "reported by receiving server" if rep else "re-verified live")
    from_domain = parsed.from_address.domain

    dmarc = report.effective_dmarc
    if dmarc == "fail":
        policy = report.dmarc.policy or (rep.dmarc_policy if rep else None)
        policy_text = f" The domain's published policy is '{policy}'." if policy else ""
        findings.add("AUTH_DMARC_FAIL", "authentication", "high", 25, "DMARC authentication failed",
                     f"The message failed DMARC for '{from_domain}' ({source}). Neither SPF nor DKIM proved that "
                     f"the visible sender domain authorised this message — a strong spoofing indicator.{policy_text}",
                     f"dmarc={dmarc}")
    elif dmarc == "pass":
        findings.add("AUTH_DMARC_PASS", "authentication", "info", -10, "DMARC passed",
                     f"The sending domain '{from_domain}' authenticated this message ({source}). Note: this proves "
                     "the domain is genuine — not that the domain itself is trustworthy.", f"dmarc={dmarc}")

    spf_res = report.effective_spf
    if spf_res in ("fail", "hardfail"):
        findings.add("AUTH_SPF_FAIL", "authentication", "medium", 15, "SPF failed",
                     f"The sending server is not authorised to send mail for the envelope domain ({source}).",
                     f"spf={spf_res}; ip={report.connecting_ip or 'unknown'}")
    elif spf_res == "softfail":
        findings.add("AUTH_SPF_SOFTFAIL", "authentication", "low", 8, "SPF soft-fail",
                     f"The envelope domain says this server is probably not authorised ({source}).",
                     f"spf={spf_res}; ip={report.connecting_ip or 'unknown'}")
    elif spf_res in ("none", "permerror"):
        findings.add("AUTH_SPF_NONE", "authentication", "low", 5, f"SPF {spf_res}",
                     "The envelope domain has no usable SPF record, so the sending server cannot be verified.",
                     f"spf={spf_res}")

    dkim_res = report.effective_dkim
    if dkim_res in ("fail", "permerror"):
        findings.add("AUTH_DKIM_FAIL", "authentication", "medium", 12, "DKIM signature invalid",
                     f"The DKIM signature did not verify ({source}); the message may have been altered or forged.",
                     [f"{s.domain} (s={s.selector}): {s.result} {s.reason}".strip() for s in report.dkim] or f"dkim={dkim_res}")
    elif dkim_res == "none":
        findings.add("AUTH_DKIM_NONE", "authentication", "low", 5, "No DKIM signature",
                     "The message is not cryptographically signed by any domain.")

    if rep and rep.compauth == "fail":
        findings.add("AUTH_COMPAUTH_FAIL", "authentication", "medium", 15, "Microsoft composite authentication failed",
                     "Microsoft 365 judged the sender as not authenticated (compauth=fail).", rep.raw or "")

    if report.checked_live and report.dmarc.result == "none" and from_domain:
        findings.add("AUTH_NO_DMARC", "authentication", "low", 5, "Sender domain has no DMARC policy",
                     f"'{from_domain}' publishes no DMARC record, which makes it easy to spoof.", from_domain)

    if report.from_domain_resolves is False:
        findings.add("AUTH_FROM_DOMAIN_NXDOMAIN", "authentication", "high", 25, "Sender domain does not exist",
                     f"'{from_domain}' does not resolve in DNS (NXDOMAIN). Legitimate senders use real domains.",
                     from_domain)

    if rep and report.checked_live and rep.dmarc == "pass" and report.dmarc.result == "fail":
        findings.add("AUTH_REVERIFY_DIFFERS", "authentication", "info", 0, "Re-verification differs from delivery result",
                     "DMARC passed at delivery but fails now. This usually means the message was modified after "
                     "delivery or DNS changed; the delivery-time result is used for the verdict.")

    if not rep and not report.checked_live:
        findings.add("AUTH_NOT_EVALUATED", "authentication", "info", 0, "Authentication not evaluated",
                     "No Authentication-Results header was present and live DNS checks are disabled.")
