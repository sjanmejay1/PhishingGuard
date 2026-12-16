from __future__ import annotations

import dkim
import pytest

from phishanalyzer.analysis import auth as auth_mod
from phishanalyzer.analysis.auth import (
    analyze_authentication,
    check_dkim,
    connecting_ip,
    evaluate_dmarc,
    lookup_dmarc,
    parse_authentication_results,
    run_authentication,
)
from phishanalyzer.analysis.findings import FindingCollector
from phishanalyzer.analysis.headers import analyze_headers, build_header_report, parse_received
from phishanalyzer.analysis.parser import parse_email
from phishanalyzer.models import DkimSignatureResult, SpfResult

from .conftest import rule_ids
from .helpers import make_rsa_keypair

MAX = 10 * 1024 * 1024


class FakeDns:
    """Stands in for DnsClient: answers from a dict, never touches the network."""

    def __init__(self, records: dict[str, list[str]] | None = None, exists: bool | None = True) -> None:
        self.records = records or {}
        self._exists = exists
        self.timeout = 2.0

    def txt(self, name: str):
        return self.records.get(name.rstrip(".").lower(), [])

    def exists(self, domain: str):
        return self._exists



def headers_findings(raw: bytes):
    parsed = parse_email(raw, MAX)
    report = build_header_report(parsed)
    findings = FindingCollector()
    analyze_headers(parsed, report, findings)
    return parsed, report, rule_ids(findings)


# ------------------------------------------------------------------ Received chain
def test_parse_received_variants():
    gmail = ("from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com "
             "with SMTPS id abc for <x@example.org>; Mon, 30 Nov 2026 08:15:01 -0800 (PST)")
    info = parse_received(gmail)
    assert info["from_ip"] == "209.85.220.41"
    assert info["by_host"] == "mx.google.com"
    assert info["protocol"] == "SMTPS"
    assert info["timestamp"].year == 2026
    ipv6 = "from host.example (host.example [IPv6:2001:4860:4864:20::2c]) by mx.example.org; Tue, 1 Dec 2026 10:00:00 +0000"
    assert parse_received(ipv6)["from_ip"] == "2001:4860:4864:20::2c"


def test_hops_ordered_origin_first_and_connecting_ip_from_received_spf():
    raw = (b"Received: from relay.example.org by mx.example.org; Tue, 1 Dec 2026 10:00:05 +0000\r\n"
           b"Received: from sender.example.net (sender.example.net [8.8.4.4]) by relay.example.org; Tue, 1 Dec 2026 10:00:02 +0000\r\n"
           b"Received-SPF: pass (mx.example.org: domain of a@example.net designates 8.8.4.4 as permitted sender) client-ip=8.8.4.4; helo=sender.example.net;\r\n"
           b"From: a@example.net\r\nTo: b@example.org\r\nSubject: s\r\nDate: Tue, 1 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@example.net>\r\n\r\nhi")
    parsed, report, _ = headers_findings(raw)
    assert [h.from_host for h in report.hops] == ["sender.example.net", "relay.example.org"]
    assert report.hops[1].delay_seconds == 3.0
    ip, helo, source = connecting_ip(parsed, report)
    assert (ip, helo, source) == ("8.8.4.4", "sender.example.net", "Received-SPF")


# ------------------------------------------------------------------ sender checks
def test_display_name_spoof_and_freemail_reply_to():
    raw = (b'From: "ceo@company.example" <random123@sender.example>\r\nReply-To: boss.private@gmail.com\r\n'
           b"To: a@company.example\r\nSubject: hi\r\nDate: Tue, 1 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@sender.example>\r\n\r\nb")
    _, _, rules = headers_findings(raw)
    assert {"HDR_DISPLAY_NAME_SPOOF", "HDR_REPLYTO_FREEMAIL"} <= rules


def test_brand_impersonation_lookalike_and_fake_reply():
    raw = (b'From: "Microsoft 365 Security" <alerts@rnicrosoft-support.com>\r\nTo: undisclosed-recipients:;\r\n'
           b"Subject: RE: Password expiry\r\nDate: Tue, 1 Dec 2026 10:00:00 +0000\r\n\r\nb")
    _, _, rules = headers_findings(raw)
    assert {"HDR_BRAND_IMPERSONATION", "HDR_LOOKALIKE_DOMAIN", "HDR_FAKE_REPLY",
            "HDR_UNDISCLOSED_RECIPIENTS", "HDR_MISSING_MESSAGE_ID"} <= rules


def test_brand_name_from_brand_domain_is_not_flagged():
    raw = (b'From: "PayPal" <service@paypal.com>\r\nTo: a@example.org\r\nSubject: Receipt\r\n'
           b"Date: Tue, 1 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@paypal.com>\r\n\r\nb")
    _, _, rules = headers_findings(raw)
    assert "HDR_BRAND_IMPERSONATION" not in rules
    assert "HDR_LOOKALIKE_DOMAIN" not in rules


def test_brand_name_from_freemail_is_flagged():
    raw = (b'From: "Apple Support" <apple.support.team@gmail.com>\r\nTo: a@example.org\r\nSubject: s\r\n'
           b"Date: Tue, 1 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@mail.gmail.com>\r\n\r\nb")
    _, _, rules = headers_findings(raw)
    assert "HDR_BRAND_IMPERSONATION" in rules


# ------------------------------------------------------------------ Authentication-Results
def test_parse_authentication_results_gmail_and_microsoft():
    gmail = ("mx.google.com; dkim=pass header.i=@example.com header.s=s1 header.b=abc; "
             "spf=pass (google.com: domain of a@example.com designates 209.85.220.41 as permitted sender) "
             "smtp.mailfrom=a@example.com; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com")
    rep = parse_authentication_results(gmail)
    assert (rep.authserv_id, rep.spf, rep.dkim, rep.dmarc) == ("mx.google.com", "pass", "pass", "pass")
    assert rep.smtp_mailfrom == "a@example.com" and rep.header_from == "example.com"

    microsoft = ("spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=evil.example; dkim=none (message not signed) "
                 "header.d=none;dmarc=fail action=quarantine header.from=bank.example;compauth=fail reason=000")
    rep = parse_authentication_results(microsoft)
    assert (rep.spf, rep.dkim, rep.dmarc, rep.compauth) == ("fail", "none", "fail", "fail")


def test_multiple_dkim_results_prefer_pass():
    rep = parse_authentication_results("mx; dkim=fail header.d=a.example; dkim=pass header.d=b.example")
    assert rep.dkim == "pass"


# ------------------------------------------------------------------ DMARC
def test_dmarc_lookup_org_domain_and_alignment():
    dns = FakeDns({"_dmarc.example.com": ["v=DMARC1; p=reject; sp=quarantine; adkim=s; aspf=r"]})
    dmarc = lookup_dmarc("mail.example.com", dns)  # falls back to the organizational domain
    assert dmarc.record_domain == "example.com"
    assert dmarc.policy == "quarantine"  # subdomain policy applies
    assert dmarc.adkim == "s"

    spf = SpfResult(result="pass", domain="bounce.example.com")
    dkim_results = [DkimSignatureResult(domain="example.com", result="pass")]
    result = evaluate_dmarc(dmarc, spf, dkim_results)
    assert result.spf_aligned is True        # relaxed SPF alignment
    assert result.dkim_aligned is False      # strict DKIM: example.com != mail.example.com
    assert result.result == "pass"


def test_dmarc_fail_and_none():
    dns = FakeDns({"_dmarc.bank.example": ["v=DMARC1; p=reject"]})
    dmarc = evaluate_dmarc(lookup_dmarc("bank.example", dns), SpfResult(result="pass", domain="evil.example"),
                           [DkimSignatureResult(domain="evil.example", result="pass")])
    assert dmarc.result == "fail"
    assert lookup_dmarc("nodmarc.example", FakeDns()).result == "none"
    dup = FakeDns({"_dmarc.dup.example": ["v=DMARC1; p=none", "v=DMARC1; p=reject"]})
    assert lookup_dmarc("dup.example", dup).result == "permerror"


# ------------------------------------------------------------------ DKIM (real crypto, test key)
@pytest.fixture(scope="module")
def keypair():
    return make_rsa_keypair()


def _signed_message(private_pem: bytes, body: bytes = b"Hello Bob,\r\nPayment details attached.\r\n") -> bytes:
    message = (b"From: Alice <alice@example.com>\r\nTo: bob@example.org\r\nSubject: Signed\r\n"
               b"Date: Tue, 1 Dec 2026 10:00:00 +0000\r\nMessage-ID: <sig@example.com>\r\n\r\n" + body)
    signature = dkim.sign(message, b"test", b"example.com", private_pem,
                          include_headers=[b"from", b"to", b"subject", b"date"])
    return signature + message


def test_dkim_pass_and_tamper_detection(keypair):
    private_pem, public_b64 = keypair
    dns = FakeDns({"test._domainkey.example.com": [f"v=DKIM1; k=rsa; p={public_b64}"]})
    signed = _signed_message(private_pem)
    results = check_dkim(parse_email(signed, MAX), dns)
    assert [(r.domain, r.selector, r.result) for r in results] == [("example.com", "test", "pass")]

    tampered = signed.replace(b"Payment details attached.", b"Send gift cards now.")
    assert check_dkim(parse_email(tampered, MAX), dns)[0].result == "fail"

    missing_key = check_dkim(parse_email(signed, MAX), FakeDns())
    assert missing_key[0].result == "permerror"


def test_full_live_authentication_flow(keypair, monkeypatch):
    private_pem, public_b64 = keypair
    signed = _signed_message(private_pem)
    raw = (b"Return-Path: <alice@example.com>\r\n"
           b"Received: from out.example.com (out.example.com [8.8.4.4]) by mx.example.org; Tue, 1 Dec 2026 10:00:02 +0000\r\n"
           + signed)
    dns = FakeDns({"test._domainkey.example.com": [f"v=DKIM1; k=rsa; p={public_b64}"],
                   "_dmarc.example.com": ["v=DMARC1; p=reject"]})
    monkeypatch.setattr(auth_mod.spf, "check2", lambda **kw: ("pass", "sender SPF authorized"))
    parsed = parse_email(raw, MAX)
    report = run_authentication(parsed, build_header_report(parsed), dns)
    assert report.connecting_ip == "8.8.4.4" and report.ip_source == "Received"
    assert (report.spf.result, report.dkim[0].result, report.dmarc.result) == ("pass", "pass", "pass")
    assert report.dmarc.spf_aligned and report.dmarc.dkim_aligned
    findings = FindingCollector()
    analyze_authentication(report, parsed, findings)
    assert "AUTH_DMARC_PASS" in rule_ids(findings)


def test_reported_results_take_precedence(monkeypatch):
    raw = (b"Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=evil.example; dkim=none; "
           b"dmarc=fail header.from=bank.example\r\n"
           b"From: Bank <alerts@bank.example>\r\nTo: a@example.org\r\nSubject: s\r\n\r\nbody")
    parsed = parse_email(raw, MAX)
    report = run_authentication(parsed, build_header_report(parsed), None)
    assert (report.effective_spf, report.effective_dkim, report.effective_dmarc) == ("fail", "none", "fail")
    findings = FindingCollector()
    analyze_authentication(report, parsed, findings)
    assert {"AUTH_DMARC_FAIL", "AUTH_SPF_FAIL", "AUTH_DKIM_NONE"} <= rule_ids(findings)


def test_nonexistent_sender_domain(monkeypatch):
    raw = b"From: a@does-not-exist.example\r\nTo: b@example.org\r\nSubject: s\r\n\r\nbody"
    parsed = parse_email(raw, MAX)
    report = run_authentication(parsed, build_header_report(parsed), FakeDns(exists=False))
    findings = FindingCollector()
    analyze_authentication(report, parsed, findings)
    assert {"AUTH_FROM_DOMAIN_NXDOMAIN", "AUTH_NO_DMARC"} <= rule_ids(findings)


def test_dmarc_policy_read_from_receiving_server_comment():
    rep = parse_authentication_results("mx; dmarc=fail (p=REJECT sp=QUARANTINE dis=REJECT) header.from=bank.example")
    assert rep.dmarc_policy == "reject"
    assert parse_authentication_results("mx; dmarc=pass header.from=a.example").dmarc_policy is None


def test_dmarc_is_indeterminate_without_connecting_ip():
    dns = FakeDns({"_dmarc.gmail.com": ["v=DMARC1; p=none"]})
    dmarc = evaluate_dmarc(lookup_dmarc("gmail.com", dns), SpfResult(result="not_checked"), [])
    assert dmarc.result == "not_checked"
    temp = evaluate_dmarc(lookup_dmarc("gmail.com", dns), SpfResult(result="temperror", domain="gmail.com"), [])
    assert temp.result == "temperror"
