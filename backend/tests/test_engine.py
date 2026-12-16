"""End-to-end analysis of complete emails (offline)."""

from __future__ import annotations

import time

from .conftest import SAMPLES, analyze, rule_ids
from .helpers import (
    bec_email,
    forwarded_report_email,
    homograph_email,
    html_smuggling_email,
    malware_attachment_email,
)

LEVELS = ["safe", "suspicious", "likely_phishing", "malicious"]


def at_least(level: str, minimum: str) -> bool:
    return LEVELS.index(level) >= LEVELS.index(minimum)


def test_credential_phish_sample(analyzer):
    report = analyze(analyzer, (SAMPLES / "phish_credential_lookalike.eml").read_bytes())
    assert report.verdict.level == "malicious"
    assert {"AUTH_DMARC_FAIL", "HDR_LOOKALIKE_DOMAIN", "URL_TEXT_MISMATCH", "HDR_REPLYTO_FREEMAIL",
            "CNT_CREDENTIAL_REQUEST"} <= rule_ids(report)
    assert report.message.subject == "Urgent: Your account has been limited"
    assert report.verdict.top_reasons


def test_legit_newsletter_sample(analyzer):
    report = analyze(analyzer, (SAMPLES / "legit_newsletter.eml").read_bytes())
    assert report.verdict.level == "safe"
    assert report.verdict.score < 20


def test_malware_attachments(analyzer):
    report = analyze(analyzer, malware_attachment_email())
    assert report.verdict.level == "malicious"
    assert {"ATT_DOUBLE_EXTENSION", "ATT_ENCRYPTED_ARCHIVE", "ATT_MACRO_PRESENT", "ATT_PDF_JAVASCRIPT",
            "ATT_TYPE_MISMATCH", "CNT_ENABLE_CONTENT", "CNT_ARCHIVE_PASSWORD"} <= rule_ids(report)
    pdf_link = [u for u in report.urls if "login-verify.example.top" in u.url]
    assert pdf_link and pdf_link[0].sources == ["attachment:Statement.pdf"]


def test_html_smuggling(analyzer):
    report = analyze(analyzer, html_smuggling_email())
    assert at_least(report.verdict.level, "likely_phishing")
    assert {"ATT_HTML_CREDENTIAL_FORM", "ATT_HTML_SMUGGLING", "HDR_BRAND_IMPERSONATION"} <= rule_ids(report)


def test_bec(analyzer):
    report = analyze(analyzer, bec_email())
    assert report.verdict.level == "likely_phishing"
    assert {"CNT_BEC_SECRECY", "CNT_FINANCIAL", "HDR_FREEMAIL_SENDER", "HDR_EXEC_TITLE_FREEMAIL",
            "CNT_BEC_FREEMAIL"} <= rule_ids(report)


def test_homograph_and_safelinks(analyzer):
    report = analyze(analyzer, homograph_email())
    assert report.verdict.level == "malicious"
    assert {"HDR_LOOKALIKE_DOMAIN", "URL_HOMOGRAPH", "URL_IP_HOST", "URL_TEXT_MISMATCH"} <= rule_ids(report)
    unwrapped = [u for u in report.urls if u.unwrapped_from]
    assert unwrapped and unwrapped[0].url == "http://198.51.100.23/login"


def test_forwarded_phish_is_analyzed_and_escalates(analyzer):
    inner = (SAMPLES / "phish_credential_lookalike.eml").read_bytes()
    report = analyze(analyzer, forwarded_report_email(inner))
    assert len(report.embedded_reports) == 1
    assert report.embedded_reports[0].verdict.level == "malicious"
    assert "EMBEDDED_MESSAGE_RISK" in rule_ids(report)
    assert report.verdict.level == "malicious"


def test_report_never_contains_raw_html(analyzer):
    report = analyze(analyzer, (SAMPLES / "phish_credential_lookalike.eml").read_bytes())
    assert "<p>" not in report.body.text_preview and "<html" not in report.body.text_preview
    assert "Dear Customer" in report.body.text_preview


def test_hostile_inputs_finish_quickly(analyzer):
    nasty = [
        b"From: a@b.example\r\nSubject: " + b"=?utf-8?q?" + b"A" * 200_000 + b"?=\r\n\r\nx",
        b"From: " + b"<" * 100_000 + b"\r\n\r\nx",
        b"Subject: x\r\n" + b"X-Pad: " + b"(" * 100_000 + b"\r\n\r\n" + b"http://" * 100_000,
        b"Content-Type: text/html\r\n\r\n" + b"<div style='" + b"height:0;" * 50_000 + b"'>x</div>",
    ]
    for raw in nasty:
        start = time.perf_counter()
        analyze(analyzer, raw)
        assert time.perf_counter() - start < 10, raw[:40]
