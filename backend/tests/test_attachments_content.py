from __future__ import annotations

import time

from phishanalyzer.analysis.attachments import analyze_attachment, extensions, sniff_type
from phishanalyzer.analysis.content import analyze_content
from phishanalyzer.analysis.findings import FindingCollector
from phishanalyzer.analysis.html_utils import analyze_html
from phishanalyzer.analysis.parser import ParsedAttachment

from .conftest import rule_ids
from .helpers import docm_bytes, docx_remote_template_bytes, fake_exe, html_smuggling_page, pdf_bytes, zip_bytes


def check(filename: str, data: bytes, content_type: str = "application/octet-stream"):
    findings = FindingCollector()
    result = analyze_attachment(ParsedAttachment(filename=filename, content_type=content_type, payload=data), findings)
    return result, rule_ids(findings)


# ------------------------------------------------------------------ type detection
def test_sniff_types():
    assert sniff_type(fake_exe()) == "pe-executable"
    assert sniff_type(pdf_bytes()) == "pdf"
    assert sniff_type(docm_bytes()) == "ooxml-word"
    assert sniff_type(zip_bytes({"a.txt": b"x"})) == "zip"
    assert sniff_type(b"<!DOCTYPE html><html>") == "html"
    assert sniff_type(b"\x89PNG\r\n\x1a\n....") == "png"
    iso = bytearray(0x9000)
    iso[0x8001:0x8006] = b"CD001"
    assert sniff_type(bytes(iso)) == "iso-image"


def test_extensions_ignore_bidi_controls():
    assert extensions("invoice\u202egpj.exe") == ["exe"] or extensions("invoice\u202egpj.exe")[-1] == "exe"


# ------------------------------------------------------------------ attachment rules
def test_double_extension_executable():
    result, rules = check("Invoice.pdf.exe", fake_exe())
    assert {"ATT_DOUBLE_EXTENSION", "ATT_DANGEROUS_TYPE"} <= rules
    assert result.info.detected_type == "pe-executable"
    assert len(result.info.sha256) == 64


def test_rtlo_filename():
    _, rules = check("report\u202efdp.scr", fake_exe())
    assert "ATT_RTLO_FILENAME" in rules


def test_executable_disguised_as_pdf():
    _, rules = check("Receipt.pdf", fake_exe(), "application/pdf")
    assert "ATT_TYPE_MISMATCH" in rules


def test_encrypted_archive_with_script():
    result, rules = check("docs.zip", zip_bytes({"invoice.js": b"WScript.Echo(1)"}, encrypted=True), "application/zip")
    assert {"ATT_ENCRYPTED_ARCHIVE", "ATT_ARCHIVE_DANGEROUS_CONTENT"} <= rules
    assert result.info.archive_entries[0].encrypted is True


def test_zip_bomb_metadata_detected_without_extracting():
    bomb = zip_bytes({"zeros.bin": b"\0" * 60_000_000})
    start = time.perf_counter()
    _, rules = check("data.zip", bomb, "application/zip")
    assert "ATT_ARCHIVE_BOMB" in rules
    assert time.perf_counter() - start < 3


def test_macro_document_and_remote_template():
    _, rules = check("Payment.docm", docm_bytes())
    assert {"ATT_MACRO_ENABLED", "ATT_MACRO_PRESENT"} <= rules
    _, rules = check("Contract.docx", docx_remote_template_bytes())
    assert "ATT_REMOTE_TEMPLATE" in rules


def test_pdf_active_content_and_compressed_uri():
    result, rules = check("Statement.pdf", pdf_bytes(), "application/pdf")
    assert {"ATT_PDF_JAVASCRIPT", "ATT_PDF_AUTO_ACTION"} <= rules
    assert [u.url for u in result.urls] == ["http://login-verify.example.top/secure"]


def test_html_smuggling_attachment():
    result, rules = check("Payroll.html", html_smuggling_page(), "text/html")
    assert {"ATT_HTML_FILE", "ATT_HTML_CREDENTIAL_FORM", "ATT_HTML_SMUGGLING"} <= rules
    assert any("collect.example-phish.top" in u.url for u in result.urls)


def test_benign_pdf_and_image():
    _, rules = check("menu.pdf", pdf_bytes(javascript=False, uri="https://example.com/menu"), "application/pdf")
    assert not rules & {"ATT_PDF_JAVASCRIPT", "ATT_DANGEROUS_TYPE", "ATT_TYPE_MISMATCH"}
    _, rules = check("photo.png", b"\x89PNG\r\n\x1a\n" + b"\0" * 100, "image/png")
    assert rules == set()


# ------------------------------------------------------------------ content
def content_rules(subject: str, text: str, html: str | None = None, from_domain: str = "sender.example",
                  images: bool = False, attachments: bool = False):
    findings = FindingCollector()
    report = analyze_html(html) if html else None
    body = analyze_content(subject, text, report, from_domain, images, findings, has_attachments=attachments)
    return body, rule_ids(findings)


def test_social_engineering_phrases_and_brand_lure():
    _, rules = content_rules("Action required", "Dear customer, we detected unusual sign-in activity on your "
                             "Microsoft account. Verify your account within 24 hours or it will be suspended.")
    assert {"CNT_URGENCY", "CNT_THREAT", "CNT_CREDENTIAL_REQUEST", "CNT_GENERIC_GREETING", "CNT_BRAND_LURE"} <= rules


def test_brand_lure_not_raised_for_brand_sender():
    _, rules = content_rules("Security alert", "We detected unusual sign-in activity on your Microsoft account.",
                             from_domain="accountprotection.microsoft.com")
    assert "CNT_BRAND_LURE" not in rules


def test_bec_and_payment_language():
    _, rules = content_rules("Quick request", "Are you available? I need you to process a wire transfer today. "
                             "Keep this confidential.")
    assert {"CNT_BEC_SECRECY", "CNT_FINANCIAL"} <= rules


def test_html_forms_scripts_hidden_text():
    html = ("<html><body><p>Login</p><form action='https://x.example/p'><input type='password'></form>"
            "<script>eval(atob('YWxlcnQoMSk='))</script>"
            "<div style='display:none'>" + "salt " * 40 + "</div><img src='https://t.example/p.gif' width=1 height=1>"
            "</body></html>")
    body, rules = content_rules("hi", "", html)
    assert {"CNT_HTML_PASSWORD_FORM", "CNT_HTML_SCRIPT", "CNT_HIDDEN_TEXT", "CNT_TRACKING_PIXEL"} <= rules
    assert "salt" not in body.text_preview  # hidden text is not shown as visible text
    assert "<" not in body.text_preview     # preview is plain text, never markup


def test_qr_and_archive_password_need_context():
    _, rules = content_rules("MFA update", "Scan the QR code below to re-authenticate. Password: 1234")
    assert "CNT_QR_LURE" not in rules and "CNT_ARCHIVE_PASSWORD" not in rules
    _, rules = content_rules("MFA update", "Scan the QR code below. The archive password is: 1234",
                             images=True, attachments=True)
    assert {"CNT_QR_LURE", "CNT_ARCHIVE_PASSWORD"} <= rules


def test_neutral_text_has_no_findings():
    _, rules = content_rules("Lunch on Friday?", "Hi Sam, are we still on for lunch on Friday at noon? Cheers, Alex")
    assert rules == set()


def test_html_parser_survives_garbage():
    report = analyze_html("<a href='x'<<<<>>>></b></i><script>" + "<" * 100_000)
    assert report is not None


def test_adjacent_links_are_not_glued_into_one_url():
    # Regression: "<a>https://appleid.apple.com</a><a>Sign in</a>" produced "https://appleid.apple.comSign".
    report = analyze_html('<a href="https://evil.example/x">https://appleid.apple.com</a><a href="https://evil.example/y">Sign in</a>')
    assert "https://appleid.apple.com Sign in" in report.text
