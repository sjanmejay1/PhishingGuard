from __future__ import annotations

import pytest

from phishanalyzer.analysis.parser import EmailParseError, decode_mime_words, parse_email, safe_charset

from .helpers import nested_multipart_email

MAX = 10 * 1024 * 1024


def test_encoded_subject_and_display_name():
    raw = (b"From: =?UTF-8?B?UGF5UGFsIFNlcnZpY2U=?= <service@example.net>\r\n"
           b"To: a@example.org\r\nSubject: =?utf-8?q?Hello_=E2=9C=93?=\r\n\r\nbody")
    parsed = parse_email(raw, MAX)
    assert parsed.subject == "Hello ✓"
    assert parsed.from_address.display_name == "PayPal Service"
    assert parsed.from_address.address == "service@example.net"
    assert parsed.from_address.domain == "example.net"


def test_encoded_display_name_cannot_inject_extra_address():
    # The encoded word decodes to text containing a comma and an address. Because addresses are
    # parsed *before* decoding, the real sender must remain attacker@evil.example.
    raw = (b"From: =?utf-8?q?security=40paypal.com=2C_support?= <attacker@evil.example>\r\n"
           b"To: a@example.org\r\nSubject: x\r\n\r\nbody")
    parsed = parse_email(raw, MAX)
    assert parsed.from_address.address == "attacker@evil.example"
    assert "security@paypal.com" in parsed.from_address.display_name
    assert parsed.from_count == 1


def test_multiple_from_addresses_counted():
    raw = b"From: a@one.example, b@two.example\r\nTo: x@example.org\r\nSubject: s\r\n\r\nbody"
    parsed = parse_email(raw, MAX)
    assert parsed.from_count == 2


def test_empty_and_oversized_inputs_rejected():
    with pytest.raises(EmailParseError):
        parse_email(b"   \r\n ", MAX)
    with pytest.raises(EmailParseError):
        parse_email(b"From: a@b.example\r\n\r\n" + b"x" * 2048, 1024)


def test_outlook_msg_rejected_with_guidance():
    with pytest.raises(EmailParseError, match="msg"):
        parse_email(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 600, MAX)


def test_body_only_input_is_handled():
    parsed = parse_email(b"Just some pasted text without headers\nhttps://example.com", MAX)
    assert parsed.has_headers is False
    assert any("No email headers" in w for w in parsed.warnings)


def test_weird_charsets_fall_back_safely():
    assert safe_charset("rot13") == "utf-8"          # transform codec, not a text encoding
    assert safe_charset("x-does-not-exist") == "utf-8"
    assert safe_charset("ISO-8859-1") == "iso8859-1"
    raw = (b"From: a@b.example\r\nTo: c@d.example\r\nSubject: s\r\n"
           b"Content-Type: text/plain; charset=rot13\r\n\r\nUryyb")
    parsed = parse_email(raw, MAX)
    assert parsed.text_bodies == ["Uryyb"]


def test_malformed_encoded_words_do_not_crash():
    assert decode_mime_words("=?utf-8?b?!!!notbase64?=") is not None
    assert decode_mime_words("=?bogus-charset?q?abc?=")


def test_deeply_nested_multipart_is_bounded():
    parsed = parse_email(nested_multipart_email(60), MAX)
    assert any("nesting" in w.lower() for w in parsed.warnings)


def test_part_count_limit():
    parts = "".join(f"--b\r\nContent-Type: text/plain\r\n\r\npart {i}\r\n" for i in range(400))
    raw = (f"From: a@b.example\r\nTo: c@d.example\r\nSubject: many\r\nMIME-Version: 1.0\r\n"
           f"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n{parts}--b--\r\n").encode()
    parsed = parse_email(raw, MAX)
    assert any("part limit" in w for w in parsed.warnings)
    assert len(parsed.text_bodies) < 400


def test_attachment_filename_path_components_stripped():
    raw = (b"From: a@b.example\r\nTo: c@d.example\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=\"z\"\r\n\r\n--z\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
           b"--z\r\nContent-Type: application/octet-stream\r\n"
           b"Content-Disposition: attachment; filename=\"..\\\\..\\\\windows\\\\evil.exe\"\r\n\r\nMZ\r\n--z--\r\n")
    parsed = parse_email(raw, MAX)
    assert [a.filename for a in parsed.attachments] == ["evil.exe"]
