from __future__ import annotations

import time

from phishanalyzer.analysis.findings import FindingCollector
from phishanalyzer.analysis.urls import UrlCandidate, analyze_urls, defang, extract_text_urls, unwrap

from .conftest import rule_ids


def run(*candidates: UrlCandidate):
    findings = FindingCollector()
    urls = analyze_urls(list(candidates), findings, [])
    return urls, rule_ids(findings)


def test_unwrap_safelinks():
    url, wrapper = unwrap("https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Flogin&data=x")
    assert url == "https://evil.example/login"
    assert wrapper == "Microsoft Safe Links"


def test_unwrap_proofpoint_v2_and_v3():
    url, _ = unwrap("https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_path-3Fa-3D1&d=DwMF")
    assert url == "https://evil.example/path?a=1"
    url, _ = unwrap("https://urldefense.com/v3/__https://evil.example/login__;!!abc$")
    assert url == "https://evil.example/login"


def test_unwrap_google_redirect_and_ignores_non_http():
    assert unwrap("https://www.google.com/url?q=https://evil.example/x&sa=D")[0] == "https://evil.example/x"
    assert unwrap("https://www.google.com/url?q=javascript:alert(1)")[0].startswith("https://www.google.com")


def test_defang():
    assert defang("https://evil.example/a.php") == "hxxps[://]evil[.]example/a[.]php"


def test_text_extraction_strips_trailing_punctuation():
    found = extract_text_urls("Visit https://example.com/path). Or www.example.org, thanks", "t")
    assert [c.url for c in found] == ["https://example.com/path", "www.example.org"]


def test_ip_and_obfuscated_ip_hosts():
    urls, rules = run(UrlCandidate("http://3232235777/login", "t"))
    assert "URL_IP_HOST" in rules
    assert urls[0].risk >= 20


def test_userinfo_trick():
    _, rules = run(UrlCandidate("https://www.paypal.com@evil.example/", "t"))
    assert "URL_USERINFO" in rules


def test_homograph_and_lookalike():
    _, rules = run(UrlCandidate("https://xn--pypal-4ve.com/signin", "t"))
    assert {"URL_HOMOGRAPH", "URL_LOOKALIKE_BRAND"} <= rules


def test_unicode_host_is_converted_and_flagged():
    urls, rules = run(UrlCandidate("https://раураl.com/login", "t"))  # Cyrillic look-alikes
    assert urls[0].host.startswith("xn--")
    assert "URL_HOMOGRAPH" in rules


def test_brand_in_subdomain_and_suspicious_tld():
    _, rules = run(UrlCandidate("http://paypal.com.secure-check.example.top/verify", "t"))
    assert {"URL_BRAND_IN_SUBDOMAIN", "URL_SUSPICIOUS_TLD", "URL_CREDENTIAL_PATH", "URL_NO_TLS_LOGIN"} <= rules


def test_anchor_text_mismatch():
    urls, rules = run(UrlCandidate("http://evil.example/login", "html", anchor_text="https://www.paypal.com/signin"))
    assert "URL_TEXT_MISMATCH" in rules
    assert urls[0].anchor_texts == ["https://www.paypal.com/signin"]


def test_esp_click_tracker_is_not_a_high_mismatch():
    _, rules = run(UrlCandidate("https://example.list-manage.com/track/click?u=1&id=2", "html",
                                anchor_text="www.example.com"))
    assert "URL_TEXT_MISMATCH" not in rules
    assert "URL_TRACKED_LINK_MISMATCH" in rules


def test_script_and_data_uris():
    _, rules = run(UrlCandidate("javascript:alert(document.cookie)", "html"),
                   UrlCandidate("data:text/html;base64,PGgxPkhpPC9oMT4=", "html"))
    assert {"URL_SCRIPT_URI", "URL_DATA_URI"} <= rules


def test_shortener_port_download_redirect():
    _, rules = run(UrlCandidate("https://bit.ly/abc", "t"),
                   UrlCandidate("http://files.example.net:8080/update.exe", "t"),
                   UrlCandidate("https://redirect.example.com/out?target=https://evil.example/", "t"))
    assert {"URL_SHORTENER", "URL_NONSTANDARD_PORT", "URL_FILE_DOWNLOAD", "URL_OPEN_REDIRECT"} <= rules


def test_free_hosting_and_benign_links():
    _, rules = run(UrlCandidate("https://login-portal-9xk.pages.dev/", "t"))
    assert "URL_FREE_HOSTING" in rules
    urls, rules = run(UrlCandidate("https://www.wikipedia.org/wiki/Email", "t"),
                      UrlCandidate("https://github.com/account/settings", "t"))
    assert all(u.risk == 0 for u in urls if "wikipedia" in u.url)


def test_duplicates_merged_with_sources():
    urls, _ = run(UrlCandidate("https://example.com/a", "body:text"),
                  UrlCandidate("https://example.com/a", "body:html <a>", anchor_text="Click"))
    assert len(urls) == 1
    assert urls[0].sources == ["body:text", "body:html <a>"]


def test_url_regex_is_linear_on_hostile_input():
    hostile = "http://" + "a" * 1_000_000 + " " + "www." * 200_000
    start = time.perf_counter()
    extract_text_urls(hostile, "t")
    assert time.perf_counter() - start < 2.0
