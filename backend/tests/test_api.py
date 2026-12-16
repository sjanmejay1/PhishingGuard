"""REST API behaviour, including the security controls."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from phishanalyzer.api.app import create_app
from phishanalyzer.api.security import SlidingWindowRateLimiter

from .conftest import SAMPLES, offline_settings

PHISH = (SAMPLES / "phish_credential_lookalike.eml").read_bytes()


def make_client(tmp_path, **overrides) -> TestClient:
    return TestClient(create_app(offline_settings(tmp_path, **overrides), start_background_tasks=False))


@pytest.fixture
def client(tmp_path):
    with make_client(tmp_path) as c:
        yield c


def test_health_and_security_headers(client):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200 and resp.json()["status"] == "ok"
    headers = resp.headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["cache-control"] == "no-store"
    assert "default-src 'none'" in headers["content-security-policy"]
    assert len(headers["x-request-id"]) == 32
    assert "server" not in {k.lower() for k in headers}


def test_analyze_upload(client):
    resp = client.post("/api/v1/analyze", files={"file": ("phish.eml", PHISH, "message/rfc822")})
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"]["level"] == "malicious"
    assert body["findings"] and body["urls"]


def test_analyze_raw(client):
    resp = client.post("/api/v1/analyze/raw", json={"raw": PHISH.decode()})
    assert resp.status_code == 200
    assert resp.json()["verdict"]["level"] == "malicious"


def test_wrong_content_type_and_missing_file(client):
    assert client.post("/api/v1/analyze", content=PHISH, headers={"content-type": "text/plain"}).status_code == 415
    assert client.post("/api/v1/analyze", data={"other": "x"}, files={"x": ("a", b"b")}).status_code == 422


def test_too_many_files_rejected(client):
    files = [("file", ("a.eml", PHISH, "message/rfc822")), ("file", ("b.eml", PHISH, "message/rfc822"))]
    assert client.post("/api/v1/analyze", files=files).status_code == 400


def test_outlook_msg_gives_helpful_error(client):
    resp = client.post("/api/v1/analyze", files={"file": ("a.msg", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600)})
    assert resp.status_code == 422 and ".eml" in resp.json()["detail"]


def test_body_size_limit_by_content_length(tmp_path):
    with make_client(tmp_path, max_email_bytes=4096) as c:
        resp = c.post("/api/v1/analyze", files={"file": ("big.eml", b"x" * 20_000)})
        assert resp.status_code == 413


def test_body_size_limit_when_streamed_without_length(tmp_path):
    def chunks():  # no Content-Length: exceeds the 2x + 64 KiB transport cap only while streaming
        for _ in range(120):
            yield b"x" * 1024

    with make_client(tmp_path, max_email_bytes=4096) as c:
        resp = c.post("/api/v1/analyze/raw", content=chunks(), headers={"content-type": "application/json"})
        assert resp.status_code == 413


def test_email_limit_enforced_after_transport(tmp_path):
    with make_client(tmp_path, max_email_bytes=4096) as c:
        resp = c.post("/api/v1/analyze/raw", json={"raw": "A" * 6000})
        assert resp.status_code == 413


def test_validation_errors_do_not_echo_input(client):
    resp = client.post("/api/v1/analyze/raw", json={"raw": 12345, "secret": "<script>x</script>"})
    assert resp.status_code == 422
    assert "<script>" not in resp.text and "12345" not in resp.text


def test_api_key_enforced(tmp_path):
    with make_client(tmp_path, api_keys="k1-secret,k2-secret") as c:
        assert c.get("/api/v1/health").status_code == 200  # health stays public
        assert c.get("/api/v1/providers").status_code == 401
        assert c.get("/api/v1/providers", headers={"x-api-key": "wrong"}).status_code == 401
        assert c.get("/api/v1/providers", headers={"x-api-key": "k2-secret"}).status_code == 200
        resp = c.post("/api/v1/analyze/raw", json={"raw": "From: a@b.example\r\n\r\nhi"})
        assert resp.status_code == 401


def test_rate_limit(tmp_path):
    with make_client(tmp_path, rate_limit_per_minute=2) as c:
        payload = {"raw": "From: a@b.example\r\nSubject: hi\r\n\r\nhello"}
        assert c.post("/api/v1/analyze/raw", json=payload).status_code == 200
        assert c.post("/api/v1/analyze/raw", json=payload).status_code == 200
        resp = c.post("/api/v1/analyze/raw", json=payload)
        assert resp.status_code == 429 and int(resp.headers["retry-after"]) >= 1


def test_trusted_host_blocks_dns_rebinding(client):
    assert client.get("/api/v1/health", headers={"host": "attacker.example"}).status_code == 400


def test_docs_disabled_by_default(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_cors_disabled_by_default(client):
    resp = client.options("/api/v1/analyze", headers={"origin": "https://evil.example",
                                                      "access-control-request-method": "POST"})
    assert "access-control-allow-origin" not in resp.headers


def test_providers_endpoint_has_no_secrets(tmp_path):
    with make_client(tmp_path, virustotal_api_key="super-secret-key") as c:
        resp = c.get("/api/v1/providers")
        assert resp.status_code == 200
        assert "super-secret-key" not in resp.text


def test_rate_limiter_memory_is_bounded():
    limiter = SlidingWindowRateLimiter(limit=5, max_clients=100)
    for i in range(1000):
        limiter.check(f"10.0.{i // 256}.{i % 256}")
    assert len(limiter._hits) <= 100


def test_forwarded_for_only_trusted_from_proxy(tmp_path):
    from starlette.requests import Request

    from phishanalyzer.api.security import client_ip

    def req(peer: str, xff: str) -> Request:
        return Request({"type": "http", "client": (peer, 1234), "headers": [(b"x-forwarded-for", xff.encode())]})

    trusted = ["127.0.0.1"]
    assert client_ip(req("127.0.0.1", "1.2.3.4, 127.0.0.1"), trusted) == "1.2.3.4"
    assert client_ip(req("9.9.9.9", "1.2.3.4"), trusted) == "9.9.9.9"          # spoofed header ignored
    assert client_ip(req("127.0.0.1", "not-an-ip"), trusted) == "127.0.0.1"
