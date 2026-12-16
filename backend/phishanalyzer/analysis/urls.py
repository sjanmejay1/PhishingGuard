"""URL extraction, security-wrapper unwrapping and heuristic risk analysis.

The analyzer never connects to any URL — all checks are lexical.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

from ..models import UrlInfo
from .brands import (
    ESP_TRACKING_SUFFIXES,
    FILE_SHARING_SUFFIXES,
    FREE_HOSTING_SUFFIXES,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    brand_in_subdomain,
    brand_token_in_domain,
    host_matches_suffix,
    is_known_brand_domain,
    lookalike_brand,
)
from .domains import (
    decode_idn,
    has_mixed_scripts,
    is_ip,
    is_valid_hostname,
    normalize_host,
    parse_obfuscated_ipv4,
    registrable_domain,
    to_ascii_host,
)
from .findings import FindingCollector

MAX_URLS = 500
MAX_TEXT_SCAN = 2_000_000
_TEXT_URL_RE = re.compile(r"(?i)\b(?:(?:https?|hxxps?|ftp)://|www\.)[^\s<>\"'`{}|\\^\[\]]{2,2048}")
_TRAILING = ".,;:!?'\")]}>*"
_DOMAINISH_RE = re.compile(r"(?i)^(?:https?://)?(?:www\.)?([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+)(?:[/:?#].*)?$")
_CREDENTIAL_PATH_RE = re.compile(
    r"(?i)(?:log-?in|sign-?in|log-?on|verif(?:y|ication)|account|secure|webscr|password|passwd|"
    r"credential|auth|banking|wallet|validate|unlock|recover|billing|confirm|"
    r"office365|o365|owa|sharepoint|onedrive|docusign|mailbox)"
)
_DANGEROUS_DOWNLOAD_RE = re.compile(
    r"(?i)\.(?:exe|scr|zip|rar|7z|iso|img|vhdx?|js|jse|vbs|vbe|hta|msi|lnk|apk|jar|ps1|bat|cmd|docm|xlsm|"
    r"pptm|one|wsf|cab|appx|msix)$"
)
_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")


@dataclass
class UrlCandidate:
    url: str
    source: str
    anchor_text: str = ""


@dataclass
class _Entry:
    info: UrlInfo
    rules: list[tuple[str, str, int, str, str]] = field(default_factory=list)


# ============================================================================ extraction
def extract_text_urls(text: str, source: str) -> list[UrlCandidate]:
    found = []
    for match in _TEXT_URL_RE.finditer(text[:MAX_TEXT_SCAN]):
        url = match.group(0).rstrip(_TRAILING)
        if url.count("(") < url.count(")"):
            url = url.rstrip(")")
        found.append(UrlCandidate(url=url, source=source))
        if len(found) >= MAX_URLS * 2:
            break
    return found


def _clean(url: str) -> str:
    # Browsers ignore tabs/newlines/leading control chars inside URLs; so do we.
    url = re.sub(r"[\x00-\x20\x7f]", "", url.strip())
    if re.match(r"(?i)^hxxps?://", url):
        url = "http" + url[4:]
    if url.lower().startswith("www."):
        url = "http://" + url
    if url.startswith("//"):
        url = "http:" + url
    return url[:4096]


def resolve_href(url: str, base: str | None) -> str | None:
    url = url.strip()
    if re.match(r"(?i)^(mailto|tel|sms|cid|about|#)", url):
        return None
    if re.match(r"(?i)^[a-z][a-z0-9+.-]{0,20}:", url) or url.startswith("//") or url.lower().startswith("www."):
        return url
    if base and re.match(r"(?i)^https?://", base):
        try:
            return urljoin(base, url)
        except ValueError:
            return None
    return None


# ============================================================================ unwrapping
def _proofpoint_v2(query: dict[str, list[str]]) -> str | None:
    value = query.get("u", [None])[0]
    if not value:
        return None
    value = value.replace("_", "/")
    value = re.sub(r"-([0-9A-Fa-f]{2})", r"%\1", value)
    return unquote(value)


def _proofpoint_v3(url: str) -> str | None:
    match = re.search(r"/v3/__(?P<url>.+?)__;(?P<enc>[A-Za-z0-9+/=_-]*)", url)
    if not match:
        return None
    target = match.group("url")
    if "*" in target and "**" not in target and match.group("enc"):
        try:
            chars = base64.urlsafe_b64decode(match.group("enc") + "==").decode("utf-8", "replace")
        except (ValueError, UnicodeError):
            chars = ""
        out, i = [], 0
        for ch in target:
            if ch == "*" and i < len(chars):
                out.append(chars[i])
                i += 1
            else:
                out.append(ch)
        target = "".join(out)
    return target


def unwrap(url: str) -> tuple[str, str | None]:
    """Remove security-gateway / redirector wrappers. Returns (url, wrapper_name)."""
    wrapper = None
    for _ in range(3):
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            query = parse_qs(parts.query, max_num_fields=50)
        except ValueError:
            break
        inner = None
        if host.endswith("safelinks.protection.outlook.com"):
            inner, name = query.get("url", [None])[0], "Microsoft Safe Links"
        elif host in ("urldefense.proofpoint.com",) and parts.path.startswith("/v2/url"):
            inner, name = _proofpoint_v2(query), "Proofpoint URL Defense"
        elif host == "urldefense.com" and parts.path.startswith("/v3/"):
            inner, name = _proofpoint_v3(url), "Proofpoint URL Defense"
        elif host in ("www.google.com", "google.com") and parts.path == "/url":
            inner, name = (query.get("q") or query.get("url") or [None])[0], "Google redirect"
        elif host.endswith("linkprotect.cudasvc.com"):
            inner, name = query.get("a", [None])[0], "Barracuda Link Protection"
        if not inner or not re.match(r"(?i)^https?://", inner):
            break
        url, wrapper = inner, name
    return url, wrapper


def defang(url: str) -> str:
    url = re.sub(r"(?i)^http", "hxxp", url)
    url = re.sub(r"(?i)^ftp", "fxp", url)
    return url.replace("://", "[://]").replace(".", "[.]")


# ============================================================================ analysis
def _add(entry: _Entry, rule_id: str, severity: str, score: int, title: str, description: str) -> None:
    entry.rules.append((rule_id, severity, score, title, description))
    entry.info.flags.append(title)


def _analyze_one(entry: _Entry) -> None:
    info = entry.info
    url = info.url
    scheme = info.scheme

    if scheme == "data":
        _add(entry, "URL_DATA_URI", "high", 25, "data: URI",
             "Link embeds content directly (data: URI) — used to render phishing pages without a server.")
        return
    if scheme in ("javascript", "vbscript"):
        _add(entry, "URL_SCRIPT_URI", "high", 25, "Script URI",
             "Link executes script code when clicked.")
        return
    if scheme == "file":
        _add(entry, "URL_FILE_URI", "high", 20, "file: URI",
             "Link points to a local or network file share (can leak Windows credentials via SMB).")
        return
    if scheme not in ("http", "https", "ftp"):
        return

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        _add(entry, "URL_MALFORMED", "low", 5, "Malformed URL", "The URL is malformed, which can confuse filters.")
        return
    host = info.host

    if parts.username is not None or ("@" in (parts.netloc or "")):
        _add(entry, "URL_USERINFO", "high", 20, "Credentials/@ in URL",
             "The URL contains an '@'. Everything before it is ignored by the browser, so "
             "'https://paypal.com@evil.example' actually opens evil.example.")

    obfuscated_ip = parse_obfuscated_ipv4(host)
    if is_ip(host) or obfuscated_ip:
        _add(entry, "URL_IP_HOST", "high", 20, "IP address instead of domain",
             "Link points to a raw IP address" + (f" (obfuscated form of {obfuscated_ip})" if obfuscated_ip else "") +
             ". Legitimate organisations link to named domains.")
    elif host:
        unicode_host = decode_idn(host)
        if "xn--" in host or not unicode_host.isascii():
            if has_mixed_scripts(unicode_host):
                _add(entry, "URL_HOMOGRAPH", "high", 30, "Homograph (look-alike characters)",
                     f"The domain uses characters from mixed alphabets to imitate another domain: {unicode_host}")
            else:
                _add(entry, "URL_PUNYCODE", "low", 8, "Internationalised (punycode) domain",
                     f"Domain is internationalised: {unicode_host}")
        look = lookalike_brand(host)
        if look:
            if look.kind == "other_tld":
                _add(entry, "URL_BRAND_OTHER_TLD", "medium", 12, f"{look.brand.name} name on unrelated TLD",
                     f"'{info.registrable_domain}' uses the {look.brand.name} name on a different top-level domain "
                     f"than '{look.legit_domain}'.")
            else:
                shown = decode_idn(info.registrable_domain)
                displayed_as = f", displayed as '{shown}'" if shown != info.registrable_domain else ""
                _add(entry, "URL_LOOKALIKE_BRAND", "high", 30, f"Look-alike of {look.brand.name}",
                     f"'{info.registrable_domain}'{displayed_as} imitates '{look.legit_domain}' ({look.kind}).")
        else:
            brand = brand_token_in_domain(host)
            if brand:
                _add(entry, "URL_BRAND_IN_DOMAIN", "medium", 20, f"{brand.name} name in unrelated domain",
                     f"The domain '{info.registrable_domain}' contains the {brand.name} brand but is not owned by "
                     f"{brand.name}.")
        sub_brand = brand_in_subdomain(host)
        if sub_brand:
            _add(entry, "URL_BRAND_IN_SUBDOMAIN", "high", 25, f"{sub_brand.name} name in subdomain",
                 f"'{host}' puts the {sub_brand.name} name in front of an unrelated domain "
                 f"('{info.registrable_domain}') to look legitimate.")
        if info.registrable_domain in URL_SHORTENERS or host in URL_SHORTENERS:
            _add(entry, "URL_SHORTENER", "low", 8, "URL shortener",
                 "A URL shortener hides the real destination.")
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            _add(entry, "URL_SUSPICIOUS_TLD", "low", 8, f"High-risk TLD .{tld}",
                 f"The .{tld} top-level domain is disproportionately used for phishing and malware.")
        hosting = host_matches_suffix(host, FREE_HOSTING_SUFFIXES)
        if hosting:
            _add(entry, "URL_FREE_HOSTING", "medium", 10, f"Free hosting / form service ({hosting})",
                 "The page is hosted on a free hosting, serverless or form-builder platform where anyone can "
                 "publish content — heavily abused for credential-phishing pages.")
        else:
            share = host_matches_suffix(host, FILE_SHARING_SUFFIXES)
            if share:
                _add(entry, "URL_FILE_SHARING", "low", 5, f"File-sharing link ({share})",
                     "Link points to a file-sharing service; attackers host malware or fake login pages there.")
        if not is_valid_hostname(host) and "xn--" not in host:
            _add(entry, "URL_INVALID_HOST", "low", 5, "Unusual host name", f"'{host}' is not a valid DNS host name.")
        sub_labels = host[: -len(info.registrable_domain)].strip(".").split(".") if host != info.registrable_domain else []
        if len([s for s in sub_labels if s]) >= 4:
            _add(entry, "URL_MANY_SUBDOMAINS", "low", 5, "Excessive subdomains",
                 "Deeply nested subdomains are used to push the real domain out of view on mobile screens.")

    if port is not None and port not in (80, 443, 21):
        _add(entry, "URL_NONSTANDARD_PORT", "medium", 10, f"Non-standard port {port}",
             "Web links rarely use custom ports; this often indicates a compromised or temporary server.")

    trusted = is_known_brand_domain(host) if host else False
    tracker = bool(host) and host_matches_suffix(host, ESP_TRACKING_SUFFIXES) is not None
    if not trusted and not tracker and _CREDENTIAL_PATH_RE.search((parts.path or "")[:2000]):
        _add(entry, "URL_CREDENTIAL_PATH", "low", 5, "Login/verification keywords in path",
             "The path contains words typical of credential-harvesting pages (login, verify, account…).")
        if scheme == "http":
            _add(entry, "URL_NO_TLS_LOGIN", "medium", 10, "Login page without HTTPS",
                 "A login/verification link that does not use HTTPS.")
    if _DANGEROUS_DOWNLOAD_RE.search(parts.path or ""):
        _add(entry, "URL_FILE_DOWNLOAD", "medium", 15, "Direct download of risky file type",
             "The link downloads an executable, script, disk image or archive file.")
    try:
        query = parse_qs(parts.query, max_num_fields=50) if not tracker else {}
    except ValueError:
        query = {}
    for values in query.values():
        for value in values[:3]:
            if re.match(r"(?i)^(?:https?:)?//", value):
                try:
                    target = normalize_host(urlsplit(value if "://" in value else "http:" + value).hostname)
                except ValueError:
                    target = ""
                if target and registrable_domain(target) != info.registrable_domain:
                    _add(entry, "URL_OPEN_REDIRECT", "medium", 10, "Redirect to another site",
                         f"The URL passes another site ({target}) as a parameter — typical of open-redirect abuse.")
                    break
    if len(url) > 300 or len(_PCT_RE.findall(url[:4096])) > 20:
        _add(entry, "URL_OBFUSCATED", "low", 5, "Long or heavily encoded URL",
             "Very long or heavily percent-encoded URLs are used to hide the destination.")


def _anchor_mismatch(entry: _Entry) -> None:
    info = entry.info
    for text in info.anchor_texts:
        match = _DOMAINISH_RE.match(text.strip())
        if not match:
            continue
        shown = normalize_host(match.group(1))
        if "." not in shown or shown.replace(".", "").isdigit():
            continue
        shown_reg = registrable_domain(shown)
        if not shown_reg or shown_reg == info.registrable_domain or not info.registrable_domain:
            continue
        if host_matches_suffix(info.host, ESP_TRACKING_SUFFIXES):
            _add(entry, "URL_TRACKED_LINK_MISMATCH", "info", 0, "Link text differs (click tracker)",
                 f"Text shows '{shown}' but the link goes through the mailing service '{info.registrable_domain}'.")
        else:
            _add(entry, "URL_TEXT_MISMATCH", "high", 25, "Link text shows a different domain",
                 f"The visible link text says '{shown}' but clicking goes to '{info.host}'.")
        break


def analyze_urls(candidates: list[UrlCandidate], findings: FindingCollector, warnings: list[str]) -> list[UrlInfo]:
    entries: dict[str, _Entry] = {}
    for cand in candidates:
        cleaned = _clean(cand.url)
        if not cleaned:
            continue
        target, wrapper = unwrap(cleaned)
        key = target
        if key in entries:
            entry = entries[key]
            if cand.source not in entry.info.sources:
                entry.info.sources.append(cand.source)
            if cand.anchor_text and cand.anchor_text not in entry.info.anchor_texts and len(entry.info.anchor_texts) < 10:
                entry.info.anchor_texts.append(cand.anchor_text[:300])
            continue
        if len(entries) >= MAX_URLS:
            warnings.append(f"Only the first {MAX_URLS} unique URLs were analyzed.")
            break
        scheme = target.split(":", 1)[0].lower() if ":" in target else ""
        host = ""
        if scheme in ("http", "https", "ftp"):
            try:
                host = to_ascii_host(normalize_host(urlsplit(target).hostname))
            except ValueError:
                host = ""
        info = UrlInfo(
            url=target if scheme != "data" else target[:200] + ("…" if len(target) > 200 else ""),
            defanged=defang(target if scheme != "data" else target[:120]),
            scheme=scheme,
            host=host,
            registrable_domain=registrable_domain(host) if host else "",
            sources=[cand.source],
            anchor_texts=[cand.anchor_text[:300]] if cand.anchor_text else [],
            unwrapped_from=wrapper,
        )
        entries[key] = _Entry(info=info)

    results: list[UrlInfo] = []
    for entry in entries.values():
        _analyze_one(entry)
        _anchor_mismatch(entry)
        for rule_id, severity, score, title, description in entry.rules:
            findings.add(rule_id, "url", severity, score, title, description, entry.info.defanged)  # type: ignore[arg-type]
        entry.info.risk = min(100, sum(r[2] for r in entry.rules))
        results.append(entry.info)
    results.sort(key=lambda u: -u.risk)
    return results
